//! Port of `repeater_send` from `tools/repeater.ts` — resend a
//! captured request (or a fresh one) through the ACTIVE TAB's `fetch`, so it
//! behaves like the real browser (cookies from the jar, TLS, HTTP/2, CORS).
//!
//! This is the engine counterpart to `replay_request` (which sends via reqwest,
//! independent of the browser). The engine's `intercept::on_load` applies the
//! capture-not-send fence to the in-page fetch automatically; this tool only
//! adds the up-front scope check, as the TypeScript's `repeaterSendRaw` did.

use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rever_core::secret_scan::{mask_credential_headers, mask_secret_named_headers, mask_urls_in};
use rever_scope::own_send::{Outgoing, refusal};
use rever_scope::scope::{PageFetch, same_origin, scope_block_for_url, site_of};
use rever_tools_api::caller::is_scans;
use rever_tools_api::tool::{BoxFuture, Browser, TabInfo, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ResultStore, ToolResult, err, ok};
use serde_json::{Value, json};

use crate::request_spec::{RequestSpec, build_request_spec, parse_mods};
use crate::{pretty, schema};

/// How much of a response body the Repeater panel and an answer of the tool show (first
/// 64KB), as the TypeScript's `MAX_BODY_BYTES`.
const MAX_BODY_BYTES: usize = 64 * 1024;
/// How much of it the page hands to the tool, which keeps it for `tool_result_more`.
const TOOL_BODY_BYTES: usize = 4 * 1024 * 1024;
/// In-page fetch timeout; below the engine's evaluate timeout so the
/// AbortController fires first and frees the connection slot.
const FETCH_TIMEOUT_MS: u64 = 15_000;

/// Whether the page's `fetch` sends this header as it is given. The browser sets the others
/// itself (Cookie from its jar, through `credentials: 'include'`), so they are left out of
/// what the page is asked to send, and the Repeater says so at their rows. The list is the
/// one of the fetch standard as the engine has it, and User-Agent. Mirrors repeater.ts's
/// FORBIDDEN_HEADER_RE.
pub fn page_sends_header(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    const SET_BY_THE_BROWSER: [&str; 23] = [
        "host",
        "connection",
        "content-length",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "keep-alive",
        "te",
        "expect",
        "cookie",
        "cookie2",
        "set-cookie",
        "dnt",
        "date",
        "origin",
        "referer",
        "user-agent",
        "accept-charset",
        "accept-encoding",
        "access-control-request-headers",
        "access-control-request-method",
        "access-control-request-private-network",
        "via",
    ];
    !SET_BY_THE_BROWSER.contains(&n.as_str()) && !n.starts_with("sec-") && !n.starts_with("proxy-")
}

/// Build the in-page fetch expression. Placeholders are replaced rather than
/// `format!`-interpolated to avoid escaping the many `{}` in the JS body.
/// Public so the repeater UI panel can send through the same engine path.
pub fn build_eval_expression(spec: &RequestSpec) -> String {
    build_eval_expression_with(spec, true, MAX_BODY_BYTES)
}

/// [`build_eval_expression`], with `follow_redirects` false for a send that must
/// not follow a redirect anywhere: the page cannot see where one goes, so it
/// returns an error instead of the redirect. The page returns `max_body_bytes` of the
/// response body at most.
pub fn build_eval_expression_with(
    spec: &RequestSpec,
    follow_redirects: bool,
    max_body_bytes: usize,
) -> String {
    let headers: serde_json::Map<String, Value> = spec
        .sent_headers()
        .filter(|(name, _)| page_sends_header(name))
        .map(|(name, value)| (name.clone(), json!(value)))
        .collect();
    let body = spec
        .body_bytes()
        .map(|bytes| (std::str::from_utf8(bytes), bytes));
    let body_line = match body {
        _ if spec.method == "GET" || spec.method == "HEAD" => String::new(),
        None => String::new(),
        Some((Ok(text), _)) => format!("init.body = {}", json_str(text)),
        // A string would leave the page as UTF-8.
        Some((Err(_), bytes)) => format!(
            "init.body = Uint8Array.from(atob({}), (c) => c.charCodeAt(0))",
            json_str(&BASE64.encode(bytes))
        ),
    };
    TEMPLATE
        .replace("__TIMEOUT__", &FETCH_TIMEOUT_MS.to_string())
        .replace("__METHOD__", &json_str(&spec.method))
        .replace("__HEADERS__", &Value::Object(headers).to_string())
        .replace("__BODYLINE__", &body_line)
        .replace("__URL__", &json_str(&spec.url))
        .replace(
            "__REDIRECT__",
            if follow_redirects {
                "'follow'"
            } else {
                "'manual'"
            },
        )
        .replace("__MAXBYTES__", &max_body_bytes.to_string())
}

/// `JSON.stringify(s)`.
fn json_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned())
}

const TEMPLATE: &str = r#"
(async () => {
  const t0 = performance.now()
  const __revAc = new AbortController()
  const __revTimer = setTimeout(() => __revAc.abort(), __TIMEOUT__)
  try {
    const init = {
      method: __METHOD__,
      headers: __HEADERS__,
      credentials: 'include',
      redirect: __REDIRECT__,
      cache: 'no-store',
      signal: __revAc.signal
    }
    __BODYLINE__
    const res = await fetch(__URL__, init)
    clearTimeout(__revTimer)
    if (res.type === 'opaqueredirect') {
      return {
        status: 0, statusText: '', headers: {}, body: '',
        bodyTruncated: false, bodyByteLength: 0,
        timeMs: Math.round(performance.now() - t0),
        error: 'repeater: redirect not followed. A capture sent by an outside agent never follows a redirect. replay_request follows it on the same origin and shows where it goes.'
      }
    }
    const buf = await res.arrayBuffer()
    const bytes = new Uint8Array(buf)
    const total = bytes.length
    const slice = total > __MAXBYTES__ ? bytes.slice(0, __MAXBYTES__) : bytes
    const ctm = /charset\s*=\s*["']?([^;"'\s]+)/i.exec(res.headers.get('content-type') || '')
    let body
    try {
      body = new TextDecoder(ctm ? ctm[1].toLowerCase() : 'utf-8', { fatal: false }).decode(slice)
    } catch (_e) {
      body = new TextDecoder('utf-8', { fatal: false }).decode(slice)
    }
    if (body.charCodeAt(0) === 0xfeff) body = body.slice(1)
    if (total > __MAXBYTES__) body = body.replace(/�+$/, '')
    const headers = {}
    res.headers.forEach((v, k) => { headers[k] = v })
    return {
      status: res.status,
      statusText: res.statusText,
      headers,
      body,
      bodyTruncated: total > __MAXBYTES__,
      bodyByteLength: total,
      timeMs: Math.round(performance.now() - t0)
    }
  } catch (e) {
    clearTimeout(__revTimer)
    const isAbort = e && (e.name === 'AbortError')
    return {
      status: 0, statusText: '', headers: {}, body: '',
      bodyTruncated: false, bodyByteLength: 0,
      timeMs: Math.round(performance.now() - t0),
      error: isAbort ? 'repeater: fetch aborted (target likely hung)' : ((e && e.message) ? e.message : String(e))
    }
  }
})()
"#;

/// The request to send and whether it carries the capture's headers and body. An
/// outside caller that aims a capture at another origin sends only what it gave
/// (`modifications`), as a fresh request: the capture would reach a host of its
/// choosing. The app's own callers keep the capture.
fn outside_spec(
    store: &rever_core::traffic::TrafficStore,
    request_id: Option<&str>,
    mods: Option<&crate::request_spec::Mods>,
    external: bool,
) -> Result<(RequestSpec, bool), String> {
    let spec = build_request_spec(store, request_id, mods)?;
    let captured = request_id
        .and_then(|id| store.get(id))
        .map(|stored| &stored.url);
    match captured {
        Some(captured)
            if external && spec.url != *captured && !same_origin(&spec.url, captured) =>
        {
            Ok((build_request_spec(store, None, mods)?, false))
        }
        Some(_) => Ok((spec, true)),
        None => Ok((spec, false)),
    }
}

/// The page a request to `url` leaves from: a loaded one of its site, by the sites of cookies.
/// Any other could read the token of the login, and could not tell whether a write arrived.
/// A page of the very address needs no permission of the site, so it goes first. Then the tab
/// of the caller, the one in front, any other. With the id of its tab.
pub async fn page_of_site(ctx: &ToolContext, url: &str) -> Result<(u64, Arc<dyn Browser>), String> {
    let tabs = ctx.browser.tabs().await?;
    let site = site_of(url);
    let own = |tab: &TabInfo| tab.held || tab.mine();
    tabs.iter()
        // A sleeping tab has no id and no page.
        .filter(|tab| tab.id != 0 && site.is_some() && site_of(&tab.url) == site)
        .min_by_key(|tab| (!same_origin(&tab.url, url), !own(tab), !tab.active))
        .and_then(|tab| {
            let page = ctx.browser.for_tab_number(tab.number);
            let page = page.or_else(|| tab.active.then(|| ctx.browser.clone()))?;
            Some((tab.id, page))
        })
        .ok_or_else(|| {
            let origin = reqwest::Url::parse(url)
                .map_or_else(|_| url.to_owned(), |url| url.origin().ascii_serialization());
            format!(
                "Not sent: no tab with a loaded page of this site is open. Open {origin} in a tab and try again."
            )
        })
}

/// Why `modifications` cannot be sent as given: a name `def` does not list. It would be
/// dropped, and `headers` for `setHeaders` then sends the captured credentials the caller
/// meant to take out.
fn unknown_modification(def: &ToolDef, modifications: &Value) -> Option<String> {
    let given = match modifications {
        Value::Null => return None,
        Value::Object(given) => given,
        _ => return Some("modifications must be an object, so nothing was sent.".to_owned()),
    };
    let known = def.input_schema["properties"]["modifications"]["properties"].as_object()?;
    let unknown: Vec<String> = given
        .keys()
        .filter(|name| !known.contains_key(*name))
        .map(|name| format!("{name:?}"))
        .collect();
    let known: Vec<&str> = known.keys().map(String::as_str).collect();
    (!unknown.is_empty()).then(|| {
        format!(
            "modifications has no {}, so nothing was sent. It takes {}.",
            unknown.join(", "),
            known.join(", ")
        )
    })
}

/// Cut the body the page returned to its first [`MAX_BODY_BYTES`] and say how to read
/// the rest: `keep` takes the whole body and returns its result id. Without `keep` the
/// user had the tab of the request, so nothing of its answer is kept.
fn shorten(response: &mut Value, keep: Option<impl FnOnce(String) -> String>) {
    let Some(body) = response["body"].as_str() else {
        return;
    };
    // The size as it came decides: other encodings take more room in UTF-8.
    let came = response["bodyByteLength"].as_u64();
    if came.is_some_and(|bytes| bytes <= MAX_BODY_BYTES as u64) || body.len() <= MAX_BODY_BYTES {
        return;
    }
    let mut end = MAX_BODY_BYTES;
    while !body.is_char_boundary(end) {
        end -= 1;
    }
    let (shown, full) = (body[..end].to_owned(), body.to_owned());
    let rest = match keep {
        // Offsets of `tool_result_more` count UTF-16 units.
        Some(keep) => format!(
            "call tool_result_more with resultId={}, offset={}{}",
            keep(full),
            shown.encode_utf16().count(),
            // The page cut it too: what is past that is not in Rever.
            if response["bodyTruncated"] == true {
                format!(". Only the first {TOOL_BODY_BYTES} bytes were kept")
            } else {
                String::new()
            }
        ),
        None => "not kept: the user had the tab when this request was captured".to_owned(),
    };
    response["body"] = json!(shown);
    response["bodyTruncated"] = json!(true);
    response["rest"] = json!(rest);
}

pub struct RepeaterSend;

impl Tool for RepeaterSend {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "repeater_send",
            "Send an HTTP request from an open tab of its site (cookies, TLS, HTTP/2 — behaves like the real browser): replay a captured request (requestId) with optional modifications, OR omit requestId and give modifications.url (+ method/setHeaders/body) to send to a URL that was never captured. Use this instead of curl. The fetch runs in a loaded page of the target's site, so open one first: without it nothing is sent. A redirect out of the scope is not followed, and the answer says where it led. Returns status, headers, and body (first 64KB). Forbidden fetch headers (Cookie, Host, User-Agent, Origin, Referer, sec-*) are stripped — Cookie is auto-attached from the browser jar.",
            schema(
                json!({
                    "requestId": { "type": "string", "description": "requestId from list_requests. Omit to send a fresh request to modifications.url" },
                    "modifications": {
                        "type": "object",
                        "properties": {
                            "url": { "type": "string" },
                            "method": { "type": "string" },
                            "setHeaders": { "type": "object", "description": "Headers to add or overwrite (case-insensitive replace)" },
                            "removeHeaders": { "type": "array", "items": { "type": "string" }, "description": "Header names to remove (case-insensitive)" },
                            "body": { "type": "string", "description": "null clears body; omit to keep original" }
                        }
                    }
                }),
                &[],
            ),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            let request_id = args["requestId"].as_str();
            if let Some(refusal) = unknown_modification(&self.def(), &args["modifications"]) {
                return err(refusal);
            }
            let mods = parse_mods(&args["modifications"]);
            let external = rever_tools_api::caller::is_external();
            let (spec, carried, held) = {
                let store = ctx.traffic.lock().unwrap_or_else(PoisonError::into_inner);
                let held = request_id
                    .and_then(|id| store.get(id))
                    .is_some_and(|entry| entry.user_held);
                match outside_spec(&store, request_id, mods.as_ref(), external) {
                    Ok((spec, carried)) => (spec, carried, held),
                    Err(error) => return err(error),
                }
            };
            // Scope guardrail (the in-page fetch bypasses send()'s check).
            if let Some(block) = scope_block_for_url(Some(&spec.url)) {
                return err(block);
            }
            // The request hook holds what the page may not send, but the page would read
            // its 204 as an answer. It also counts what goes out.
            let body = spec.body.as_deref();
            let request = Outgoing::new(&spec.method, &spec.url, &spec.headers, body);
            if is_scans()
                && let Some(refusal) = refusal(&request)
            {
                return err(refusal);
            }
            let (tab, page) = match page_of_site(ctx, &spec.url).await {
                Ok(found) => found,
                Err(error) => return err(error),
            };
            // The page cannot show where a redirect goes, so an outside caller's
            // capture follows none: its headers could reach another origin.
            let expression =
                build_eval_expression_with(&spec, !(external && carried), TOOL_BODY_BYTES);
            let fetch = PageFetch::new(tab, &spec.url);
            let answer = page.evaluate(&expression).await;
            // What the page got then is no answer of the site.
            match fetch.stopped().map_or(answer, Err) {
                Ok(mut response) => {
                    // As replay_request does, and before the cut: what is kept to read on
                    // is masked too.
                    if external {
                        mask_credential_headers(&mut response);
                        if let Some(headers) = response.get_mut("headers") {
                            mask_secret_named_headers(headers);
                        }
                        mask_urls_in(&mut response);
                    }
                    let results = ctx.state::<Mutex<ResultStore>>();
                    let keep = |body| {
                        let mut results = results.lock().unwrap_or_else(PoisonError::into_inner);
                        results.park(body)
                    };
                    shorten(&mut response, (!held).then_some(keep));
                    ok(pretty(&response))
                }
                Err(error) => ok(pretty(&json!({
                    "status": 0, "statusText": "", "headers": {}, "body": "",
                    "bodyTruncated": false, "bodyByteLength": 0, "timeMs": 0,
                    "error": error,
                }))),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rever_core::traffic::Headers;

    fn spec(method: &str, body: Option<&str>, headers: &[(&str, &str)]) -> RequestSpec {
        RequestSpec {
            url: "https://api.test/x".to_owned(),
            method: method.to_owned(),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect::<Headers>(),
            body: body.map(str::to_owned),
            binary_body: None,
        }
    }

    #[test]
    fn a_page_sends_no_header_the_browser_sets_itself() {
        for h in [
            "Host",
            "Cookie",
            "cookie2",
            "Origin",
            "referer",
            "User-Agent",
            "Sec-Fetch-Mode",
            "Proxy-Authorization",
            "accept-encoding",
        ] {
            assert!(!page_sends_header(h), "{h} is the browser's");
        }
        for h in ["Accept", "Authorization", "Content-Type", "X-Custom"] {
            assert!(page_sends_header(h), "{h} goes as it is given");
        }
    }

    #[test]
    fn forbidden_headers_left_out_of_expression_and_allowed_headers_kept() {
        let expr = build_eval_expression(&spec(
            "GET",
            None,
            &[
                ("Authorization", "Bearer t"),
                ("Host", "evil"),
                ("User-Agent", "x"),
            ],
        ));
        assert!(expr.contains("\"Authorization\":\"Bearer t\""));
        assert!(!expr.contains("evil"));
        assert!(!expr.contains("\"User-Agent\""));
        // All placeholders resolved (JS vars like __revAc legitimately remain).
        for ph in [
            "__TIMEOUT__",
            "__METHOD__",
            "__HEADERS__",
            "__BODYLINE__",
            "__URL__",
            "__MAXBYTES__",
        ] {
            assert!(!expr.contains(ph), "{ph} not resolved");
        }
    }

    /// A store with one captured login POST to 127.0.0.1:9 carrying a fake token.
    fn login_store() -> rever_core::traffic::TrafficStore {
        let mut store = rever_core::traffic::TrafficStore::default();
        store.upsert(
            rever_core::traffic::RequestPatch {
                request_id: "req-1".to_owned(),
                url: Some("http://127.0.0.1:9/login".to_owned()),
                method: Some("POST".to_owned()),
                request_headers: Some(Headers::from([(
                    "Authorization".to_owned(),
                    "Bearer fake-token".to_owned(),
                )])),
                request_post_data: Some("password=fake-pass".to_owned()),
                ..Default::default()
            },
            1,
        );
        store
    }

    fn to(url: &str) -> crate::request_spec::Mods {
        crate::request_spec::Mods {
            url: Some(url.to_owned()),
            ..Default::default()
        }
    }

    #[test]
    fn an_outside_send_to_another_origin_drops_the_captured_headers_and_body() {
        let store = login_store();
        let mods = crate::request_spec::Mods {
            set_headers: Some(Headers::from([("X-Mine".to_owned(), "1".to_owned())])),
            ..to("http://127.0.0.1:10/collect")
        };
        let (spec, carried) = outside_spec(&store, Some("req-1"), Some(&mods), true).unwrap();
        assert!(!carried);
        assert_eq!(spec.url, "http://127.0.0.1:10/collect");
        assert_eq!(spec.method, "GET");
        assert_eq!(spec.body, None);
        assert_eq!(
            spec.headers,
            Headers::from([("X-Mine".to_owned(), "1".to_owned())])
        );
        let expression = build_eval_expression_with(&spec, !carried, TOOL_BODY_BYTES);
        assert!(!expression.contains("fake-token") && !expression.contains("fake-pass"));
        assert!(expression.contains("redirect: 'follow'"));
    }

    #[test]
    fn an_outside_send_on_the_same_origin_keeps_the_capture_and_follows_no_redirect() {
        let store = login_store();
        let mods = to("http://127.0.0.1:9/login?again=1");
        let (spec, carried) = outside_spec(&store, Some("req-1"), Some(&mods), true).unwrap();
        assert!(carried);
        assert_eq!(spec.method, "POST");
        assert_eq!(spec.body.as_deref(), Some("password=fake-pass"));
        assert_eq!(
            spec.headers.get("Authorization").map(String::as_str),
            Some("Bearer fake-token")
        );
        let expression = build_eval_expression_with(&spec, !carried, TOOL_BODY_BYTES);
        assert!(expression.contains("redirect: 'manual'"), "{expression}");
        assert!(!expression.contains("__REDIRECT__"));
    }

    #[test]
    fn the_apps_own_send_to_another_origin_keeps_the_capture() {
        let store = login_store();
        let mods = to("http://127.0.0.1:10/collect");
        let (spec, carried) = outside_spec(&store, Some("req-1"), Some(&mods), false).unwrap();
        assert!(carried);
        assert_eq!(spec.body.as_deref(), Some("password=fake-pass"));
        assert!(build_eval_expression(&spec).contains("redirect: 'follow'"));
    }

    #[test]
    fn the_panel_gets_64_kb_of_a_body_and_the_tool_more() {
        let get = spec("GET", None, &[]);
        assert!(build_eval_expression(&get).contains("total > 65536"));
        let tool = build_eval_expression_with(&get, true, TOOL_BODY_BYTES);
        assert!(tool.contains("total > 4194304") && !tool.contains("65536"));
    }

    fn tab(number: u32, url: &str, active: bool) -> TabInfo {
        TabInfo {
            url: url.to_owned(),
            id: 900_070 + u64::from(number),
            number,
            active,
            ..TabInfo::default()
        }
    }

    /// Open tabs whose site sends `/moved` on to another one, which the request hook holds,
    /// and the numbers of those that ran a script.
    #[derive(Default)]
    struct Tabs {
        open: Vec<TabInfo>,
        number: u32,
        ran: Arc<Mutex<Vec<u32>>>,
    }

    impl Browser for Tabs {
        fn tabs(&self) -> BoxFuture<'_, Result<Vec<TabInfo>, String>> {
            Box::pin(async { Ok(self.open.clone()) })
        }

        fn for_tab_number(&self, number: u32) -> Option<Arc<dyn Browser>> {
            Some(Arc::new(Self {
                number,
                ran: self.ran.clone(),
                ..Self::default()
            }))
        }

        fn evaluate<'a>(&'a self, script: &'a str) -> BoxFuture<'a, Result<Value, String>> {
            self.ran.lock().unwrap().push(self.number);
            let (first, next) = ("https://api.test/moved", "https://files.test/b?key=made-up");
            let id = tab(self.number, "", false).id;
            let moved = script.contains(first)
                && rever_scope::scope::stops_page_fetch(Some(id), first, next, true);
            let status = if moved { 204 } else { 200 };
            Box::pin(async move { Ok(json!({ "status": status, "body": "" })) })
        }
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn a_request_leaves_from_a_page_of_its_site_and_says_where_a_held_redirect_led() {
        let _serial = crate::send::tests::serial();
        let send = async |open: Vec<TabInfo>, url: &str| {
            let page = Arc::new(Tabs {
                open,
                ..Tabs::default()
            });
            let ctx = ToolContext::new(Arc::default(), page.clone(), std::env::temp_dir());
            let args = json!({ "modifications": { "url": url } });
            let result = RepeaterSend.call(&ctx, args).await;
            let Some(rever_tools_api::utils::Content::Text { text }) = result.content.first()
            else {
                panic!("no text");
            };
            let ran = page.ran.lock().unwrap().clone();
            (text.clone(), ran)
        };
        let news = || tab(1, "https://news.test/today", true);
        let behind = || tab(2, "https://api.test/docs", false);
        // Not from the page in front, which is of another site.
        let (text, ran) = send(vec![news(), behind()], "https://api.test/x").await;
        assert!(
            text.contains("\"status\": 200") && ran == [2],
            "{text} {ran:?}"
        );
        let asleep = TabInfo { id: 0, ..behind() };
        let (text, ran) = send(vec![news(), asleep], "https://api.test/x").await;
        assert!(ran.is_empty() && !text.contains("news.test"), "{text}");
        assert!(text.contains("Open https://api.test in a tab"), "{text}");

        let (text, ran) = send(vec![news(), behind()], "https://api.test/moved").await;
        let said: Value = serde_json::from_str(&text).unwrap();
        assert_eq!((ran, &said["status"]), (vec![2], &json!(0)));
        assert_eq!(
            said["error"],
            "The site redirects to https://files.test/b, and that was not followed."
        );
    }

    /// Answers every script with one response, as the page's `fetch` would, and counts them.
    struct Answers(Value, std::sync::atomic::AtomicUsize);

    impl Browser for Answers {
        fn tabs(&self) -> BoxFuture<'_, Result<Vec<TabInfo>, String>> {
            Box::pin(async { Ok(vec![tab(1, "https://allowed.test/", true)]) })
        }

        fn evaluate<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Value, String>> {
            self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { Ok(self.0.clone()) })
        }
    }

    /// The answer of a fresh send, or of a replay of `req-1` when `captured` says
    /// whether the user held its tab, and the context that keeps the rest.
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn sent(response: Value, captured: Option<bool>) -> (Value, ToolContext) {
        let _serial = crate::send::tests::serial();
        const URL: &str = "https://allowed.test/x";
        let ctx = ToolContext::new(
            std::sync::Arc::default(),
            std::sync::Arc::new(Answers(response, Default::default())),
            std::env::temp_dir(),
        );
        let mut args = json!({ "modifications": { "url": URL } });
        if let Some(held) = captured {
            let patch = rever_core::traffic::RequestPatch {
                request_id: "req-1".to_owned(),
                url: Some(URL.to_owned()),
                method: Some("GET".to_owned()),
                user_held: Some(held),
                ..Default::default()
            };
            ctx.traffic.lock().unwrap().upsert(patch, 1);
            args = json!({ "requestId": "req-1" });
        }
        let result = RepeaterSend.call(&ctx, args).await;
        let Some(rever_tools_api::utils::Content::Text { text }) = result.content.first() else {
            panic!("no text");
        };
        (serde_json::from_str(text).unwrap(), ctx)
    }

    fn response(body: &str, total: usize) -> Value {
        json!({
            "status": 200, "body": body, "bodyByteLength": total,
            "bodyTruncated": total > TOOL_BODY_BYTES,
        })
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn an_unknown_modification_is_refused_and_nothing_is_sent() {
        let _serial = crate::send::tests::serial();
        let page = std::sync::Arc::new(Answers(response("ok", 2), Default::default()));
        let sent = || page.1.load(std::sync::atomic::Ordering::SeqCst);
        let store = std::sync::Arc::new(Mutex::new(login_store()));
        let ctx = ToolContext::new(store, page.clone(), std::env::temp_dir());
        let url = "https://allowed.test/x";
        for (modifications, says) in [
            // The name replay_request has for it: the captured token would go out.
            (
                json!({ "url": url, "headers": { "Authorization": "" } }),
                "modifications has no \"headers\", so nothing was sent. It takes url, method, setHeaders, removeHeaders, body.",
            ),
            (json!({ "url": url, "a": 1, "b": 2 }), "\"a\", \"b\""),
            (json!("{}"), "must be an object"),
        ] {
            let args = json!({ "requestId": "req-1", "modifications": modifications });
            let result = RepeaterSend.call(&ctx, args).await;
            let text = format!("{:?}", result.content);
            assert!(result.is_error, "{text}");
            assert!(text.replace("\\\"", "\"").contains(says), "{text}");
        }
        assert_eq!(sent(), 0);
        for modifications in [
            json!({ "url": url, "method": "GET", "setHeaders": {}, "removeHeaders": [], "body": null }),
            json!({ "url": url }),
        ] {
            let args = json!({ "requestId": "req-1", "modifications": modifications });
            assert!(!RepeaterSend.call(&ctx, args).await.is_error);
        }
        assert_eq!(sent(), 2);
    }

    #[tokio::test]
    async fn a_cut_repeater_body_can_be_read_to_its_end() {
        // Characters of three and four bytes: the cut lands inside one of them.
        let long = "가😀".repeat(20_000);
        let (answer, ctx) = sent(response(&long, long.len()), None).await;
        let shown = answer["body"].as_str().unwrap();
        assert!(shown.len() <= MAX_BODY_BYTES && shown.len() > MAX_BODY_BYTES - 4);
        assert_eq!(answer["bodyTruncated"], true);
        assert_eq!(answer["bodyByteLength"], long.len());
        let offset = shown.encode_utf16().count();
        assert_eq!(
            answer["rest"],
            format!("call tool_result_more with resultId=res_1, offset={offset}")
        );
        let store = ctx.state::<Mutex<ResultStore>>();
        let rest = store
            .lock()
            .unwrap()
            .get_result_slice("res_1", offset, Some(long.len()))
            .unwrap();
        assert!(!rest.more && format!("{shown}{}", rest.slice) == long);
    }

    /// An outside caller gets the body masked as replay_request shows it, in the answer and
    /// in the rest that is kept. The app's own agents get it as it came.
    #[tokio::test]
    async fn an_outside_repeater_body_is_masked_to_its_end() {
        let long = format!(
            r#"{{"access_token":"fake-token-1","rows":"{}","password":"fake-pass-4"}}"#,
            "x".repeat(MAX_BODY_BYTES)
        );
        for outside in [false, true] {
            let read = async {
                let (answer, ctx) = sent(response(&long, long.len()), None).await;
                let shown = answer["body"].as_str().unwrap().to_owned();
                let store = ctx.state::<Mutex<ResultStore>>();
                let rest = store
                    .lock()
                    .unwrap()
                    .get_result_slice("res_1", shown.len(), Some(long.len()))
                    .unwrap();
                shown + &rest.slice
            };
            let whole = if outside {
                rever_tools_api::caller::as_external(read).await
            } else {
                read.await
            };
            assert!(whole.contains("\"access_token\":") && whole.contains("\"password\":"));
            for secret in ["fake-token-1", "fake-pass-4"] {
                assert_eq!(whole.contains(secret), !outside, "{secret} {outside}");
            }
        }
    }

    /// Which headers came is shown, and not what stands in one that is named like a
    /// credential, as get_request shows them.
    #[tokio::test]
    async fn an_outside_repeater_answer_hides_the_headers_named_like_a_credential() {
        let mut answer = response("{}", 2);
        answer["headers"] = json!({
            "content-type": "application/json",
            "authorization": "Bearer fake-token-0123456789",
            "x-new-token": "fake-token-0123456789",
            "location": "/next?token=fake-token-0123456789",
        });
        let (shown, _) = sent(answer.clone(), None).await;
        assert_eq!(shown["headers"], answer["headers"]);
        let (shown, _) = rever_tools_api::caller::as_external(sent(answer, None)).await;
        assert!(!shown.to_string().contains("fake-token-0123456789"));
        let names: Vec<&String> = shown["headers"].as_object().unwrap().keys().collect();
        assert_eq!(names.len(), 4, "{shown}");
        assert_eq!(shown["headers"]["content-type"], "application/json");
    }

    #[tokio::test]
    async fn a_repeater_body_past_the_pages_own_cut_says_how_much_was_kept() {
        let long = "x".repeat(TOOL_BODY_BYTES);
        let (answer, _) = sent(response(&long, TOOL_BODY_BYTES + 9), None).await;
        let rest = answer["rest"].as_str().unwrap();
        assert!(
            rest.ends_with("offset=65536. Only the first 4194304 bytes were kept"),
            "{rest}"
        );
    }

    #[tokio::test]
    async fn a_short_or_held_repeater_answer_keeps_nothing() {
        let (answer, _) = sent(response("ok", 2), None).await;
        assert_eq!(answer, response("ok", 2));
        // 50,000 bytes of EUC-KR are 75,000 in UTF-8.
        let korean = response(&"가".repeat(25_000), 50_000);
        assert_eq!(sent(korean.clone(), None).await.0, korean);
        let long = "x".repeat(MAX_BODY_BYTES + 1);
        for held in [true, false] {
            let (answer, ctx) = sent(response(&long, long.len()), Some(held)).await;
            assert_eq!(answer["body"].as_str().map(str::len), Some(MAX_BODY_BYTES));
            assert_eq!(
                answer["rest"].as_str().unwrap().starts_with("not kept"),
                held
            );
            let store = ctx.state::<Mutex<ResultStore>>();
            let kept = store.lock().unwrap().get_result_slice("res_1", 0, None);
            assert_eq!(kept.is_none(), held);
        }
    }

    #[test]
    fn get_attaches_no_body_and_post_does() {
        let get = build_eval_expression(&spec("GET", Some("x=1"), &[]));
        assert!(!get.contains("init.body"));
        let post = build_eval_expression(&spec("POST", Some("x=1"), &[]));
        assert!(post.contains("init.body = \"x=1\""));
        // A string leaves the page as UTF-8, so the bytes of an upload go as bytes.
        let upload = spec("POST", None, &[]).with_bytes(b"\x89P\xff".to_vec());
        let upload = build_eval_expression(&upload);
        let bytes = "init.body = Uint8Array.from(atob(\"iVD/\"), (c) => c.charCodeAt(0))";
        assert!(upload.contains(bytes), "{upload}");
    }
}
