//! `auth_dump`, `export_python_client`
//! and `export_client`.

use rever_analysis::codegen::{
    CodegenInput, CodegenLang, CodegenOptions, PythonLibrary, binary_curl, generate_code, no_replay,
};
use rever_core::traffic::{Headers, ListFilter};
use rever_scope::scope::same_origin;
use rever_tools_api::tool::{BoxFuture, Cookie, Tool, ToolContext, ToolDef, ToolRegistry};
use rever_tools_api::utils::{ToolResult, err, ok};
use serde_json::{Map, Value, json};
use url::Url;

use crate::args::validate;
use crate::js::{json_parse, json_stringify, to_js_string};
use crate::traffic;

const AUTH_HEADERS: [&str; 4] = ["authorization", "cookie", "x-csrf-token", "x-api-key"];

/// Both storages of the page. Read by index: Servo's list of the names, which
/// `Object.entries` takes, garbles every key that is not ASCII, and the entry is left out.
const STORAGE_EXPRESSION: &str = "JSON.stringify((() => {
          const all = (open) => {
            try {
              const storage = open();
              return Object.fromEntries(Array.from({ length: storage.length },
                (_, at) => [storage.key(at), storage.getItem(storage.key(at))]));
            } catch (e) { return {} }
          };
          return { ls: all(() => localStorage), ss: all(() => sessionStorage) };
        })())";

/// A cookie with the field names and order of a Chrome DevTools Protocol
/// cookie, which is what the TypeScript printed.
fn cookie_json(cookie: &Cookie) -> Value {
    let mut out = json!({
        "name": cookie.name,
        "value": cookie.value,
        "domain": cookie.domain,
        "path": cookie.path,
        // The protocol marks a session cookie with -1.
        "expires": cookie.expires.unwrap_or(-1.0),
        "size": cookie.name.len() + cookie.value.len(),
        "httpOnly": cookie.http_only,
        "secure": cookie.secure,
        "session": cookie.expires.is_none(),
    });
    if let (Some(same_site), Some(out)) = (&cookie.same_site, out.as_object_mut()) {
        out.insert("sameSite".into(), json!(same_site));
    }
    out
}

/// `new URL(origin).host`, empty when the origin does not parse.
fn host_of_origin(origin: &str) -> String {
    let Ok(url) = Url::parse(origin) else {
        return String::new();
    };
    match (url.host_str(), url.port()) {
        (Some(host), Some(port)) => format!("{host}:{port}"),
        (Some(host), None) => host.to_owned(),
        (None, _) => String::new(),
    }
}

async fn auth_dump(ctx: &ToolContext, origin: Option<&str>) -> Result<String, String> {
    // Resolve origin
    let origin = match origin.filter(|origin| !origin.is_empty()) {
        Some(origin) => origin.to_owned(),
        None => match ctx.browser.evaluate("location.origin").await? {
            Value::String(origin) => origin,
            _ => String::new(),
        },
    };

    // Cookies
    let cookies = ctx.browser.cookies(&origin).await?;

    // localStorage + sessionStorage, and whose they are: only a page reads its own.
    let expression = format!("JSON.stringify([location.origin, {STORAGE_EXPRESSION}])");
    let read = ctx.browser.evaluate(&expression).await?;
    let read = json_parse(&to_js_string(Some(&read))).map_err(|e| e.to_string())?;
    let page = read[0].as_str().unwrap_or_default();
    let storage = match &read[1] {
        Value::Null => json!({ "ls": {}, "ss": {} }),
        value => json_parse(&to_js_string(Some(value))).map_err(|e| e.to_string())?,
    };
    if storage.is_null() {
        return Err("Cannot read properties of null (reading 'ls')".into());
    }
    let of_page = origin == page || same_origin(&origin, page);

    // Recent auth headers from the traffic store
    let mut header_hits = Vec::new();
    {
        let store = traffic(ctx);
        let recent = store.list(&ListFilter {
            host: Some(host_of_origin(&origin)),
            limit: Some(20),
            ..ListFilter::default()
        });
        for request in recent {
            let Some(headers) = &request.request_headers else {
                continue;
            };
            for header in AUTH_HEADERS {
                if let Some(value) = headers.get(header).filter(|value| !value.is_empty()) {
                    header_hits.push(json!({
                        "requestId": request.request_id,
                        "header": header,
                        "value": value,
                    }));
                }
            }
        }
    }

    let mut out = Map::new();
    out.insert("origin".into(), json!(origin));
    out.insert("cookies".into(), cookies.iter().map(cookie_json).collect());
    for (key, name) in [("ls", "localStorage"), ("ss", "sessionStorage")] {
        if let Some(entries) = storage.get(key).filter(|_| of_page) {
            out.insert(name.into(), entries.clone());
        }
    }
    if !of_page {
        let note = format!(
            "localStorage and sessionStorage were not read: auth_dump reads those of the open page only, and that is {page}. Open a page of the origin to read its own."
        );
        out.insert("storageNote".into(), json!(note));
    }
    out.insert("recentAuthHeaders".into(), Value::Array(header_hits));
    Ok(json_stringify(&Value::Object(out), true))
}

fn export(ctx: &ToolContext, args: &Value, options: CodegenOptions) -> ToolResult {
    let request_id = args.get("requestId").and_then(Value::as_str).unwrap_or("");
    // Copied out: masking runs after the store is unlocked.
    let Some(entry) = traffic(ctx).get(request_id).cloned() else {
        return err(format!("unknown requestId: {request_id}"));
    };
    if let Some(why) = no_replay(&entry, options.lang) {
        return err(why.sentence());
    }
    let external = rever_tools_api::caller::is_external();
    let placeholders = external
        .then(|| entry.request_headers.as_ref().map(placeholder_headers))
        .flatten();
    // The same body rule as get_request, not codegen's older name list.
    let binary = entry.request_post_data_base64 == Some(true);
    let body = match external {
        true => rever_core::secret_scan::masked_request_body(&entry),
        false => entry.request_post_data.as_deref().map(Into::into),
    };
    let input = CodegenInput {
        method: &entry.method,
        url: &crate::shown_url(&entry.url),
        request_headers: placeholders.as_ref().or(entry.request_headers.as_ref()),
        request_post_data: body.as_deref(),
    };
    if !binary {
        return ok(generate_code(&input, &options));
    }
    // Only a curl line gets here. The mask of a binary body leaves none of it.
    if body.as_deref() == Some("****") {
        return err(
            "The body of this request is not text and may hold a secret, so it is not shown.",
        );
    }
    ok(binary_curl(&input, options.mask_secrets.unwrap_or(true)))
}

/// Request headers as an outside caller may see them in generated code: every
/// cookie value, credential header and JWT becomes `****` for the user to fill
/// in. Codegen alone masks only cookies with a credential-like name, and a
/// login cookie such as `NID_AUT` or `li_at` has none.
fn placeholder_headers(headers: &Headers) -> Headers {
    use rever_core::secret_scan::{is_credential_header, is_jwt, is_secret_named_header};
    headers
        .iter()
        .map(|(name, value)| {
            let shown = if name.eq_ignore_ascii_case("cookie") {
                // The capture joins two headers of one name with a line break.
                value
                    .split([';', '\n'])
                    .map(|cookie| match cookie.split_once('=') {
                        Some((cookie_name, _)) => format!("{cookie_name}=****"),
                        None => "****".to_owned(),
                    })
                    .collect::<Vec<_>>()
                    .join(";")
            } else if is_credential_header(name) || is_secret_named_header(name) || is_jwt(value) {
                "****".to_owned()
            } else {
                value.clone()
            };
            (name.clone(), shown)
        })
        .collect()
}

fn python_library(args: &Value, name: &str) -> Option<PythonLibrary> {
    match args.get(name).and_then(Value::as_str) {
        Some("httpx") => Some(PythonLibrary::Httpx),
        Some(_) => Some(PythonLibrary::Requests),
        None => None,
    }
}

pub struct AuthDump;

impl Tool for AuthDump {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "auth_dump",
            "Dump authentication state for an origin: cookies, localStorage, sessionStorage (both only when the open page is of that origin), and recent auth-related request headers (Authorization, Cookie, X-CSRF-Token, X-API-Key).",
            json!({
                "type": "object",
                "properties": {
                    "origin": {
                        "description": "Origin URL (e.g. \"https://example.com\"). Defaults to active page origin.",
                        "type": "string"
                    }
                },
                "$schema": "http://json-schema.org/draft-07/schema#"
            }),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(invalid) = validate(&self.def(), &args) {
                return invalid;
            }
            let origin = args.get("origin").and_then(Value::as_str);
            match auth_dump(ctx, origin).await {
                Ok(text) => ok(text),
                Err(message) => err(message),
            }
        })
    }
}

pub struct ExportPythonClient;

impl Tool for ExportPythonClient {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "export_python_client",
            "Generate a Python code snippet to reproduce a captured HTTP request using requests or httpx.",
            json!({
                "type": "object",
                "properties": {
                    "requestId": {
                        "type": "string",
                        "description": "requestId to reproduce"
                    },
                    "library": {
                        "description": "Python library to use (default: requests)",
                        "type": "string",
                        "enum": ["requests", "httpx"]
                    }
                },
                "required": ["requestId"],
                "$schema": "http://json-schema.org/draft-07/schema#"
            }),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(invalid) = validate(&self.def(), &args) {
                return invalid;
            }
            // Delegate to the shared generator. Keep secrets visible here (runnable)
            // for back-compat, except for a caller outside the app.
            let options = CodegenOptions {
                lang: CodegenLang::Python,
                mask_secrets: Some(rever_tools_api::caller::is_external()),
                python_library: python_library(&args, "library"),
            };
            export(ctx, &args, options)
        })
    }
}

pub struct ExportClient;

impl Tool for ExportClient {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "export_client",
            "Generate code to reproduce a captured request in curl, Python (requests/httpx) or TypeScript (fetch). By default credential values are MASKED: auth headers, session-like cookies, token-like URL query params and JSON/form body fields (password, token, secret, …). Plain-text bodies are not inspected, so review before sharing. Pass maskSecrets=false for a runnable copy.",
            json!({
                "type": "object",
                "properties": {
                    "requestId": {
                        "type": "string",
                        "description": "requestId to reproduce"
                    },
                    "lang": {
                        "type": "string",
                        "enum": ["curl", "python", "typescript"],
                        "description": "Output language"
                    },
                    "maskSecrets": {
                        "description": "Mask credential values (default true — safe to share)",
                        "type": "boolean"
                    },
                    "pythonLibrary": {
                        "description": "Python only (default requests)",
                        "type": "string",
                        "enum": ["requests", "httpx"]
                    }
                },
                "required": ["requestId", "lang"],
                "$schema": "http://json-schema.org/draft-07/schema#"
            }),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(invalid) = validate(&self.def(), &args) {
                return invalid;
            }
            let options = CodegenOptions {
                lang: match args.get("lang").and_then(Value::as_str) {
                    Some("curl") => CodegenLang::Curl,
                    Some("typescript") => CodegenLang::Typescript,
                    _ => CodegenLang::Python,
                },
                // A caller outside the app cannot turn masking off.
                mask_secrets: if rever_tools_api::caller::is_external() {
                    Some(true)
                } else {
                    args.get("maskSecrets").and_then(Value::as_bool)
                },
                python_library: python_library(&args, "pythonLibrary"),
            };
            export(ctx, &args, options)
        })
    }
}

pub fn register(registry: &mut ToolRegistry) {
    registry.register(AuthDump);
    registry.register(ExportPythonClient);
    registry.register(ExportClient);
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use rever_core::traffic::RequestPatch;
    use rever_tools_api::tool::{Browser, unsupported};

    use super::*;
    use crate::testing::{headers, request, run, store};

    /// A page at `origin` with fixed cookies and storage; records what it was asked.
    #[derive(Default)]
    struct FakeBrowser {
        origin: &'static str,
        cookies: Vec<Cookie>,
        /// What the storage expression evaluates to.
        storage: Value,
        asked: Mutex<Vec<String>>,
    }

    impl FakeBrowser {
        fn record(&self, what: String) {
            self.asked
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(what);
        }
    }

    impl Browser for FakeBrowser {
        fn evaluate<'a>(&'a self, expression: &'a str) -> BoxFuture<'a, Result<Value, String>> {
            Box::pin(async move {
                if expression == "location.origin" {
                    self.record("origin".into());
                    return Ok(json!(self.origin));
                }
                self.record("storage".into());
                Ok(json!(json!([self.origin, self.storage]).to_string()))
            })
        }

        fn cookies<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<Vec<Cookie>, String>> {
            Box::pin(async move {
                self.record(format!("cookies {url}"));
                Ok(self.cookies.clone())
            })
        }
    }

    fn cookie(name: &str, value: &str, domain: &str, path: &str) -> Cookie {
        Cookie {
            name: name.into(),
            value: value.into(),
            domain: domain.into(),
            path: path.into(),
            ..Cookie::default()
        }
    }

    fn shop_page() -> FakeBrowser {
        FakeBrowser {
            origin: "https://shop.test",
            cookies: vec![
                Cookie {
                    expires: Some(1893456000.123456),
                    http_only: true,
                    secure: true,
                    same_site: Some("Lax".into()),
                    ..cookie("sid", "s3cr3t", "shop.test", "/")
                },
                cookie("theme", "dark", ".shop.test", "/app"),
                Cookie {
                    expires: Some(1893456000.0),
                    secure: true,
                    same_site: Some("None".into()),
                    ..cookie("한", "값😀", "shop.test", "/")
                },
            ],
            storage: json!(r#"{"ls":{"b":"2","10":"x","2":"y","token":"t"},"ss":{}}"#),
            asked: Mutex::default(),
        }
    }

    fn captured(
        id: &str,
        url: &str,
        started_at: u64,
        request_headers: &[(&str, &str)],
    ) -> RequestPatch {
        RequestPatch {
            started_at: Some(started_at),
            request_headers: Some(headers(request_headers)),
            ..request(id, url)
        }
    }

    /// A context over `browser` with three captured requests on two hosts.
    fn context(browser: Arc<FakeBrowser>) -> ToolContext {
        let ctx = ToolContext::new(Arc::default(), browser, std::env::temp_dir());
        store(
            &ctx,
            captured(
                "ex1",
                "https://shop.test/api/login",
                4000,
                &[
                    ("accept", "*/*"),
                    ("authorization", "Bearer secret-token-value"),
                    ("cookie", "sid=s3cr3t; theme=dark"),
                    ("x-api-key", "k-123"),
                ],
            ),
        );
        // An empty value and a name that is not lowercase are not reported.
        store(
            &ctx,
            captured(
                "ex2",
                "https://shop.test/items",
                4001,
                &[
                    ("Authorization", "Upper"),
                    ("cookie", ""),
                    ("x-csrf-token", "csrf-1"),
                ],
            ),
        );
        store(
            &ctx,
            captured(
                "ex3",
                "https://other.test:8443/x",
                4002,
                &[("authorization", "Basic b3RoZXI=")],
            ),
        );
        store(&ctx, request("ex4", "https://shop.test/noheaders"));
        ctx
    }

    fn hits(text: &str) -> Vec<String> {
        let parsed: Value = serde_json::from_str(text).unwrap_or_default();
        parsed["recentAuthHeaders"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|hit| {
                format!(
                    "{} {}",
                    hit["requestId"].as_str().unwrap_or(""),
                    hit["header"].as_str().unwrap_or("")
                )
            })
            .collect()
    }

    #[tokio::test]
    async fn returns_cookies_storage_and_recent_auth_headers() {
        // The text the TypeScript tool returned for the same page and traffic.
        let expected = r#"{
  "origin": "https://shop.test",
  "cookies": [
    {
      "name": "sid",
      "value": "s3cr3t",
      "domain": "shop.test",
      "path": "/",
      "expires": 1893456000.123456,
      "size": 9,
      "httpOnly": true,
      "secure": true,
      "session": false,
      "sameSite": "Lax"
    },
    {
      "name": "theme",
      "value": "dark",
      "domain": ".shop.test",
      "path": "/app",
      "expires": -1,
      "size": 9,
      "httpOnly": false,
      "secure": false,
      "session": true
    },
    {
      "name": "한",
      "value": "값😀",
      "domain": "shop.test",
      "path": "/",
      "expires": 1893456000,
      "size": 10,
      "httpOnly": false,
      "secure": true,
      "session": false,
      "sameSite": "None"
    }
  ],
  "localStorage": {
    "2": "y",
    "10": "x",
    "b": "2",
    "token": "t"
  },
  "sessionStorage": {},
  "recentAuthHeaders": [
    {
      "requestId": "ex2",
      "header": "x-csrf-token",
      "value": "csrf-1"
    },
    {
      "requestId": "ex1",
      "header": "authorization",
      "value": "Bearer secret-token-value"
    },
    {
      "requestId": "ex1",
      "header": "cookie",
      "value": "sid=s3cr3t; theme=dark"
    },
    {
      "requestId": "ex1",
      "header": "x-api-key",
      "value": "k-123"
    }
  ]
}"#;
        let browser = Arc::new(shop_page());
        let ctx = context(browser.clone());
        assert_eq!(
            run(&AuthDump, &ctx, json!({})).await,
            (false, expected.to_owned())
        );
        // An empty origin falls back to the page's, like a missing one.
        assert_eq!(
            run(&AuthDump, &ctx, json!({ "origin": "" })).await,
            (false, expected.to_owned())
        );
        let asked = browser
            .asked
            .lock()
            .map(|asked| asked.clone())
            .unwrap_or_default();
        assert_eq!(
            asked.get(..3),
            Some(
                [
                    "origin".to_owned(),
                    "cookies https://shop.test".to_owned(),
                    "storage".to_owned()
                ]
                .as_slice()
            )
        );
    }

    #[tokio::test]
    async fn given_origin_does_not_ask_page_and_reads_only_that_hosts_requests() {
        let browser = Arc::new(shop_page());
        let ctx = context(browser.clone());
        let args = json!({ "origin": "https://other.test:8443" });
        let (failed, text) = run(&AuthDump, &ctx, args).await;
        assert!(!failed);
        assert!(text.starts_with("{\n  \"origin\": \"https://other.test:8443\",\n"));
        assert_eq!(hits(&text), ["ex3 authorization"]);
        let asked = browser
            .asked
            .lock()
            .map(|asked| asked.clone())
            .unwrap_or_default();
        assert_eq!(asked, ["cookies https://other.test:8443", "storage"]);
    }

    #[tokio::test]
    async fn the_storages_of_the_open_page_are_shown_for_its_own_origin_only() {
        let ctx = context(Arc::new(shop_page()));
        for origin in [
            "https://other.test:8443",
            "https://api.shop.test",
            "http://shop.test",
            "not a url",
        ] {
            let (failed, text) = run(&AuthDump, &ctx, json!({ "origin": origin })).await;
            assert!(!failed, "{text}");
            let answer: Value = serde_json::from_str(&text).unwrap_or_default();
            for storage in ["localStorage", "sessionStorage"] {
                assert!(answer.get(storage).is_none(), "{origin}: {text}");
            }
            // Not empty: not read, and the page that was.
            let note = answer["storageNote"].as_str().unwrap_or_default();
            assert!(note.contains("not read"), "{origin}: {text}");
            assert!(note.contains("that is https://shop.test."), "{text}");
            assert!(answer["cookies"].is_array(), "{text}");
        }
        for origin in ["https://shop.test", "https://SHOP.test:443/path?x=1"] {
            let (_, text) = run(&AuthDump, &ctx, json!({ "origin": origin })).await;
            let answer: Value = serde_json::from_str(&text).unwrap_or_default();
            assert_eq!(answer["localStorage"]["token"], "t", "{origin}: {text}");
            assert!(answer.get("storageNote").is_none(), "{origin}: {text}");
        }
    }

    #[tokio::test]
    async fn origin_host_is_parsed_as_url_for_comparison() {
        let ctx = context(Arc::new(shop_page()));
        // Upper case and the default port are normalized away: host "shop.test".
        let args = json!({ "origin": "https://SHOP.test:443/path?x=1" });
        let (_, text) = run(&AuthDump, &ctx, args).await;
        assert!(text.starts_with("{\n  \"origin\": \"https://SHOP.test:443/path?x=1\",\n"));
        assert_eq!(
            hits(&text),
            [
                "ex2 x-csrf-token",
                "ex1 authorization",
                "ex1 cookie",
                "ex1 x-api-key"
            ]
        );
        // Not a URL: no host filter at all.
        let (_, text) = run(&AuthDump, &ctx, json!({ "origin": "not a url" })).await;
        assert_eq!(
            hits(&text).first().map(String::as_str),
            Some("ex3 authorization")
        );
        assert_eq!(hits(&text).len(), 5);
    }

    #[tokio::test]
    async fn looks_at_only_last_twenty_requests() {
        let ctx = context(Arc::new(shop_page()));
        for index in 0..25 {
            let id = format!("new{index}");
            let headers = [("authorization", "Bearer x")];
            store(
                &ctx,
                captured(&id, "https://shop.test/new", 5000 + index, &headers),
            );
        }
        let (_, text) = run(&AuthDump, &ctx, json!({})).await;
        let found = hits(&text);
        assert_eq!(found.len(), 20);
        assert_eq!(
            found.first().map(String::as_str),
            Some("new24 authorization")
        );
        assert_eq!(found.last().map(String::as_str), Some("new5 authorization"));
    }

    #[tokio::test]
    async fn writes_empty_storage_when_absent_and_omits_missing_keys() {
        let empty = FakeBrowser {
            origin: "https://nomatch.test",
            ..FakeBrowser::default()
        };
        let ctx = context(Arc::new(empty));
        assert_eq!(
            run(&AuthDump, &ctx, json!({})).await,
            (
                false,
                "{\n  \"origin\": \"https://nomatch.test\",\n  \"cookies\": [],\n  \"localStorage\": {},\n  \"sessionStorage\": {},\n  \"recentAuthHeaders\": []\n}"
                    .to_owned()
            )
        );

        let only_session = FakeBrowser {
            origin: "https://nomatch.test",
            storage: json!(r#"{"ss":{"k":"v"}}"#),
            ..FakeBrowser::default()
        };
        let ctx = context(Arc::new(only_session));
        assert_eq!(
            run(&AuthDump, &ctx, json!({})).await.1,
            "{\n  \"origin\": \"https://nomatch.test\",\n  \"cookies\": [],\n  \"sessionStorage\": {\n    \"k\": \"v\"\n  },\n  \"recentAuthHeaders\": []\n}"
        );
    }

    #[tokio::test]
    async fn non_json_storage_value_is_error() {
        let broken = FakeBrowser {
            storage: json!("{not json"),
            ..FakeBrowser::default()
        };
        let (failed, _) = run(&AuthDump, &context(Arc::new(broken)), json!({})).await;
        assert!(failed);

        let null = FakeBrowser {
            storage: json!("null"),
            ..FakeBrowser::default()
        };
        assert_eq!(
            run(&AuthDump, &context(Arc::new(null)), json!({})).await,
            (
                true,
                "Cannot read properties of null (reading 'ls')".to_owned()
            )
        );
    }

    #[tokio::test]
    async fn returns_browser_unsupported_error_as_is() {
        let ctx = ToolContext::for_tests();
        assert_eq!(
            run(&AuthDump, &ctx, json!({})).await,
            (true, unsupported("evaluate"))
        );
        assert_eq!(
            run(&AuthDump, &ctx, json!({ "origin": "https://shop.test" })).await,
            (true, unsupported("reading cookies"))
        );
    }

    #[tokio::test]
    async fn non_string_origin_is_validation_error() {
        let (failed, text) =
            run(&AuthDump, &ToolContext::for_tests(), json!({ "origin": 5 })).await;
        assert!(failed);
        assert_eq!(
            text,
            "Input validation error: Invalid arguments for tool auth_dump: [\n  {\n    \"expected\": \"string\",\n    \"code\": \"invalid_type\",\n    \"path\": [\n      \"origin\"\n    ],\n    \"message\": \"Invalid input: expected string, received number\"\n  }\n]"
        );
    }

    #[test]
    fn origin_host_matches_javascript_url_host() {
        assert_eq!(host_of_origin("https://Example.COM"), "example.com");
        assert_eq!(host_of_origin("https://example.com:443/a"), "example.com");
        assert_eq!(
            host_of_origin("http://example.com:8080"),
            "example.com:8080"
        );
        assert_eq!(host_of_origin("http://user:pw@[::1]:3000/"), "[::1]:3000");
        assert_eq!(host_of_origin("example.com"), "");
        assert_eq!(host_of_origin(""), "");
    }

    /// A login POST whose headers are stored in the order the TypeScript saw them.
    fn login_request(ctx: &ToolContext) {
        store(
            ctx,
            RequestPatch {
                method: Some("POST".into()),
                request_post_data: Some(r#"{"user":"kim","password":"hunter2","n":1}"#.into()),
                ..captured(
                    "ex1",
                    "https://shop.test/api/login?token=abc123&q=1",
                    4000,
                    &[
                        ("accept", "*/*"),
                        ("authorization", "Bearer secret-token-value"),
                        ("content-type", "application/json"),
                        ("cookie", "sid=s3cr3t; theme=dark"),
                        ("x-api-key", "k-123"),
                    ],
                )
            },
        );
    }

    #[tokio::test]
    async fn python_snippet_does_not_mask_secrets() {
        // The text the TypeScript tool returned for the same request.
        let expected = r#"import requests

s = requests.Session()
s.headers.update({
    "accept": "*/*",
    "authorization": "Bearer secret-token-value",
    "content-type": "application/json",
    "x-api-key": "k-123"
})
s.cookies.update({
    "sid": "s3cr3t",
    "theme": "dark"
})
data = "{\"user\":\"kim\",\"password\":\"hunter2\",\"n\":1}"
resp = s.post("https://shop.test/api/login?token=abc123&q=1", data=data)
print(resp.status_code, resp.text[:500])"#;
        let ctx = ToolContext::for_tests();
        login_request(&ctx);
        let args = json!({ "requestId": "ex1" });
        assert_eq!(
            run(&ExportPythonClient, &ctx, args).await,
            (false, expected.to_owned())
        );
        let args = json!({ "requestId": "ex1", "library": "requests" });
        assert_eq!(run(&ExportPythonClient, &ctx, args).await.1, expected);

        let args = json!({ "requestId": "ex1", "library": "httpx" });
        let (_, text) = run(&ExportPythonClient, &ctx, args).await;
        assert!(text.starts_with("import httpx\n\ns = httpx.Client()\n"));
        assert!(text.contains("\"authorization\": \"Bearer secret-token-value\""));

        // An outside caller gets the masked snippet.
        let args = json!({ "requestId": "ex1" });
        let (_, text) =
            rever_tools_api::caller::as_external(run(&ExportPythonClient, &ctx, args)).await;
        assert!(
            !text.contains("secret-token-value") && !text.contains("hunter2"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn request_without_headers_or_body_gives_short_snippet() {
        let ctx = ToolContext::for_tests();
        store(&ctx, request("ex4", "https://shop.test/noheaders"));
        assert_eq!(
            run(&ExportPythonClient, &ctx, json!({ "requestId": "ex4" })).await,
            (
                false,
                "import requests\n\ns = requests.Session()\nresp = s.get(\"https://shop.test/noheaders\")\nprint(resp.status_code, resp.text[:500])"
                    .to_owned()
            )
        );
    }

    #[tokio::test]
    async fn export_client_masks_secrets_by_default() {
        // Each text is what the TypeScript tool returned for the same request.
        let masked_curl = r#"curl -X POST 'https://shop.test/api/login?token=****&q=1' \
  -H 'accept: */*' \
  -H 'authorization: Bear…alue (25 chars)' \
  -H 'content-type: application/json' \
  -H 'x-api-key: ****' \
  -b 'sid=****; theme=dark' \
  --data-raw '{"user":"kim","password":"****","n":1}'"#;
        let plain_curl = r#"curl -X POST 'https://shop.test/api/login?token=abc123&q=1' \
  -H 'accept: */*' \
  -H 'authorization: Bearer secret-token-value' \
  -H 'content-type: application/json' \
  -H 'x-api-key: k-123' \
  -b 'sid=s3cr3t; theme=dark' \
  --data-raw '{"user":"kim","password":"hunter2","n":1}'"#;
        let ctx = ToolContext::for_tests();
        login_request(&ctx);
        let args = json!({ "requestId": "ex1", "lang": "curl" });
        assert_eq!(
            run(&ExportClient, &ctx, args).await,
            (false, masked_curl.to_owned())
        );
        let args = json!({ "requestId": "ex1", "lang": "curl", "maskSecrets": true });
        assert_eq!(run(&ExportClient, &ctx, args).await.1, masked_curl);
        let args = json!({ "requestId": "ex1", "lang": "curl", "maskSecrets": false });
        assert_eq!(run(&ExportClient, &ctx, args).await.1, plain_curl);
        // An outside caller cannot turn masking off.
        let args = json!({ "requestId": "ex1", "lang": "curl", "maskSecrets": false });
        let outside = rever_tools_api::caller::as_external(run(&ExportClient, &ctx, args)).await;
        // Every cookie value and credential header is a placeholder for it.
        let placeholders = masked_curl
            .replace("Bear…alue (25 chars)", "****")
            .replace("theme=dark", "theme=****");
        assert_eq!(outside.1, placeholders);
    }

    #[tokio::test]
    async fn export_client_picks_language_and_python_library() {
        let typescript = r#"const res = await fetch("https://shop.test/api/login?token=****&q=1", {
  method: "POST",
  headers: {
    "accept": "*/*",
    "authorization": "Bear…alue (25 chars)",
    "content-type": "application/json",
    "x-api-key": "****",
    "Cookie": "sid=****; theme=dark"
  },
  credentials: 'include',
  body: "{\"user\":\"kim\",\"password\":\"****\",\"n\":1}"
})
console.log(res.status, await res.text())"#;
        let httpx = r#"import httpx

s = httpx.Client()
s.headers.update({
    "accept": "*/*",
    "authorization": "Bear…alue (25 chars)",
    "content-type": "application/json",
    "x-api-key": "****"
})
s.cookies.update({
    "sid": "****",
    "theme": "dark"
})
data = "{\"user\":\"kim\",\"password\":\"****\",\"n\":1}"
resp = s.post("https://shop.test/api/login?token=****&q=1", data=data)
print(resp.status_code, resp.text[:500])"#;
        let ctx = ToolContext::for_tests();
        login_request(&ctx);
        let args = json!({ "requestId": "ex1", "lang": "typescript" });
        assert_eq!(
            run(&ExportClient, &ctx, args).await,
            (false, typescript.to_owned())
        );
        let args = json!({ "requestId": "ex1", "lang": "python", "pythonLibrary": "httpx" });
        assert_eq!(
            run(&ExportClient, &ctx, args).await,
            (false, httpx.to_owned())
        );
        let args = json!({ "requestId": "ex1", "lang": "python" });
        let (_, text) = run(&ExportClient, &ctx, args).await;
        assert_eq!(
            text,
            httpx
                .replace("import httpx", "import requests")
                .replace("httpx.Client()", "requests.Session()")
        );
    }

    #[tokio::test]
    async fn a_binary_body_is_exported_as_a_curl_line_without_its_secrets() {
        let ctx = ToolContext::for_tests();
        for (id, body) in [
            ("plain", &b"name=\"note\"\r\n\r\nhi \xff"[..]),
            (
                "secret",
                b"name=\"password\"\r\n\r\nhunter2hunter2\xff\r\n--b--",
            ),
        ] {
            let whole = [&b"--b\r\nContent-Disposition: form-data; "[..], body].concat();
            let kept = rever_core::traffic::encode_request_body(whole);
            let patch = RequestPatch {
                method: Some("POST".into()),
                request_post_data: Some(kept.text),
                request_post_data_base64: Some(kept.base64),
                ..captured(id, "https://shop.test/save", 1, &[])
            };
            store(&ctx, patch);
        }
        let export = |id: &str, lang: &str| {
            run(
                &ExportClient,
                &ctx,
                json!({ "requestId": id, "lang": lang }),
            )
        };
        let (failed, line) = export("plain", "curl").await;
        assert!(
            !failed && line.contains(" | base64 --decode | curl -X POST "),
            "{line}"
        );
        assert!(line.contains("--data-binary @-"), "{line}");
        let (failed, why) = export("plain", "python").await;
        assert!(failed && why.contains("Ask for curl"), "{why}");
        let inside = export("secret", "curl").await;
        assert!(
            !inside.0 && inside.1.contains("--data-binary"),
            "{}",
            inside.1
        );
        let outside = rever_tools_api::caller::as_external(export("secret", "curl")).await;
        assert!(
            outside.0 && outside.1.contains("may hold a secret"),
            "{}",
            outside.1
        );
    }

    #[tokio::test]
    async fn a_request_the_code_would_not_send_whole_is_an_error() {
        let ctx = ToolContext::for_tests();
        let posted = |id: &str, body: Option<&str>, headers: &[(&str, &str)]| RequestPatch {
            method: Some("POST".into()),
            request_post_data: body.map(str::to_owned),
            ..captured(id, "https://shop.test/save", 1, headers)
        };
        store(&ctx, posted("nul", Some("a\0b"), &[]));
        store(&ctx, posted("lost", Some("PNG\u{fffd}"), &[]));
        store(
            &ctx,
            posted("short", Some("a=1"), &[("content-length", "7")]),
        );
        store(
            &ctx,
            RequestPatch {
                request_post_data_truncated: Some(true),
                ..posted("cut", Some("a"), &[])
            },
        );
        store(
            &ctx,
            request("1.inline-1", "https://shop.test/#inline-script-1-L3"),
        );
        let cut = "The capture does not hold the whole body";
        for (id, langs, why) in [
            ("nul", &["curl"][..], "has a NUL byte"),
            ("lost", &["curl", "python", "typescript"], "is not text"),
            ("short", &["curl", "python", "typescript"], cut),
            ("cut", &["curl", "python", "typescript"], cut),
            ("1.inline-1", &["curl", "python"], "a script inside a page"),
        ] {
            for lang in langs {
                let args = json!({ "requestId": id, "lang": lang });
                let (failed, text) = run(&ExportClient, &ctx, args).await;
                assert!(failed && text.contains(why), "{id} in {lang}: {text}");
            }
        }
        // The other languages spell a NUL.
        let args = json!({ "requestId": "nul", "lang": "python" });
        let (failed, text) = run(&ExportClient, &ctx, args).await;
        assert!(!failed && text.contains(r#"data = "a\u0000b""#), "{text}");
        let args = json!({ "requestId": "cut" });
        assert!(run(&ExportPythonClient, &ctx, args).await.0);
    }

    #[tokio::test]
    async fn an_outside_caller_never_sees_a_cookie_without_a_name() {
        let ctx = ToolContext::for_tests();
        let cookies = [("cookie", "s3cr3t-login-text\nsid=s3cr3t; sid=s3cr3t-two")];
        store(&ctx, captured("ex7", "https://shop.test/", 1, &cookies));
        for lang in ["curl", "python", "typescript"] {
            let args = json!({ "requestId": "ex7", "lang": lang, "maskSecrets": false });
            let call = run(&ExportClient, &ctx, args);
            let (_, text) = rever_tools_api::caller::as_external(call).await;
            assert!(!text.contains("s3cr3t"), "{text}");
            assert!(text.contains("****; sid=****; sid=****"), "{text}");
        }
    }

    #[tokio::test]
    async fn unknown_request_and_invalid_args_are_errors() {
        let ctx = ToolContext::for_tests();
        let unknown = (true, "unknown requestId: nope".to_owned());
        let args = json!({ "requestId": "nope" });
        assert_eq!(run(&ExportPythonClient, &ctx, args).await, unknown);
        let args = json!({ "requestId": "nope", "lang": "curl" });
        assert_eq!(run(&ExportClient, &ctx, args).await, unknown);

        let args = json!({ "requestId": "ex1", "library": "urllib" });
        let (failed, text) = run(&ExportPythonClient, &ctx, args).await;
        assert!(failed);
        assert!(text.ends_with(
            "\"message\": \"Invalid option: expected one of \\\"requests\\\"|\\\"httpx\\\"\"\n  }\n]"
        ));

        // `lang` is required.
        let (failed, text) = run(&ExportClient, &ctx, json!({ "requestId": "ex1" })).await;
        assert!(failed);
        assert_eq!(
            text,
            "Input validation error: Invalid arguments for tool export_client: [\n  {\n    \"code\": \"invalid_value\",\n    \"values\": [\n      \"curl\",\n      \"python\",\n      \"typescript\"\n    ],\n    \"path\": [\n      \"lang\"\n    ],\n    \"message\": \"Invalid option: expected one of \\\"curl\\\"|\\\"python\\\"|\\\"typescript\\\"\"\n  }\n]"
        );
    }
}
