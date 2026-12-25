//! A captured request as a curl line that sends the same request from a terminal: the
//! "Copy as cURL" of the request detail.

use rever_analysis::codegen::{
    CodegenInput, CodegenLang, CodegenOptions, NoReplay, binary_curl, generate_code, no_replay,
};
use rever_core::traffic::StoredRequest;
use rever_tools_api::tool::{Browser, Cookie};
use rever_ui_kit::i18n::Lang;

/// The curl line of `row` with its live sign-in, or the line that says why there is none.
pub(crate) async fn request_as_curl(
    row: &StoredRequest,
    browser: &dyn Browser,
    lang: Lang,
) -> Result<String, String> {
    // Rever answered the request itself: it is captured as the page made it, and the engine
    // adds the cookies only on the way to the network. One that went out without a cookie
    // was sent without a sign-in, and stays so.
    let held = row.seen_by_the_hook_only();
    let mut names = row.request_headers.iter().flatten().map(|(name, _)| name);
    let jar = if held && !names.any(|name| name.eq_ignore_ascii_case("cookie")) {
        browser.cookies(&row.url).await?
    } else {
        Vec::new()
    };
    curl_line(row, &jar).map_err(|key| lang.t(key).to_owned())
}

/// The curl line of `row`, with the cookies of `jar` when there are any, or the dictionary
/// key of the reason that a line would send something else.
fn curl_line(row: &StoredRequest, jar: &[Cookie]) -> Result<String, &'static str> {
    if let Some(why) = no_replay(row, CodegenLang::Curl) {
        return Err(match why {
            NoReplay::InlineScript => "drawer.curlInline",
            NoReplay::BodyCut => "drawer.curlBodyCut",
            NoReplay::BodyNotText | NoReplay::BodyBinary | NoReplay::BodyNul => {
                "drawer.curlBodyNotText"
            }
        });
    }
    let mut headers = row.request_headers.clone().unwrap_or_default();
    if !jar.is_empty() {
        let pairs = jar.iter().map(|c| format!("{}={}", c.name, c.value));
        headers.insert("cookie".to_owned(), pairs.collect::<Vec<_>>().join("; "));
    }
    let request = CodegenInput {
        method: &row.method,
        url: &row.url,
        request_headers: Some(&headers),
        request_post_data: row.request_post_data.as_deref(),
    };
    if row.request_post_data_base64 == Some(true) {
        return Ok(binary_curl(&request, false));
    }
    let options = CodegenOptions {
        lang: CodegenLang::Curl,
        mask_secrets: Some(false),
        python_library: None,
    };
    Ok(generate_code(&request, &options))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use rever_core::traffic::{HOOK_ID, Headers};
    use rever_tools_api::tool::{BoxFuture, Tool, ToolContext};

    use super::*;

    /// A request as the engine captures it on its way out: names in lowercase, with the
    /// headers it adds.
    fn sent(
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> StoredRequest {
        let mut row = StoredRequest {
            method: method.to_owned(),
            url: url.to_owned(),
            request_post_data: body.map(str::to_owned),
            ..StoredRequest::default()
        };
        let mut captured: Headers = headers
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        captured.insert("accept-encoding".into(), "gzip, deflate, br, zstd".into());
        if method == "POST" {
            let length = body.map_or(0, str::len);
            captured.insert("content-length".into(), length.to_string());
        }
        row.request_headers = Some(captured);
        row
    }

    fn jar() -> Vec<Cookie> {
        [("sid", "from-jar"), ("theme", "dark")]
            .map(|(name, value)| Cookie {
                name: name.to_owned(),
                value: value.to_owned(),
                ..Cookie::default()
            })
            .into()
    }

    /// A browser that has a cookie jar and nothing else.
    struct JarBrowser(Result<Vec<Cookie>, String>);

    impl Browser for JarBrowser {
        fn cookies<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<Cookie>, String>> {
            let answer = self.0.clone();
            Box::pin(async move { answer })
        }
    }

    fn copied(row: &StoredRequest, jar: Result<Vec<Cookie>, String>) -> Result<String, String> {
        futures::executor::block_on(request_as_curl(row, &JarBrowser(jar), Lang::En))
    }

    #[test]
    fn curl_keeps_the_captured_cookie() {
        let row = sent(
            "GET",
            "https://a.test/me",
            &[
                ("cookie", "sid=captured"),
                ("authorization", "Bearer t0ken"),
            ],
            None,
        );
        assert_eq!(
            copied(&row, Ok(jar())).unwrap(),
            "curl -X GET 'https://a.test/me' \\\n  -H 'authorization: Bearer t0ken' \\\n  \
             -b 'sid=captured' \\\n  --compressed"
        );
    }

    #[test]
    fn curl_takes_the_cookie_from_the_jar_when_the_capture_has_none() {
        // Answered by an intercept rule: captured as the page made it.
        let mut row = sent("GET", "https://a.test/me", &[], None);
        row.request_id = format!("{HOOK_ID}1");
        row.request_headers = Some([("accept".to_owned(), "*/*".to_owned())].into());
        assert_eq!(
            copied(&row, Ok(jar())).unwrap(),
            "curl -X GET 'https://a.test/me' \\\n  -H 'accept: */*' \\\n  \
             -b 'sid=from-jar; theme=dark'"
        );
        // A line that lost its sign-in without a word would be a wrong one.
        let error = "the browser window is closed".to_owned();
        assert_eq!(copied(&row, Err(error.clone())), Err(error));
    }

    #[test]
    fn a_request_the_browser_sent_without_a_cookie_gets_none() {
        let row = sent("GET", "https://other.test/public", &[], None);
        assert_eq!(
            copied(&row, Ok(jar())).unwrap(),
            "curl -X GET 'https://other.test/public' \\\n  --compressed"
        );
    }

    #[test]
    fn a_request_of_an_imported_capture_gets_no_cookie_of_this_browser() {
        let mut row = sent("GET", "https://a.test/me", &[], None);
        row.request_id = "har:1:0".to_owned();
        row.request_headers = Some([("accept".to_owned(), "*/*".to_owned())].into());
        assert_eq!(
            copied(&row, Ok(jar())).unwrap(),
            "curl -X GET 'https://a.test/me' \\\n  -H 'accept: */*'"
        );
    }

    #[test]
    fn a_script_inside_a_page_is_no_request_to_copy() {
        // As the capture lists it: an id and an address of its own, and no headers.
        let row = StoredRequest {
            request_id: "9.inline-1".to_owned(),
            method: "GET".to_owned(),
            url: "https://a.test/page#inline-script-1-L12".to_owned(),
            ..StoredRequest::default()
        };
        let why = copied(&row, Ok(jar())).unwrap_err();
        assert!(why.starts_with("Not copied: "), "{why}");
    }

    #[test]
    fn a_cut_body_is_not_copied() {
        const CUT: &str = "drawer.curlBodyCut";
        let whole = sent("POST", "https://a.test/", &[], Some("a=1&b=2"));
        assert!(curl_line(&whole, &[]).is_ok());
        let mut cut = whole.clone();
        cut.request_post_data_truncated = Some(true);
        assert_eq!(curl_line(&cut, &[]), Err(CUT));
        // Answered before all of it was sent: nothing marks this one but its length.
        let mut short = whole.clone();
        short.request_post_data = Some("a=1".to_owned());
        assert_eq!(curl_line(&short, &[]), Err(CUT));
        short.request_post_data = None;
        assert_eq!(curl_line(&short, &[]), Err(CUT));
    }

    #[test]
    fn a_body_a_rule_left_out_of_the_capture_is_not_copied() {
        let mut row = sent("POST", "https://a.test/save", &[], None);
        row.request_id = format!("{HOOK_ID}1");
        let json = ("content-type".to_owned(), "application/json".to_owned());
        row.request_headers = Some([json].into());
        assert_eq!(curl_line(&row, &[]), Err("drawer.curlBodyCut"));
        // A GET has no body, whatever type its page put on it.
        row.method = "GET".to_owned();
        assert!(curl_line(&row, &[]).is_ok());
        row.method = "POST".to_owned();
        // No type, no body: nothing is missing.
        row.request_headers = Some(Headers::new());
        assert!(curl_line(&row, &[]).is_ok());
        // One that went out says by its length that there was none.
        let typed = [("content-type", "application/json")];
        assert!(curl_line(&sent("POST", "https://a.test/", &typed, None), &[]).is_ok());
        assert!(curl_line(&sent("GET", "https://a.test/", &typed, None), &[]).is_ok());
    }

    #[test]
    fn a_body_that_is_not_text_is_not_copied() {
        // The capture put three bytes in the place of one that is no UTF-8.
        let mut picture = sent("POST", "https://a.test/", &[], Some("PNG\u{fffd}"));
        let headers = picture.request_headers.as_mut().unwrap();
        headers.insert("content-length".into(), "4".into());
        let with_nul = sent("POST", "https://a.test/", &[], Some("a\0b"));
        for row in [picture, with_nul] {
            assert_eq!(curl_line(&row, &[]), Err("drawer.curlBodyNotText"));
        }
        let row = sent(
            "POST",
            "https://a.test/",
            &[],
            Some("{\n\t\"n\": \"\u{d55c}\"\n}"),
        );
        assert!(curl_line(&row, &[]).is_ok());
        // An upload of text: its carriage returns are no loss.
        let upload = "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b--\r\n";
        let kind = [("content-type", "multipart/form-data; boundary=b")];
        let (arrived, _) = run_in_a_shell(sent("POST", "/upload", &kind, Some(upload)));
        assert!(arrived.ends_with(&format!("\r\n\r\n{upload}")), "{arrived}");
    }

    #[test]
    fn a_body_without_a_type_gets_none_in_a_shell() {
        let (arrived, _) = run_in_a_shell(sent("POST", "/raw", &[], Some("x")));
        assert!(
            !arrived.to_lowercase().contains("content-type"),
            "{arrived}"
        );
    }

    #[tokio::test]
    async fn the_agent_tool_writes_the_line_of_the_button() {
        use rever_core::traffic::RequestPatch;
        use rever_tools_api::utils::Content;
        let typed = [("content-type", "application/json"), ("cookie", "a=1; a=2")];
        let rows = [
            sent(
                "GET",
                "https://a.test/x?ids[]=1&f={x|y}",
                &[("x-none", "")],
                None,
            ),
            sent("HEAD", "https://a.test/file", &[], None),
            sent(
                "POST",
                "https://a.test/save",
                &typed,
                Some("{\n\t\"a\": \"it's\"\r\n}"),
            ),
            sent(
                "POST",
                "https://a.test/raw",
                &[(":authority", "a.test")],
                Some("x"),
            ),
            sent("POST", "https://a.test/logout", &[], None),
        ];
        let context = ToolContext::for_tests();
        for (at, row) in rows.iter().enumerate() {
            let id = format!("r{at}");
            let patch = RequestPatch {
                request_id: id.clone(),
                url: Some(row.url.clone()),
                method: Some(row.method.clone()),
                request_headers: row.request_headers.clone(),
                request_post_data: row.request_post_data.clone(),
                ..RequestPatch::default()
            };
            context.traffic.lock().unwrap().upsert(patch, 1);
            let args = serde_json::json!({ "requestId": id, "lang": "curl", "maskSecrets": false });
            let answer = rever_tools_inspect::auth::ExportClient
                .call(&context, args)
                .await;
            let Content::Text { text } = &answer.content[0];
            assert_eq!(*text, curl_line(row, &[]).unwrap());
        }
    }

    #[test]
    fn reasons_are_in_the_dictionary() {
        let mut row = sent("POST", "https://a.test/", &[], Some("x"));
        row.request_post_data_truncated = Some(true);
        let cut = copied(&row, Ok(Vec::new())).unwrap_err();
        row.request_post_data_truncated = None;
        row.request_post_data = Some("\0".to_owned());
        let not_text = copied(&row, Ok(Vec::new())).unwrap_err();
        assert!(cut.starts_with("Not copied: "), "{cut}");
        assert!(not_text.starts_with("Not copied: "), "{not_text}");
    }

    #[test]
    fn headers_curl_writes_itself_are_left_out() {
        let mut row = sent(
            "POST",
            "https://a.test/",
            &[(":authority", "a.test"), ("x-tag", "1\n2")],
            Some("x"),
        );
        assert_eq!(
            curl_line(&row, &[]).unwrap(),
            "curl -X POST 'https://a.test/' \\\n  -H 'x-tag: 1, 2' \\\n  \
             --data-raw 'x' \\\n  --compressed \\\n  -H 'content-type:'"
        );
        // A range of a file is asked for as it is stored.
        let headers = row.request_headers.as_mut().unwrap();
        headers.insert("accept-encoding".into(), "identity".into());
        let line = curl_line(&row, &[]).unwrap();
        assert!(line.contains("-H 'accept-encoding: identity'"), "{line}");
        assert!(!line.contains("--compressed"), "{line}");
    }

    /// One request as it arrived, answered with `ok`.
    fn take_one(listener: &std::net::TcpListener) -> String {
        let (mut stream, _) = listener.accept().unwrap();
        let (mut arrived, mut chunk) = (String::new(), [0; 4096]);
        let whole = |arrived: &str| {
            let (head, body) = arrived.split_once("\r\n\r\n")?;
            let head = head.to_ascii_lowercase();
            let length = head.split_once("content-length: ").map(|(_, rest)| {
                let digits = rest.split("\r\n").next().unwrap_or_default();
                digits.parse::<usize>().unwrap()
            });
            (body.len() >= length.unwrap_or(0)).then_some(())
        };
        while whole(&arrived).is_none() {
            let read = stream.read(&mut chunk).unwrap();
            assert!(read > 0, "curl hung up after {arrived}");
            arrived.push_str(std::str::from_utf8(&chunk[..read]).unwrap());
        }
        // A HEAD gets the length of the body and no body.
        let body = if arrived.starts_with("HEAD ") {
            ""
        } else {
            "ok"
        };
        let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{body}");
        stream.write_all(answer.as_bytes()).unwrap();
        arrived
    }

    /// Run the line in a shell against a local server: what arrived there, and what curl
    /// printed.
    fn run_in_a_shell(mut row: StoredRequest) -> (String, String) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        row.url = format!("http://{}{}", listener.local_addr().unwrap(), row.url);
        let server = std::thread::spawn(move || take_one(&listener));
        // `-q`: the settings of whoever runs the tests stay out of it.
        let line = curl_line(&row, &[])
            .unwrap()
            .replacen("curl ", "curl -q -sS --max-time 20 ", 1);
        let output = std::process::Command::new("/bin/bash")
            .args(["-c", &line])
            .env_remove("BASH_ENV")
            .env("NO_PROXY", "*")
            .output()
            .unwrap();
        assert!(output.status.success(), "{line}\n{output:?}");
        let printed = String::from_utf8(output.stdout).unwrap();
        (server.join().unwrap(), printed)
    }

    #[test]
    fn the_line_sends_in_a_shell_what_was_captured() {
        let body = "{\"note\": \"it's $HOME `id` \\\\ !\",\n\t\"n\": \"\u{d55c}\"}";
        let row = sent(
            "POST",
            "/save?ids[]=1&f={x|y}&q=a%20b",
            &[
                ("content-type", "application/json"),
                ("cookie", "sid=abc; theme=a'b"),
                ("x-csrf", "a\"b"),
            ],
            Some(body),
        );
        let (arrived, printed) = run_in_a_shell(row);
        let (head, sent_body) = arrived.split_once("\r\n\r\n").unwrap();
        let lines: Vec<&str> = head.lines().collect();
        assert_eq!(
            lines[0],
            "POST /save?ids[]=1&f=%7Bx%7Cy%7D&q=a%20b HTTP/1.1"
        );
        for expected in [
            "content-type: application/json",
            "Cookie: sid=abc; theme=a'b",
            "x-csrf: a\"b",
        ] {
            assert!(lines.contains(&expected), "{expected} is not in {head}");
        }
        let encodings = lines
            .iter()
            .filter(|line| line.to_ascii_lowercase().starts_with("accept-encoding:"));
        assert_eq!(encodings.count(), 1, "{head}");
        assert_eq!(sent_body, body);
        assert_eq!(printed, "ok");
    }

    #[test]
    fn a_binary_body_reaches_the_server_byte_for_byte() {
        let upload = b"--b\r\nname=\"f\"\r\n\r\n\x89PNG\0\xff\xfe'$x\r\n--b--";
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let (mut arrived, mut chunk) = (Vec::new(), [0; 4096]);
            while !arrived.ends_with(b"--b--") {
                let read = stream.read(&mut chunk).unwrap();
                assert!(read > 0, "curl hung up");
                arrived.extend_from_slice(&chunk[..read]);
            }
            let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
            stream.write_all(answer).unwrap();
            arrived
        });
        let kind = [("content-type", "multipart/form-data; boundary=b")];
        let mut row = sent("POST", &format!("http://{address}/up"), &kind, None);
        let kept = rever_core::traffic::encode_request_body(upload.to_vec());
        row.request_post_data = Some(kept.text);
        row.request_post_data_base64 = Some(kept.base64);
        let headers = row.request_headers.as_mut().unwrap();
        headers.insert("content-length".into(), upload.len().to_string());
        let line = curl_line(&row, &[]).unwrap();
        let line = line.replacen("| curl ", "| curl -q -sS --max-time 20 ", 1);
        let output = std::process::Command::new("/bin/bash")
            .args(["-c", &line])
            .env_remove("BASH_ENV")
            .env("NO_PROXY", "*")
            .output()
            .unwrap();
        assert!(output.status.success(), "{line}\n{output:?}");
        assert_eq!(output.stdout, b"ok");
        let arrived = server.join().unwrap();
        let start = arrived.len() - upload.len();
        assert_eq!(&arrived[start..], upload);
        let head = String::from_utf8_lossy(&arrived[..start]).to_lowercase();
        assert!(
            head.contains("multipart/form-data; boundary=b\r\n"),
            "{head}"
        );
        // The whole of it is there, so no part of the row says otherwise.
        row.request_post_data_truncated = Some(true);
        assert_eq!(curl_line(&row, &[]), Err("drawer.curlBodyCut"));
    }

    #[test]
    fn a_head_and_an_empty_post_work_in_a_shell() {
        let (arrived, _) = run_in_a_shell(sent("HEAD", "/file", &[], None));
        assert!(arrived.starts_with("HEAD /file "), "{arrived}");
        let (arrived, printed) = run_in_a_shell(sent("POST", "/logout", &[], None));
        assert!(arrived.contains("content-length: 0\r\n"), "{arrived}");
        assert!(!arrived.to_ascii_lowercase().contains("content-type"));
        assert_eq!(printed, "ok");
    }
}
