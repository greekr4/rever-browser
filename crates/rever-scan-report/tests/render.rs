use rever_cli_spec::cli_spec::{CliCommand, CliEffect, CliParam, CliParamKind, Record};
use rever_cli_spec::shelf::ShelfEndpoint;
use rever_core::call_kind::CallKind;
use rever_core::traffic::HELD;
use rever_scan_report::{
    Analysis, EndpointRow, ReportInput, ReportKind, ReportMeta, Summary, Suspicion, Table, render,
    render_in,
};
use rever_tools_redteam::findings::Finding;
use rever_ui_kit::i18n::Lang;
use serde_json::json;

fn shelf(method: &str, path: &str, desc: &str) -> ShelfEndpoint {
    let params: Record<CliParam> = [("id0".to_owned(), CliParam::new(CliParamKind::String, true))]
        .into_iter()
        .filter(|_| path.contains("{id0}"))
        .collect();
    ShelfEndpoint {
        report_only: false,
        command: CliCommand {
            fixed_headers: Default::default(),
            name: format!("{method} {path}"),
            desc: desc.to_owned(),
            method: method.to_owned(),
            path: path.to_owned(),
            origin: None,
            effect: if method == "GET" {
                CliEffect::Read
            } else {
                CliEffect::Write
            },
            evidence_request_ids: Vec::new(),
            params,
            query: Record::default(),
            body: None,
            session_headers: Vec::new(),
            response_pointers: vec!["id".to_owned()],
            headers: Record::default(),
            extract: None,
            kind: CallKind::Call,
            messages: None,
            also_called: false,
            multipart: false,
            upload_fields: Record::default(),
            body_types: Default::default(),
        },
        tag: "api".to_owned(),
        calls: 3,
        last_status: 200,
        last_seen: 0,
        shape: None,
    }
}

fn row(method: &str, path: &str) -> EndpointRow {
    EndpointRow {
        host: "127.0.0.1:8780".to_owned(),
        method: method.to_owned(),
        path: path.to_owned(),
        kind: CallKind::Call,
        calls: 3,
        statuses: vec![200],
        shelf: Some(shelf(
            method,
            path,
            &format!("Observed {method} 3 time(s)."),
        )),
        summary: None,
        named_in: None,
        earlier_session: false,
        framework: false,
        params: Vec::new(),
    }
}

fn shop_rows() -> Vec<EndpointRow> {
    [
        ("GET", "/api/cart"),
        ("POST", "/api/cart"),
        ("POST", "/api/cart/remove"),
        ("GET", "/api/orders"),
        ("POST", "/api/orders"),
        ("POST", "/api/login"),
        ("POST", "/api/order/{id0}/cancel"),
        ("GET", "/api/product/{id0}"),
        ("GET", "/api/products"),
    ]
    .into_iter()
    .map(|(m, p)| row(m, p))
    .collect()
}

// `kind` is left to its default on purpose: these are the reports of a Red Team scan.
fn input(endpoints: Vec<EndpointRow>, markdown: &str) -> ReportInput {
    ReportInput {
        meta: ReportMeta {
            version: "9.8.7".to_owned(),
            target: "127.0.0.1:8780".to_owned(),
            generated_at: "2026-12-09 15:42".to_owned(),
            intensity: "Red Team".to_owned(),
            pages: 8,
            duration_secs: 1574,
            fenced: false,
            model: None,
            summary_model: None,
        },
        endpoints,
        findings: Vec::new(),
        findings_markdown: markdown.to_owned(),
        summary_missing: None,
        ..Default::default()
    }
}

/// API scan report with CLI export.
fn api_input(endpoints: Vec<EndpointRow>) -> ReportInput {
    let mut report = input(endpoints, "");
    report.kind = ReportKind::ApiScan;
    report
}

fn finding(fields: serde_json::Value) -> Finding {
    match fields {
        serde_json::Value::Object(map) => Finding(map),
        _ => unreachable!("a finding fixture is an object"),
    }
}

#[test]
fn what_an_api_scan_sent_is_a_list_between_two_lines() {
    let line = |caption: &str| Table {
        caption: caption.to_owned(),
        ..Table::default()
    };
    let list = Table {
        head: vec!["Method".to_owned(), "Address".to_owned()],
        rows: vec![vec![
            "POST".to_owned(),
            "https://own.example.com/a".to_owned(),
        ]],
        ..Table::default()
    };
    let mut report = api_input(Vec::new());
    report.sent = Some(("Sent".to_owned(), vec![line("above"), list, line("below")]));
    let html = render(&report);
    let (_, part) = html.split_once("<section id=\"sent\">").unwrap();
    let at = |text: &str| {
        part.find(text)
            .unwrap_or_else(|| panic!("no {text}: {part}"))
    };
    assert!(at("<p class=\"pnote\">above</p>") < at("<td>POST</td>"));
    assert!(at("<td>POST</td>") < at("<p class=\"pnote\">below</p>"));
}

#[test]
fn raw_html_in_findings_markdown_is_shown_as_text() {
    let md = "# Findings\n\n<script>alert(1)</script>\n\nBody <img src=x onerror=alert(2)> here.\n";
    let html = render(&input(Vec::new(), md));
    assert!(!html.contains("<script"), "a script tag got through");
    assert!(!html.contains("<img"), "an img tag got through");
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
}

#[test]
fn javascript_and_data_links_lose_their_href() {
    let md = "[a](javascript:alert(1)) <javascript:alert(2)> [b](JaVaScRiPt:alert(3)) \
              [c](java&#09;script:alert(4)) [d](data:text/html,x) [e](vbscript:x) [f](/local) \
              ![g](http://x.test/i.png)";
    let html = render(&input(Vec::new(), md)).to_ascii_lowercase();
    assert!(!html.contains("href=\"javascript"));
    assert!(!html.contains("href=\"java"));
    assert!(!html.contains("href=\"data:"));
    assert!(!html.contains("href=\"vbscript"));
    assert!(!html.contains("href=\"/local"));
    assert!(!html.contains("src=\"http"));
}

#[test]
fn link_text_stays_when_its_href_is_dropped() {
    let html = render(&input(
        Vec::new(),
        "see [the cart](javascript:alert(1)) now",
    ));
    assert!(html.contains("see the cart now"));
}

#[test]
fn web_and_mail_links_keep_their_href() {
    let md = "[a](https://example.test/x) [b](mailto:a@example.test) [c](#map)";
    let html = render(&input(Vec::new(), md));
    assert!(html.contains("href=\"https://example.test/x\""));
    assert!(html.contains("href=\"mailto:a@example.test\""));
    assert!(html.contains("href=\"#map\""));
}

#[test]
fn endpoint_text_and_summary_are_escaped() {
    let mut ep = row("GET", "/api/<b>x</b>");
    ep.host = "evil\"><script>".to_owned();
    ep.summary = Some(Summary {
        purpose: "<script>alert(1)</script>".to_owned(),
        detail: "a & b".to_owned(),
    });
    let mut report = input(vec![ep], "");
    report.meta.target = "<i>t</i>".to_owned();
    let html = render(&report);
    assert!(!html.contains("<script"));
    assert!(!html.contains("<b>x"));
    assert!(!html.contains("<i>t"));
    assert!(html.contains("a &amp; b"));
}

/// The map of a Red Team scan also has the calls of a page that was open before it.
#[test]
fn a_red_team_report_says_what_the_scan_worked_on() {
    let html = render(&input(shop_rows(), ""));
    let worked_on = "The report lists 9 endpoints of 1 host. The pages called them 27 times, \
                     before the scan or during it.";
    assert!(html.contains(worked_on), "{html}");
    let footer = html.split_once("<footer>").unwrap().1;
    assert!(!footer.contains("called during the scan"), "{footer}");
}

#[test]
fn map_has_one_row_per_endpoint() {
    let html = render(&input(shop_rows(), ""));
    assert_eq!(html.matches("<div class=\"row\"").count(), 9);
}

#[test]
fn map_row_links_to_its_endpoint_card() {
    let html = render(&input(shop_rows(), ""));
    for i in 0..9 {
        assert!(html.contains(&format!("href=\"#ep-{i}\"")));
        assert!(html.contains(&format!("id=\"ep-{i}\"")));
    }
}

#[test]
fn empty_scan_says_no_endpoints_instead_of_a_map() {
    let html = render(&input(Vec::new(), ""));
    assert!(!html.contains("<svg"));
    assert!(html.contains("No API endpoint was seen during the scan."));
}

#[test]
fn missing_summaries_show_the_reason_and_the_compiler_description() {
    let mut report = input(shop_rows(), "");
    report.summary_missing = Some("The model call took over 120 seconds.".to_owned());
    let html = render(&report);
    assert!(html.contains("No summaries. The model call took over 120 seconds."));
    assert!(html.contains("Observed GET 3 time(s)."));
}

#[test]
fn missing_summaries_without_a_reason_show_a_default_note() {
    let html = render(&input(shop_rows(), ""));
    assert!(html.contains("No summaries were made."));
}

#[test]
fn summaries_replace_the_fallback_note() {
    let mut rows = shop_rows();
    rows[0].summary = Some(Summary {
        purpose: "장바구니를 가져온다.".to_owned(),
        detail: String::new(),
    });
    let html = render(&input(rows, ""));
    assert!(html.contains("장바구니를 가져온다."));
    assert!(!html.contains("No summaries"));
    assert!(html.contains("<b>1 / 9</b><span>Endpoints summarized</span>"));
}

#[test]
fn overview_counts_findings_by_report_bucket() {
    let mut report = input(shop_rows(), "");
    report.findings = vec![
        finding(json!({"title":"a","severity":"high","category":"vuln","status":"confirmed"})),
        finding(json!({"title":"b","severity":"low","category":"vuln","status":"candidate"})),
        finding(json!({"title":"c","severity":"info","category":"endpoint","status":"candidate"})),
        finding(
            json!({"title":"d","severity":"low","category":"vuln","status":"candidate","tags":["negative"]}),
        ),
    ];
    let html = render(&report);
    assert!(html.contains("<b>27</b><span>Calls</span>"));
    assert!(html.contains("<b>1</b><span>Confirmed</span>"));
    assert!(html.contains("<b>1</b><span>To verify</span>"));
    assert!(html.contains("<b>1</b><span>Recon</span>"));
}

/// The Markdown report joins the records of one weakness, so the tiles and the marks
/// count them once too.
#[test]
fn a_finding_recorded_twice_counts_once() {
    let record = |title: &str, url: &str| {
        finding(json!({
            "title": title, "severity": "high", "category": "vuln", "status": "validated",
            "requestId": "r1", "url": format!("http://127.0.0.1:8780{url}"),
        }))
    };
    let mut report = input(shop_rows(), "");
    report.findings = vec![
        record("Cart takes any price", "/api/cart"),
        record("The price of the cart is not checked", "/api/cart"),
        record(
            "The order takes the price of the cart",
            "/api/order/42/cancel",
        ),
    ];
    report.findings_markdown = "**1 confirmed · 0 to verify · 0 recon** _(2 duplicate reports \
                                merged)_\n\n## Confirmed (1)\n\n**Proof**: 1 confirmed\n"
        .to_owned();
    let html = render(&report);
    assert!(html.contains("<b>1</b><span>Confirmed</span>"), "{html}");
    assert!(html.contains(" 2 records repeat a finding and are not counted."));
    // The list does not count them a second time.
    assert!(!html.contains("to verify ·"), "{html}");
    assert!(html.contains("<strong>Proof</strong>: 1 confirmed"));
    // GET and POST of the cart, and the endpoint only the third record names.
    assert_eq!(html.matches(">1 finding</span>").count(), 3);
    assert_eq!(html.matches(" findings</span>").count(), 0);
}

#[test]
fn a_finding_on_an_endpoint_url_badges_its_card_and_row() {
    let mut report = input(shop_rows(), "");
    report.findings = vec![finding(json!({
        "title": "Cancel without CSRF",
        "severity": "high",
        "category": "vuln",
        "status": "validated",
        "url": "http://127.0.0.1:8780/api/order/42/cancel?x=1",
    }))];
    let html = render(&report);
    assert_eq!(
        html.matches("<span class=\"sev high\">high</span>").count(),
        1
    );
    assert_eq!(html.matches(">1 finding</span>").count(), 1);
}

#[test]
fn findings_markdown_headings_sit_under_the_section_heading() {
    let md = "# Reversing Session Findings\n\n## Confirmed (1)\n\n### Order list answers without a session\n";
    let html = render(&input(Vec::new(), md));
    assert!(!html.contains("Reversing Session Findings"));
    assert!(html.contains("<h3>Confirmed (1)</h3>"));
    assert!(html.contains("<h4>Order list answers without a session</h4>"));
}

#[test]
fn two_hundred_endpoints_stay_under_the_size_cap() {
    let endpoints = (0..200)
        .map(|i| {
            let mut ep = row(
                ["GET", "POST", "PUT", "DELETE"][i % 4],
                &format!("/api/v1/group{}/item{i}/{{id0}}", i % 12),
            );
            ep.summary = Some(Summary {
                purpose: "가".repeat(100),
                detail: "나".repeat(100),
            });
            ep
        })
        .collect();
    let html = render(&input(endpoints, &"- finding line\n".repeat(400)));
    assert_eq!(html.matches("<div class=\"row\"").count(), 200);
    assert!(html.len() < 512_000, "report is {} bytes", html.len());
}

#[test]
fn page_forbids_scripts_and_network() {
    let html = render(&input(shop_rows(), ""));
    assert!(html.contains("content=\"default-src 'none'; style-src 'unsafe-inline'"));
}

#[test]
fn map_sets_its_font_as_an_attribute() {
    // Servo ignores CSS fonts on SVG text and falls back to a serif face.
    let html = render(&input(shop_rows(), ""));
    assert!(html.contains("<svg xmlns=\"http://www.w3.org/2000/svg\" font-family=\"Menlo"));
}

#[test]
fn a_finding_url_matches_an_id_template() {
    for (template, path, fits) in [
        ("/api/product/:id", "/api/product/7", true),
        ("/api/product/{id0}", "/api/product/7", true),
        ("/api/product/:id.json", "/api/product/7.json", true),
        ("/api/product/{id0}.json", "/api/product/7.json", true),
        ("/api/product/{id0}.json", "/api/product/7", false),
    ] {
        let mut report = input(vec![row("GET", template)], "");
        report.findings = vec![finding(json!({
            "title": "t",
            "severity": "medium",
            "category": "vuln",
            "status": "candidate",
            "url": format!("http://127.0.0.1:8780{path}"),
        }))];
        let html = render(&report);
        let marked = html.contains("<span class=\"sev medium\">medium</span>");
        assert_eq!(marked, fits, "{path} on {template}");
    }
}

fn svg_part(html: &str) -> &str {
    let start = html.find("<svg").expect("the map has an svg");
    let end = html[start..].find("</svg>").expect("the svg is closed") + start;
    &html[start..end]
}

#[test]
fn map_rows_are_html_text_outside_the_svg() {
    // Servo paints inline SVG as one picture: text in it cannot be selected or copied,
    // and links in it cannot be clicked.
    let html = render(&input(shop_rows(), ""));
    let svg = svg_part(&html);
    assert!(!svg.contains("<a"), "a row link is inside the svg");
    assert!(!svg.contains("/api/cart/remove"), "a row path is svg text");
    let rest = html.replacen(svg, "", 1);
    assert!(rest.contains("href=\"#ep-2\""));
    assert!(rest.contains("/remove</span>"));
}

#[test]
fn map_rows_sit_in_percent_of_the_scaled_svg() {
    let html = render(&input(shop_rows(), ""));
    let row = html
        .split("<div class=\"row\" style=\"")
        .nth(1)
        .expect("a map row");
    assert!(row.starts_with("left:"), "{}", &row[..60]);
    let style = &row[..row.find('"').unwrap()];
    assert!(!style.contains("px"), "row placed in pixels: {style}");
}

#[test]
fn map_row_copies_as_words() {
    // Copied text joins the row's pieces with spaces, not "3200".
    let html = render(&input(shop_rows(), ""));
    let row = html.split("<div class=\"row\"").nth(1).expect("a map row");
    let row = &row[..row.find("</div>").unwrap()];
    let text: String = row
        .split('<')
        .filter_map(|part| part.split_once('>').map(|(_, t)| t))
        .collect();
    assert_eq!(text.replace("&nbsp;", " "), "GET /api/cart 3 200 ");
}

#[test]
fn a_report_input_is_a_red_team_report_by_default() {
    let default = ReportInput::default();
    assert_eq!(default.kind, ReportKind::RedTeam);
}

#[test]
fn red_team_report_keeps_the_findings_section_and_has_no_export() {
    let html = render(&input(shop_rows(), ""));
    assert!(html.contains("<section id=\"findings\" class=\"findings\">"));
    assert!(html.contains("<a href=\"#findings\">Findings</a>"));
    assert!(!html.contains("id=\"cli\""));
    // The export sections bring their own style rules. A Red Team file does not carry them.
    assert!(!html.contains("table.list"));
}

#[test]
fn footer_and_summary_count_match_the_visible_report() {
    let red_team = render(&input(shop_rows(), ""));
    assert!(red_team.contains("No captured value is in this file."));
    assert!(!red_team.contains("Endpoints summarized"));

    let mut api = api_input(shop_rows());
    let html = render(&api);
    assert!(!html.contains("Endpoints summarized"));
    assert!(!html.contains("No captured value is in this file."));
    assert!(!html.contains("live credentials"));
    api.notice = Some("Contains live credentials. Do not share <this>.".into());
    let html = render(&api);
    let footer = html.split_once("<footer>").unwrap().1;
    assert!(footer.contains("Contains live credentials. Do not share &lt;this&gt;."));
    assert!(!footer.contains("No captured value"));
}

#[test]
fn api_report_ends_with_the_cli_export_and_has_no_findings() {
    let html = render(&api_input(shop_rows()));
    assert!(html.contains("<section id=\"cli\">\n<h2>CLI export</h2>"));
    assert!(html.contains("rever api list api.json"));
    // A card for each file of the export.
    for file in ["api.json", "api.curl.sh", "openapi.json", "secrets.json"] {
        assert!(
            html.contains(&format!("<div class=\"export\"><b>{file}</b>")),
            "{file}"
        );
    }
    assert!(!html.contains("id=\"findings\""));
    assert!(!html.contains("Findings"));
}

#[test]
fn the_header_names_the_version_and_the_model_that_answered() {
    let mut input = input(shop_rows(), "");
    let html = render(&input);
    assert!(html.contains("<span>Rever 9.8.7</span>"), "{html}");
    // A scan that asked no model names none.
    assert!(!html.contains("<span>Model"));
    input.meta.model = Some("model-a and model-b after a refusal".to_owned());
    let html = render(&input);
    assert!(html.contains("<span>Model model-a and model-b after a refusal</span>"));
}

#[test]
fn api_report_header_names_the_purpose_and_links_to_the_cli_export() {
    let html = render(&api_input(shop_rows()));
    assert!(
        html.contains("<h1>rever API scan report <span class=\"mono\">127.0.0.1:8780</span></h1>")
    );
    assert!(html.contains("<span>Purpose API Scan</span>"));
    assert!(html.contains("<a href=\"#cli\">CLI export</a>"));
}

#[test]
fn api_report_overview_counts_reads_and_writes() {
    // The shop has four GET endpoints and five POST ones.
    let report = api_input(shop_rows());
    let html = render(&report);
    assert!(html.contains("<p class=\"note\">The site made 27 API calls to 1 host.</p>"));
    assert!(html.contains("<b>4</b><span>Reads</span>"));
    assert!(html.contains("<b>5</b><span>Writes</span>"));
    assert!(!html.contains("Confirmed"));
}

#[test]
fn api_report_lists_every_command_once() {
    let html = render(&api_input(shop_rows()));
    // A path may break after each slash. That keeps the table column narrow.
    let cart = "<td class=\"m\"><span class=\"method GET\">GET</span> /api/<wbr>cart</td>";
    assert_eq!(html.matches(cart).count(), 1);
    let remove =
        "<td class=\"m\"><span class=\"method POST\">POST</span> /api/<wbr>cart/<wbr>remove</td>";
    assert_eq!(html.matches(remove).count(), 1);
}

#[test]
fn api_report_cli_table_shows_flags_session_headers_and_none() {
    let mut rows = shop_rows();
    rows[6].shelf.as_mut().unwrap().command.session_headers = vec!["x-csrf-token".to_owned()];
    let html = render(&api_input(rows));
    assert!(html.contains(
        "<td class=\"m\"><span class=\"method POST\">POST</span> /api/<wbr>order/<wbr>{id0}/<wbr>cancel</td>\
         <td><span class=\"chip\"><b>path</b>id0 string</span></td><td class=\"m\">x-<wbr>csrf-<wbr>token</td><td>write</td>"
    ));
    assert!(html.contains(
        "<span class=\"method GET\">GET</span> /api/<wbr>cart</td>\
         <td><span class=\"dim\">none</span></td><td class=\"m\"><span class=\"dim\">none</span></td><td>read</td>"
    ));
}

#[test]
fn api_report_cards_name_the_command() {
    let mut rows = shop_rows();
    rows[0].shelf.as_mut().unwrap().command.name = "get-api-cart".to_owned();
    let html = render(&api_input(rows));
    assert!(html.contains("<span class=\"tool\">get-api-cart</span>"));
    assert_eq!(
        html.matches("<td class=\"m\">get-<wbr>api-<wbr>cart</td>")
            .count(),
        1
    );
}

#[test]
fn api_report_without_compiled_commands_says_so() {
    let mut rows = shop_rows();
    for ep in &mut rows {
        ep.shelf = None;
    }
    let html = render(&api_input(rows));
    assert!(html.contains("No command was compiled"));
    assert!(!html.contains("<table class=\"list\">"));
    assert!(!html.contains("<pre class=\"script\">"));
}

#[test]
fn api_report_escapes_names_flags_and_headers() {
    let mut ep = row("GET", "/api/<b>&\"x");
    let command = &mut ep.shelf.as_mut().unwrap().command;
    command.name = "get-<script>alert(1)</script>".to_owned();
    command.query = [("q<\"&".to_owned(), CliParam::new(CliParamKind::Int, false))]
        .into_iter()
        .collect();
    command.session_headers = vec!["x-<csrf>\"&".to_owned()];
    ep.summary = Some(Summary {
        purpose: "<img src=x onerror=alert(1)> & \"quoted\"".to_owned(),
        detail: String::new(),
    });
    let report = api_input(vec![ep]);
    let html = render(&report);

    assert!(!html.contains("<script"), "a command name got through");
    assert!(!html.contains("<img"), "a summary got through");
    assert!(!html.contains("<csrf>"), "a session header got through");
    assert!(!html.contains("<b>&"), "a path got through");
    // The text is still there as text. The name is on the card and in the `rever api call`
    // example and in the curl script. The table adds a break after each slash and hyphen.
    assert_eq!(
        html.matches("&lt;script&gt;alert(1)&lt;/script&gt;")
            .count(),
        3
    );
    assert_eq!(
        html.matches("get-<wbr>&lt;script&gt;alert(1)&lt;/<wbr>script&gt;")
            .count(),
        1
    );
    assert_eq!(html.matches("q&lt;&quot;&amp; int").count(), 2);
    // The card's chip and the CLI table's cell.
    assert_eq!(html.matches("&lt;csrf&gt;&quot;&amp;").count(), 2);
    assert!(html.contains("<td class=\"m\">x-<wbr>&lt;csrf&gt;&quot;&amp;</td>"));
    assert!(
        html.contains(
            "curl -sS -A &quot;$UA&quot; -X GET &quot;$BASE/api/&lt;b&gt;&amp;\\&quot;x?"
        )
    );
}

#[test]
fn a_card_says_that_a_call_was_held_when_the_site_gave_no_status() {
    let mut rows = ["/held", "/both", "/alone", "/old"].map(|path| row("POST", path));
    let of_shelf = |row: &mut EndpointRow, status| row.shelf.as_mut().unwrap().last_status = status;
    rows[0].statuses = vec![HELD];
    of_shelf(&mut rows[0], 0);
    rows[1].statuses = vec![200, HELD];
    (rows[2].statuses, rows[2].shelf) = (vec![500, HELD], None);
    // An older version wrote the 204 of the fence down as one of the site.
    rows[3].statuses = vec![HELD];
    of_shelf(&mut rows[3], 204);
    for (lang, held, code, last) in [
        (
            Lang::En,
            "Rever held it and did not send it.",
            "held",
            "Last status",
        ),
        (
            Lang::Ko,
            "Rever가 막아서 보내지 않았습니다.",
            "막음",
            "마지막 상태",
        ),
    ] {
        let html = render_in(&api_input(rows.to_vec()), lang);
        let card = |path: &str| {
            let from = html.find(&format!("mono\">{path}</span>")).unwrap();
            html[from..].split("</article>").next().unwrap()
        };
        for path in ["/held", "/old"] {
            assert!(card(path).contains(held) && !card(path).contains(last));
        }
        for (path, status) in [("/both", 200), ("/alone", 500)] {
            assert!(card(path).contains(&format!("{last} {status}.")), "{path}");
            assert!(!card(path).contains(held), "{path}");
        }
        assert!(html.contains(&format!(">{code}</span>&nbsp;</div>")));
        assert!(html.contains(&format!(">200 {code}</span>&nbsp;</div>")));
    }
}

#[test]
fn a_row_no_page_called_says_which_script_names_it() {
    let mut report = api_input(shop_rows());
    report.endpoints[0].named_in = Some("/static/<app>.js line 12".to_owned());
    let html = render(&report);
    assert!(html.contains("Named by the site, never called: /static/&lt;app&gt;.js line 12."));
}

#[test]
fn api_report_lists_the_static_pass_only_when_given() {
    use rever_analysis::source_scan::{SourceEndpoint, SourceFindings};
    let without = render(&api_input(shop_rows()));
    assert!(!without.contains("id=\"source\""));
    assert!(!without.contains("href=\"#source\""));
    let mut report = api_input(shop_rows());
    report.source = Some(SourceFindings {
        endpoints: vec![SourceEndpoint {
            method: "DELETE".to_owned(),
            url: "/api/sessions/current".to_owned(),
            script: "http://127.0.0.1:8780/static/api.js".to_owned(),
            line: 51,
            ..SourceEndpoint::default()
        }],
        ..SourceFindings::default()
    });
    let with = render(&report);
    assert!(with.contains("href=\"#source\""));
    assert!(with.contains("<h2>Found in source</h2>"));
    assert!(with.contains("/static/api.js line 51"));
}

#[test]
fn red_team_report_ignores_the_static_pass() {
    let mut report = input(shop_rows(), "");
    report.source = Some(rever_analysis::source_scan::SourceFindings::default());
    assert_eq!(render(&report), render(&input(shop_rows(), "")));
}

#[test]
fn api_report_exports_each_host_on_its_own() {
    let mut rows = vec![row("GET", "/v1/me"), row("GET", "/api/cart")];
    rows[0].host = "api.shop.test".to_owned();
    let html = render(&api_input(rows));
    let section = html.split_once("<section id=\"cli\">").unwrap().1;
    let api = section.find("<h3>api.shop.test</h3>").expect("API host");
    let page = section.find("<h3>127.0.0.1:8780</h3>").expect("page host");
    assert!(api < page, "{section}");
    // One script per host, each naming its own host.
    assert_eq!(html.matches("<pre class=\"script\">").count(), 2, "{html}");
    assert!(html.contains("api.shop.test") && html.contains("127.0.0.1:8780"));
}

#[test]
fn api_report_of_one_host_has_no_host_heading() {
    let html = render(&api_input(shop_rows()));
    assert!(!html.contains("<h3>"), "{html}");
}

#[test]
fn api_report_shows_what_the_scan_left_out() {
    let mut report = api_input(shop_rows());
    report.notes = vec!["13 page(s) under /article/<b> were left out.".to_owned()];
    let html = render(&report);
    assert!(
        html.contains("<p class=\"note\">13 page(s) under /article/&lt;b&gt; were left out.</p>"),
        "{html}"
    );
}

/// The texts of a page with two English words side by side and no Korean. What stands in a
/// style, a script or a command is left out.
fn english_texts(html: &str) -> Vec<String> {
    let mut left = html.to_owned();
    for tag in ["style", "pre", "code"] {
        let (open, close) = (format!("<{tag}"), format!("</{tag}>"));
        while let Some((before, rest)) = left.split_once(&open) {
            let after = rest.split_once(&close).expect("the tag ends").1;
            left = format!("{before}{after}");
        }
    }
    let is_word = |word: &str| word.len() > 1 && word.chars().all(|c| c.is_ascii_alphabetic());
    let english = |text: &str| {
        let words: Vec<&str> = text.split_whitespace().collect();
        let korean = text.contains(|c| ('가'..='힣').contains(&c));
        !korean
            && words
                .windows(2)
                .any(|two| is_word(two[0]) && is_word(two[1]))
    };
    left.split('<')
        .filter_map(|part| Some(part.split_once('>')?.1.trim()))
        .filter(|text| english(text))
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_frame_of_a_korean_report_is_korean() {
    use rever_analysis::source_scan::{
        CommentParam, SourceConstant, SourceEndpoint, SourceFindings, SourceSecret, SourceSocket,
    };
    let mut api = api_input(shop_rows());
    api.endpoints[0].summary = Some(Summary {
        purpose: "장바구니를 읽습니다.".to_owned(),
        detail: String::new(),
    });
    api.endpoints[1].kind = CallKind::Form;
    api.endpoints[2].earlier_session = true;
    api.endpoints[3].framework = true;
    api.endpoints[4].shelf = None;
    api.endpoints[4].named_in = Some("/static/app.js line 12".to_owned());
    api.meta.fenced = true;
    api.source = Some(SourceFindings {
        endpoints: vec![SourceEndpoint::default()],
        constants: vec![SourceConstant::default()],
        sockets: vec![SourceSocket::default()],
        comment_params: vec![CommentParam::default()],
        secrets: vec![SourceSecret::default()],
        ..SourceFindings::default()
    });
    api.analysis = Analysis {
        suspicions: vec![Suspicion {
            place: "/static/app.js line 120".to_owned(),
            check: "Works without signing in".to_owned(),
            ..Suspicion::default()
        }],
        calls: vec![SourceEndpoint::default()],
    };
    for report in [
        api,
        api_input(Vec::new()),
        input(shop_rows(), ""),
        input(Vec::new(), ""),
    ] {
        let html = render_in(&report, Lang::Ko);
        assert!(html.contains("<html lang=\"ko\">") && html.contains("<h2>개요</h2>"));
        let left = english_texts(&html);
        // The name of a command.
        let own = |text: &&String| *text != "rever api call";
        assert_eq!(left.iter().filter(own).collect::<Vec<_>>(), [""; 0]);
        assert!(!html.contains(">other<"));
        for suspicion in &report.analysis.suspicions {
            assert_eq!(suspicion.place, "/static/app.js line 120");
            assert!(html.contains("/static/app.js 120번째 줄"));
            assert!(html.contains("로그인하지 않아도 동작함"));
        }
        // A key without a text shows itself.
        assert!(!html.contains(">report.") && !html.contains(">apiScan."));
        // The same walk finds the frame of the English one.
        assert!(english_texts(&render(&report)).len() > 5);
    }
}
