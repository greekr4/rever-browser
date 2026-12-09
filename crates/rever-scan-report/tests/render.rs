use rever_cli_spec::cli_spec::{CliCommand, CliEffect, CliParam, CliParamKind, Record};
use rever_cli_spec::shelf::ShelfEndpoint;
use rever_scan_report::{EndpointRow, ReportInput, ReportMeta, Summary, render};
use rever_tools_redteam::findings::Finding;
use serde_json::json;

fn shelf(method: &str, path: &str, desc: &str) -> ShelfEndpoint {
    let params: Record<CliParam> = [(
        "id0".to_owned(),
        CliParam {
            kind: CliParamKind::String,
            required: true,
        },
    )]
    .into_iter()
    .filter(|_| path.contains("{id0}"))
    .collect();
    ShelfEndpoint {
        command: CliCommand {
            name: format!("{method} {path}"),
            desc: desc.to_owned(),
            method: method.to_owned(),
            path: path.to_owned(),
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
            extract: None,
        },
        tag: "api".to_owned(),
        calls: 3,
        last_status: 200,
        last_seen: 0,
    }
}

fn row(method: &str, path: &str) -> EndpointRow {
    EndpointRow {
        host: "127.0.0.1:8780".to_owned(),
        method: method.to_owned(),
        path: path.to_owned(),
        calls: 3,
        statuses: vec![200],
        shelf: Some(shelf(
            method,
            path,
            &format!("Observed {method} 3 time(s)."),
        )),
        summary: None,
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

fn input(endpoints: Vec<EndpointRow>, markdown: &str) -> ReportInput {
    ReportInput {
        meta: ReportMeta {
            target: "127.0.0.1:8780".to_owned(),
            generated_at: "2026-12-09 15:42".to_owned(),
            intensity: "Red Team".to_owned(),
            pages: 8,
            duration_secs: 1574,
            fenced: false,
            summary_model: None,
        },
        endpoints,
        findings: Vec::new(),
        findings_markdown: markdown.to_owned(),
        summary_missing: None,
    }
}

fn finding(fields: serde_json::Value) -> Finding {
    match fields {
        serde_json::Value::Object(map) => Finding(map),
        _ => unreachable!("a finding fixture is an object"),
    }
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

#[test]
fn a_finding_on_an_endpoint_url_badges_its_card_and_row() {
    let mut report = input(shop_rows(), "");
    report.findings = vec![finding(json!({
        "title": "Cancel without CSRF",
        "severity": "high",
        "category": "vuln",
        "status": "candidate",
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
fn a_finding_url_matches_a_colon_id_template() {
    let mut report = input(vec![row("GET", "/api/product/:id")], "");
    report.findings = vec![finding(json!({
        "title": "t",
        "severity": "medium",
        "category": "vuln",
        "status": "candidate",
        "url": "http://127.0.0.1:8780/api/product/7",
    }))];
    let html = render(&report);
    assert!(html.contains("<span class=\"sev medium\">medium</span>"));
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
    assert_eq!(text.replace("&nbsp;", " "), "GET /api/cart 3 200");
    assert!(row.ends_with("<br>"), "a copied row does not end its line");
}
