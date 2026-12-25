//! Page HTML to Markdown for the snapshot tool.
//!
//! The snapshot tree tells the agent where things are; Markdown tells it what
//! the page says. Parsing happens on a serialized `outerHTML` string, so the
//! adapter below flattens an html5ever `RcDom` into the arena the converter
//! walks (the same shape as the crate's own test support, minus the test
//! wrapper).

use html5ever::tendril::TendrilSink;
use markup5ever_rcdom::{NodeData, RcDom};
use rever_html2md::{Dom, NodeKind};
use serde_json::Value;

use crate::browser::SECRET_KIND_JS;
use crate::cdp_eval::eval_in_page;
use rever_tools_api::tool::Browser;

/// How much Markdown one snapshot may append. The tree still has to fit the
/// result budget after it.
const MARKDOWN_CAP: usize = 24_000;

/// The page's body text as Markdown, truncated to [`MARKDOWN_CAP`]. `live` is what
/// [`page_call`] read from its fields.
fn html_to_markdown(html: &str, live: &[Value]) -> String {
    let mut tree = Tree::parse(html);
    tree.fill_in(live);
    let root = tree.body_root();
    let markdown = rever_html2md::convert(&tree, root);
    truncate(&markdown)
}

/// Reads the page: its HTML, and for each `input` and `textarea` in it what it holds now,
/// since the HTML has only what it held at first. A text or whether it is ticked, and null
/// for a secret field.
fn page_call() -> String {
    format!(
        "JSON.stringify([document.documentElement.outerHTML, \
         Array.from(document.documentElement.querySelectorAll('input, textarea'), (el) => \
         ({SECRET_KIND_JS})(el) ? null : /^(checkbox|radio)$/.test(el.type) ? el.checked : el.value)])"
    )
}

/// The section `browser_snapshot` appends for `markdown=true`. The active
/// tab's serialized document, converted; empty when evaluation fails so a
/// busy page costs the snapshot nothing extra.
pub(crate) async fn markdown_section(browser: &dyn Browser) -> String {
    let Ok(Value::String(page)) = eval_in_page(browser, &page_call()).await else {
        return String::new();
    };
    let Ok((html, live)) = serde_json::from_str::<(String, Vec<Value>)>(&page) else {
        return String::new();
    };
    let markdown = html_to_markdown(&html, &live);
    let markdown = if rever_tools_api::caller::is_external() {
        mask_link_targets(&markdown)
    } else {
        markdown
    };
    format!("\n\n--- page markdown ---\n{markdown}\n")
}

/// The markdown with the target of each link and image (`](target)`) masked of
/// credential values, for a caller outside the app.
fn mask_link_targets(markdown: &str) -> String {
    let mut out = String::with_capacity(markdown.len());
    let mut rest = markdown;
    while let Some(at) = rest.find("](") {
        let (head, tail) = rest.split_at(at + 2);
        out.push_str(head);
        let end = target_end(tail);
        // The converter writes `&` as `&amp;`, which would hide the next name.
        let target = tail[..end].replace("&amp;", "&");
        out.push_str(&rever_core::secret_scan::mask_url_secrets(&target));
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

/// Where a link target written by the converter ends: at the first `)` or space
/// (a title follows) that no backslash escapes. The converter encodes the ASCII
/// spaces of an address, so any other space is part of it.
fn target_end(tail: &str) -> usize {
    let mut chars = tail.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            }
            ')' | ' ' | '\t' | '\n' => return at,
            _ => {}
        }
    }
    tail.len()
}

fn truncate(markdown: &str) -> String {
    match markdown.char_indices().nth(MARKDOWN_CAP) {
        Some((at, _)) => format!(
            "{}\n\n[markdown truncated at {MARKDOWN_CAP} chars]",
            &markdown[..at]
        ),
        None => markdown.to_owned(),
    }
}

/// A flattened copy of one parsed document.
struct Tree {
    nodes: Vec<Node>,
    body: Option<usize>,
}

struct Node {
    tag: Option<String>,
    text: Option<String>,
    attrs: Vec<(String, String)>,
    /// The text a field holds now.
    live: Option<String>,
    first: Option<usize>,
    next: Option<usize>,
}

impl Tree {
    fn parse(html: &str) -> Self {
        let parsed =
            html5ever::parse_document(RcDom::default(), Default::default()).one(html.to_owned());
        let mut nodes: Vec<Node> = Vec::new();
        let mut body = None;
        // RcDom's destructor clears descendants even when handles survive.
        // Keep the parsed document alive until the complete arena is copied.
        let mut stack = vec![(parsed.document.clone(), None::<usize>)];
        let mut last_children: Vec<Option<usize>> = Vec::new();
        while let Some((node, parent)) = stack.pop() {
            let id = nodes.len();
            let (tag, text, attrs) = match &node.data {
                NodeData::Document => (None, None, Vec::new()),
                NodeData::Element { name, attrs, .. } => (
                    Some(name.local.to_string()),
                    None,
                    attrs
                        .borrow()
                        .iter()
                        .map(|a| (a.name.local.to_string(), a.value.to_string()))
                        .collect(),
                ),
                NodeData::Text { contents } => {
                    (None, Some(contents.borrow().to_string()), Vec::new())
                }
                _ => (None, None, Vec::new()),
            };
            if tag.as_deref() == Some("body") {
                body = Some(id);
            }
            nodes.push(Node {
                tag,
                text,
                attrs,
                live: None,
                first: None,
                next: None,
            });
            last_children.push(None);
            if let Some(parent) = parent {
                if let Some(previous) = last_children[parent] {
                    nodes[previous].next = Some(id);
                } else {
                    nodes[parent].first = Some(id);
                }
                last_children[parent] = Some(id);
            }
            stack.extend(
                node.children
                    .borrow()
                    .iter()
                    .rev()
                    .map(|child| (child.clone(), Some(id))),
            );
        }
        Self { nodes, body }
    }

    /// Give each field what it holds now, in page order. Left out when the parser read
    /// another number of fields than the page has.
    fn fill_in(&mut self, live: &[Value]) {
        let nodes = self.nodes.iter_mut();
        let fields: Vec<&mut Node> = nodes
            .filter(|node| matches!(node.tag.as_deref(), Some("input" | "textarea")))
            .collect();
        if fields.len() != live.len() {
            return;
        }
        for (node, live) in fields.into_iter().zip(live) {
            match live {
                Value::String(text) => node.live = Some(text.clone()),
                Value::Bool(ticked) => {
                    node.attrs.retain(|(name, _)| name != "checked");
                    if *ticked {
                        node.attrs.push(("checked".to_owned(), String::new()));
                    }
                }
                _ => {}
            }
        }
    }

    /// `body` when the parse produced one, else the document node.
    fn body_root(&self) -> usize {
        self.body.unwrap_or(0)
    }
}

impl Dom for Tree {
    type NodeId = usize;

    fn node_kind(&self, node: usize) -> NodeKind<'_> {
        let node = &self.nodes[node];
        if let Some(tag) = &node.tag {
            NodeKind::Element(tag)
        } else if let Some(text) = &node.text {
            NodeKind::Text(text)
        } else if node.first.is_some() {
            // The document node itself: children still get visited.
            NodeKind::Document
        } else {
            NodeKind::Other
        }
    }

    fn first_child(&self, node: usize) -> Option<usize> {
        self.nodes[node].first
    }

    fn next_sibling(&self, node: usize) -> Option<usize> {
        self.nodes[node].next
    }

    fn control_value(&self, node: usize) -> Option<&str> {
        self.nodes[node].live.as_deref()
    }

    fn attribute(&self, node: usize, name: &str) -> Option<&str> {
        self.nodes[node]
            .attrs
            .iter()
            .find_map(|(key, value)| (key == name).then_some(value.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn converts_headings_and_emphasis_to_markdown() {
        let html = "<html><body><h1>보고서</h1><p>첫 줄 <b>강조</b> 그리고 <a href='/x'>링크</a></p></body></html>";
        let markdown = html_to_markdown(html, &[]);
        assert!(markdown.contains("# 보고서"), "{markdown}");
        assert!(markdown.contains("**강조**"), "{markdown}");
        assert!(markdown.contains("[링크](/x)"), "{markdown}");
    }

    #[test]
    fn converts_tables_to_markdown_tables() {
        let html = "<table><tr><th>이름</th><th>값</th></tr><tr><td>a</td><td>1</td></tr></table>";
        let markdown = html_to_markdown(html, &[]);
        assert!(markdown.contains("| 이름 |"), "{markdown}");
        assert!(markdown.contains("| a | 1 |"), "{markdown}");
    }

    #[test]
    fn converts_whole_document_without_body() {
        let markdown = html_to_markdown("<p>조각 텍스트</p>", &[]);
        assert!(markdown.contains("조각 텍스트"), "{markdown}");
    }

    #[test]
    fn truncates_long_output_and_leaves_marker() {
        let html = format!("<p>{}</p>", "긴글".repeat(20_000));
        let markdown = html_to_markdown(&html, &[]);
        assert!(markdown.contains("[markdown truncated"), "{markdown}");
    }

    /// What was ticked and typed since the page came, and not what its HTML began with.
    #[test]
    fn fields_say_what_they_hold_now() {
        let html = "<input type=checkbox checked> Mail<br><input type=checkbox> News<br>\
            <input value=Old><input value=Gone><textarea>Draft</textarea><input value=Same>";
        let live = [
            json!(false),
            json!(true),
            json!("New"),
            json!(""),
            json!("Final"),
            Value::Null,
        ];
        let now = html_to_markdown(html, &live);
        let words: Vec<&str> = now.split_whitespace().collect();
        assert_eq!(words.join(" "), "☐ Mail ☑ News New Final Same", "{now}");
        // Another number of fields than the parser found: nobody knows which is which.
        let first = html_to_markdown(html, &live[1..]);
        assert!(first.contains("Old") && first.contains("Draft"), "{first}");
    }

    /// A `)` escaped inside an address, or a non-ASCII space, does not end it early.
    #[tokio::test]
    async fn link_targets_with_parens_and_odd_spaces_are_masked_whole() {
        use crate::test_support::FakeBrowser;
        use rever_tools_api::caller::as_external;
        let html = "<p><a href='https://x.test/a_(1)?token=t1'>one</a> \
            <a href='https://x.test/b\u{a0}c?q=1&amp;token=t2' title='T'>two</a></p>";
        let page = Value::from(json!([html, []]).to_string());
        let browser = FakeBrowser::answering([Ok(page.clone()), Ok(page)]);
        let outside = as_external(markdown_section(&browser)).await;
        assert!(
            outside.contains("[one](https://x.test/a_\\(1\\)?token=****)"),
            "{outside}"
        );
        assert!(outside.contains("token=****"), "{outside}");
        assert!(
            !outside.contains("t1") && !outside.contains("t2"),
            "{outside}"
        );
        let app = markdown_section(&browser).await;
        assert!(
            app.contains("token=t1") && app.contains("token=t2"),
            "{app}"
        );
    }

    /// Link targets keep their secrets for the app and lose them for an outside caller.
    #[tokio::test]
    async fn link_targets_mask_secrets_for_an_outside_caller_only() {
        use crate::test_support::FakeBrowser;
        use rever_tools_api::caller::as_external;
        let html = "<p><a href='https://a.test/p?q=x&token=t1'>go</a></p>";
        let page = Value::from(json!([html, []]).to_string());
        let browser = FakeBrowser::answering([Ok(page.clone()), Ok(page)]);
        let outside = as_external(markdown_section(&browser)).await;
        assert!(
            outside.contains("[go](https://a.test/p?q=x&token=****)"),
            "{outside}"
        );
        let app = markdown_section(&browser).await;
        assert!(app.contains("token=t1"), "{app}");
    }
}
