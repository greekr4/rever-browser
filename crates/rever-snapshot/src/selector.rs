//! What a selector may ask before it reaches the page.
//!
//! The page script (`resolveSelector` in page_script.js) parses the grammar. This
//! side caps its length for every caller and, for an agent outside the app, refuses
//! the CSS and XPath that would turn "one match or none" into a yes or no answer
//! about a field's `value` attribute, or that cost more than a page can bound.

use std::time::Duration;

use rever_core::secret_scan::{
    PAGE_CURSOR_WORDS, SECRET_PARAM_EXACT, SECRET_PARAM_PARTS, names_secret_value,
};
use rever_tools_api::caller::is_external;
use serde_json::{Value, json};

/// Keep in step with MAX_SELECTOR in page_script.js.
pub const MAX_SELECTOR_CHARS: usize = 500;

/// Characters JavaScript's `String.prototype.trim` removes, so the kind of a
/// selector is read here the way the page script reads it.
fn js_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
    )
}

/// Whether the selector may be sent to the page at all.
pub fn check(selector: &str) -> Result<(), String> {
    guarded_attributes(selector, &mut UrlTests::default()).map(|_| ())
}

/// The attributes the page must guard for this selector: those it tests for a
/// value that are not in [`STATIC_ATTRIBUTES`], for an outside caller only.
fn guarded_attributes(selector: &str, url: &mut UrlTests) -> Result<Vec<String>, String> {
    let chars = selector.chars().count();
    if chars > MAX_SELECTOR_CHARS {
        return Err(format!(
            "the selector is too long ({chars} characters, at most {MAX_SELECTOR_CHARS})"
        ));
    }
    if !is_external() {
        return Ok(Vec::new());
    }
    let mut tested = refuse_for_outside(selector, url)?;
    tested.retain(|name| !STATIC_ATTRIBUTES.contains(&name.as_str()));
    tested.sort_unstable();
    tested.dedup();
    Ok(tested)
}

/// The page script's argument for a selector: the selector and the attributes to
/// guard. The page refuses the selector when a password, one-time code or card
/// field, or one of its ancestors or descendants, has one of those attributes.
/// That answer depends only on which attribute names are there, never on a value, so a page that mirrors typed text into an attribute (`value`,
/// `data-value`, `aria-valuetext`) answers no guesses about it.
pub(crate) fn target(selector: &str) -> Result<Value, String> {
    let mut url = UrlTests::default();
    let attributes = guarded_attributes(selector, &mut url)?;
    let mut target = json!({ "selector": selector });
    if !attributes.is_empty() {
        target["guardAttrs"] = json!(attributes);
    }
    // A part of an address, or more than one whole one, would read a credential
    // the masks hide; the page refuses it when an address there carries one.
    if url.partial || url.exact > 1 {
        url.attrs.sort_unstable();
        url.attrs.dedup();
        target["urlGuard"] = json!({
            "attrs": url.attrs,
            "exactNames": SECRET_PARAM_EXACT,
            "parts": SECRET_PARAM_PARTS,
            "cursorWords": PAGE_CURSOR_WORDS,
        });
    }
    Ok(target)
}

/// How an outside caller's selector tests the address attributes of
/// [`URL_ATTRIBUTES`]: which ones, whether any test reads a part of a value
/// (`^=`, `*=`, `$=`, `~=`, `|=`, every xpath test) and how many test a whole one.
#[derive(Default)]
struct UrlTests {
    attrs: Vec<String>,
    partial: bool,
    exact: usize,
}

/// Attributes a page sets itself and never from what a person types (names, test
/// hooks, widget and ARIA state), so a test of their value says nothing about a
/// secret field. Any other attribute may mirror typed text and is guarded:
/// `pattern` (a confirm field gets the password as its pattern) and `title` (a
/// field that shows its own text as a tooltip) among them.
pub const STATIC_ATTRIBUTES: &[&str] = &[
    "accept",
    "action",
    "alt",
    "aria-checked",
    "aria-controls",
    "aria-current",
    "aria-describedby",
    "aria-disabled",
    "aria-expanded",
    "aria-haspopup",
    "aria-hidden",
    "aria-invalid",
    "aria-label",
    "aria-labelledby",
    "aria-modal",
    "aria-pressed",
    "aria-required",
    "aria-selected",
    "autocomplete",
    "autofocus",
    "class",
    "data-cy",
    "data-qa",
    "data-slot",
    "data-state",
    "data-test",
    "data-test-id",
    "data-testid",
    "dir",
    "disabled",
    "for",
    "form",
    "href",
    "id",
    "inputmode",
    "lang",
    "maxlength",
    "method",
    "minlength",
    "name",
    "placeholder",
    "readonly",
    "rel",
    "required",
    "role",
    "size",
    "src",
    "tabindex",
    "target",
    "type",
];

const CSS_VALUE_REFUSAL: &str = "Refused: a css selector from outside Rever may test the value or content attribute only for an exact value, such as [value=\"pro\"]. Or use text=, role= or a ref.";
const XPATH_VALUE_REFUSAL: &str = "Refused: an xpath from outside Rever may not test the value or content attribute. Use css such as [value=\"pro\"], text=, role= or a ref.";
const XPATH_COST_REFUSAL: &str = "Refused: this xpath costs too much to run for an agent outside Rever. Keep paths and axes out of [ ], leave out following:: and preceding::, and use at most 4 descendant steps (// or descendant::). Or use text=, role= or a ref.";
const CSS_ONE_VALUE_REFUSAL: &str = "Refused: a css selector from outside Rever may test the value or content attribute once at most. Pick one value per call. Or use text=, role= or a ref.";
const CSS_COST_REFUSAL: &str = "Refused: a css selector from outside Rever may use :has() once at most. Or use text=, role= or a ref.";

/// Address attributes: snapshots show them with credential values masked, so a
/// test of a credential value in them would read what the mask hides.
const URL_ATTRIBUTES: [&str; 4] = ["href", "src", "action", "formaction"];

const URL_SECRET_REFUSAL: &str = "Refused: a selector from outside Rever may not test a credential value in an address, such as [href*=\"token=ab\"]. Test the path or another part of the address, or use text=, role= or a ref.";

/// Attributes that hold a value the page does not show: what was typed into a
/// field or a hidden token (`value`), and a CSRF meta tag (`content`).
const HIDDEN_VALUE_ATTRIBUTES: [&str; 2] = ["value", "content"];

/// How long a selector may take in the page. A page stuck in a costly selector
/// stays stuck, but the call comes back.
pub const SELECTOR_TIMEOUT: Duration = Duration::from_secs(10);

/// Run a selector call within [`SELECTOR_TIMEOUT`].
/// shortcut: without a Tokio runtime (the plain executor of this crate's tests)
/// the call runs unbounded; every tool call runs inside one.
pub async fn within_time<T>(
    call: impl std::future::Future<Output = Result<T, String>>,
) -> Result<T, String> {
    if tokio::runtime::Handle::try_current().is_err() {
        return call.await;
    }
    tokio::time::timeout(SELECTOR_TIMEOUT, call)
        .await
        .unwrap_or_else(|_| {
            Err("the page took more than 10 seconds to find the selector. Use a ref from browser_snapshot.".to_owned())
        })
}

/// A deny list, so it is not complete. It stops what turns "one match or none"
/// into a character by character answer about a field's `value` attribute:
/// prefix, suffix, substring and word tests (`^=`, `$=`, `*=`, `~=`, `|=`), case
/// flags, and every XPath way to an attribute's text. An exact CSS test
/// (`[value="pro"]`) stays open: it answers only whether the whole value is one the
/// caller already names, which is how radio buttons and submit inputs are picked,
/// and guessing a whole secret that way is hopeless. One such test per selector, so a
/// comma list or `:is()` cannot pack many guesses into one call. CSS escapes and comments are
/// undone before the check, so they cannot hide the attribute name.
/// text=, role= and refs never read attributes and pass untouched.
/// Answers the attributes the selector tests for a value.
fn refuse_for_outside(selector: &str, url: &mut UrlTests) -> Result<Vec<String>, String> {
    let trimmed = selector.trim_matches(js_space);
    for safe in ["text=", "role="] {
        if trimmed.starts_with(safe) {
            return Ok(Vec::new());
        }
    }
    let bare = trimmed.strip_prefix('@').unwrap_or(trimmed);
    if bare.len() > 1 && bare.starts_with('r') && bare[1..].bytes().all(|b| b.is_ascii_digit()) {
        return Ok(Vec::new());
    }
    // The page script reads prefixes case-sensitively, as here: anything that is
    // not text=, role=, a ref or xpath= runs as CSS.
    match trimmed.strip_prefix("xpath=") {
        Some(xpath) => check_xpath(xpath, url),
        None => check_css(trimmed.strip_prefix("css=").unwrap_or(trimmed), url),
    }
}

/// The selector as the CSS tokenizer sees it: escapes decoded, comments dropped and
/// each string emptied to `""`, so only syntax is left to look at.
#[cfg(test)]
fn css_syntax(css: &str) -> String {
    css_syntax_and_strings(css).0
}

/// [`css_syntax`] and the decoded text of each string, in order: the n-th `""` of
/// the syntax held the n-th string.
fn css_syntax_and_strings(css: &str) -> (String, Vec<String>) {
    let mut strings = Vec::new();
    // The CSS input preprocessing: CR LF, CR and FF are one line feed.
    let css = css.replace("\r\n", "\n").replace(['\r', '\u{c}'], "\n");
    let mut out = String::new();
    let mut chars = css.chars().peekable();
    // `\` then hex digits (up to 6, one whitespace after) or any other character.
    let escape = |chars: &mut std::iter::Peekable<std::str::Chars>| -> Option<char> {
        let first = *chars.peek()?;
        if first.is_ascii_hexdigit() {
            let mut code = 0u32;
            let mut digits = 0;
            while digits < 6 {
                match chars.peek() {
                    Some(c) if c.is_ascii_hexdigit() => {
                        code = code * 16 + c.to_digit(16).unwrap_or(0);
                        chars.next();
                        digits += 1;
                    }
                    _ => break,
                }
            }
            match chars.peek() {
                Some('\r') => {
                    chars.next();
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                }
                Some(' ' | '\t' | '\n' | '\u{c}') => {
                    chars.next();
                }
                _ => {}
            }
            return Some(
                char::from_u32(code)
                    .filter(|&c| c != '\0')
                    .unwrap_or('\u{fffd}'),
            );
        }
        chars.next();
        // An escaped line break joins what is around it.
        if matches!(first, '\n' | '\r' | '\u{c}') {
            None
        } else {
            Some(first)
        }
    };
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if chars.peek().is_none() {
                    out.push('\u{fffd}');
                } else if let Some(decoded) = escape(&mut chars) {
                    // An escaped syntax character is a name character in CSS.
                    let syntax = "[]=~|^$*!\"'".contains(decoded);
                    out.push(if syntax { '_' } else { decoded });
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut last = ' ';
                for c in chars.by_ref() {
                    if last == '*' && c == '/' {
                        break;
                    }
                    last = c;
                }
            }
            '"' | '\'' => {
                let mut text = String::new();
                while let Some(inner) = chars.next() {
                    match inner {
                        '\\' => text.extend(escape(&mut chars)),
                        q if q == c => break,
                        '\n' => break,
                        _ => text.push(inner),
                    }
                }
                strings.push(text);
                out.push_str("\"\"");
            }
            _ => out.push(c),
        }
    }
    (out.to_lowercase(), strings)
}

/// Answers the attributes the selector tests for a value.
fn check_css(css: &str, url: &mut UrlTests) -> Result<Vec<String>, String> {
    let (syntax, strings) = css_syntax_and_strings(css);
    let mut tested = Vec::new();
    let chars: Vec<char> = syntax.chars().collect();
    let space = |c: char| c.is_whitespace();
    let name_char = |c: char| !space(c) && !"[]=~|^$*!\"".contains(c);
    let mut at = 0;
    let mut value_tests = 0;
    while at < chars.len() {
        if chars[at] != '[' {
            at += 1;
            continue;
        }
        let mut i = at + 1;
        let skip = |i: &mut usize| {
            while *i < chars.len() && space(chars[*i]) {
                *i += 1;
            }
        };
        let read = |i: &mut usize| -> String {
            let from = *i;
            while *i < chars.len() && name_char(chars[*i]) {
                *i += 1;
            }
            chars[from..*i].iter().collect()
        };
        skip(&mut i);
        let mut name = read(&mut i);
        // A namespace in front: `ns|value`, `*|value` or `|value`.
        if chars.get(i) == Some(&'*') && chars.get(i + 1) == Some(&'|') {
            i += 2;
            name = read(&mut i);
        } else if chars.get(i) == Some(&'|') && chars.get(i + 1) != Some(&'=') {
            i += 1;
            name = read(&mut i);
        }
        at = i;
        let mut after = i;
        while after < chars.len() && space(chars[after]) {
            after += 1;
        }
        // `[name]` alone tests only that the attribute is there.
        if chars.get(after).is_some_and(|&c| c != ']') && !name.is_empty() {
            tested.push(name.clone());
        }
        let mut j = after;
        while chars.get(j).is_some_and(|c| "~|^$*".contains(*c)) {
            j += 1;
        }
        // A part of any attribute (srcset, data-url, poster) may hold an address too.
        if chars.get(j) == Some(&'=') && j > after {
            url.attrs.push(name.clone());
            url.partial = true;
        }
        if URL_ATTRIBUTES.contains(&name.as_str()) {
            // The operand: the string after the operator, the n-th one of the selector.
            if chars.get(j) == Some(&'=') {
                if j == after {
                    url.attrs.push(name.clone());
                    url.exact += 1;
                }
                j += 1;
                skip(&mut j);
                if chars.get(j) == Some(&'"') {
                    let nth = chars[..j].iter().filter(|c| **c == '"').count() / 2;
                    if strings
                        .get(nth)
                        .is_some_and(|text| names_secret_value(text))
                    {
                        return Err(URL_SECRET_REFUSAL.to_owned());
                    }
                }
            }
        }
        // `value` holds what was typed or a hidden token, `content` a CSRF meta tag.
        if !HIDDEN_VALUE_ATTRIBUTES.contains(&name.as_str()) {
            continue;
        }
        // A comma list or :is() would fit dozens of guesses in one call.
        value_tests += 1;
        if value_tests > 1 {
            return Err(CSS_ONE_VALUE_REFUSAL.to_owned());
        }
        skip(&mut i);
        // Only the plain `=`, a value, and the closing bracket.
        if chars.get(i) != Some(&'=') {
            return Err(CSS_VALUE_REFUSAL.to_owned());
        }
        i += 1;
        skip(&mut i);
        if chars.get(i) == Some(&'"') {
            i += 2;
        } else {
            read(&mut i);
        }
        skip(&mut i);
        if chars.get(i) != Some(&']') {
            return Err(CSS_VALUE_REFUSAL.to_owned());
        }
        at = i;
    }
    let tight: String = syntax.chars().filter(|c| !c.is_whitespace()).collect();
    if tight.matches(":has(").count() > 1 {
        return Err(CSS_COST_REFUSAL.to_owned());
    }
    Ok(tested)
}

/// Answers the attributes the xpath names.
fn check_xpath(xpath: &str, url: &mut UrlTests) -> Result<Vec<String>, String> {
    let lower = xpath.to_lowercase();
    // Outside string literals, with the spaces XPath allows between tokens removed.
    let mut code = String::new();
    let mut literals: Vec<String> = Vec::new();
    let mut quote = None;
    let mut depth = 0usize;
    for c in lower.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {
                if let Some(literal) = literals.last_mut() {
                    literal.push(c);
                }
            }
            None if c == '\'' || c == '"' => {
                quote = Some(c);
                literals.push(String::new());
                code.push(' ');
            }
            None if c.is_whitespace() => {}
            None => {
                match c {
                    '[' => depth += 1,
                    ']' => depth = depth.saturating_sub(1),
                    // A path inside a predicate runs once per node it tests.
                    '/' if depth > 0 => return Err(XPATH_COST_REFUSAL.to_owned()),
                    _ => {}
                }
                code.push(c);
            }
        }
    }
    if code.contains("attribute::") || code.contains("@*") || code.contains("@node(") {
        return Err(XPATH_VALUE_REFUSAL.to_owned());
    }
    let mut tested = Vec::new();
    for (at, _) in code.match_indices('@') {
        let name: String = code[at + 1..]
            .chars()
            .take_while(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
            .collect();
        let local = name.rsplit(':').next().unwrap_or_default().to_owned();
        if HIDDEN_VALUE_ATTRIBUTES.contains(&local.as_str()) {
            return Err(XPATH_VALUE_REFUSAL.to_owned());
        }
        // shortcut: every attribute an xpath names counts as tested, `[@data-x]` too.
        if !local.is_empty() {
            tested.push(local);
        }
    }
    if tested
        .iter()
        .any(|name| URL_ATTRIBUTES.contains(&name.as_str()))
        && literals.iter().any(|text| names_secret_value(text))
    {
        return Err(URL_SECRET_REFUSAL.to_owned());
    }
    // shortcut: an address attribute an xpath names counts as a partial test, and
    // so does any attribute when the xpath reads part of a string.
    let reads_part = [
        "contains(",
        "starts-with(",
        "ends-with(",
        "substring",
        "matches(",
        "translate(",
        "string-length(",
    ]
    .iter()
    .any(|function| code.contains(function));
    for name in &tested {
        if reads_part || URL_ATTRIBUTES.contains(&name.as_str()) {
            url.attrs.push(name.clone());
            url.partial = true;
        }
    }
    // Axes inside a predicate run once per node it tests; siblings nest to s^n.
    let nested_axis = [
        "descendant",
        "ancestor",
        "following-sibling",
        "preceding-sibling",
    ]
    .iter()
    .any(|axis| contains_in_predicate(&code, axis));
    // `//` and the spelled-out descendant axes are the same step.
    let descendant_steps = code.matches("//").count()
        + code.matches("descendant::").count()
        + code.matches("descendant-or-self::").count();
    if code.contains("following::")
        || code.contains("preceding::")
        || descendant_steps > 4
        || nested_axis
    {
        return Err(XPATH_COST_REFUSAL.to_owned());
    }
    Ok(tested)
}

/// Whether `word` appears inside `[ ]` of the literal-free `code`.
fn contains_in_predicate(code: &str, word: &str) -> bool {
    let mut depth = 0usize;
    for (at, c) in code.char_indices() {
        match c {
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            _ if depth > 0 && code[at..].starts_with(word) => return true,
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use std::future::Future;

    use rever_tools_api::caller::as_external;

    use super::*;

    /// Run `f` as an outside caller. The check is synchronous inside: one poll
    /// finishes it.
    fn as_outside<T>(f: impl FnOnce() -> T) -> T {
        let call = as_external(async { f() });
        let waker = std::task::Waker::noop();
        let mut context = std::task::Context::from_waker(waker);
        match std::pin::pin!(call).poll(&mut context) {
            std::task::Poll::Ready(result) => result,
            std::task::Poll::Pending => unreachable!(),
        }
    }

    fn outside(selector: &str) -> Result<(), String> {
        as_outside(|| check(selector))
    }

    #[test]
    fn outside_targets_name_the_attributes_the_page_must_guard() {
        let guarded =
            |selector: &str| as_outside(|| target(selector)).unwrap()["guardAttrs"].clone();
        assert_eq!(guarded("input[data-value=\"123\"]"), json!(["data-value"]));
        assert_eq!(guarded("[value=pro]"), json!(["value"]));
        assert_eq!(
            guarded("div[aria-valuetext^=a] , [Data-Initial-Value=x]"),
            json!(["aria-valuetext", "data-initial-value"])
        );
        assert_eq!(guarded("xpath=//div[@data-v='1']"), json!(["data-v"]));
        // A confirm field whose pattern is the typed password, a tooltip of the text.
        assert_eq!(
            guarded("input[type=password][pattern^=h]"),
            json!(["pattern"])
        );
        assert_eq!(guarded("input[title*=\"a\"]"), json!(["title"]));
        // Attributes a person never types into, and a bare presence test, need no guard.
        for selector in [
            "input[type=email][name=q]",
            "a[href*=\"login\"]",
            "[data-value]",
            "#q",
            "text=save",
            "r12",
        ] {
            assert_eq!(guarded(selector), Value::Null, "{selector}");
        }
        // Common selectors of login pages stay open: test hooks, widget state and
        // ARIA state are set by the page, never from what a person types.
        for selector in [
            "[data-test=\"submit\"]",
            "button[data-testid=login-button]",
            "[data-cy=email]",
            "[data-qa='password-input']",
            "[data-test-id=sign-in]",
            "div[data-state=\"open\"] [data-slot=input]",
            "[aria-expanded=\"true\"]",
            "input[aria-invalid=true][aria-required=true]",
            "[aria-hidden=false] input[required][autocomplete=username]",
            "form[action=\"/login\"] button[type=submit][disabled]",
            "input[name=email][placeholder=\"Email\"][inputmode=email]",
            "xpath=//button[@data-test='login']",
        ] {
            assert_eq!(guarded(selector), Value::Null, "{selector}");
        }
        // The app's own agent is not guarded.
        assert_eq!(
            target("[data-value=\"1\"]").unwrap(),
            json!({ "selector": "[data-value=\"1\"]" })
        );
    }

    #[test]
    fn caps_length_for_every_caller() {
        assert!(check(&"a".repeat(MAX_SELECTOR_CHARS)).is_ok());
        assert_eq!(
            check(&"a".repeat(MAX_SELECTOR_CHARS + 1)),
            Err("the selector is too long (501 characters, at most 500)".to_owned())
        );
        // Counted in characters, not bytes.
        assert!(check(&"한".repeat(MAX_SELECTOR_CHARS)).is_ok());
    }

    /// A partial test of an address, or more than one whole one, asks the page to
    /// guard it; one whole value, the app's own agents and other attributes do not.
    #[test]
    fn partial_address_tests_ask_the_page_to_guard_them() {
        let guard = |selector: &str| as_outside(|| target(selector)).unwrap()["urlGuard"].clone();
        for selector in [
            "a[href*=\"oken=ab\"]",
            "a[href*=\"=ab\"]",
            "a[href$=\"yz\"]",
            "a[HREF^=\"/r\"]",
            "img[src~=\"x\"]",
            "form[action|=\"a\"]",
            "img[srcset*=\"oken=ab\"]",
            "a[data-url^=\"/r\"]",
            "a[title*=\"x\"]",
            "a[href=\"/a\"], a[href=\"/b\"]",
            "xpath=//a[starts-with(@href,'/r')]",
            "xpath=//img[contains(@data-src,'a')]",
            "xpath=//a[string-length(@data-x)=3]",
        ] {
            let guard = guard(selector);
            assert!(
                guard["attrs"].as_array().is_some_and(|a| !a.is_empty()),
                "{selector}"
            );
            assert!(
                guard["exactNames"]
                    .as_array()
                    .is_some_and(|names| names.contains(&json!("sid"))),
                "{selector}"
            );
            assert_eq!(
                target(selector).unwrap().get("urlGuard"),
                None,
                "{selector}"
            );
        }
        for selector in [
            "a[href=\"/order/7\"]",
            "a[href]",
            "a[title=\"x\"]",
            "xpath=//button[@id='q']",
            "text=Go",
        ] {
            assert_eq!(guard(selector), Value::Null, "{selector}");
        }
    }

    #[test]
    fn outside_callers_cannot_test_a_credential_value_in_an_address() {
        for selector in [
            "a[href*=\"token=ab\"]",
            "a[href^='/reset?access_token=x']",
            "form[ACTION$=\"?Token=1\"]",
            "button[formaction*=\"t\\6f ken=a\"]",
            "img[src~=\"x?token=1\"]",
            "xpath=//a[contains(@href,'token=ab')]",
        ] {
            assert_eq!(
                outside(selector),
                Err(URL_SECRET_REFUSAL.to_owned()),
                "{selector}"
            );
            // The app's own agents keep them.
            assert_eq!(check(selector), Ok(()), "{selector}");
        }
        for selector in [
            "a[href*=\"/order/\"]",
            "a[href*=\"token=\"]",
            "a[href*=\"page=2\"]",
            "a[title=\"token=ab\"][href]",
            "xpath=//a[contains(@href,'/order/')]",
        ] {
            assert_eq!(outside(selector), Ok(()), "{selector}");
        }
    }

    #[test]
    fn outside_callers_cannot_test_part_of_the_value_attribute() {
        for selector in [
            "input[type=password][value^=\"h\"]",
            "css=input[VALUE^=a]",
            "[ value ]",
            "[ns|value^=a]",
            "[*|value]",
            "[|value$=a]",
            "[value|=a]",
            "[value*=a]",
            "[value~=a]",
            "[value=\"a\" i]",
            "[value=a s]",
            "input:is([value^=a])",
            "input:not([value^=a])",
            // Escapes and comments are undone first.
            "input[val\\75 e^=a]",
            "input[v\\61lue^=a]",
            "input[\\76\\61\\6c\\75\\65^=a]",
            "input[va\\lue^=a]",
            "input[/**/value^=a]",
            "input[value/**/^=a]",
            // A string cannot hide what follows it.
            "[title=\"/*\"][value^=a]",
            "[title='a\\'b'][value^=a]",
            "[value=a\\] i]",
            // A backslash before CR LF in a string keeps the string open.
            "x-none[title=\"\\\r\n\"],input[type=password][value^=a]",
            "x-none[title='\\\r\n'],input[type=password][value^=a]",
            // A CSRF meta tag, as a wait or an extraction would read it.
            "meta[name=csrf-token][content^=a]",
            "meta[CONTENT*=a]",
        ] {
            assert_eq!(
                outside(selector),
                Err(CSS_VALUE_REFUSAL.to_owned()),
                "{selector}"
            );
        }
        for selector in [
            " \u{feff}xpath=//input[@value='a']",
            "xpath=//input[@value='exact']",
            "xpath=//input[@ value='a']",
            "xpath=//input[starts-with(@Value,'h')]",
            "xpath=//input[@*='a']",
            "xpath=//input[@node()='a']",
            "xpath=//input/attribute::value",
            "xpath=//input[@html:value='a']",
            "xpath=//*[contains('abc', substring(@value,1,1))]",
            "xpath=//meta[starts-with(@content,'a')]",
        ] {
            assert_eq!(
                outside(selector),
                Err(XPATH_VALUE_REFUSAL.to_owned()),
                "{selector}"
            );
        }
    }

    #[test]
    fn outside_callers_may_test_an_exact_value_and_use_escapes() {
        for selector in [
            "input[name=plan][value=pro]",
            "input[type=submit][value=\"Log in\"]",
            "option[value='kr']",
            "[ns|value=a]",
            "input:not([value=\"\"])",
            "[ value = \"a]b\" ]",
            // Tailwind classes and a numeric id need escapes.
            ".md\\:flex",
            ".w-1\\/2",
            "#\\31 23",
            "button.sm\\:hidden > span",
            "[title=\"[value^=a]\"]",
            "a[href*=\"value\"]",
        ] {
            assert_eq!(outside(selector), Ok(()), "{selector}");
        }
    }

    #[test]
    fn css_escapes_and_comments_are_undone_before_the_check() {
        assert_eq!(css_syntax(".md\\:flex"), ".md:flex");
        assert_eq!(css_syntax("[v\\61lue^=a]"), "[value^=a]");
        assert_eq!(css_syntax("#\\31 23"), "#123");
        assert_eq!(css_syntax("a/* x */b"), "ab");
        assert_eq!(css_syntax("[t=\"q\\\"[\"]"), "[t=\"\"]");
        assert_eq!(css_syntax("\\0 x"), "\u{fffd}x");
        // An escaped syntax character stays a name character.
        assert_eq!(css_syntax("[value=a\\] i]"), "[value=a_ i]");
        assert_eq!(css_syntax("a\r\nb\rc\u{c}d"), "a\nb\nc\nd");
    }

    #[test]
    fn outside_callers_may_test_the_value_attribute_once() {
        for selector in [
            "[value=\"000\"],[value=\"001\"]",
            "[value=000],[value=001],[value=002]",
            "input:is([value=\"1\"],[value=\"2\"])",
            "input[value=a]:not([value=b])",
        ] {
            assert_eq!(
                outside(selector),
                Err(CSS_ONE_VALUE_REFUSAL.to_owned()),
                "{selector}"
            );
        }
        assert_eq!(outside("input:is([value=\"1\"])"), Ok(()));
    }

    #[test]
    fn outside_callers_keep_ordinary_selectors() {
        for selector in [
            "#q",
            "css=button.save",
            ".price-value",
            "input[type=email]",
            "[data-value-id=a]",
            "li:has(> a)",
            "text=[value^=a]",
            "role=textbox[name=\"value\"]",
            "r12",
            "@r12",
            "xpath=//button[@id='q']",
            "xpath=//a[contains(text(),'/login') and @href='/a/b']",
            "xpath=//div//ul//li//a",
            "xpath=//input[@type='password']",
            "xpath=//label[text()='Email']/following-sibling::input",
            "xpath=//tr[td[1]='A']/td[2]",
            "xpath=/descendant::ul/descendant::li//a//span",
            "xpath=a\\b",
        ] {
            assert_eq!(outside(selector), Ok(()), "{selector}");
        }
    }

    #[test]
    fn outside_callers_cannot_run_costly_xpath_or_css() {
        for selector in [
            "xpath=//*[count(//*[count(//*)>0])>0]",
            "xpath=//*[. = /html]",
            "xpath=//*[descendant::a]",
            "xpath=//a/following::b",
            "xpath=//a/preceding::b",
            "xpath=//a//b//c//d//e//f",
            // Spelled-out descendant steps count like //.
            "xpath=/descendant::*/descendant::*/descendant::*/descendant::*/descendant::*",
            "xpath=//a/descendant-or-self::node()//b//c/descendant::d",
            // Sibling axes nest to the power of their depth inside predicates.
            "xpath=//*[preceding-sibling::*[following-sibling::*]]",
            "xpath=//li[following-sibling::li]",
        ] {
            assert_eq!(
                outside(selector),
                Err(XPATH_COST_REFUSAL.to_owned()),
                "{selector}"
            );
        }
        assert_eq!(
            outside("div:has(p:has(a))"),
            Err(CSS_COST_REFUSAL.to_owned())
        );
    }

    #[test]
    fn the_app_itself_is_not_held_to_the_outside_rules() {
        assert_eq!(check("input[value^=a]"), Ok(()));
        assert_eq!(check("xpath=//a/following::b"), Ok(()));
    }

    #[tokio::test(start_paused = true)]
    async fn a_selector_the_page_never_answers_returns_after_ten_seconds() {
        let stuck = std::future::pending::<Result<(), String>>();
        assert_eq!(
            within_time(stuck).await,
            Err("the page took more than 10 seconds to find the selector. Use a ref from browser_snapshot.".to_owned())
        );
    }
}
