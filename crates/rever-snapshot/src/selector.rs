//! What a selector may ask before it reaches the page.
//!
//! The page script (`resolveSelector` in page_script.js) parses the grammar. This
//! side caps its length for every caller and, for an agent outside the app, refuses
//! the CSS and XPath that would turn "one match or none" into a yes or no answer
//! about a field's `value` attribute, or that cost more than a page can bound.

use rever_tools_api::caller::is_external;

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
pub(crate) fn check(selector: &str) -> Result<(), String> {
    let chars = selector.chars().count();
    if chars > MAX_SELECTOR_CHARS {
        return Err(format!(
            "the selector is too long ({chars} characters, at most {MAX_SELECTOR_CHARS})"
        ));
    }
    if is_external() {
        refuse_for_outside(selector)?;
    }
    Ok(())
}

const VALUE_REFUSAL: &str = "Refused: a css or xpath selector from outside Rever may not test the value attribute. Use text=, role= or a ref.";
const XPATH_COST_REFUSAL: &str = "Refused: this xpath costs too much to run for an agent outside Rever. Keep paths out of [ ], leave out following:: and preceding::, and use at most 4 //. Or use text=, role= or a ref.";
const CSS_COST_REFUSAL: &str = "Refused: a css selector from outside Rever may use :has() once at most. Or use text=, role= or a ref.";

/// A deny list, so it is not complete: it stops the plain ways of testing `value`
/// (`[value^=a]`, `@value`, `@*`, `attribute::`) and the escapes and comments that
/// hide them. text=, role= and refs never read attributes and pass untouched.
fn refuse_for_outside(selector: &str) -> Result<(), String> {
    let trimmed = selector.trim_matches(js_space);
    for safe in ["text=", "role="] {
        if trimmed.starts_with(safe) {
            return Ok(());
        }
    }
    let bare = trimmed.strip_prefix('@').unwrap_or(trimmed);
    if bare.len() > 1 && bare.starts_with('r') && bare[1..].bytes().all(|b| b.is_ascii_digit()) {
        return Ok(());
    }
    // The page script reads prefixes case-sensitively, as here: anything that is
    // not text=, role=, a ref or xpath= runs as CSS.
    match trimmed.strip_prefix("xpath=") {
        Some(xpath) => check_xpath(xpath),
        None => check_css(trimmed.strip_prefix("css=").unwrap_or(trimmed)),
    }
}

fn check_css(css: &str) -> Result<(), String> {
    let lower = css.to_lowercase();
    if lower.contains('\\') || lower.contains("/*") {
        return Err(VALUE_REFUSAL.to_owned());
    }
    let tight: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
    // `[value`, `[ns|value`, `[*|value` or `[|value`, then an operator or `]`.
    let bytes = tight.as_bytes();
    let mut from = 0;
    while let Some(at) = tight[from..].find("value") {
        let start = from + at;
        let end = start + "value".len();
        let before = start.checked_sub(1).map(|i| bytes[i]);
        let after = bytes.get(end).copied();
        let opens = matches!(before, Some(b'[' | b'|'));
        let closes = matches!(
            after,
            None | Some(b']' | b'=' | b'~' | b'|' | b'^' | b'$' | b'*' | b'!')
        );
        if opens && closes {
            return Err(VALUE_REFUSAL.to_owned());
        }
        from = end;
    }
    if tight.matches(":has(").count() > 1 {
        return Err(CSS_COST_REFUSAL.to_owned());
    }
    Ok(())
}

fn check_xpath(xpath: &str) -> Result<(), String> {
    let lower = xpath.to_lowercase();
    if lower.contains('\\') {
        return Err(VALUE_REFUSAL.to_owned());
    }
    // Outside string literals, with the spaces XPath allows between tokens removed.
    let mut code = String::new();
    let mut quote = None;
    let mut depth = 0usize;
    for c in lower.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '\'' || c == '"' => {
                quote = Some(c);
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
        return Err(VALUE_REFUSAL.to_owned());
    }
    for (at, _) in code.match_indices('@') {
        let name: String = code[at + 1..]
            .chars()
            .take_while(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
            .collect();
        if name.rsplit(':').next() == Some("value") {
            return Err(VALUE_REFUSAL.to_owned());
        }
    }
    let nested_axis = ["descendant", "ancestor"]
        .iter()
        .any(|axis| contains_in_predicate(&code, axis));
    if code.contains("following::")
        || code.contains("preceding::")
        || code.matches("//").count() > 4
        || nested_axis
    {
        return Err(XPATH_COST_REFUSAL.to_owned());
    }
    Ok(())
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

    fn outside(selector: &str) -> Result<(), String> {
        let call = as_external(async { check(selector) });
        // The check is synchronous inside: one poll finishes it.
        let waker = std::task::Waker::noop();
        let mut context = std::task::Context::from_waker(waker);
        match std::pin::pin!(call).poll(&mut context) {
            std::task::Poll::Ready(result) => result,
            std::task::Poll::Pending => unreachable!(),
        }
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

    #[test]
    fn outside_callers_cannot_test_the_value_attribute() {
        for selector in [
            "input[type=password][value^=\"h\"]",
            "css=input[VALUE=a]",
            "[ value ]",
            "[ns|value=a]",
            "[*|value]",
            "[value|=a]",
            "[value*=a]",
            "input:is([value^=a])",
            "input[val\\75 e^=a]",
            "input[/**/value^=a]",
            " \u{feff}xpath=//input[@value='a']",
            "xpath=//input[@ value='a']",
            "xpath=//input[starts-with(@Value,'h')]",
            "xpath=//input[@*='a']",
            "xpath=//input[@node()='a']",
            "xpath=//input/attribute::value",
            "xpath=//input[@html:value='a']",
            "xpath=//*[contains('abc', substring(@value,1,1))]",
        ] {
            assert_eq!(
                outside(selector),
                Err(VALUE_REFUSAL.to_owned()),
                "{selector}"
            );
        }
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
}
