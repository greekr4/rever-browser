//! Whether a name in a captured call is a field's or a value used as a key.

/// Whether `text` is a UUID.
pub fn is_uuid(text: &str) -> bool {
    let lengths = text.split('-').map(str::len);
    lengths.eq([8, 4, 4, 4, 12]) && text.chars().all(|c| c == '-' || c.is_ascii_hexdigit())
}

/// Whether `text` is 16 or more hex characters: an id or a hash.
pub fn long_hex(text: &str) -> bool {
    text.len() >= 16 && text.chars().all(|c| c.is_ascii_hexdigit())
}

/// A key of a JSON map or a form as a table writes it: `{key}` when it looks like data
/// and not a field name (an email, a user name, a phone number or an id used as a
/// key): any non-ASCII character, `@`, whitespace, a UUID or 16 or more hex characters,
/// a run of 5 or more digits at either end (`user12345`), a first or last part of 4 or
/// more digits (`2024`, `item_1234`), more than two thirds digits, or more than 40
/// characters. Fewer digits inside a word keep a field name a name (`iso8601`,
/// `rfc3339Time`, `y2024Total`).
pub fn key_segment(key: &str) -> String {
    let number = |part: &&str| part.len() >= 4 && part.chars().all(|c| c.is_ascii_digit());
    let mut parts = key.split(|c: char| !c.is_ascii_alphanumeric());
    let digits = key.chars().filter(char::is_ascii_digit).count();
    let leading = key.chars().take_while(char::is_ascii_digit).count();
    let trailing = key.chars().rev().take_while(char::is_ascii_digit).count();
    let data = !key.is_ascii()
        || key.contains('@')
        || key.contains(char::is_whitespace)
        || is_uuid(key)
        || long_hex(key)
        || leading >= 5
        || trailing >= 5
        || parts.next().as_ref().is_some_and(number)
        || parts.next_back().as_ref().is_some_and(number)
        || digits * 3 > key.len() * 2
        || key.len() > 40;
    if data {
        "{key}".to_owned()
    } else {
        key.to_owned()
    }
}
