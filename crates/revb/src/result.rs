use std::io::Write;
use std::sync::LazyLock;

use base64::{Engine, engine::general_purpose::STANDARD};
use regex::Regex;
use rever_control::client::{ControlClient, text_blocks};
use rever_tools_api::utils::parse_image_data_url;
use serde_json::{Value, json};

static TRUNCATED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\n\n\[truncated: showing [0-9]+ of ([0-9]+) chars\. Call tool_result_more with resultId="([^"]+)", offset=([0-9]+) for the rest\.\]$"#).unwrap()
});
static PAGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\n\n\[(?:more: call tool_result_more resultId="[^"]+", offset=([0-9]+) \([0-9]+ chars left\)|end of result: [0-9]+ chars total)\]$"#).unwrap()
});

fn fetch_rest(
    first: &str,
    max_pages: usize,
    mut more: impl FnMut(&str, usize) -> Result<String, String>,
) -> Result<String, String> {
    let Some(parts) = TRUNCATED.captures(first) else {
        return Ok(first.to_owned());
    };
    let mut out = first[..parts.get(0).unwrap().start()].to_owned();
    let (total, id) = (&parts[1], &parts[2]);
    let mut offset = parts[3].parse().map_err(|_| "invalid result offset")?;
    for _ in 0..max_pages {
        let page = more(id, offset)?;
        let footer = PAGE
            .captures(&page)
            .ok_or("unexpected tool_result_more reply")?;
        out.push_str(&page[..footer.get(0).unwrap().start()]);
        let Some(next) = footer.get(1) else {
            return Ok(out);
        };
        offset = next.as_str().parse().map_err(|_| "invalid page offset")?;
    }
    Ok(format!(
        "{out}\n\n[truncated: revb stopped after {max_pages} pages at {offset} of {total} chars. Call tool_result_more with resultId=\"{id}\", offset={offset} for the rest.]"
    ))
}

fn save_image(mime: &str, data: &[u8]) -> std::io::Result<std::path::PathBuf> {
    let ext = match mime {
        "image/png" => ".png",
        "image/jpeg" => ".jpg",
        "image/webp" => ".webp",
        _ => ".bin",
    };
    let dir = std::env::var_os("REVER_SHOT_DIR").map_or_else(std::env::temp_dir, Into::into);
    std::fs::create_dir_all(&dir)?;
    let mut file = tempfile::Builder::new()
        .prefix("rever-shot-")
        .suffix(ext)
        .tempfile_in(dir)?;
    file.write_all(data)?;
    Ok(file.keep()?.1)
}

fn request(client: &mut ControlClient, tool: &str, args: Value) -> Result<Value, String> {
    let result = client.request(tool, args)?;
    if result["isError"] == true {
        return Err(text_blocks(&result).collect::<Vec<_>>().join("\n"));
    }
    Ok(result)
}

/// The text of an answer as JSON when it is a list or an object. Any other text stays the
/// text it is: read as JSON, a version `1.10` would come out as 1.1.
fn json_of(text: &str) -> Option<Value> {
    let value = serde_json::from_str(text).ok()?;
    matches!(value, Value::Array(_) | Value::Object(_)).then_some(value)
}

/// [`with_notes`] for the text of an answer. What the tool said stays as it is, since a
/// number that is read and written again can lose digits.
fn noted(said: String, notes: Vec<String>) -> String {
    if notes.is_empty() {
        return said;
    }
    let text = said.trim();
    match json_of(text) {
        Some(Value::Object(object)) if !object.contains_key("notes") => {
            let fields = text.strip_suffix('}').unwrap_or(text).trim_end();
            let comma = if object.is_empty() { "" } else { "," };
            format!("{fields}{comma}\n  \"notes\": {}\n}}", json!(notes))
        }
        Some(_) => format!(
            "{{\n  \"result\": {text},\n  \"notes\": {}\n}}",
            json!(notes)
        ),
        None => crate::format_value(&with_notes(Value::String(said), notes)),
    }
}

/// Call a tool and give what it said, letter for letter, and the notes with it.
pub fn said(
    client: &mut ControlClient,
    name: &str,
    args: Value,
    token: &str,
) -> Result<String, String> {
    let (full, notes) = read(client, name, args, token)?;
    Ok(noted(full, notes))
}

/// The answers of some calls as one JSON list: JSON as it is, any other text as a string.
pub fn list(answers: &[String]) -> String {
    if answers.is_empty() {
        return "[]".to_owned();
    }
    let items: Vec<String> = answers
        .iter()
        .map(|said| match json_of(said) {
            Some(_) => said.trim().to_owned(),
            None => json!(said).to_string(),
        })
        .collect();
    format!("[\n{}\n]", items.join(",\n"))
}

/// Call a tool: its first text, joined when it came in pages, and the notes after it.
pub fn read(
    client: &mut ControlClient,
    name: &str,
    args: Value,
    token: &str,
) -> Result<(String, Vec<String>), String> {
    let result = request(client, name, args)?;
    let mut first = None;
    let mut notes = Vec::new();
    for block in text_blocks(&result) {
        let note = if let Some((mime, data)) = parse_image_data_url(block.trim()) {
            match STANDARD.decode(data) {
                Ok(bytes) => {
                    let file = save_image(mime, &bytes).map_err(|e| e.to_string())?;
                    format!("image saved {}", file.display())
                }
                Err(_) => "warning: skipped image with invalid base64".to_owned(),
            }
        } else if first.is_none() {
            first = Some(block);
            continue;
        } else {
            notes.push(block.to_owned());
            continue;
        };
        eprintln!(
            "{}",
            format!("[revb] {name}: {note}").replace(token, "[redacted]")
        );
    }
    let full = fetch_rest(first.unwrap_or_default(), 200, |id, offset| {
        let page = request(
            client,
            "tool_result_more",
            json!({"resultId":id,"offset":offset,"limit":60000}),
        )?;
        Ok(text_blocks(&page).collect::<Vec<_>>().join("\n"))
    })?;
    Ok((full, notes))
}

/// The blocks after the first (a `[popup]` or dialog note) are part of the result, so
/// an agent that reads only stdout sees them: after the text, in the order the tool
/// gave them, or under `notes` in a JSON result so it still parses. They went to stderr
/// before (the Node revb kept stdout parseable that way), where agents missed them.
pub fn with_notes(value: Value, notes: Vec<String>) -> Value {
    if notes.is_empty() {
        return value;
    }
    match value {
        Value::String(text) if text.is_empty() => Value::String(notes.join("\n")),
        Value::String(text) => Value::String(format!("{text}\n\n{}", notes.join("\n"))),
        Value::Object(mut object) if !object.contains_key("notes") => {
            object.insert("notes".to_owned(), json!(notes));
            Value::Object(object)
        }
        other => json!({ "result": other, "notes": notes }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notes_follow_text_and_go_inside_json() {
        let notes = || {
            vec![
                "[popup] tab t5 opened https://a.test/".to_owned(),
                "[dialog] x".to_owned(),
            ]
        };
        assert_eq!(
            with_notes(json!("clicked"), notes()),
            json!("clicked\n\n[popup] tab t5 opened https://a.test/\n[dialog] x")
        );
        assert_eq!(
            with_notes(json!({"ok": true}), notes()),
            json!({"ok": true, "notes": notes()})
        );
        assert_eq!(
            with_notes(json!([1]), notes()),
            json!({"result": [1], "notes": notes()})
        );
        assert_eq!(
            with_notes(json!({"notes": 1}), notes()),
            json!({"result": {"notes": 1}, "notes": notes()})
        );
        assert_eq!(with_notes(json!(3), Vec::new()), json!(3));
    }

    #[test]
    fn only_a_list_or_an_object_goes_into_a_list_as_json() {
        assert_eq!(list(&[]), "[]");
        let said = [
            "1.10",
            "123456789012345678901",
            "\"quoted\"",
            "true",
            "{ not json",
            "[1, 2]",
            "{\"id\": 123456789012345678901}",
        ]
        .map(str::to_owned);
        let all = list(&said);
        let read: Vec<Value> = serde_json::from_str(&all).unwrap();
        for (value, said) in read.iter().zip(&said[..5]) {
            assert_eq!(value, said);
        }
        assert_eq!(read[5], json!([1, 2]));
        assert!(
            all.ends_with("\n{\"id\": 123456789012345678901}\n]"),
            "{all}"
        );
    }

    #[test]
    fn a_note_leaves_every_digit_of_the_answer() {
        let long = "123456789012345678901";
        for said in [
            format!("{{\"id\": {long}}}"),
            format!("[{long}]\n"),
            format!("{{\"notes\": {long}}}"),
            "{ }".to_owned(),
            "clicked".to_owned(),
        ] {
            let out = noted(said.clone(), vec!["[dialog] \"x\"".to_owned()]);
            assert_eq!(out.contains(long), said.contains(long), "{out}");
            // The same as for an answer that is read as a value.
            let value = json_of(&said).unwrap_or_else(|| json!(said));
            let same = with_notes(value, vec!["[dialog] \"x\"".to_owned()]);
            assert_eq!(json_of(&out).unwrap_or_else(|| json!(out)), same);
            assert_eq!(noted(said.clone(), Vec::new()), said);
        }
    }

    #[test]
    fn joins_pages_and_leaves_a_resume_offset_at_the_limit() {
        let first = "abc\n\n[truncated: showing 3 of 10 chars. Call tool_result_more with resultId=\"res_4\", offset=3 for the rest.]";
        let more = |id: &str, offset| {
            assert_eq!(id, "res_4");
            Ok(match offset {
                3 => "def\n\n[more: call tool_result_more resultId=\"res_4\", offset=6 (4 chars left)]".to_owned(),
                6 => "ghij\n\n[end of result: 10 chars total]".to_owned(),
                _ => panic!(),
            })
        };
        assert_eq!(fetch_rest(first, 2, more).unwrap(), "abcdefghij");
        assert!(
            fetch_rest(first, 1, more)
                .unwrap()
                .starts_with("abcdef\n\n[truncated: revb stopped after 1 pages at 6 of 10 chars")
        );
        assert_eq!(fetch_rest("plain", 2, more).unwrap(), "plain");
        assert!(fetch_rest(first, 2, |_, _| Ok("broken".into())).is_err());
    }
}
