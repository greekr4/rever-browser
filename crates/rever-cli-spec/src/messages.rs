//! What a capture knows of the messages of a WebSocket or an event stream: how many went
//! each way, and the field names of the JSON ones with their kinds. Never a value.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cli_spec::{CliParamKind, Record};
use crate::field_name::key_segment;

/// The most fields one direction keeps.
const MAX_FIELDS: usize = 40;
/// The levels of a message its field names are read to.
const DEPTH: usize = 3;
/// The elements of an array that are read.
const ELEMENTS: usize = 3;
/// A message larger than this is counted and not read.
const MAX_MESSAGE: usize = 64 * 1024;

/// The messages of an endpoint. A connection opened again says the same once more, so
/// two reads merge to the larger counts, not to their sum.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Messages {
    pub sent: usize,
    pub received: usize,
    #[serde(skip_serializing_if = "Record::is_empty")]
    pub sent_fields: Record<CliParamKind>,
    #[serde(skip_serializing_if = "Record::is_empty")]
    pub received_fields: Record<CliParamKind>,
}

impl Messages {
    /// Takes the field names of one text message in, without counting it.
    pub fn read(&mut self, sent: bool, text: &str) {
        if text.len() > MAX_MESSAGE {
            return;
        }
        // Socket.IO writes its packet type before the JSON (`42["name",{...}]`).
        let bare = || text.trim_start_matches(|c: char| c.is_ascii_digit());
        let Ok(value) =
            serde_json::from_str::<Value>(text).or_else(|_| serde_json::from_str(bare()))
        else {
            return;
        };
        let fields = if sent {
            &mut self.sent_fields
        } else {
            &mut self.received_fields
        };
        note_fields("", &value, 0, fields);
    }

    /// The messages of an event stream, from its whole text: an empty line ends one, and
    /// its `data` lines are its text.
    pub fn of_event_stream(body: &str) -> Self {
        let mut messages = Self::default();
        let mut data = String::new();
        for line in body.lines().chain([""]) {
            if let Some(rest) = line.strip_prefix("data:") {
                if !data.is_empty() {
                    data.push('\n');
                }
                data.push_str(rest.trim_start());
            } else if line.is_empty() && !data.is_empty() {
                messages.received += 1;
                messages.read(false, &data);
                data.clear();
            }
        }
        messages
    }

    pub fn merge(&mut self, other: Self) {
        self.sent = self.sent.max(other.sent);
        self.received = self.received.max(other.received);
        for (into, from) in [
            (&mut self.sent_fields, other.sent_fields),
            (&mut self.received_fields, other.received_fields),
        ] {
            for (name, kind) in from {
                if into.len() < MAX_FIELDS {
                    into.entry(name).or_insert(kind);
                }
            }
        }
    }
}

/// One event of an event stream, with the fields its server wrote.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamEvent {
    pub name: Option<String>,
    pub id: Option<String>,
    /// Its `data` lines, joined.
    pub data: Option<String>,
}

impl StreamEvent {
    fn read(&mut self, line: &str) {
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => self.name = Some(value.to_owned()),
            "id" => self.id = Some(value.to_owned()),
            "data" => match &mut self.data {
                Some(data) => {
                    data.push('\n');
                    data.push_str(value);
                }
                None => self.data = Some(value.to_owned()),
            },
            // A comment, or the time to wait before the page connects again.
            _ => {}
        }
    }
}

/// The events of an event stream as its server wrote them, to show and not to count
/// ([`Messages::of_event_stream`] does that). An empty line ends one, and so does the end
/// of the text.
pub fn stream_events(body: &str) -> impl Iterator<Item = StreamEvent> {
    // A line ends with LF, CR or both, and a byte order mark is no part of the first one.
    let mut lines = body
        .strip_prefix('\u{feff}')
        .unwrap_or(body)
        .split('\n')
        .flat_map(|line| line.strip_suffix('\r').unwrap_or(line).split('\r'));
    std::iter::from_fn(move || {
        let mut event = StreamEvent::default();
        loop {
            match lines.next() {
                None | Some("") if event != StreamEvent::default() => return Some(event),
                None => return None,
                Some("") => {}
                Some(line) => event.read(line),
            }
        }
    })
}

/// Each field of `value` under `path` by its dotted path: an object's fields go [`DEPTH`]
/// levels deep, and an array's elements are read as one (`items[]`). A key that is
/// data is written `{key}` ([`key_segment`]).
fn note_fields(path: &str, value: &Value, depth: usize, out: &mut Record<CliParamKind>) {
    match value {
        Value::Object(map) if depth < DEPTH && !map.is_empty() => {
            for (key, child) in map {
                let key = key_segment(key);
                let path = if path.is_empty() {
                    key
                } else {
                    format!("{path}.{key}")
                };
                note_fields(&path, child, depth + 1, out);
            }
        }
        Value::Array(items) if depth < DEPTH && !items.is_empty() => {
            for item in items.iter().take(ELEMENTS) {
                note_fields(&format!("{path}[]"), item, depth + 1, out);
            }
        }
        // A message that is one bare value has no field, nor has a list of them.
        _ if path.trim_end_matches("[]").is_empty() => {}
        _ if out.len() >= MAX_FIELDS => {}
        _ => {
            let kind = match value {
                Value::Bool(_) => CliParamKind::Bool,
                Value::Number(_) => CliParamKind::Int,
                Value::Array(_) => CliParamKind::Array,
                Value::Object(_) => CliParamKind::Object,
                Value::String(_) | Value::Null => CliParamKind::String,
            };
            out.entry(path.to_owned()).or_insert(kind);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(record: &Record<CliParamKind>) -> Vec<String> {
        record
            .iter()
            .map(|(name, kind)| format!("{name} {kind}"))
            .collect()
    }

    #[test]
    fn messages_keep_field_names_and_kinds_and_no_value() {
        let mut messages = Messages::default();
        messages.read(
            true,
            r#"{"op":"join","rooms":[{"name":"north"}],"token":"s3cr3t"}"#,
        );
        messages.read(false, r#"{"level":3,"open":true,"by":{"kim@a.test":1}}"#);
        messages.read(false, "ping");
        messages.read(false, "7");
        assert_eq!(
            fields(&messages.sent_fields),
            ["op string", "rooms[].name string", "token string"]
        );
        assert_eq!(
            fields(&messages.received_fields),
            ["level int", "open bool", "by.{key} int"]
        );
        let kept = serde_json::to_string(&messages).expect("serializes");
        assert!(!kept.contains("north") && !kept.contains("s3cr3t") && !kept.contains("kim"));
    }

    #[test]
    fn a_socket_io_packet_is_read_behind_its_type() {
        let mut messages = Messages::default();
        messages.read(false, r#"42["moved",{"x":1}]"#);
        assert_eq!(fields(&messages.received_fields), ["[].x int"]);
    }

    #[test]
    fn an_event_stream_counts_its_messages() {
        let body = ": hello\nevent: level\ndata: {\"level\":3}\n\ndata: {\"level\":\ndata: 4,\"at\":1}\n\nid: 9\n\ndata: end";
        let messages = Messages::of_event_stream(body);
        assert_eq!((messages.sent, messages.received), (0, 3));
        assert_eq!(fields(&messages.received_fields), ["level int", "at int"]);
    }

    #[test]
    fn an_event_without_text_is_no_message() {
        let body = "data:\n\ndata:  \ndata\n\nevent: ping\n\n: hello\n\ndata: 1\n\n";
        assert_eq!(Messages::of_event_stream(body).received, 1);
    }

    #[test]
    fn indentation_of_a_message_does_not_count_against_its_size() {
        // The white space before each line of data is dropped before the size is looked at.
        let indented = format!("data: {}\"level\": 3,\n", " ".repeat(100)).repeat(700);
        let body = format!("data: {{\n{indented}data:   \"open\": true\ndata: }}\n\n");
        assert!(body.len() > MAX_MESSAGE);
        let messages = Messages::of_event_stream(&body);
        assert_eq!(messages.received, 1);
        assert_eq!(
            fields(&messages.received_fields),
            ["level int", "open bool"]
        );
    }

    #[test]
    fn stream_events_read_every_line_end_and_skip_a_byte_order_mark() {
        let read = |body: &str| -> Vec<_> {
            stream_events(body)
                .map(|event| (event.name, event.data))
                .collect()
        };
        let events = [
            (Some("level".to_owned()), Some("1\n2".to_owned())),
            (None, Some("3".to_owned())),
        ];
        for end in ["\n", "\r", "\r\n"] {
            let body = [
                "\u{feff}event: level",
                "data: 1",
                "data: 2",
                "",
                "data: 3",
                "",
            ]
            .join(end);
            assert_eq!(read(&body), events, "{end:?}");
        }
    }

    #[test]
    fn stream_events_keep_name_id_and_joined_data() {
        let event = |name: Option<&str>, id: Option<&str>, data: Option<&str>| StreamEvent {
            name: name.map(str::to_owned),
            id: id.map(str::to_owned),
            data: data.map(str::to_owned),
        };
        let body = ": hello\r\nretry: 10\r\n\r\n\r\nevent: level\r\nid:9\r\ndata:  a: b\r\ndata\r\ndata:c\r\n\r\nevent: ping\r\n\r\ndata: end";
        assert_eq!(
            stream_events(body).collect::<Vec<_>>(),
            [
                // One space after the colon belongs to the format, a second one to the text.
                event(Some("level"), Some("9"), Some(" a: b\n\nc")),
                event(Some("ping"), None, None),
                // The stream can end without an empty line.
                event(None, None, Some("end")),
            ]
        );
        assert_eq!(stream_events("").count(), 0);
    }

    #[test]
    fn reading_a_connection_twice_does_not_count_it_twice() {
        let mut messages = Messages {
            sent: 2,
            received: 5,
            ..Messages::default()
        };
        let again = messages.clone();
        messages.merge(again);
        messages.merge(Messages {
            sent: 1,
            received: 9,
            ..Messages::default()
        });
        assert_eq!((messages.sent, messages.received), (2, 9));
    }
}
