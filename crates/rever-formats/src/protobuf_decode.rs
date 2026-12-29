//! A protobuf wire-format decoder,
//! the `protoc --decode_raw` equivalent. Recovers field-number → value
//! structure without a .proto schema. Pure functions only, so it stays
//! unit-testable.

use std::borrow::Cow;

use base64::Engine as _;
use indexmap::IndexMap;
use indexmap::map::Entry;
use serde::Serialize;

/// A 64-bit integer as JSON carried it in the TypeScript: a number while it is
/// exactly representable as a double, a decimal string beyond that.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(untagged)]
pub enum ProtobufNumber {
    Int(i64),
    Text(String),
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ProtobufValue {
    Varint {
        value: ProtobufNumber,
        signed: ProtobufNumber,
    },
    Fixed64 {
        hex: String,
        uint64: ProtobufNumber,
        double: f64,
    },
    Fixed32 {
        hex: String,
        uint32: u32,
        /// Widened to f64 so it serializes with the digits JavaScript printed.
        float: f64,
    },
    Message {
        fields: ProtobufMessage,
    },
    String {
        value: String,
    },
    Bytes {
        base64: String,
        hex: String,
        length: usize,
    },
}

/// A field number seen once holds a value; seen again it becomes a list.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(untagged)]
pub enum ProtobufField {
    One(ProtobufValue),
    Repeated(Vec<ProtobufValue>),
}

/// Keys are `#<field-number>`, in the order the fields first appear on the wire.
pub type ProtobufMessage = IndexMap<String, ProtobufField>;

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtobufFrame {
    pub byte_length: usize,
    /// gRPC frame flag byte: see [`FLAG_TRAILER`] and [`FLAG_COMPRESSED`]. Absent when
    /// unframed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flag: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trailer: Option<bool>,
    /// Trailer frames carry ASCII metadata (e.g. `grpc-status: 0`), not protobuf.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trailer_text: Option<String>,
    /// The frame is compressed. It is not unpacked here, which `error` says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compressed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fields: Option<ProtobufMessage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ProtobufDecodeOptions {
    /// Force (true) or skip (false) gRPC frame parsing. Auto-detected when omitted.
    pub grpc_web: Option<bool>,
    /// Max nesting depth for length-delimited recursion (default 8), capped at
    /// `MAX_DEPTH_LIMIT`.
    pub max_depth: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtobufDecodeResult {
    pub grpc_web: bool,
    pub byte_length: usize,
    pub frames: Vec<ProtobufFrame>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GrpcFrame<'a> {
    pub flag: u8,
    pub body: &'a [u8],
}

const DEFAULT_MAX_DEPTH: usize = 8;
/// The decoder recurses once per level. Node turned a blown stack into a caught
/// RangeError and reported the chunk as bytes; here it would abort the process,
/// so depth stops at protobuf's own recursion limit instead.
const MAX_DEPTH_LIMIT: usize = 100;
/// Number.MAX_SAFE_INTEGER: the largest integer a JSON number carries exactly.
const MAX_SAFE_INTEGER: i128 = (1 << 53) - 1;

/// Returns the value and the position after it. u128 because the tenth byte
/// can add seven bits at shift 63, and the TypeScript BigInt kept all of them.
fn read_varint(buf: &[u8], pos: usize) -> Result<(u128, usize), String> {
    let mut result: u128 = 0;
    let mut shift = 0;
    let mut p = pos;
    while let Some(&b) = buf.get(p) {
        p += 1;
        result |= u128::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok((result, p));
        }
        shift += 7;
        if shift > 63 {
            return Err("varint too long".into());
        }
    }
    Err("truncated varint".into())
}

fn num(v: i128) -> ProtobufNumber {
    match i64::try_from(v) {
        Ok(n) if (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&v) => ProtobufNumber::Int(n),
        _ => ProtobufNumber::Text(v.to_string()),
    }
}

/// protobuf zigzag: sint32/sint64 encode negatives as small unsigned varints.
fn zigzag(v: i128) -> i128 {
    (v >> 1) ^ -(v & 1)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn take<const N: usize>(buf: &[u8], pos: usize) -> Option<[u8; N]> {
    buf.get(pos..pos.checked_add(N)?)?.try_into().ok()
}

/// Strict text test: valid UTF-8 with no control characters other than tab /
/// newline / carriage return. Nested messages almost always contain a length or
/// tag byte in the control range, so text wins only when it really is text.
fn as_text(slice: &[u8]) -> Option<&str> {
    let s = std::str::from_utf8(slice).ok()?;
    let control = |c: char| matches!(c, '\0'..='\x08' | '\x0b' | '\x0c' | '\x0e'..='\x1f' | '\x7f');
    (!s.contains(control)).then_some(s)
}

fn decode_message(buf: &[u8], depth: usize, max_depth: usize) -> Result<ProtobufMessage, String> {
    let mut out = ProtobufMessage::new();
    let mut pos = 0;
    while pos < buf.len() {
        let (tag, after_tag) = read_varint(buf, pos)?;
        pos = after_tag;
        let field = tag >> 3;
        let wire = tag & 7;
        if field == 0 {
            return Err("zero field number".into());
        }

        let val = match wire {
            0 => {
                let (v, p) = read_varint(buf, pos)?;
                pos = p;
                // A varint is at most 70 bits, so it always fits i128.
                let v = i128::try_from(v).map_err(|_| "varint too long")?;
                ProtobufValue::Varint {
                    value: num(v),
                    signed: num(zigzag(v)),
                }
            }
            1 => {
                let bytes: [u8; 8] = take(buf, pos).ok_or("truncated 64-bit value")?;
                pos += 8;
                ProtobufValue::Fixed64 {
                    hex: format!("0x{}", hex(&bytes)),
                    uint64: num(u64::from_le_bytes(bytes).into()),
                    double: f64::from_le_bytes(bytes),
                }
            }
            2 => {
                let (len, p) = read_varint(buf, pos)?;
                pos = p;
                let slice = usize::try_from(len)
                    .ok()
                    .and_then(|l| buf.get(pos..pos.checked_add(l)?))
                    .ok_or("truncated length-delimited value")?;
                pos += slice.len();
                interpret(slice, depth + 1, max_depth)
            }
            5 => {
                let bytes: [u8; 4] = take(buf, pos).ok_or("truncated 32-bit value")?;
                pos += 4;
                ProtobufValue::Fixed32 {
                    hex: format!("0x{}", hex(&bytes)),
                    uint32: u32::from_le_bytes(bytes),
                    float: f32::from_le_bytes(bytes).into(),
                }
            }
            // 3/4 = start/end group (deprecated since proto2), 6/7 = reserved.
            _ => return Err(format!("unsupported wire type {wire}")),
        };

        // Through f64 because the TypeScript key was a JS number: an oversized
        // field number (a 10-byte tag) prints rounded, exactly as it did there.
        match out.entry(format!("#{}", field as f64)) {
            Entry::Vacant(slot) => {
                slot.insert(ProtobufField::One(val));
            }
            Entry::Occupied(mut slot) => {
                let slot = slot.get_mut();
                *slot = match std::mem::replace(slot, ProtobufField::Repeated(Vec::new())) {
                    ProtobufField::One(first) => ProtobufField::Repeated(vec![first, val]),
                    ProtobufField::Repeated(mut list) => {
                        list.push(val);
                        ProtobufField::Repeated(list)
                    }
                };
            }
        }
    }
    Ok(out)
}

/// A length-delimited chunk is one of: string, nested message, or raw bytes.
fn interpret(slice: &[u8], depth: usize, max_depth: usize) -> ProtobufValue {
    if let Some(text) = as_text(slice) {
        return ProtobufValue::String {
            value: text.to_owned(),
        };
    }
    // A chunk that fails to parse is not a nested message: fall through to raw bytes.
    if depth < max_depth
        && let Ok(fields) = decode_message(slice, depth, max_depth)
        && !fields.is_empty()
    {
        return ProtobufValue::Message { fields };
    }
    ProtobufValue::Bytes {
        base64: base64::engine::general_purpose::STANDARD.encode(slice),
        hex: hex(slice),
        length: slice.len(),
    }
}

/// The frame carries trailers and no message (gRPC-web).
const FLAG_TRAILER: u8 = 0x80;
/// The frame is compressed, in the format the `grpc-encoding` header names.
const FLAG_COMPRESSED: u8 = 0x01;

/// gRPC / gRPC-web framing: each frame is a 1-byte flag ([`FLAG_TRAILER`],
/// [`FLAG_COMPRESSED`]) plus a 4-byte big-endian length. Returns None when the buffer is not an exact
/// sequence of frames (i.e. it is a bare protobuf message).
pub fn split_grpc_frames(buf: &[u8]) -> Option<Vec<GrpcFrame<'_>>> {
    let mut frames = Vec::new();
    let mut rest = buf;
    while !rest.is_empty() {
        let (header, tail) = rest.split_first_chunk::<5>()?;
        let [flag, len @ ..] = *header;
        if flag & !(FLAG_TRAILER | FLAG_COMPRESSED) != 0 {
            return None;
        }
        let len = usize::try_from(u32::from_be_bytes(len)).ok()?;
        let (body, after) = tail.split_at_checked(len)?;
        frames.push(GrpcFrame { flag, body });
        rest = after;
    }
    (!frames.is_empty()).then_some(frames)
}

/// Decode raw bytes as protobuf, transparently handling gRPC/gRPC-web framing.
/// Never fails for malformed input: a frame that fails to parse reports `error`.
pub fn decode_protobuf(buf: &[u8], options: ProtobufDecodeOptions) -> ProtobufDecodeResult {
    let max_depth = options
        .max_depth
        .unwrap_or(DEFAULT_MAX_DEPTH)
        .min(MAX_DEPTH_LIMIT);
    let framed = if options.grpc_web == Some(false) {
        None
    } else {
        split_grpc_frames(buf)
    };

    let decode_one = |body: &[u8], flag: Option<u8>| -> ProtobufFrame {
        let mut frame = ProtobufFrame {
            byte_length: body.len(),
            flag,
            ..Default::default()
        };
        let is = |bit: u8| flag.is_some_and(|flag| flag & bit != 0);
        frame.trailer = is(FLAG_TRAILER).then_some(true);
        if is(FLAG_COMPRESSED) {
            frame.compressed = Some(true);
            frame.error = Some(
                "compressed (flag 0x01) and not unpacked: the grpc-encoding header names the format"
                    .into(),
            );
            return frame;
        }
        if is(FLAG_TRAILER) {
            frame.trailer_text = Some(String::from_utf8_lossy(body).into_owned());
            return frame;
        }
        match decode_message(body, 0, max_depth) {
            Ok(fields) => frame.fields = Some(fields),
            Err(e) => frame.error = Some(e),
        }
        frame
    };

    if let Some(framed) = framed {
        return ProtobufDecodeResult {
            grpc_web: true,
            byte_length: buf.len(),
            frames: framed
                .iter()
                .map(|f| decode_one(f.body, Some(f.flag)))
                .collect(),
        };
    }
    if options.grpc_web == Some(true) {
        return ProtobufDecodeResult {
            grpc_web: false,
            byte_length: buf.len(),
            frames: vec![ProtobufFrame {
                byte_length: buf.len(),
                error: Some(
                    "not a valid sequence of gRPC frames (1-byte flag + 4-byte big-endian length)"
                        .into(),
                ),
                ..Default::default()
            }],
        };
    }
    ProtobufDecodeResult {
        grpc_web: false,
        byte_length: buf.len(),
        frames: vec![decode_one(buf, None)],
    }
}

/// `Buffer.from(text, 'base64')` (and `'base64url'`, which Node decodes the
/// same way): both alphabets, characters outside them skipped, decoding
/// stopped at the first `=`. It never fails. Node reads only the low byte of
/// each code unit, so a non-ASCII character counts as whatever that byte is.
pub fn base64_bytes(units: impl IntoIterator<Item = u16>) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut bits, mut pending) = (0u32, 0u32);
    for unit in units {
        let c = unit as u8;
        let sextet = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => continue,
        };
        bits = (bits << 6) | u32::from(sextet);
        pending += 6;
        if pending >= 8 {
            pending -= 8;
            out.push((bits >> pending) as u8);
        }
    }
    out
}

/// The bytes of a grpc-web-text body. The server writes it in pieces, each base64 with a
/// padding of its own, so the padding does not end it.
pub fn web_text_bytes(text: &[u8]) -> Vec<u8> {
    text.split(|byte| *byte == b'=')
        .flat_map(|piece| base64_bytes(piece.iter().map(|byte| u16::from(*byte))))
        .collect()
}

/// The largest message [`decode_body`] takes.
///
/// shortcut: the window builds the tree of the result on its own thread, up to a tenth of a
/// second for this much. Decode off that thread when larger messages are to be read.
const MAX_BODY: usize = 64 * 1024;

/// The longest stored text [`decode_body`] looks into: Base64 makes a message longer, and
/// the many short pieces of grpc-web-text make it longer still.
const MAX_STORED: usize = 4 * MAX_BODY;

/// A captured body as protobuf, when its `content_type` says that it is. `None` for any
/// other type, for an empty message, for bytes that do not parse and for a message over
/// [`MAX_BODY`]. `bytes` reads the `stored` text, and only when type and length fit.
pub fn decode_body<'a>(
    stored: &'a str,
    content_type: &str,
    bytes: impl FnOnce(&'a str) -> Option<Cow<'a, [u8]>>,
) -> Option<ProtobufDecodeResult> {
    // Not the parameters: `multipart/signed; protocol=...` is no protobuf.
    let kind = content_type.split(';').next()?.to_ascii_lowercase();
    if !["proto", "grpc"].iter().any(|name| kind.contains(name)) || kind.contains("json") {
        return None;
    }
    if stored.len() > MAX_STORED {
        return None;
    }
    let mut bytes = bytes(stored)?;
    if kind.contains("grpc-web-text") {
        bytes = Cow::Owned(web_text_bytes(&bytes));
    }
    if bytes.is_empty() || bytes.len() > MAX_BODY {
        return None;
    }
    let decoded = decode_protobuf(&bytes, ProtobufDecodeOptions::default());
    // A frame says itself why it is not read. A bare message with an error is no message.
    let reads = decoded.grpc_web || decoded.frames.iter().all(|frame| frame.error.is_none());
    reads.then_some(decoded)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    // Wire bytes are hand-built here so the expectations are schema-free by construction.
    fn varint(n: u64) -> Vec<u8> {
        let mut out = Vec::new();
        let mut v = n;
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v > 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                return out;
            }
        }
    }

    fn tag(field: u64, wire: u64) -> Vec<u8> {
        varint(field * 8 + wire)
    }

    fn len_delim(field: u64, payload: &[u8]) -> Vec<u8> {
        [
            tag(field, 2),
            varint(payload.len() as u64),
            payload.to_vec(),
        ]
        .concat()
    }

    fn grpc_frame(flag: u8, payload: &[u8]) -> Vec<u8> {
        [
            vec![flag],
            (payload.len() as u32).to_be_bytes().to_vec(),
            payload.to_vec(),
        ]
        .concat()
    }

    fn decode(buf: &[u8]) -> ProtobufDecodeResult {
        decode_protobuf(buf, ProtobufDecodeOptions::default())
    }

    /// The first frame's fields as the JSON the tool returns.
    fn fields(buf: &[u8]) -> Value {
        json(&decode(buf).frames[0].fields)
    }

    fn json<T: Serialize>(value: &T) -> Value {
        serde_json::to_value(value).unwrap()
    }

    fn data_frame() -> Vec<u8> {
        grpc_frame(0, &[tag(1, 0), varint(150)].concat())
    }

    fn trailer_frame() -> Vec<u8> {
        grpc_frame(0x80, b"grpc-status:0\r\n")
    }

    // wire types

    #[test]
    fn recovers_varint_field_number_and_value() {
        let res = decode(&[tag(1, 0), varint(150)].concat());
        assert!(!res.grpc_web);
        assert_eq!(res.frames.len(), 1);
        assert_eq!(
            json(&res.frames[0].fields),
            json!({ "#1": { "kind": "varint", "value": 150, "signed": 75 } })
        );
    }

    #[test]
    fn also_shows_zigzag_signed_reading_of_varint() {
        assert_eq!(
            fields(&[tag(1, 0), varint(3)].concat())["#1"],
            json!({ "kind": "varint", "value": 3, "signed": -2 })
        );
    }

    #[test]
    fn shows_varint_over_max_safe_integer_as_string() {
        // 2^63 - 1
        let buf = [
            tag(1, 0),
            vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
        ]
        .concat();
        let field = &fields(&buf)["#1"];
        assert_eq!(field["kind"], "varint");
        assert_eq!(field["value"], "9223372036854775807");
    }

    #[test]
    fn reads_printable_length_delimited_field_as_string() {
        assert_eq!(
            fields(&len_delim(2, b"testing")),
            json!({ "#2": { "kind": "string", "value": "testing" } })
        );
    }

    #[test]
    fn recurses_into_nested_messages() {
        let nested = [tag(1, 0), varint(42)].concat();
        assert_eq!(
            fields(&len_delim(3, &nested)),
            json!({
                "#3": {
                    "kind": "message",
                    "fields": { "#1": { "kind": "varint", "value": 42, "signed": 21 } }
                }
            })
        );
    }

    #[test]
    fn returns_non_message_non_text_chunks_as_base64_and_hex_bytes() {
        assert_eq!(
            fields(&len_delim(7, &[0x00, 0xff]))["#7"],
            json!({ "kind": "bytes", "base64": "AP8=", "hex": "00ff", "length": 2 })
        );
    }

    #[test]
    fn shows_fixed32_as_uint32_and_float_and_fixed64_as_uint64_and_double() {
        let f32_bytes = 1.5f32.to_le_bytes();
        let f64_bytes = 2.5f64.to_le_bytes();
        let buf = [tag(5, 5), f32_bytes.to_vec(), tag(6, 1), f64_bytes.to_vec()].concat();
        let fields = fields(&buf);
        assert_eq!(fields["#5"]["kind"], "fixed32");
        assert_eq!(fields["#5"]["uint32"], u32::from_le_bytes(f32_bytes));
        assert_eq!(fields["#5"]["float"], 1.5);
        assert_eq!(fields["#6"]["kind"], "fixed64");
        assert_eq!(fields["#6"]["double"], 2.5);
    }

    #[test]
    fn collects_repeated_field_numbers_into_a_list() {
        let buf = [tag(4, 0), varint(1), tag(4, 0), varint(2)].concat();
        assert_eq!(
            fields(&buf)["#4"],
            json!([
                { "kind": "varint", "value": 1, "signed": -1 },
                { "kind": "varint", "value": 2, "signed": 1 }
            ])
        );
    }

    #[test]
    fn decodes_message_mixing_varint_string_nested_and_repeated_fields() {
        let buf = [
            tag(1, 0),
            varint(150),
            len_delim(2, b"hello"),
            len_delim(3, &[tag(1, 0), varint(7)].concat()),
            tag(4, 0),
            varint(1),
            tag(4, 0),
            varint(2),
        ]
        .concat();
        let decoded = decode(&buf);
        let message = decoded.frames[0].fields.as_ref().unwrap();
        assert_eq!(message.keys().collect::<Vec<_>>(), ["#1", "#2", "#3", "#4"]);
        let fields = json(message);
        assert_eq!(fields["#1"]["value"], 150);
        assert_eq!(fields["#2"], json!({ "kind": "string", "value": "hello" }));
        assert_eq!(
            fields["#3"],
            json!({
                "kind": "message",
                "fields": { "#1": { "kind": "varint", "value": 7, "signed": -4 } }
            })
        );
        assert_eq!(fields["#4"].as_array().unwrap().len(), 2);
    }

    // gRPC-web framing

    #[test]
    fn strips_frame_headers_and_decodes_every_frame() {
        let res = decode(&[data_frame(), trailer_frame()].concat());
        assert!(res.grpc_web);
        assert_eq!(res.frames.len(), 2);
        assert_eq!(res.frames[0].flag, Some(0));
        assert_eq!(
            json(&res.frames[0].fields),
            json!({ "#1": { "kind": "varint", "value": 150, "signed": 75 } })
        );
        let trailer = json(&res.frames[1]);
        assert_eq!(trailer["flag"], 0x80);
        assert_eq!(trailer["trailer"], true);
        assert_eq!(trailer["trailerText"], "grpc-status:0\r\n");
    }

    #[test]
    fn a_compressed_frame_is_called_compressed_and_not_a_trailer() {
        // A gzip header, as it stands in a frame that says it is compressed.
        let gzip = [0x1f, 0x8b, 0x08, 0x00];
        let buf = [
            grpc_frame(1, &gzip),
            grpc_frame(0x81, &gzip),
            trailer_frame(),
        ]
        .concat();
        let res = decode(&buf);
        assert!(res.grpc_web);
        for (at, trailer) in [(0, Value::Null), (1, json!(true))] {
            let frame = json(&res.frames[at]);
            assert_eq!(frame["compressed"], true);
            assert_eq!(frame["trailer"], trailer);
            assert_eq!(frame["trailerText"], Value::Null);
            assert!(frame["error"].as_str().unwrap().contains("not unpacked"));
        }
        assert_eq!(json(&res.frames[2])["trailerText"], "grpc-status:0\r\n");
        // Any other flag is no frame.
        assert_eq!(split_grpc_frames(&grpc_frame(2, b"x")), None);
    }

    #[test]
    fn decodes_base64_grpc_web_text_payload_the_same_way() {
        let engine = base64::engine::general_purpose::STANDARD;
        let b64 = engine.encode([data_frame(), trailer_frame()].concat());
        let res = decode(&engine.decode(b64).unwrap());
        assert!(res.grpc_web);
        assert_eq!(json(&res.frames[0].fields)["#1"]["value"], 150);
    }

    // a captured body, by its content type

    /// [`decode_body`] on `bytes` as a capture keeps the ones that are no text.
    fn decode_stored(bytes: &[u8], kind: &str) -> Option<ProtobufDecodeResult> {
        let engine = base64::engine::general_purpose::STANDARD;
        decode_body(&engine.encode(bytes), kind, |stored| {
            engine.decode(stored).ok().map(Cow::Owned)
        })
    }

    #[test]
    fn decode_body_reads_the_stored_text_only_when_type_and_length_fit() {
        let unread =
            |stored: &str, kind: &str| decode_body(stored, kind, |_| panic!("{kind} was read"));
        let long = "A".repeat(MAX_STORED + 1);
        assert_eq!(unread("CJYB", "application/pdf"), None);
        assert_eq!(unread(&long, "application/x-protobuf"), None);
        assert_eq!(unread(&long, "application/grpc-web-text"), None);
    }

    #[test]
    fn decode_body_reads_a_message_a_frame_and_grpc_web_text() {
        let bare = [tag(1, 0), varint(150)].concat();
        let framed = [data_frame(), trailer_frame()].concat();
        // Each piece is base64 with a padding of its own.
        let engine = base64::engine::general_purpose::STANDARD;
        let text = [data_frame(), trailer_frame()].map(|piece| engine.encode(piece));
        assert!(text[0].ends_with('='));
        for (body, kind) in [
            (bare.clone(), "application/x-protobuf"),
            (bare, "Application/Vnd.Google.Protobuf; proto=a.B"),
            (framed.clone(), "application/grpc-web+proto"),
            (framed, "application/grpc"),
            (
                text.concat().into_bytes(),
                "application/grpc-web-text; charset=utf-8",
            ),
        ] {
            let decoded = decode_stored(&body, kind).unwrap_or_else(|| panic!("{kind}"));
            let first = json(&decoded.frames[0].fields);
            assert_eq!(first["#1"]["value"], 150, "{kind}");
        }
    }

    #[test]
    fn decode_body_leaves_other_types_and_what_does_not_parse() {
        let bare = [tag(1, 0), varint(150)].concat();
        for kind in [
            "application/json",
            "application/json+protobuf",
            "application/grpc-web+json",
            "application/octet-stream",
            "multipart/signed; protocol=\"application/x-protobuf\"",
            "",
        ] {
            assert_eq!(decode_stored(&bare, kind), None, "{kind}");
        }
        let kind = "application/x-protobuf";
        assert_eq!(decode_stored(b"", kind), None);
        assert_eq!(decode_stored(b"syntax = \"proto3\";", kind), None);
        // The start of a message whose rest was cut off.
        assert_eq!(decode_stored(&data_frame()[..7], "application/grpc"), None);
    }

    #[test]
    fn decode_body_takes_a_message_of_64_kb_and_no_larger_one() {
        let message = |length: usize| {
            // A tag of one byte and a length of three.
            let body = len_delim(1, &vec![b'a'; length - 4]);
            assert_eq!(body.len(), length);
            body
        };
        let kind = "application/x-protobuf";
        assert!(decode_stored(&message(MAX_BODY), kind).is_some());
        assert_eq!(decode_stored(&message(MAX_BODY + 1), kind), None);
    }

    #[test]
    fn decode_body_keeps_the_note_of_a_compressed_frame() {
        let body = [grpc_frame(1, &[0x1f, 0x8b]), trailer_frame()].concat();
        let decoded = decode_stored(&body, "application/grpc+proto").unwrap();
        let frame = json(&decoded.frames[0]);
        assert!(frame["error"].as_str().unwrap().contains("not unpacked"));
        assert_eq!(json(&decoded.frames[1])["trailerText"], "grpc-status:0\r\n");
    }

    #[test]
    fn leaves_framing_as_is_when_grpc_web_is_explicitly_false() {
        let options = ProtobufDecodeOptions {
            grpc_web: Some(false),
            ..Default::default()
        };
        let res = decode_protobuf(&data_frame(), options);
        assert!(!res.grpc_web);
        // the leading flag byte reads as field 0, which is invalid protobuf
        assert!(
            res.frames[0]
                .error
                .as_ref()
                .unwrap()
                .contains("zero field number")
        );
    }

    #[test]
    fn reports_error_when_grpc_web_is_forced_but_input_is_not_framed() {
        let options = ProtobufDecodeOptions {
            grpc_web: Some(true),
            ..Default::default()
        };
        let res = decode_protobuf(&[tag(1, 0), varint(150)].concat(), options);
        assert!(!res.grpc_web);
        assert!(
            res.frames[0]
                .error
                .as_ref()
                .unwrap()
                .contains("gRPC frames")
        );
    }

    #[test]
    fn split_grpc_frames_returns_none_for_unframed_protobuf_message() {
        assert_eq!(split_grpc_frames(&[tag(1, 0), varint(150)].concat()), None);
    }

    // malformed input

    #[test]
    fn reports_truncated_varint_as_error_without_throwing() {
        let res = decode(&[tag(1, 0), vec![0x96]].concat());
        assert!(
            res.frames[0]
                .error
                .as_ref()
                .unwrap()
                .contains("truncated varint")
        );
    }

    #[test]
    fn reports_unsupported_group_wire_type() {
        let res = decode(&tag(1, 3));
        assert!(
            res.frames[0]
                .error
                .as_ref()
                .unwrap()
                .contains("unsupported wire type 3")
        );
    }

    #[test]
    fn treats_empty_input_as_message_without_fields() {
        assert_eq!(
            json(&decode(&[])),
            json!({ "grpcWeb": false, "byteLength": 0, "frames": [{ "byteLength": 0, "fields": {} }] })
        );
    }

    // Not in the TypeScript suite: pins the BigInt-width behaviour this port has to imitate.

    #[test]
    fn ten_byte_varint_shows_value_over_64_bits_and_rounded_field_key() {
        // Tag 2^69 (field 2^66, wire 0), then the largest ten-byte varint, 2^70 - 1.
        let tag = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x40];
        let value = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f];
        assert_eq!(
            fields(&[tag, value].concat()),
            json!({
                // String(2 ** 66) in JavaScript
                "#73786976294838210000": {
                    "kind": "varint",
                    "value": "1180591620717411303423",
                    "signed": "-590295810358705651712"
                }
            })
        );
        let eleven = [[0x80; 10].to_vec(), vec![0x00]].concat();
        assert_eq!(
            decode(&eleven).frames[0].error.as_deref(),
            Some("varint too long")
        );
    }

    #[test]
    fn deep_nesting_cuts_to_bytes_without_stack_overflow_despite_large_max_depth() {
        // 5,000 levels of field 1 wrapping `08 01`; the TypeScript survived this
        // with maxDepth = MAX_SAFE_INTEGER by catching the stack overflow.
        let mut buf = vec![0x08, 0x01];
        for _ in 0..5_000 {
            buf = len_delim(1, &buf);
        }
        let options = ProtobufDecodeOptions {
            grpc_web: Some(false),
            max_depth: Some(usize::MAX),
        };
        let decoded = decode_protobuf(&buf, options);
        let mut current = decoded.frames.first().and_then(|f| f.fields.as_ref());
        let mut messages = 0;
        let mut innermost = None;
        while let Some(fields) = current {
            current = match fields.get("#1") {
                Some(ProtobufField::One(ProtobufValue::Message { fields })) => {
                    messages += 1;
                    Some(fields)
                }
                other => {
                    innermost = other;
                    None
                }
            };
        }
        // Chunks at depth 1..=99 decode as messages; the one at depth 100 does not.
        assert_eq!(messages, MAX_DEPTH_LIMIT - 1);
        assert!(matches!(
            innermost,
            Some(ProtobufField::One(ProtobufValue::Bytes { .. }))
        ));
    }

    #[test]
    fn serialized_json_matches_typescript_output() {
        // fixed32 0.1f, fixed64 NaN, then an empty length-delimited field.
        let buf = [
            tag(5, 5),
            0.1f32.to_le_bytes().to_vec(),
            tag(6, 1),
            vec![0, 0, 0, 0, 0, 0, 0xf8, 0x7f],
            len_delim(2, &[]),
        ]
        .concat();
        // What JSON.stringify(decodeProtobuf(buf)) printed for these bytes.
        let from_typescript = r##"{"grpcWeb":false,"byteLength":16,"frames":[{"byteLength":16,"fields":{"#5":{"kind":"fixed32","hex":"0xcdcccc3d","uint32":1036831949,"float":0.10000000149011612},"#6":{"kind":"fixed64","hex":"0x000000000000f87f","uint64":"9221120237041090560","double":null},"#2":{"kind":"string","value":""}}}]}"##;
        assert_eq!(
            serde_json::to_string(&decode(&buf)).unwrap(),
            from_typescript
        );
    }
}
