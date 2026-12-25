//! The `protobuf_decode` tool.

use std::borrow::Cow;

use rever_core::secret_scan::{mask_binary_body, mask_body_secrets, masked_request_body};
use rever_core::traffic::{Headers, TrafficStore};
use rever_formats::protobuf_decode::{ProtobufDecodeOptions, decode_protobuf};
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef, ToolRegistry};
use rever_tools_api::utils::{ToolResult, err, ok};
use serde_json::{Value, json};

use crate::args::validate;
use crate::js::{base64_bytes, hex_bytes, js_trim, json_stringify};
use crate::traffic;

/// The bytes of a grpc-web-text body. The server writes it in pieces, each base64 with a
/// padding of its own, so the padding does not end it.
fn web_text_bytes(text: &[u8]) -> Vec<u8> {
    text.split(|byte| *byte == b'=')
        .flat_map(|piece| base64_bytes(piece.iter().map(|byte| u16::from(*byte))))
        .collect()
}

/// One body of a captured call.
struct Body {
    of: &'static str,
    bytes: Vec<u8>,
    /// The store has only the start of it.
    cut: bool,
    /// It may hold a secret the caller is not to see.
    hidden: bool,
}

/// The bodies of a captured call, the response first: gRPC calls carry both.
fn bodies_of_request(store: &TrafficStore, request_id: &str) -> Result<Vec<Body>, String> {
    let Some(entry) = store.get(request_id) else {
        return Err(format!("unknown requestId: {request_id}"));
    };
    let body = |of, text: &Option<String>, base64: Option<bool>, cut, headers: &Option<Headers>| {
        let text = text.as_deref().filter(|text| !text.is_empty())?;
        let mut bytes = if base64 == Some(true) {
            base64_bytes(text.encode_utf16())
        } else {
            text.as_bytes().to_vec()
        };
        let is_web_text = |(name, value): (&String, &String)| {
            name.eq_ignore_ascii_case("content-type")
                && value.to_ascii_lowercase().contains("grpc-web-text")
        };
        if headers.iter().flatten().any(is_web_text) {
            bytes = web_text_bytes(&bytes);
        }
        Some(Body {
            of,
            bytes,
            cut: cut == Some(true),
            hidden: false,
        })
    };
    let response = body(
        "response",
        &entry.response_body,
        entry.response_body_base64,
        entry.response_body_truncated,
        &entry.response_headers,
    );
    let request = body(
        "request",
        &entry.request_post_data,
        entry.request_post_data_base64,
        entry.request_post_data_truncated,
        &entry.request_headers,
    );
    // A caller outside the app sees no more of a request here than in get_request.
    let hidden = rever_tools_api::caller::is_external()
        && matches!(masked_request_body(entry), Some(Cow::Owned(_)));
    let request = request.map(|request| Body { hidden, ..request });
    let bodies: Vec<Body> = response.into_iter().chain(request).collect();
    if bodies.is_empty() {
        return Err(
            "that request has no captured body (try get_request first, or pass data + encoding)"
                .into(),
        );
    }
    Ok(bodies)
}

/// The decoded fields of a captured body as a caller outside the app may see them, by the
/// rule for a body in get_request: a text without its secrets, and no bytes that hold one.
fn mask_fields(decoded: &mut Value) {
    match decoded {
        Value::Object(map) => {
            let bytes = map.get("base64").and_then(Value::as_str);
            if bytes.is_some_and(|bytes| matches!(mask_binary_body(bytes), Cow::Owned(_))) {
                map.insert("base64".into(), "****".into());
                map.insert("hex".into(), "****".into());
            }
            for key in ["value", "trailerText"] {
                if let Some(Value::String(text)) = map.get_mut(key)
                    && let Cow::Owned(masked) = mask_body_secrets(text)
                {
                    *text = masked;
                }
            }
            map.values_mut().for_each(mask_fields);
        }
        Value::Array(items) => items.iter_mut().for_each(mask_fields),
        _ => {}
    }
}

fn protobuf_decode(ctx: &ToolContext, args: &Value) -> ToolResult {
    let text = |name: &str| args.get(name).and_then(Value::as_str);
    let bodies = if let Some(data) = text("data") {
        let data = js_trim(data);
        let bytes = match text("encoding") {
            Some("hex") => hex_bytes(data.encode_utf16()),
            _ => web_text_bytes(data.as_bytes()),
        };
        if bytes.is_empty() {
            return err("data decoded to zero bytes — wrong encoding?");
        }
        vec![Body {
            of: "data",
            bytes,
            cut: false,
            hidden: false,
        }]
    } else if let Some(request_id) = text("requestId").filter(|id| !id.is_empty()) {
        match bodies_of_request(&traffic(ctx), request_id) {
            Ok(bodies) => bodies,
            Err(message) => return err(message),
        }
    } else {
        return err("pass either requestId or data");
    };

    let options = ProtobufDecodeOptions {
        grpc_web: args.get("grpcWeb").and_then(Value::as_bool),
        ..Default::default()
    };
    let decoded = |body: &Body| {
        if body.hidden {
            return json!({ "error": "not shown: this body may hold a secret" });
        }
        let mut out = json!(decode_protobuf(&body.bytes, options));
        if body.cut {
            out["truncated"] = true.into();
        }
        out
    };
    let mut result = decoded(&bodies[0]);
    if bodies[0].of != "data" {
        result["body"] = bodies[0].of.into();
    }
    if let Some(second) = bodies.get(1) {
        result[second.of] = decoded(second);
    }
    // The bytes of `data` are the caller's own.
    if rever_tools_api::caller::is_external() && text("data").is_none() {
        mask_fields(&mut result);
    }
    result["legend"] = json!(
        "Keys are #<field-number>. kind: varint (value = raw, signed = zigzag) | fixed32/fixed64 (uint + float/double) | message (nested) | string | bytes. A varint may really be a bool or an enum."
    );
    ok(json_stringify(&result, true))
}

pub struct ProtobufDecode;

impl Tool for ProtobufDecode {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "protobuf_decode",
            "Decode an opaque protobuf / gRPC-web body into a field-number → value structure without a .proto schema (the `protoc --decode_raw` equivalent). Pass a captured requestId or raw bytes as base64/hex. For a requestId the answer is the response body, with the request body under `request`; `body` says which one it is when there is only one. gRPC framing (1-byte flag + 4-byte big-endian length, including gRPC-web-text base64) is detected and stripped automatically: a frame with flag 0x80 is the trailer, one with flag 0x01 is compressed and not unpacked. Keys are `#<field-number>`; length-delimited values are shown as a nested message, a string, or raw bytes, and varints carry both the raw and the zigzag-signed reading.",
            json!({
                "type": "object",
                "properties": {
                    "requestId": {
                        "description": "Captured request whose body is protobuf / gRPC-web",
                        "type": "string"
                    },
                    "data": {
                        "description": "Raw body bytes (alternative to requestId)",
                        "type": "string"
                    },
                    "encoding": {
                        "description": "How `data` is encoded (default: base64)",
                        "type": "string",
                        "enum": ["base64", "hex"]
                    },
                    "grpcWeb": {
                        "description": "Force (true) or skip (false) gRPC frame parsing. Auto-detected when omitted.",
                        "type": "boolean"
                    }
                },
                "$schema": "http://json-schema.org/draft-07/schema#"
            }),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            match validate(&self.def(), &args) {
                Ok(()) => protobuf_decode(ctx, &args),
                Err(invalid) => invalid,
            }
        })
    }
}

pub fn register(registry: &mut ToolRegistry) {
    registry.register(ProtobufDecode);
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use rever_core::traffic::RequestPatch;

    use super::*;
    use crate::testing::{request, run, store};

    // Field 1 varint 150, field 2 "testing", field 3 nested {1: 42}, field 5
    // fixed32 1.5, field 6 fixed64 2.5, field 7 bytes 00 ff.
    const MESSAGE: &str = "CJYBEgd0ZXN0aW5nGgIIKi0AAMA/MQAAAAAAAARAOgIA/w==";
    // The same message as a gRPC data frame, followed by a trailer frame.
    const GRPC: &str =
        "AAAAACIIlgESB3Rlc3RpbmcaAggqLQAAwD8xAAAAAAAABEA6AgD/gAAAABBncnBjLXN0YXR1czogMA0K";
    const LEGEND: &str = "\"legend\": \"Keys are #<field-number>. kind: varint (value = raw, signed = zigzag) | fixed32/fixed64 (uint + float/double) | message (nested) | string | bytes. A varint may really be a bool or an enum.\"\n}";

    async fn decode(ctx: &ToolContext, args: Value) -> (bool, String) {
        run(&ProtobufDecode, ctx, args).await
    }

    fn body(
        id: &str,
        response: Option<&str>,
        base64: bool,
        post_data: Option<&str>,
    ) -> RequestPatch {
        RequestPatch {
            response_body: response.map(str::to_owned),
            response_body_base64: base64.then_some(true),
            request_post_data: post_data.map(str::to_owned),
            ..request(id, "https://api.test/grpc")
        }
    }

    /// The same with a request body that is no text, which the store keeps as base64.
    fn binary_request(patch: RequestPatch) -> RequestPatch {
        RequestPatch {
            request_post_data_base64: Some(true),
            ..patch
        }
    }

    #[tokio::test]
    async fn decodes_base64_data_into_fields_and_appends_legend() {
        // The text the TypeScript tool returned for the same call.
        let expected = r##"{
  "grpcWeb": false,
  "byteLength": 34,
  "frames": [
    {
      "byteLength": 34,
      "fields": {
        "#1": {
          "kind": "varint",
          "value": 150,
          "signed": 75
        },
        "#2": {
          "kind": "string",
          "value": "testing"
        },
        "#3": {
          "kind": "message",
          "fields": {
            "#1": {
              "kind": "varint",
              "value": 42,
              "signed": 21
            }
          }
        },
        "#5": {
          "kind": "fixed32",
          "hex": "0x0000c03f",
          "uint32": 1069547520,
          "float": 1.5
        },
        "#6": {
          "kind": "fixed64",
          "hex": "0x0000000000000440",
          "uint64": "4612811918334230528",
          "double": 2.5
        },
        "#7": {
          "kind": "bytes",
          "base64": "AP8=",
          "hex": "00ff",
          "length": 2
        }
      }
    }
  ],
  "legend": "Keys are #<field-number>. kind: varint (value = raw, signed = zigzag) | fixed32/fixed64 (uint + float/double) | message (nested) | string | bytes. A varint may really be a bool or an enum."
}"##;
        let ctx = ToolContext::for_tests();
        let (failed, text) = decode(&ctx, json!({ "data": MESSAGE })).await;
        assert!(!failed);
        assert_eq!(text, expected);
    }

    #[tokio::test]
    async fn accepts_hex_encoding_and_surrounding_whitespace() {
        let ctx = ToolContext::for_tests();
        let (_, from_base64) = decode(&ctx, json!({ "data": MESSAGE })).await;
        let hex = "0896011207 74657374696e67 1a02082a 2d0000c03f 310000000000000440 3a0200ff"
            .replace(' ', "");
        let padded = format!("\u{feff}{hex} \n");
        let (failed, from_hex) = decode(&ctx, json!({ "data": padded, "encoding": "hex" })).await;
        assert!(!failed);
        assert_eq!(from_hex, from_base64);
        let padded = format!("  {MESSAGE}\n");
        assert_eq!(decode(&ctx, json!({ "data": padded })).await.1, from_base64);
    }

    #[tokio::test]
    async fn floats_print_the_way_javascript_prints_them() {
        // Doubles 1, 1e21, 1e-7, NaN, 1e16; float 0.1.
        let data = "MQAAAAAAAPA/MVDv4tbkGktEMUivvJry13o+MQAAAAAAAPh/MQCA4Dd5w0FDLc3MzD0=";
        let ctx = ToolContext::for_tests();
        let (failed, text) = decode(&ctx, json!({ "data": data })).await;
        assert!(!failed);
        let doubles: Vec<&str> = text
            .lines()
            .filter_map(|line| line.trim().strip_prefix("\"double\": "))
            .collect();
        assert_eq!(doubles, ["1", "1e+21", "1e-7", "null", "10000000000000000"]);
        assert!(text.contains("\"float\": 0.10000000149011612\n"));
    }

    #[tokio::test]
    async fn strips_grpc_frames_automatically_and_shows_trailer_as_text() {
        let ctx = ToolContext::for_tests();
        let (failed, text) = decode(&ctx, json!({ "data": GRPC })).await;
        assert!(!failed);
        assert!(text.starts_with("{\n  \"grpcWeb\": true,\n  \"byteLength\": 60,\n  \"frames\": [\n    {\n      \"byteLength\": 34,\n      \"flag\": 0,\n      \"fields\": {"));
        assert!(text.contains("    {\n      \"byteLength\": 16,\n      \"flag\": 128,\n      \"trailer\": true,\n      \"trailerText\": \"grpc-status: 0\\r\\n\"\n    }\n  ],\n"));
        assert!(text.ends_with(LEGEND));
    }

    #[tokio::test]
    async fn grpc_web_arg_forces_or_disables_frame_parsing() {
        let ctx = ToolContext::for_tests();
        let (failed, forced) = decode(&ctx, json!({ "data": MESSAGE, "grpcWeb": true })).await;
        assert!(!failed);
        assert_eq!(
            forced,
            format!(
                "{{\n  \"grpcWeb\": false,\n  \"byteLength\": 34,\n  \"frames\": [\n    {{\n      \"byteLength\": 34,\n      \"error\": \"not a valid sequence of gRPC frames (1-byte flag + 4-byte big-endian length)\"\n    }}\n  ],\n  {LEGEND}"
            )
        );
        let (_, skipped) = decode(&ctx, json!({ "data": GRPC, "grpcWeb": false })).await;
        assert_eq!(
            skipped,
            format!(
                "{{\n  \"grpcWeb\": false,\n  \"byteLength\": 60,\n  \"frames\": [\n    {{\n      \"byteLength\": 60,\n      \"error\": \"zero field number\"\n    }}\n  ],\n  {LEGEND}"
            )
        );
    }

    #[tokio::test]
    async fn zero_decoded_bytes_suggest_wrong_encoding() {
        let ctx = ToolContext::for_tests();
        for args in [
            json!({ "data": "" }),
            json!({ "data": "!!!" }),
            json!({ "data": "zz", "encoding": "hex" }),
        ] {
            assert_eq!(
                decode(&ctx, args).await,
                (
                    true,
                    "data decoded to zero bytes — wrong encoding?".to_owned()
                )
            );
        }
    }

    #[tokio::test]
    async fn wrong_encoding_parses_only_what_was_read() {
        // Base64 text read as hex: "AAAAAC" is three zero bytes, then "II" stops it.
        let ctx = ToolContext::for_tests();
        let (failed, text) = decode(&ctx, json!({ "data": GRPC, "encoding": "hex" })).await;
        assert!(!failed);
        assert!(text.contains("\"byteLength\": 3,\n      \"error\": \"truncated varint\""));
    }

    #[tokio::test]
    async fn rejects_when_neither_data_nor_request_id() {
        let ctx = ToolContext::for_tests();
        for args in [json!({}), json!({ "requestId": "" })] {
            assert_eq!(
                decode(&ctx, args).await,
                (true, "pass either requestId or data".to_owned())
            );
        }
    }

    #[tokio::test]
    async fn data_takes_precedence_over_request_id() {
        let ctx = ToolContext::for_tests();
        store(&ctx, body("pb1", Some(GRPC), true, None));
        let (failed, text) = decode(&ctx, json!({ "data": "", "requestId": "pb1" })).await;
        assert!(failed);
        assert_eq!(text, "data decoded to zero bytes — wrong encoding?");
    }

    #[tokio::test]
    async fn uses_response_body_first_then_request_body() {
        let ctx = ToolContext::for_tests();
        store(
            &ctx,
            binary_request(body("pb1", Some(GRPC), true, Some("CJYB"))),
        );
        store(
            &ctx,
            body(
                "pb2",
                Some("\u{8}\u{5}\u{12}\u{6}안녕"),
                false,
                Some("ignored"),
            ),
        );
        store(&ctx, binary_request(body("pb3", None, false, Some("CJYB"))));

        let parsed = |text: &str| -> Value { serde_json::from_str(text).unwrap() };
        let (_, from_data) = decode(&ctx, json!({ "data": GRPC })).await;
        let (failed, both) = decode(&ctx, json!({ "requestId": "pb1" })).await;
        assert!(!failed);
        let (from_data, both) = (parsed(&from_data), parsed(&both));
        assert_eq!(both["frames"], from_data["frames"]);
        assert_eq!(both["body"], "response");
        // The request of the same call is in the same answer.
        assert_eq!(both["request"]["frames"][0]["fields"]["#1"]["value"], 150);

        // A body whose bytes are UTF-8 is in the store as text.
        let (failed, text) = decode(&ctx, json!({ "requestId": "pb2" })).await;
        assert!(!failed);
        assert!(text.contains("\"byteLength\": 10,"), "{text}");
        assert!(text.contains("\"value\": 5,"), "{text}");
        assert!(text.contains("\"value\": \"안녕\""), "{text}");

        let (failed, text) = decode(&ctx, json!({ "requestId": "pb3" })).await;
        assert!(!failed);
        assert_eq!(
            text,
            format!(
                "{{\n  \"grpcWeb\": false,\n  \"byteLength\": 3,\n  \"frames\": [\n    {{\n      \"byteLength\": 3,\n      \"fields\": {{\n        \"#1\": {{\n          \"kind\": \"varint\",\n          \"value\": 150,\n          \"signed\": 75\n        }}\n      }}\n    }}\n  ],\n  \"body\": \"request\",\n  {LEGEND}"
            )
        );
    }

    #[tokio::test]
    async fn a_grpc_web_call_shows_its_messages_its_trailer_and_its_request() {
        // A grpc-web-text body as a server streams it: each piece base64 of its own.
        let (data, trailer) = GRPC.split_at(52);
        let short = "AAAAAAIIBQ==";
        let ctx = ToolContext::for_tests();
        let headers = |name: &str| {
            let value = "application/grpc-web-text+proto; charset=utf-8".to_owned();
            Some([(name.to_owned(), value)].into_iter().collect())
        };
        let streamed = format!("{short}{data}{trailer}");
        // As text, and as the store keeps a body whose type is no text: base64 once more.
        let twice = STANDARD.encode(&streamed);
        for (id, stored, base64) in [("text", &streamed, false), ("twice", &twice, true)] {
            store(
                &ctx,
                RequestPatch {
                    response_headers: headers("Content-Type"),
                    request_headers: headers("content-type"),
                    ..body(id, Some(stored.as_str()), base64, Some(short))
                },
            );
            let (failed, text) = decode(&ctx, json!({ "requestId": id })).await;
            assert!(!failed);
            let answer: Value = serde_json::from_str(&text).unwrap();
            let frames = answer["frames"].as_array().unwrap();
            assert_eq!(frames.len(), 3, "{text}");
            assert_eq!(frames[0]["fields"]["#1"]["value"], 5);
            assert_eq!(frames[1]["fields"]["#2"]["value"], "testing");
            assert_eq!(frames[2]["trailerText"], "grpc-status: 0\r\n");
            let request = &answer["request"]["frames"][0];
            assert_eq!(request["fields"]["#1"]["value"], 5);
        }
        let (_, text) = decode(&ctx, json!({ "data": streamed })).await;
        assert!(text.contains("grpc-status: 0"), "{text}");
    }

    #[tokio::test]
    async fn a_request_with_a_secret_is_not_decoded_for_a_caller_outside() {
        use rever_tools_api::caller::as_external;

        let ctx = ToolContext::for_tests();
        // A field with a JSON text, beside a byte that is no text.
        let secret = STANDARD.encode(b"\x0a\x15{\"password\":\"s3cr3t\"}\x12\x01\xff");
        for (id, sent, shown) in [("secret", secret.as_str(), false), ("plain", "CJYB", true)] {
            for response in [Some(GRPC), None] {
                store(&ctx, binary_request(body(id, response, true, Some(sent))));
                let args = json!({ "requestId": id });
                let (_, outside) = as_external(decode(&ctx, args.clone())).await;
                assert_eq!(outside.contains("not shown"), !shown, "{outside}");
                assert!(!outside.contains("s3cr3t"), "{outside}");
                let (_, inside) = decode(&ctx, args).await;
                assert!(!inside.contains("not shown"), "{inside}");
                assert_eq!(inside.contains("s3cr3t"), !shown, "{inside}");
            }
        }
    }

    #[tokio::test]
    async fn a_body_that_was_cut_says_so() {
        let ctx = ToolContext::for_tests();
        store(
            &ctx,
            RequestPatch {
                response_body_truncated: Some(true),
                ..body("cut", Some(&GRPC[..40]), true, None)
            },
        );
        let (_, text) = decode(&ctx, json!({ "requestId": "cut" })).await;
        assert!(text.contains("\"truncated\": true"), "{text}");
    }

    #[tokio::test]
    async fn requests_without_body_and_unknown_requests_are_errors() {
        let ctx = ToolContext::for_tests();
        store(&ctx, body("pb4", None, false, None));
        store(&ctx, body("pb5", Some(""), false, Some("")));
        let no_body =
            "that request has no captured body (try get_request first, or pass data + encoding)";
        for id in ["pb4", "pb5"] {
            assert_eq!(
                decode(&ctx, json!({ "requestId": id })).await,
                (true, no_body.to_owned())
            );
        }
        assert_eq!(
            decode(&ctx, json!({ "requestId": "nope" })).await,
            (true, "unknown requestId: nope".to_owned())
        );
    }

    #[tokio::test]
    async fn an_outside_caller_reads_a_captured_body_without_its_secrets() {
        let field = |number: u8, value: &[u8]| {
            let mut field = vec![number << 3 | 2, u8::try_from(value.len()).unwrap()];
            field.extend(value);
            field
        };
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJtYWRlLXVwIn0.c2lnbmF0dXJl";
        let in_bytes = [&b"\0"[..], br#"{"password":"hunter2"}"#, b"\xff"].concat();
        let body_bytes = [
            field(1, b"made-up name"),
            field(2, jwt.as_bytes()),
            field(3, &field(1, br#"{"password":"hunter2","page":3}"#)),
            field(4, &in_bytes),
            field(5, b"https://a.test/cb?token=s3cr3t-value&page=1"),
        ]
        .concat();
        let hex: String = body_bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let ctx = ToolContext::for_tests();
        let base64 = STANDARD.encode(&body_bytes);
        store(&ctx, body("pb7", Some(&base64), true, None));
        let args = json!({ "requestId": "pb7" });
        let (_, whole) = decode(&ctx, args.clone()).await;
        let (failed, shown) = rever_tools_api::caller::as_external(decode(&ctx, args)).await;
        let own = json!({ "data": hex, "encoding": "hex" });
        let (_, of_its_own) = rever_tools_api::caller::as_external(decode(&ctx, own)).await;
        assert!(!failed);
        let secrets = [jwt, "hunter2", "68756e74657232", "s3cr3t-value"];
        for secret in secrets {
            assert!(whole.contains(secret), "{secret}: {whole}");
            assert!(of_its_own.contains(secret), "{secret}");
            assert!(!shown.contains(secret), "{secret}: {shown}");
        }
        // The rest stays to work with.
        for kept in ["made-up name", "page", "https://a.test/cb"] {
            assert!(shown.contains(kept), "{kept}: {shown}");
        }
    }

    #[tokio::test]
    async fn mistyped_args_return_validation_error() {
        let ctx = ToolContext::for_tests();
        let args = json!({ "data": 5, "encoding": "utf8", "grpcWeb": "yes", "requestId": 1 });
        let (failed, text) = decode(&ctx, args).await;
        assert!(failed);
        assert!(
            text.starts_with(
                "Input validation error: Invalid arguments for tool protobuf_decode: ["
            )
        );
        let messages: Vec<&str> = text
            .lines()
            .filter_map(|line| line.trim().strip_prefix("\"message\": "))
            .collect();
        assert_eq!(
            messages,
            [
                "\"Invalid input: expected string, received number\"",
                "\"Invalid input: expected string, received number\"",
                "\"Invalid option: expected one of \\\"base64\\\"|\\\"hex\\\"\"",
                "\"Invalid input: expected boolean, received string\"",
            ]
        );
    }
}
