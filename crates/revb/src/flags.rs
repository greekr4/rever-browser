use serde_json::{Value, json};

pub fn parse(schema: &Value, argv: &[String]) -> Result<Value, String> {
    let mut out = json!({});
    let props = &schema["properties"];
    let mut args = argv.iter().peekable();
    while let Some(arg) = args.next() {
        let flag = arg.strip_prefix("--").unwrap_or_default();
        let (key, inline) = flag
            .split_once('=')
            .map_or((flag, None), |(key, v)| (key, Some(v)));
        let Some(prop) = props.get(key) else {
            let keys = props
                .as_object()
                .into_iter()
                .flat_map(|p| p.keys())
                .map(|k| format!("--{k}"))
                .collect::<Vec<_>>();
            let known = if keys.is_empty() {
                "no arguments".into()
            } else {
                keys.join(" ")
            };
            return Err(format!("unknown argument {arg}. This tool takes: {known}"));
        };
        let raw = match inline {
            Some(value) => value,
            None if prop["type"] == "boolean"
                && !matches!(args.peek().map(|v| v.as_str()), Some("true" | "false")) =>
            {
                "true"
            }
            None => args
                .next()
                .ok_or_else(|| format!("--{key} needs a value"))?,
        };
        if cfg!(windows) && std::env::var_os("MSYSTEM").is_some() && is_drive_path(raw) {
            eprintln!(
                "[revb] warning: --{key} is {raw}. Git Bash makes a path of Windows out of a value \
                 that starts with /. To keep it as it is, write the arguments as JSON."
            );
        }
        // Only an argument that can hold a list or an object is read as JSON: `[data-a="b"]`
        // is a selector for one that takes a text, and `{{7*7}}` one of a list of texts.
        let open = |bracket: char| raw.trim_start().starts_with(bracket);
        let is_json = match prop["type"].as_str() {
            Some("array") => open('[') || (open('{') && prop["items"]["type"] != "string"),
            Some("object") => open('[') || open('{'),
            Some(_) => false,
            None => prop.get("anyOf").is_none() && (open('[') || open('{')),
        };
        if is_json {
            out[key] = serde_json::from_str(raw).map_err(|_| format!("--{key} takes JSON"))?;
        } else if prop["type"] == "array" {
            if out.get(key).is_none() {
                out[key] = json!([]);
            }
            out[key]
                .as_array_mut()
                .ok_or_else(|| format!("--{key} takes an array"))?
                .push(typed(raw, &prop["items"], key)?);
        } else {
            out[key] = typed(raw, prop, key)?;
        }
    }
    Ok(out)
}

/// `C:/a`, which is how Git Bash hands on what was written as `/c/a` or, in front of its own
/// folder, as `/a`. What was meant as part of an address looks the same.
fn is_drive_path(raw: &str) -> bool {
    matches!(raw.as_bytes(), [drive, b':', b'/', ..] if drive.is_ascii_alphabetic())
}

fn typed(raw: &str, prop: &Value, key: &str) -> Result<Value, String> {
    match prop["type"].as_str() {
        Some("boolean") => raw
            .parse::<bool>()
            .map(Value::Bool)
            .map_err(|_| format!("--{key} is a boolean: write --{key} or --{key}=false")),
        Some("integer" | "number") => {
            let number = raw
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|n| n.is_finite())
                .ok_or_else(|| format!("--{key} needs a number"))?;
            if number.fract() == 0.0 && number.abs() <= 9_007_199_254_740_991.0 {
                Ok(json!(number as i64))
            } else if prop["type"] == "integer" {
                Err(format!("--{key} needs an integer"))
            } else {
                Ok(json!(number))
            }
        }
        _ => Ok(json!(raw)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_that_git_bash_made_is_told_from_an_address() {
        for (value, made) in [
            ("C:/Program Files/Git/api", true),
            ("a:/path", true),
            ("/api", false),
            ("https://a.test/x", false),
            ("ab:/x", false),
            ("c:", false),
            ("", false),
        ] {
            assert_eq!(is_drive_path(value), made, "{value}");
        }
    }

    #[test]
    fn follows_the_schema_and_explains_bad_arguments() {
        let schema = json!({"properties":{
            "url":{"type":"string"}, "full":{"type":"boolean"},
            "tab":{"type":"integer"},"ratio":{"type":"number"},
            "hosts":{"type":"array","items":{"type":"string"}}, "filter":{"type":"object"},
            "any":{"description":"any JSON"}, "ref":{"anyOf":[{"type":"integer"},{"type":"string"}]}
        }});
        let flags = |s: &str| {
            parse(
                &schema,
                &s.split_whitespace().map(String::from).collect::<Vec<_>>(),
            )
        };
        assert_eq!(
            flags("--url http://x --tab=2 --ratio 0.5 --full").unwrap(),
            json!({"url":"http://x","tab":2,"ratio":0.5,"full":true})
        );
        assert_eq!(flags("--full=false").unwrap(), json!({"full":false}));
        assert_eq!(
            flags("--hosts a.test --hosts b.test").unwrap(),
            flags(r#"--hosts ["a.test","b.test"]"#).unwrap()
        );
        assert_eq!(
            flags(r#"--filter {"a":1}"#).unwrap(),
            json!({"filter":{"a":1}})
        );
        assert_eq!(flags("--any [1,2]").unwrap(), json!({"any":[1,2]}));
        assert_eq!(
            flags(r#"--hosts {{7*7}} --hosts {"$ne":null}"#).unwrap(),
            json!({"hosts":["{{7*7}}", r#"{"$ne":null}"#]})
        );
        // A text stays the text it is, whatever it looks like.
        for text in [r#"[data-test="buy"]"#, "[a-z]+Token", "[1,2]", "{}", "1.10"] {
            assert_eq!(
                flags(&format!("--url {text}")).unwrap(),
                json!({ "url": text })
            );
            assert_eq!(
                flags(&format!("--ref={text}")).unwrap(),
                json!({ "ref": text })
            );
        }
        for (bad, message) in [
            ("--nope 1", "--url"),
            ("--full yes", "yes"),
            ("--tab 1.5", "--tab"),
            ("--full=maybe", "--full"),
            ("--url", "--url needs a value"),
            ("--filter {oops", "--filter"),
        ] {
            assert!(flags(bad).unwrap_err().contains(message));
        }
    }
}
