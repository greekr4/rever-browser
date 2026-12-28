//! Errors of a database that come with a character that breaks a query, and only with it.
//!
//! A word like `syntax error` is no sign of a database: a search box with a parser of its
//! own says it too. So a signature names a database or a driver or has the exact form of
//! the error of one, and it counts only when it comes each time the breaking character is
//! sent and not when the same call is sent without it. What the page of the captured call
//! says already (a footer that names its database) is no error.

use std::collections::BTreeSet;
use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;
use rever_core::traffic::TrafficStore;
use rever_tools_http::{RequestSpec, SendOutcome, send};
use serde_json::{Value, json};

use crate::common::random_nonce;

/// SQL databases and their drivers by name, then the errors that do not name one.
pub static SQL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)mysql|mariadb|postgres|psql|psycopg|npgsql|sqlite|jdbc|odbc|mssql|sql server",
        r"|sqlalchemy|pdoexception|sqlexception|sqlsyntaxerror|clickhouse|db::exception",
        r"|(?:programming|operational|integrity)error|\b(?:ora|pls)-\d{5}\b",
        r"|\bsqlstate\W{0,3}\w{5}|\bsqlcode\b|dynamic sql error",
        r"|error in your sql syntax|bad sql grammar|syntax error in sql statement",
        r#"|sql syntax error: |sql compilation error|syntax error: encountered ""#,
        r"|syntax error: unclosed string literal at \[",
        r#"|\bnear "[^"]{0,200}": syntax error|unrecognized token: ""#,
        r#"|syntax error at or near "|unterminated quoted string at or near ""#,
        r"|unclosed quotation mark after the character string '|incorrect syntax near ['\x22]",
        r"|syntax error[^.]{0,40} in query expression",
    ))
    .expect("valid")
});

/// Mongo and Neo4j with their drivers by name, then the errors that do not name one.
pub static NOSQL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)neo4j|cypher|neo\.(?:client|database|transient)error|pymongo|mongo(?:db|ose|\w*error)",
        r"|bson\.?errors?|casterror|\be11000\b|\$where",
        r"|syntaxerror: unterminated string literal|\(line \d+, column \d+ \(offset: \d+\)\)",
    ))
    .expect("valid")
});

/// Errors of a full text search that got the character as a word to look for. The query
/// took it as a value, so it is no injection although a database says it.
static SEARCH_WORDS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)fts\d: syntax error|malformed match expression|syntax error in tsquery")
        .expect("valid")
});

/// `body` with its quotes as the database wrote them, whatever page or JSON they are in.
fn unescaped(body: &str) -> String {
    let mut text = body.to_owned();
    for (written, meant) in [
        ("&quot;", "\""),
        ("&#34;", "\""),
        ("&#034;", "\""),
        ("\\u0022", "\""),
        ("\\\"", "\""),
        ("&#39;", "'"),
        ("&#039;", "'"),
        ("&#x27;", "'"),
        ("&apos;", "'"),
        ("\\u0027", "'"),
    ] {
        text = text.replace(written, meant);
    }
    text
}

/// What `signature` finds in an answer, without the text that the error quotes.
fn signs(signature: &Regex, body: &str) -> BTreeSet<String> {
    static QUOTED: LazyLock<Regex> = LazyLock::new(|| Regex::new("\"[^\"]+\"").expect("valid"));
    let text = unescaped(body);
    if SEARCH_WORDS.is_match(&text) {
        return BTreeSet::new();
    }
    signature
        .find_iter(&text)
        .map(|sign| QUOTED.replace_all(sign.as_str(), "").to_lowercase())
        .collect()
}

/// The part of an answer a person has to see: around the first sign, else its start.
pub fn preview(signature: &Regex, body: &str) -> String {
    let text = unescaped(body);
    let from = signature.find(&text).map_or(0, |sign| {
        text[..sign.start()]
            .char_indices()
            .rev()
            .nth(29)
            .map_or(0, |(at, _)| at)
    });
    text[from..].chars().take(120).collect()
}

/// The answer that the captured call got, empty when it was not kept.
pub fn captured_answer(store: &TrafficStore, request_id: &str) -> String {
    let captured = store.get(request_id);
    captured
        .and_then(|call| call.response_body.clone())
        .unwrap_or_default()
}

/// When an error of a database comes.
#[derive(Debug)]
pub enum Comes {
    Never,
    /// Each time with the breaker and not without it: the value is part of the query.
    WithBreaker,
    /// With any other text too, and not in the captured answer: the value has no quotes
    /// around it, or its type is checked. Or the captured answer was not kept, or the page
    /// that finds nothing names the database. With that other text and its answer.
    WithAnyText(String, Box<SendOutcome>),
}

/// When an error that `signature` knows comes. `captured` is the answer the call got when
/// it was captured, and `spec` puts a text into the call. One request, and up to two more
/// when the first answer has a sign: without the breaker, and with it again.
pub async fn when(
    breaker: &str,
    nonce: &str,
    signature: &Regex,
    captured: &str,
    timeout: Duration,
    spec: impl Fn(&str) -> Result<RequestSpec, String>,
    results: &mut Vec<Value>,
) -> Result<Comes, String> {
    let mut asked = |context: &str, out: &SendOutcome| {
        results.push(json!({
            "context": context,
            "status": out.status,
            "preview": preview(signature, &out.body),
        }));
        signs(signature, &out.body)
    };
    let out = send(&spec(&format!("{nonce}{breaker}"))?, timeout).await;
    let mut found = asked("error", &out);
    let shown = signs(signature, captured);
    found.retain(|sign| !shown.contains(sign));
    if found.is_empty() {
        return Ok(Comes::Never);
    }
    // New texts, so that a stored value cannot fail as one that is there already.
    let other = random_nonce();
    let out = send(&spec(&other)?, timeout).await;
    let without = asked("control", &out);
    if out.silent() && without.is_empty() {
        // Nobody knows what the page says without the breaker.
        return Ok(Comes::Never);
    }
    found.retain(|sign| !without.contains(sign));
    if found.is_empty() {
        return Ok(Comes::WithAnyText(other, Box::new(out)));
    }
    let out = send(&spec(&format!("{}{breaker}", random_nonce()))?, timeout).await;
    let again = asked("error", &out);
    Ok(if found.iter().any(|sign| again.contains(sign)) {
        Comes::WithBreaker
    } else {
        Comes::Never
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_real_error_of_each_database_is_a_sign() {
        let real = [
            (
                "MySQL",
                "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''zq'''' at line 1",
            ),
            (
                "MariaDB",
                "(conn=52, no: 1064, SQLState: 42000) You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version for the right syntax to use near '''' at line 1",
            ),
            (
                "PostgreSQL",
                "ERROR:  unterminated quoted string at or near \"'zq''\"\nLINE 1: SELECT * FROM items WHERE name = 'zq''",
            ),
            (
                "PostgreSQL behind a driver",
                "error: syntax error at or near \"zq\"",
            ),
            ("SQLite", "unrecognized token: \"'zq''\""),
            ("SQLite", "near \"zq\": syntax error"),
            (
                "MSSQL",
                "Msg 105, Level 15, State 1, Line 1\nUnclosed quotation mark after the character string 'zq'.",
            ),
            ("MSSQL", "Incorrect syntax near 'zq'."),
            ("Oracle", "ORA-01756: quoted string not properly terminated"),
            (
                "SAP HANA",
                "sql syntax error: incorrect syntax near \"zq\": line 1 col 40",
            ),
            (
                "Derby",
                "Syntax error: Encountered \"zq\" at line 1, column 40.",
            ),
        ];
        for (database, error) in real {
            assert!(!signs(&SQL, error).is_empty(), "{database}: {error}");
            // As an API and as a page write it.
            let api = json!({ "error": error }).to_string();
            assert!(!signs(&SQL, &api).is_empty(), "{database}: {api}");
            let page = error.replace('"', "&quot;").replace('\'', "&#39;");
            assert!(!signs(&SQL, &page).is_empty(), "{database}: {page}");
        }
    }

    #[test]
    fn a_sign_is_the_same_whatever_text_the_error_quotes() {
        let error = |text: &str| signs(&SQL, &format!("near \"{text}\": syntax error"));
        assert_eq!(error("zq1"), error("zq2"));
        assert_ne!(error("zq1"), signs(&SQL, "unrecognized token: \"zq1\""));
    }

    #[test]
    fn a_word_that_any_parser_says_is_no_sign() {
        for error in [
            "Syntax error in your search: unclosed quotation at position 6",
            "syntax error, unexpected end of input",
            r#"{"error":"Unterminated string in JSON at position 12"}"#,
            "Unexpected token ' in JSON at position 4",
            "Invalid regular expression: /zq'/: Unmatched ')'",
            "Invalid user or password",
            "Welcome to the secure terminal",
            // A database that looked for the text took it as a value.
            r#"sqlite3.OperationalError: fts5: syntax error near "'""#,
            r#"PostgresError: syntax error in tsquery: "zq'""#,
        ] {
            assert!(signs(&SQL, error).is_empty(), "{error}");
            assert!(signs(&NOSQL, error).is_empty(), "{error}");
        }
    }

    #[test]
    fn a_real_error_of_mongo_or_neo4j_is_a_sign() {
        for error in [
            "Neo.ClientError.Statement.SyntaxError: Invalid input 'z'",
            "Invalid input '\"': expected whitespace (line 1, column 38 (offset: 37))",
            "MongoServerError: unknown operator: $where",
            "pymongo.errors.OperationFailure: unknown top level operator",
            "SyntaxError: unterminated string literal",
        ] {
            assert!(!signs(&NOSQL, error).is_empty(), "{error}");
        }
        assert!(signs(&NOSQL, "You have an error in your SQL syntax").is_empty());
    }

    #[test]
    fn a_preview_shows_the_error_and_not_the_start_of_the_page() {
        let page = format!("{}니다 SQLite error 1", "가".repeat(200));
        let shown = preview(&SQL, &page);
        assert!(shown.contains("SQLite error 1"), "{shown}");
        assert_eq!(preview(&SQL, "nothing here"), "nothing here");
    }
}
