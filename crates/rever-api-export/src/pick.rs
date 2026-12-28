//! `--fields` and `--limit` of `rever api call`: a part of a JSON answer instead of all of it.

use std::collections::{BTreeSet, VecDeque};

use rever_cli_spec::cli_spec::CliEffect;
use serde_json::Value;

/// The part of an answer that was asked for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pick {
    /// The names to keep. None keeps every name.
    pub fields: Vec<String>,
    /// How many entries of a list to keep.
    pub limit: Option<usize>,
}

impl Pick {
    /// What the options are called.
    pub const OPTIONS: [&str; 2] = ["fields", "limit"];

    pub fn is_all(&self) -> bool {
        self.fields.is_empty() && self.limit.is_none()
    }

    /// The part of `answer` to a call with this `effect`, and what there is to say of it.
    /// The names are taken as near to the top as all of them are found, with what leads to
    /// them. The limit is for each list that is in no other one. A read whose list is empty
    /// is kept whole when a field is nowhere, since an entry could have had it. Otherwise
    /// `Err` names the fields that are nowhere and the ones there are.
    pub fn of(
        &self,
        mut answer: Value,
        effect: CliEffect,
    ) -> Result<(Value, Option<String>), String> {
        let mut note = None;
        if !self.fields.is_empty() {
            let (mut deepest, mut unknown) = (0, Vec::new());
            for field in &self.fields {
                match level_of(&answer, field) {
                    Some(level) => deepest = deepest.max(level),
                    None => unknown.push(format!("{field:?}")),
                }
            }
            if unknown.is_empty() {
                self.trim(&mut answer, 0, deepest);
            } else {
                let found = lists(&mut answer);
                let empty = !found.is_empty() && found.iter().all(|entries| entries.is_empty());
                let (unknown, names) = (unknown.join(" and "), names_said(&answer));
                // A search without hits is no mistake. The answer of a write comes once, so
                // a wrong name in it has to be seen.
                if !(empty && effect == CliEffect::Read) {
                    return Err(format!("unknown field {unknown}. {names}"));
                }
                note = Some(format!(
                    "Not in this answer: {unknown}. {names} Its list is empty, so all of it is printed."
                ));
            }
        }
        if let Some(limit) = self.limit {
            let found = lists(&mut answer);
            if found.is_empty() {
                note = Some("There is no list to cut, so --limit changed nothing.".to_owned());
            }
            let mut cut = 0;
            for entries in found {
                cut += usize::from(entries.len() > limit);
                entries.truncate(limit);
            }
            // One of them can be a value and no list of results, such as a map section.
            if cut > 1 {
                note = Some(format!(
                    "--limit cut {cut} lists. Name the one that is meant with --fields to leave the others out."
                ));
            }
        }
        Ok((answer, note))
    }

    /// Leaves `value`, which is at `level`, the names that were asked for down to the level
    /// `deepest` and what leads to them. Whether anything is left.
    fn trim(&self, value: &mut Value, level: usize, deepest: usize) -> bool {
        match value {
            Value::Array(entries) => {
                let mut left = false;
                for entry in entries {
                    left |= self.trim(entry, level, deepest);
                }
                left
            }
            Value::Object(fields) => {
                fields.retain(|name, value| {
                    self.fields.contains(name)
                        || level < deepest && self.trim(value, level + 1, deepest)
                });
                !fields.is_empty()
            }
            _ => false,
        }
    }
}

/// The lists of `value` that are in no other list.
fn lists(value: &mut Value) -> Vec<&mut Vec<Value>> {
    match value {
        Value::Array(entries) => vec![entries],
        Value::Object(fields) => fields.values_mut().flat_map(lists).collect(),
        _ => Vec::new(),
    }
}

/// How many objects lead to the `name` in `value` that is nearest to the top.
fn level_of(value: &Value, name: &str) -> Option<usize> {
    match value {
        Value::Array(entries) => entries.iter().filter_map(|it| level_of(it, name)).min(),
        Value::Object(fields) if fields.contains_key(name) => Some(0),
        Value::Object(fields) => {
            let inside = fields.values().filter_map(|it| level_of(it, name)).min();
            inside.map(|level| level + 1)
        }
        _ => None,
    }
}

/// The names in `answer`, the ones near the top first.
fn names_said(answer: &Value) -> String {
    /// A map can have a name for each of thousands of ids.
    const NAMED: usize = 40;
    let (mut names, mut seen) = (Vec::new(), BTreeSet::new());
    let mut values = VecDeque::from([answer]);
    while let Some(value) = values.pop_front() {
        match value {
            Value::Array(entries) => values.extend(entries),
            Value::Object(fields) => {
                names.extend(fields.keys().filter(|name| seen.insert(*name)));
                values.extend(fields.values());
            }
            _ => {}
        }
    }
    let first: Vec<String> = names
        .iter()
        .take(NAMED)
        .map(|name| one_line(name))
        .collect();
    match names.len() {
        0 => "The answer has no names.".to_owned(),
        all if all > NAMED => format!(
            "The answer has {} and {} more.",
            first.join(", "),
            all - NAMED
        ),
        _ => format!("The answer has {}.", first.join(", ")),
    }
}

/// `text` on one line of a terminal: a name may hold any character.
pub(crate) fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use rstest::rstest;
    use serde_json::json;

    use super::*;

    fn pick(fields: &[&str], limit: Option<usize>) -> Pick {
        Pick {
            fields: fields.iter().map(|field| (*field).to_owned()).collect(),
            limit,
        }
    }

    #[rstest]
    #[case::of_an_object(
        &["name", "price"], None,
        json!({ "id": 7, "name": "Hat", "price": 3 }),
        json!({ "name": "Hat", "price": 3 })
    )]
    #[case::of_each_entry_of_a_list(
        &["name"], None,
        json!([{ "id": 7, "name": "Hat" }, { "id": 8 }]),
        json!([{ "name": "Hat" }, {}])
    )]
    #[case::of_each_entry_of_a_list_in_the_answer(
        &["name"], None,
        json!({ "total": 1, "items": [{ "id": 7, "name": "Hat" }], "tags": ["a"] }),
        json!({ "items": [{ "name": "Hat" }] })
    )]
    #[case::at_the_top_and_in_the_entries(
        &["name", "price"], None,
        json!({ "name": "Hats", "total": 1, "items": [{ "id": 7, "name": "Hat", "price": 3 }] }),
        json!({ "name": "Hats", "items": [{ "name": "Hat", "price": 3 }] })
    )]
    #[case::a_name_of_the_top_leaves_the_lists_out(
        &["id"], None,
        json!({ "id": 7, "reviews": [{ "id": 1 }], "tags": [] }),
        json!({ "id": 7 })
    )]
    #[case::a_list_by_its_name_is_whole(
        &["items"], None,
        json!({ "total": 1, "items": [{ "id": 7, "name": "Hat" }] }),
        json!({ "items": [{ "id": 7, "name": "Hat" }] })
    )]
    #[case::of_an_object_in_the_answer(
        &["name"], None,
        json!({ "code": 0, "data": { "id": 7, "name": "Hat" } }),
        json!({ "data": { "name": "Hat" } })
    )]
    #[case::of_a_list_deeper_in_the_answer(
        &["name"], Some(1),
        json!({ "code": 0, "data": { "items": [{ "id": 7, "name": "Hat" }, { "name": "Cap" }] } }),
        json!({ "data": { "items": [{ "name": "Hat" }] } })
    )]
    #[case::the_same_name_further_down_stays_out(
        &["name"], None,
        json!([{ "name": "Hat", "brand": { "name": "Acme" } }]),
        json!([{ "name": "Hat" }])
    )]
    #[case::a_limit_for_a_list_by_its_name(
        &["sizes"], Some(1),
        json!({ "items": [], "about": { "sizes": [1, 2] } }),
        json!({ "about": { "sizes": [1] } })
    )]
    #[case::a_limit_past_an_empty_list_nearer_to_the_top(
        &[], Some(1),
        json!({ "errors": [], "data": { "items": [1, 2, 3] } }),
        json!({ "errors": [], "data": { "items": [1] } })
    )]
    #[case::a_limit_past_another_list_nearer_to_the_top(
        &[], Some(1),
        json!({ "tags": ["a"], "data": { "items": [{ "sizes": [1, 2] }, 2] } }),
        json!({ "tags": ["a"], "data": { "items": [{ "sizes": [1, 2] }] } })
    )]
    #[case::the_first_entries(&[], Some(2), json!([1, 2, 3]), json!([1, 2]))]
    #[case::the_first_entries_of_a_list_in_the_answer(
        &[], Some(1),
        json!({ "total": 2, "items": [{ "id": 7 }, { "id": 8 }] }),
        json!({ "total": 2, "items": [{ "id": 7 }] })
    )]
    #[case::both(
        &["id"], Some(1),
        json!([{ "id": 7, "name": "Hat" }, { "id": 8, "name": "Cap" }]),
        json!([{ "id": 7 }])
    )]
    #[case::fewer_entries_than_the_limit(&[], Some(9), json!([1]), json!([1]))]
    fn a_part_of_the_answer_is_kept(
        #[case] fields: &[&str],
        #[case] limit: Option<usize>,
        #[case] answer: Value,
        #[case] kept: Value,
    ) {
        assert_eq!(
            pick(fields, limit).of(answer, CliEffect::Read),
            Ok((kept, None))
        );
    }

    #[rstest]
    #[case::an_object(
        json!({ "id": 7, "name": "Hat" }),
        r#"unknown field "title". The answer has id, name."#
    )]
    #[case::a_list(
        json!([{ "name": "Hat" }, { "id": 7 }]),
        r#"unknown field "title". The answer has name, id."#
    )]
    #[case::a_list_in_an_object(
        json!({ "total": 1, "items": [{ "name": "Hat" }] }),
        r#"unknown field "title". The answer has total, items, name."#
    )]
    #[case::a_number(json!(7), r#"unknown field "title". The answer has no names."#)]
    fn an_unknown_field_is_an_error_that_lists_the_known_ones(
        #[case] answer: Value,
        #[case] said: &str,
    ) {
        assert_eq!(
            pick(&["title"], None).of(answer, CliEffect::Read),
            Err(said.to_owned())
        );
    }

    #[rstest]
    #[case::a_search_without_hits(
        &["name"], json!({ "total": 0, "items": [] }),
        r#"Not in this answer: "name". The answer has total, items."#
    )]
    #[case::beside_a_name_that_is_there(
        &["total", "name"], json!({ "total": 0, "page": 1, "items": [] }),
        r#"Not in this answer: "name". The answer has total, page, items."#
    )]
    #[case::deeper_in_the_answer(
        &["name"], json!({ "code": 0, "data": { "items": [] } }),
        r#"Not in this answer: "name". The answer has code, data, items."#
    )]
    #[case::a_list(
        &["name", "id"], json!([]),
        r#"Not in this answer: "name" and "id". The answer has no names."#
    )]
    fn a_read_whose_list_is_empty_is_kept_whole(
        #[case] fields: &[&str],
        #[case] answer: Value,
        #[case] said: &str,
    ) {
        let note = format!("{said} Its list is empty, so all of it is printed.");
        assert_eq!(
            pick(fields, Some(1)).of(answer.clone(), CliEffect::Read),
            Ok((answer, Some(note)))
        );
    }

    #[rstest]
    #[case::the_answer_of_a_write(
        CliEffect::Write,
        json!({ "id": 991, "status": "created", "warnings": [] }),
        "The answer has id, status, warnings."
    )]
    #[case::nobody_knows_what_it_does(
        CliEffect::Unknown, json!({ "items": [] }), "The answer has items."
    )]
    #[case::a_read_with_an_entry_in_another_list(
        CliEffect::Read,
        json!({ "errors": [], "items": [{ "name": "Hat" }] }),
        "The answer has errors, items, name."
    )]
    fn an_empty_list_excuses_no_other_unknown_field(
        #[case] effect: CliEffect,
        #[case] answer: Value,
        #[case] said: &str,
    ) {
        assert_eq!(
            pick(&["nmae"], None).of(answer, effect),
            Err(format!("unknown field \"nmae\". {said}"))
        );
    }

    #[test]
    fn a_limit_that_cuts_more_than_one_list_says_so() {
        let answer = json!({ "items": [1, 2], "meta": { "bbox": [126.9, 37.4], "tags": ["a"] } });
        let of = |fields: &[&str]| pick(fields, Some(1)).of(answer.clone(), CliEffect::Read);
        let (kept, note) = of(&[]).expect("kept");
        assert_eq!(
            kept,
            json!({ "items": [1], "meta": { "bbox": [126.9], "tags": ["a"] } })
        );
        assert!(note.is_some_and(|note| note.starts_with("--limit cut 2 lists. ")));
        assert_eq!(of(&["items"]), Ok((json!({ "items": [1] }), None)));
    }

    #[rstest]
    #[case::none_in_the_answer(&[], json!({ "id": 7 }))]
    #[case::none_in_what_was_asked_for(&["id"], json!({ "id": 7, "items": [1, 2] }))]
    fn a_limit_without_a_list_says_that_it_did_nothing(
        #[case] fields: &[&str],
        #[case] answer: Value,
    ) {
        let (kept, note) = pick(fields, Some(1))
            .of(answer, CliEffect::Read)
            .expect("kept");
        assert_eq!(kept, json!({ "id": 7 }));
        assert!(note.is_some_and(|note| note.contains("--limit")));
    }

    #[test]
    fn a_long_row_of_names_is_cut_and_counted() {
        let map: serde_json::Map<String, Value> =
            (0..50).map(|n| (format!("k{n}"), json!(n))).collect();
        let said = pick(&["x"], None)
            .of(Value::Object(map), CliEffect::Read)
            .expect_err("unknown");
        assert!(said.ends_with(", k39 and 10 more."), "{said}");
    }
}
