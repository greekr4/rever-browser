//! A list the app keeps for the user, read entry by entry.
//!
//! An entry that a newer version wrote, or that went bad, is no reason to lose it with the
//! next save: it stays in the list, word for word and in its place, and the owner can say
//! that it is there. An entry that reads and says more than this version knows is written as
//! it was too, until the user changes it.

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

/// What a list holds beside the entries that were read of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeptList {
    /// The entries that did not read, each with how many that did come before it.
    unread: Vec<(usize, Value)>,
    /// Where an entry says more: what this version writes for it, and the entry itself.
    more: Vec<(Value, Value)>,
}

impl KeptList {
    /// The entries of `list` that read, and the rest for [`write`](Self::write).
    pub fn read<T: DeserializeOwned + Serialize>(list: Vec<Value>) -> (Vec<T>, Self) {
        let mut items: Vec<T> = Vec::with_capacity(list.len());
        let mut kept = Self::default();
        for entry in list {
            match T::deserialize(&entry) {
                Ok(item) => {
                    if let Ok(known) = serde_json::to_value(&item)
                        && known != entry
                    {
                        kept.more.push((known, entry));
                    }
                    items.push(item);
                }
                Err(_) => kept.unread.push((items.len(), entry)),
            }
        }
        (items, kept)
    }

    /// [`read`](Self::read) for the field a list is in. A newer version may have something
    /// else there: that stays too, as the one entry of a list.
    pub fn read_field<T: DeserializeOwned + Serialize>(field: Option<&Value>) -> (Vec<T>, Self) {
        match field {
            None | Some(Value::Null) => (Vec::new(), Self::default()),
            Some(Value::Array(list)) => Self::read(list.clone()),
            Some(other) => {
                let unread = vec![(0, other.clone())];
                let more = Vec::new();
                (Vec::new(), Self { unread, more })
            }
        }
    }

    /// `items` as the list to save, with every entry in it that did not read.
    pub fn write<T: Serialize>(&self, items: &[T]) -> serde_json::Result<Vec<Value>> {
        let mut more: Vec<&(Value, Value)> = self.more.iter().collect();
        let mut list = Vec::with_capacity(items.len() + self.unread.len());
        for item in items {
            let item = serde_json::to_value(item)?;
            let unchanged = more.iter().position(|(known, _)| *known == item);
            list.push(unchanged.map_or(item, |at| more.remove(at).1.clone()));
        }
        // From the last one on, so that the places of those before it stay right.
        for (at, entry) in self.unread.iter().rev() {
            list.insert((*at).min(items.len()), entry.clone());
        }
        Ok(list)
    }

    /// Whether the list is all that was read of it.
    pub fn is_empty(&self) -> bool {
        self.unread.is_empty() && self.more.is_empty()
    }

    /// What to call each entry that did not read: its name, title, pattern, address or id,
    /// or its number in the list.
    pub fn unread(&self) -> Vec<String> {
        const NAMES: [&str; 6] = [
            "/name",
            "/command/name",
            "/title",
            "/pattern",
            "/url",
            "/id",
        ];
        const LONGEST: usize = 80;
        let name = |entry: &Value| {
            let mut texts = NAMES
                .iter()
                .filter_map(|name| entry.pointer(name)?.as_str());
            let text = texts.find(|text| !text.trim().is_empty())?;
            let line = text.chars().filter(|c| !c.is_control());
            Some(line.take(LONGEST).collect())
        };
        let numbered = self.unread.iter().enumerate();
        numbered
            .map(|(before, (at, entry))| {
                name(entry).unwrap_or_else(|| format!("#{}", at + before + 1))
            })
            .collect()
    }
}

/// Sets `fields`, an object, in the object `data`. Its other fields stay: a newer version
/// has more of them than this one writes.
pub fn set_fields(data: &mut Value, fields: Value) {
    match (data, fields) {
        (Value::Object(data), Value::Object(fields)) => data.extend(fields),
        (data, fields) => *data = fields,
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;
    use serde_json::json;

    use super::*;

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    struct Note {
        name: String,
        size: u32,
    }

    fn list(list: &Value) -> Vec<Value> {
        list.as_array().unwrap().clone()
    }

    #[test]
    fn an_entry_that_does_not_read_stays_word_for_word_in_its_place() {
        let file = json!([
            5,
            { "name": "a", "size": 1 },
            { "name": "b", "size": "large" },
            { "name": "c" },
            { "name": "d", "size": 4 },
            null,
        ]);
        let (mut notes, kept) = KeptList::read::<Note>(list(&file));
        assert_eq!(kept.write(&notes).unwrap(), list(&file));
        assert_eq!(kept.unread(), ["#1", "b", "c", "#6"]);
        assert!(!kept.is_empty() && KeptList::default().is_empty());

        // Also when the entries around it change, or all go.
        notes[1].size = 40;
        notes.remove(0);
        let saved = json!([
            5,
            { "name": "d", "size": 40 },
            { "name": "b", "size": "large" },
            { "name": "c" },
            null,
        ]);
        assert_eq!(kept.write(&notes).unwrap(), list(&saved));
        let rest = json!([5, { "name": "b", "size": "large" }, { "name": "c" }, null]);
        assert_eq!(kept.write::<Note>(&[]).unwrap(), list(&rest));
    }

    #[test]
    fn an_entry_that_says_more_is_written_as_it_was_until_it_changes() {
        let newer = json!({ "name": "a", "size": 1, "color": "red" });
        let file = json!([newer, newer, { "name": "b", "size": 2 }]);
        let (mut notes, kept) = KeptList::read::<Note>(list(&file));
        assert!(kept.unread().is_empty());
        assert_eq!(kept.write(&notes).unwrap(), list(&file));
        notes[0].size = 9;
        let saved = json!([{ "name": "a", "size": 9 }, newer, { "name": "b", "size": 2 }]);
        assert_eq!(kept.write(&notes).unwrap(), list(&saved));
        // It is gone when the user removes it.
        assert_eq!(
            kept.write(&notes[2..]).unwrap(),
            [json!({ "name": "b", "size": 2 })]
        );
    }

    #[test]
    fn something_else_in_the_place_of_the_list_stays() {
        for nothing in [None, Some(&Value::Null)] {
            let (notes, kept) = KeptList::read_field::<Note>(nothing);
            assert_eq!((notes, kept), (Vec::new(), KeptList::default()));
        }
        // Also one that would read as an entry: it was none.
        let other = json!({ "name": "a", "size": 1 });
        let (notes, kept) = KeptList::read_field::<Note>(Some(&other));
        assert!(notes.is_empty());
        assert_eq!(kept.write(&notes).unwrap(), [other]);
    }

    #[test]
    fn the_name_of_an_entry_is_one_short_line() {
        let long = "x".repeat(200);
        let file = json!([
            { "name": 5, "title": "A\npage", "url": "https://a.test/" },
            { "name": " ", "command": { "name": "get-items" } },
            { "url": long },
        ]);
        let (_, kept) = KeptList::read::<Note>(list(&file));
        assert_eq!(kept.unread(), ["Apage", "get-items", &long[..80]]);
    }

    #[test]
    fn the_fields_this_version_does_not_know_stay() {
        let mut data = json!({ "steps": [1], "vars": "{}", "retries": 3 });
        set_fields(&mut data, json!({ "steps": [], "vars": "" }));
        assert_eq!(data, json!({ "steps": [], "vars": "", "retries": 3 }));
        let mut data = json!("text");
        set_fields(&mut data, json!({ "steps": [] }));
        assert_eq!(data, json!({ "steps": [] }));
    }
}
