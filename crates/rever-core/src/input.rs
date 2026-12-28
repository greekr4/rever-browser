//! Key naming shared by every input source.

const FUNCTION_KEYS: [&str; 35] = [
    "F1", "F2", "F3", "F4", "F5", "F6", "F7", "F8", "F9", "F10", "F11", "F12", "F13", "F14", "F15",
    "F16", "F17", "F18", "F19", "F20", "F21", "F22", "F23", "F24", "F25", "F26", "F27", "F28",
    "F29", "F30", "F31", "F32", "F33", "F34", "F35",
];

/// GPUI names non-printable keys in lowercase ("enter", "left"); Servo wants the
/// W3C `KeyboardEvent.key` value ("Enter", "ArrowLeft"). `None` means the key is
/// not a named key — a printable key is passed through as its character instead.
pub fn w3c_key_name(gpui_key: &str) -> Option<&'static str> {
    Some(match gpui_key {
        "enter" => "Enter",
        "backspace" => "Backspace",
        "delete" => "Delete",
        "tab" => "Tab",
        "escape" => "Escape",
        "left" => "ArrowLeft",
        "right" => "ArrowRight",
        "up" => "ArrowUp",
        "down" => "ArrowDown",
        "home" => "Home",
        "end" => "End",
        "pageup" => "PageUp",
        "pagedown" => "PageDown",
        "insert" => "Insert",
        _ => {
            return FUNCTION_KEYS
                .into_iter()
                .find(|name| name.eq_ignore_ascii_case(gpui_key));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_named_keys_to_w3c_names_and_leaves_character_keys_unmapped() {
        assert_eq!(w3c_key_name("enter"), Some("Enter"));
        assert_eq!(w3c_key_name("left"), Some("ArrowLeft"));
        assert_eq!(w3c_key_name("insert"), Some("Insert"));
        assert_eq!(w3c_key_name("f1"), Some("F1"));
        assert_eq!(w3c_key_name("f35"), Some("F35"));
        assert_eq!(w3c_key_name("f"), None);
        assert_eq!(w3c_key_name("f36"), None);
        assert_eq!(w3c_key_name("a"), None);
        assert_eq!(w3c_key_name("space"), None);
    }
}
