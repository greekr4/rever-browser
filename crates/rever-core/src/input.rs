//! Key naming shared by every input source.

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
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_named_keys_to_w3c_names_and_leaves_character_keys_unmapped() {
        assert_eq!(w3c_key_name("enter"), Some("Enter"));
        assert_eq!(w3c_key_name("left"), Some("ArrowLeft"));
        assert_eq!(w3c_key_name("a"), None);
        assert_eq!(w3c_key_name("space"), None);
    }
}
