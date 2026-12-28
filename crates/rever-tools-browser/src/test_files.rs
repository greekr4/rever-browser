//! The files that a scan gives a page that asks for one. They are like those of a person: a
//! picture has a size, a table has a head and rows. Many pages look before they take one.

use base64::Engine;
use serde_json::{Value, json};

pub const PNG: &[u8] = include_bytes!("test_files/picture.png");
pub const JPG: &[u8] = include_bytes!("test_files/picture.jpg");
pub const PDF: &[u8] = include_bytes!("test_files/page.pdf");
pub const CSV: &[u8] =
    b"name,count,note\nFirst rever test,1,a row\nSecond rever test,2,another row\n";
pub const JSON: &[u8] = b"{\"name\":\"rever test\",\"items\":[{\"name\":\"first\",\"count\":1}]}\n";
pub const TXT: &[u8] = b"This is a test file of Rever. It holds two sentences.\n";

/// Each as its ending, its kind and what it holds, for the page scripts.
pub(crate) fn for_pages() -> Value {
    let files = [
        ("png", "image/png", PNG),
        ("jpg", "image/jpeg", JPG),
        ("pdf", "application/pdf", PDF),
        ("csv", "text/csv", CSV),
        ("json", "application/json", JSON),
        ("txt", "text/plain", TXT),
    ];
    let code = base64::engine::general_purpose::STANDARD;
    let file =
        |(ending, kind, bytes): &(&str, &str, &[u8])| json!([ending, kind, code.encode(bytes)]);
    files.iter().map(file).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_picture_has_the_size_of_one() {
        let size = [1200_u32.to_be_bytes(), 900_u32.to_be_bytes()].concat();
        assert_eq!(PNG[16..24], size);
        assert!(JPG.starts_with(&[0xff, 0xd8]) && PDF.starts_with(b"%PDF-1.4"));
        assert!([PNG, JPG, PDF].iter().all(|file| file.len() < 200 * 1024));
        assert_eq!(for_pages().as_array().unwrap().len(), 6);
    }
}
