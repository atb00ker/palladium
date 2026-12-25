//! Presentation of user and system text. Policy and path identities stay literal.

use std::fmt::Write;

use crate::rule::is_hidden;

/// A bounded single line for an external name or short description.
pub fn one_line(text: &str, limit: usize) -> String {
    let words: Vec<&str> = text
        .split(|letter: char| letter.is_whitespace() || is_hidden(letter) || letter == '\u{3164}')
        .filter(|word| !word.is_empty())
        .collect();
    words.join(" ").chars().take(limit).collect()
}

/// Mark characters that are valid in a filename but hard to distinguish in a dialog.
pub fn visible_path_text(text: &str) -> String {
    let mut visible = String::new();
    for letter in text.chars() {
        if matches!(letter, '\u{2028}' | '\u{2029}' | '\u{3164}') {
            let _ = write!(visible, "[U+{:04X}]", u32::from(letter));
        } else {
            visible.push(letter);
        }
    }
    visible
}
