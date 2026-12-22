//! Checks that a value stays a literal once it is written into policy text.

use unicode_properties::{GeneralCategoryGroup, UnicodeGeneralCategory};

use crate::Refusal;

/// Whether a letter is invisible or changes how the text around it reads.
pub fn is_hidden(letter: char) -> bool {
    letter.general_category_group() == GeneralCategoryGroup::Other
}

pub fn check_path(path: &str) -> Result<(), Refusal> {
    let Some(relative) = path.strip_prefix('/') else {
        return Err(Refusal::new("Choose an absolute path below /."));
    };
    if relative
        .split('/')
        .any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(Refusal::new(
            "Choose an absolute path below / without dots or empty segments.",
        ));
    }
    let is_unsafe = |letter: char| "*?[]{}\"\\".contains(letter) || is_hidden(letter);
    if path.contains(is_unsafe) {
        return Err(Refusal::new(
            "Choose a literal path without wildcards, quotes, backslashes or hidden characters.",
        ));
    }
    if path.len() > 4000 {
        return Err(Refusal::new("Choose a shorter path."));
    }
    Ok(())
}

/// Names of profiles, sockets, services and filesystems: ASCII letters, digits and `extra`.
pub fn check_name(name: &str, extra: &str, what: &str) -> Result<(), Refusal> {
    let is_literal = |letter: char| letter.is_ascii_alphanumeric() || extra.contains(letter);
    if name.is_empty() || name.len() > 255 || !name.chars().all(is_literal) {
        return Err(Refusal::new(format!(
            "Enter the exact {what} without spaces or wildcards."
        )));
    }
    Ok(())
}

pub fn check_profile(name: &str) -> Result<(), Refusal> {
    check_name(name, "/_.+-", "profile name")
}
