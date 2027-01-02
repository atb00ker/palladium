//! File dialogs run under the person's account. Only typed rule requests cross the pipe.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use palladium_firewall::contract::{MAX_REQUEST, Request, RuleBackup, v2::Import};
use palladium_firewall::policy::PolicyVersion;
use palladium_firewall::rules::{Mode, Rules, valid_application};
use palladium_firewall_windows_control::{is_local_volume_drive, validate_rule_options};
use tauri::WebviewWindow;
use tauri_plugin_dialog::{
    DialogExt, FilePath, MessageDialogButtons, MessageDialogKind, MessageDialogResult,
};
use tempfile::NamedTempFile;

use crate::windows::{Failure, Snapshot, change, request, run};

/// Keep the native confirmation readable when the backup contains many apps.
const PREVIEW_RULES: usize = 6;
const REPLACE_BUTTON: &str = "Replace Rules";

#[tauri::command]
pub(crate) async fn firewall_pick_executable(
    window: WebviewWindow,
) -> Result<Option<String>, Failure> {
    run(move || {
        let picked = window
            .dialog()
            .file()
            .set_parent(&window)
            .set_title("Choose an Executable")
            .add_filter("Windows Executables", &["exe"])
            .blocking_pick_file();
        picked
            .map(|file| executable(&local_path(file)?))
            .transpose()
    })
    .await
}

#[tauri::command]
pub(crate) async fn firewall_export_rules(window: WebviewWindow) -> Result<bool, Failure> {
    run(move || {
        let rules: Rules = request(&Request::Rules)?;
        let backup = RuleBackup {
            version: RuleBackup::VERSION,
            rules,
        };
        let bytes = serde_json::to_vec(&backup)
            .map_err(|_| Failure::new("Could not prepare the firewall rules backup."))?;
        check_size(bytes.len())?;
        let Some(destination) = window
            .dialog()
            .file()
            .set_parent(&window)
            .set_title("Export Firewall Rules")
            .set_file_name("palladium-firewall-rules.json")
            .add_filter("Firewall Rules Backup", &["json"])
            .blocking_save_file()
        else {
            return Ok(false);
        };

        save_backup(&local_path(destination)?, &bytes)?;
        Ok(true)
    })
    .await
}

#[tauri::command]
pub(crate) async fn firewall_import_rules(
    window: WebviewWindow,
) -> Result<Option<Snapshot>, Failure> {
    run(move || {
        let Some(source) = window
            .dialog()
            .file()
            .set_parent(&window)
            .set_title("Import Firewall Rules")
            .add_filter("Firewall Rules Backup", &["json"])
            .blocking_pick_file()
        else {
            return Ok(None);
        };

        let input = File::open(local_path(source)?)
            .map_err(|_| Failure::new("Could not open the firewall rules backup."))?;
        let rules = read_backup(input)?;
        confirm_import(
            rules,
            |preview| {
                let result = window
                    .dialog()
                    .message(preview)
                    .title("Replace Firewall Rules?")
                    .parent(&window)
                    .kind(MessageDialogKind::Warning)
                    .buttons(MessageDialogButtons::OkCancelCustom(
                        REPLACE_BUTTON.into(),
                        "Cancel".into(),
                    ))
                    .blocking_show_with_result();
                matches!(result, MessageDialogResult::Custom(label) if label == REPLACE_BUTTON)
            },
            change,
        )
    })
    .await
}

fn local_path(file: FilePath) -> Result<PathBuf, Failure> {
    file.into_path()
        .map_err(|_| Failure::new("Choose a file in the Windows file system."))
}

fn executable(path: &Path) -> Result<String, Failure> {
    let path = path.canonicalize().map_err(|_| {
        Failure::new("Could not resolve this executable. Choose an accessible file.")
    })?;
    let text = path
        .to_str()
        .ok_or_else(|| Failure::new("This executable path cannot be represented as UTF-8."))?;
    // The Windows normalizer uses the extended path prefix. The service expects the direct
    // drive-qualified path and never opens it when resolving a firewall identity.
    let app = text.strip_prefix(r"\\?\").unwrap_or(text);
    if app.contains('\\')
        && valid_application(app)
        && is_local_volume_drive(app.as_bytes()[0]).unwrap_or(false)
        && path.is_file()
    {
        Ok(app.into())
    } else {
        Err(Failure::new(
            "Choose an .exe file on a local Windows drive.",
        ))
    }
}

fn read_backup(input: impl Read) -> Result<Rules, Failure> {
    let mut bytes = Vec::new();
    input
        .take(MAX_REQUEST + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Failure::new("Could not read the firewall rules backup."))?;
    check_size(bytes.len())?;
    let backup: Import = serde_json::from_slice(&bytes)
        .map_err(|_| Failure::new("Choose a valid Palladium firewall rules backup."))?;
    let rules = match backup {
        Import::Legacy(backup) => backup.restore().map_err(Failure::new)?,
        Import::Versioned(backup)
            if !backup.containers.is_empty() || backup.image_policy.is_some() =>
        {
            return Err(Failure::new(
                "This backup contains container policy. Restore it on a supported Linux device.",
            ));
        }
        Import::Versioned(backup) if backup.policy.version == PolicyVersion::V2 => {
            return Err(Failure::new(
                "This backup uses private and public destination rules that the Windows firewall service cannot restore.",
            ));
        }
        Import::Versioned(_) => {
            return Err(Failure::new(
                "This backup uses a newer format. Choose a firewall rules backup exported from Palladium on Windows.",
            ));
        }
    };
    validate_rule_options(&rules).map_err(Failure::new)?;
    Ok(rules)
}

fn check_size(size: usize) -> Result<(), Failure> {
    if size as u64 > MAX_REQUEST {
        return Err(Failure::new(format!(
            "The firewall rules backup exceeds {} MiB.",
            MAX_REQUEST >> 20
        )));
    }
    Ok(())
}

fn save_backup(path: &Path, bytes: &[u8]) -> Result<(), Failure> {
    let parent = path
        .parent()
        .ok_or_else(|| Failure::new("Choose a folder for the firewall rules backup."))?;
    let failed = |_| Failure::new("Could not save the firewall rules backup.");
    let mut file = NamedTempFile::new_in(parent).map_err(failed)?;
    file.write_all(bytes).map_err(failed)?;
    file.as_file().sync_all().map_err(failed)?;
    file.persist(path).map_err(|error| failed(error.error))?;
    Ok(())
}

fn confirm_import(
    rules: Rules,
    confirm: impl FnOnce(String) -> bool,
    replace: impl FnOnce(&Request) -> Result<Snapshot, Failure>,
) -> Result<Option<Snapshot>, Failure> {
    let preview = preview(&rules);
    let request = Request::Replace { rules };
    let bytes = serde_json::to_vec(&request)
        .map_err(|_| Failure::new("Could not prepare the firewall rules replacement."))?;
    check_size(bytes.len())?;
    if !confirm(preview) {
        return Ok(None);
    }
    replace(&request).map(Some)
}

fn preview(rules: &Rules) -> String {
    let count = rules.apps.len();
    let mut message = match count {
        0 => {
            "This backup contains no rules. Replacing will remove all saved firewall rules.".into()
        }
        1 => "This backup will replace all saved firewall rules with 1 rule.".into(),
        _ => format!("This backup will replace all saved firewall rules with {count} rules."),
    };
    if count > 0 {
        message.push('\n');
    }
    for rule in rules.apps.iter().take(PREVIEW_RULES) {
        let mode = match rule.mode {
            Mode::Allow => "Allow everything",
            Mode::Block => "Block everything",
            Mode::Limit => "Only these sites",
            Mode::Except => "Everything except these sites",
        };
        message.push_str(&format!("\n{mode}: {}", rule.app));
    }
    if count > PREVIEW_RULES {
        message.push_str(&format!("\nAnd {} more.", count - PREVIEW_RULES));
    }
    if count > 0 {
        message.push_str("\n\nWindows preserves private network access. Sites with a shared IP address can share access.");
    }
    message
}

#[cfg(test)]
mod tests {
    use super::*;

    const BACKUP: &[u8] =
        br#"{"version":1,"rules":{"apps":[{"app":"C:\\Apps\\Example.exe","mode":"block"}]}}"#;

    #[test]
    fn valid_rules_are_previewed_and_cancel_never_replaces_them() {
        let rules = read_backup(BACKUP).expect("valid backup");
        let result = confirm_import(
            rules,
            |text| {
                assert!(text.contains(r"Block everything: C:\Apps\Example.exe"));
                assert!(text.contains("Windows preserves private network access."));
                false
            },
            |_| panic!("a cancelled import cannot replace the rules"),
        );
        assert!(result.expect("cancel is normal").is_none());
    }

    #[test]
    fn import_rejects_non_rules_data_and_unsupported_windows_options() {
        for invalid in [
            br#"{"version":2,"rules":{"apps":[]}}"#.as_slice(),
            br#"{"version":1,"rules":{"apps":[]},"activity":[]}"#,
            br#"{"version":1,"rules":{"apps":[{"app":"C:\\Example.exe","mode":"except","sites":["example.com"]}]}}"#,
        ] {
            assert!(read_backup(invalid).is_err());
        }
        assert!(read_backup(std::io::repeat(b' ')).is_err());
    }

    #[test]
    fn import_explains_which_versioned_scope_is_unsupported() {
        for (backup, expected) in [
            (
                br#"{"version":2,"policy":{"version":2,"apps":[]},"containers":[]}"#.as_slice(),
                "private and public destination rules",
            ),
            (
                br#"{"version":2,"policy":{"apps":[]},"containers":[{"id":"test","rule":{"mode":"block"}}]}"#,
                "container policy",
            ),
            (
                br#"{"version":2,"policy":{"apps":[]},"containers":[]}"#,
                "newer format",
            ),
        ] {
            let failure = read_backup(backup).expect_err("Windows accepts legacy backups only");
            assert!(failure.message.contains(expected), "{failure:?}");
        }
    }
}
