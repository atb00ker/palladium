//! A temporary policy tree, with shell scripts in place of the parser and the system's own tools.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use palladium_domain::rule::Rule;
use palladium_native::change::{Addition, Change, SavedSet};
use palladium_native::commit::Request;
use palladium_native::{FORMAT_VERSION, System};
use serde_json::{Value, json};
use tempfile::TempDir;

pub const FILENAME: &str = "usr.bin.notes";
pub const BASE: &str = "/usr/bin/notes {\n  #include if exists <local/usr.bin.notes>\n}\n";

/// Answers like the parser. `parser-hook` in the profile folder can act on each step first.
pub const PARSER: &str = r#"#!/bin/sh
added() { sed -n 's/^profile "\([^"]*\)".*/\1/p' .input; }
label() { if grep -q '^profile "' .input; then added; else echo '/usr/bin/notes'; fi; }
forget() { grep -vF "$(label) (" ../kernel/profiles > .rest; cat .rest > ../kernel/profiles; }
step=load
mode=enforce
for option in "$@"; do
  case $option in
    -N) step=names ;; -S) step=compile ;; -R) step=unload ;; --Werror=*) step=verify ;; -C) mode=complain ;;
  esac
done
cat > .input
if [ -x ./parser-hook ]; then ./parser-hook "$step" || exit 1; fi
case $step in
  names) if grep -q '^profile "' .input; then added; else echo /usr/bin/notes; fi ;;
  compile) if [ $mode = complain ]; then echo '# complain'; fi; cat .input ;;
  load) cat .input >> ../loaded; forget; grep -q '^# complain' .input && mode=complain
    echo "$(label) ($mode)" >> ../kernel/profiles ;;
  unload) forget ;;
esac
true
"#;

pub struct Machine {
    pub folder: TempDir,
    pub system: System,
}

impl Machine {
    pub fn new() -> Self {
        let folder = tempfile::tempdir().unwrap();
        let root = folder.path();
        let system = System {
            profiles: root.join("profiles"),
            security: root.join("kernel"),
            enabled: root.join("enabled"),
            parsers: vec![root.join("parser")],
            lock: root.join("lock"),
            pkexec: root.join("pkexec"),
            helper: root.join("apply"),
            applications: vec![root.join("applications")],
            package_query: root.join("dpkg-query"),
            package_states: root.join("extended_states"),
            journal: root.join("journalctl"),
            service_query: root.join("systemctl"),
            release: root.join("os-release"),
            processes: root.join("processes"),
        };
        fs::create_dir_all(system.profiles.join("local")).unwrap();
        fs::create_dir(system.profiles.join("abstractions")).unwrap();
        fs::create_dir_all(system.security.join("features/file")).unwrap();
        fs::write(
            system.security.join("profiles"),
            "/usr/bin/notes (enforce)\n",
        )
        .unwrap();
        fs::write(system.profiles.join(FILENAME), BASE).unwrap();
        write_script(&system.parsers[0], PARSER);
        Self { folder, system }
    }

    pub fn install_compatible_helper(&self) {
        write_script(
            &self.system.helper,
            &format!(
                "#!/bin/sh\n[ \"$1\" = --protocol-version ] || exit 1\nprintf '%s\\n' '{FORMAT_VERSION}'\n"
            ),
        );
    }

    pub fn local(&self) -> PathBuf {
        self.system.profiles.join("local").join(FILENAME)
    }

    pub fn hook(&self, script: &str) {
        write_script(&self.system.profiles.join("parser-hook"), script);
    }

    pub fn loaded(&self) -> String {
        fs::read_to_string(self.folder.path().join("loaded")).unwrap_or_default()
    }

    pub fn request(&self, rules: Value) -> Request {
        let rules: Vec<Rule> = serde_json::from_value(rules).unwrap();
        Request {
            filename: FILENAME.to_owned(),
            revision: self
                .system
                .show(FILENAME)
                .map(|profile| profile.revision)
                .unwrap_or_default(),
            set_revisions: self.system.set_revisions(&rules).unwrap_or_default(),
            rules,
            accept_high_impact: false,
        }
    }

    pub fn submit(&self, request: &Request) -> Result<(), String> {
        self.send(&Change::Edit(request.clone()))
    }

    pub fn send(&self, change: &Change) -> Result<(), String> {
        let summary = self
            .system
            .authorization_summary(change)
            .unwrap_or_default();
        self.system
            .apply_request(&serde_json::to_vec(change).unwrap(), &summary)
            .map_err(|error| error.to_string())
    }

    /// Puts a program in the temporary folder and returns its path.
    pub fn program(&self, name: &str) -> String {
        let path = self.folder.path().canonicalize().unwrap().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        write_script(&path, "#!/bin/sh\n");
        path.to_str().unwrap().to_owned()
    }

    pub fn add(&self, paths: &[&str], rules: Value) -> Result<(), String> {
        let rules: Vec<Rule> = serde_json::from_value(rules).unwrap();
        self.send(&Change::Add(Addition {
            paths: paths.iter().map(|path| (*path).to_owned()).collect(),
            set_revisions: self.system.set_revisions(&rules).unwrap_or_default(),
            rules,
            accept_high_impact: false,
        }))
    }

    pub fn save(&self, set: Value, revision: Option<String>) -> Result<(), String> {
        self.send(&Change::SaveSet(SavedSet {
            set: serde_json::from_value(set).unwrap(),
            revision,
            accept_high_impact: false,
        }))
    }

    pub fn change(&self, rules: Value) -> Result<(), String> {
        self.submit(&self.request(rules))
    }
}

pub fn write_script(path: &Path, script: &str) {
    // Another test may start a process at any moment. It would inherit a file this process has open
    // for writing, and Linux refuses to run such a file. So a separate process writes the script.
    let status = Command::new("/bin/sh")
        .args(["-c", r#"printf %s "$2" > "$1" && chmod 755 "$1""#, "sh"])
        .arg(path)
        .arg(script)
        .status()
        .unwrap();
    assert!(status.success());
}

pub fn report() -> Value {
    json!([{"kind": "file", "path": "/srv/report", "access": "read"}])
}
