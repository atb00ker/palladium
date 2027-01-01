use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use palladium_domain::features::Coverage;
use palladium_domain::rule::Rule;
use palladium_native::applications::Applications;
use palladium_native::change::{Addition, Change, SavedSet};
use palladium_native::commit::Request;
use palladium_native::desktop::{Discovery, OrphanRules};
use palladium_native::fragment::{FragmentEdit, SourceDraft, Target};
use palladium_native::mode::Switch;
use palladium_native::sets::{SetProblem, StoredSet};
use palladium_native::setup::{Check, Setup, Step};
use palladium_native::{Error, System};
use palladium_tools::Output;
use palladium_tools::proposals::Proposals;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::picker;

/// The name that proposals of the built-in assistant carry.
const ASSISTANT: &str = "Palladium Assistant";

/// Everything the window can ask for. Only `Apply` and `Change` change AppArmor rules after
/// authorization. Source text is accepted only for an unprivileged preview of typed operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Call {
    /// Everything the window shows about this machine.
    Overview,
    /// What happens now, which changes without any change to the rules.
    Activity,
    FirewallSnapshot,
    FirewallContainers,
    FirewallActivity(crate::ActivityFilter),
    FirewallChange(crate::FirewallOperation),
    Review(Vec<Rule>),
    Abstraction(String),
    Fragment(Target),
    PreviewFragment(FragmentEdit),
    FragmentSource(Target),
    PreviewFragmentSource(SourceDraft),
    Check(Request),
    Authorization(Change),
    Apply {
        request: Request,
        summary: String,
    },
    CheckAddition(Addition),
    CheckSet(SavedSet),
    CheckSwitch(Switch),
    /// Asks for authorization, then changes programs or rule sets.
    Change {
        change: Change,
        summary: String,
    },
    /// Shows the desktop's own file or folder picker. Nothing when the person cancelled.
    Pick(PathKind),
    /// The path of a file behind any links. Nothing when there is none.
    Resolve(String),
    /// What a path leads to now. Nothing when it does not exist or cannot be read.
    PathKind(String),
    Proposals,
    DismissProposal(String),
    /// A tool of the assistant, which reads and proposes and never applies.
    Tool {
        name: String,
        arguments: Value,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathKind {
    File,
    Folder,
}

/// Why a question has no answer, for a person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failure {
    pub is_cancelled: bool,
    pub message: String,
}

#[derive(Serialize)]
struct Overview {
    #[serde(flatten)]
    discovery: Discovery,
    /// Nothing when the kernel does not say what it enforces.
    coverage: Option<Vec<Coverage>>,
    abstractions: Vec<String>,
    applications: Applications,
    sets: Vec<StoredSet>,
    set_users: BTreeMap<String, Vec<String>>,
    set_problems: Vec<SetProblem>,
    orphan_rules: Vec<OrphanRules>,
    setup: Setup,
    /// The person's own folder, for rules about private files.
    home: Option<PathBuf>,
}

impl Failure {
    pub fn new(message: &str) -> Self {
        Self {
            is_cancelled: false,
            message: message.to_owned(),
        }
    }

    /// For a panic, which only the log explains.
    pub fn stopped() -> Self {
        Self::new("Palladium stopped unexpectedly. Refresh before retrying.")
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self {
            is_cancelled: matches!(error, Error::Cancelled),
            message: error.to_string(),
        }
    }
}

impl Call {
    /// Answers for the machine this program runs on.
    pub(crate) fn answer(self) -> Result<Value, Failure> {
        let system = System::default();
        match self {
            Self::Overview => value(&Overview::read(&system)),
            Self::Activity => value(&system.activity()),
            Self::FirewallSnapshot => crate::firewall::snapshot(),
            Self::FirewallContainers => Ok(crate::firewall::containers()),
            Self::FirewallActivity(filter) => value(&crate::firewall::activity(filter)?),
            Self::FirewallChange(operation) => crate::firewall::change(operation),
            Self::Fragment(target) => value(&system.fragment(&target)?),
            Self::PreviewFragment(edit) => value(&system.preview_fragment(&edit)?),
            Self::FragmentSource(target) => value(&system.fragment_source(&target)?),
            Self::PreviewFragmentSource(draft) => value(&system.preview_fragment_source(&draft)?),
            Self::Abstraction(name) => value(&system.abstraction_source(&name)?),
            Self::Review(rules) => value(&system.preview(&rules).map_err(Error::from)?),
            Self::Check(request) => value(&system.check(&request)?),
            Self::Authorization(change) => value(&system.authorization_summary(&change)?),
            Self::Apply { request, summary } => value(&system.apply_reviewed(&request, &summary)?),
            Self::CheckAddition(addition) => value(&system.check_addition(&addition)?),
            Self::CheckSet(saved) => value(&system.check_set(&saved)?),
            Self::CheckSwitch(switch) => value(&system.check_switch(&switch)?),
            Self::Change { change, summary } => {
                value(&system.authorize_reviewed(&change, &summary)?)
            }
            Self::Pick(kind) => value(&picker::pick(kind)?),
            Self::Resolve(path) => value(&resolve(&path)),
            Self::PathKind(path) => value(&path_kind(&path)),
            Self::Proposals => value(&proposals()?.describe(&system)),
            Self::DismissProposal(id) => value(&proposals()?.remove(&id)?),
            Self::Tool { name, arguments } => {
                match palladium_tools::call(&system, &proposals()?, ASSISTANT, &name, arguments) {
                    Some(result) => {
                        let Output(found) = result?;
                        Ok(found)
                    }
                    None => Err(Failure::new("There is no such tool.")),
                }
            }
        }
    }
}

impl Overview {
    fn read(system: &System) -> Self {
        let discovery = system.discover();
        let set_problems = system.set_problems(&discovery.profiles);
        let orphan_rules = system.orphan_rules(&discovery.profiles);
        let sets = system.sets();
        let set_users = sets
            .iter()
            .map(|stored| (&stored.filename, &stored.set.name))
            .chain(
                set_problems
                    .iter()
                    .filter_map(|set| Some((&set.filename, set.name.as_ref()?))),
            )
            .filter_map(|(file, name)| {
                let users = system.set_users(name).ok()?;
                Some((file.clone(), users))
            })
            .collect();
        Self {
            discovery,
            coverage: system.coverage().ok(),
            abstractions: system.abstractions(),
            applications: system.applications(),
            sets,
            set_users,
            set_problems,
            orphan_rules,
            setup: system.setup(),
            home: std::env::home_dir(),
        }
    }
}

/// What a sandbox shows while it cannot reach the machine, so that Practice Mode works.
pub(crate) fn empty_overview(problem: &str) -> Result<Value, Failure> {
    let mut setup = System::default().setup();
    setup.helper_problem = Some(problem.to_owned());
    setup.checks = vec![Check {
        step: Step::Helper,
        is_done: false,
    }];
    value(&Overview {
        discovery: Discovery {
            profiles: Vec::new(),
            problem: Some(problem.to_owned()),
        },
        coverage: None,
        abstractions: Vec::new(),
        applications: Applications::default(),
        sets: Vec::new(),
        set_users: BTreeMap::new(),
        set_problems: Vec::new(),
        orphan_rules: Vec::new(),
        setup,
        home: std::env::home_dir(),
    })
}

fn value(content: &impl Serialize) -> Result<Value, Failure> {
    serde_json::to_value(content).map_err(|_| Failure::new("This answer cannot be shown."))
}

fn proposals() -> Result<Proposals, Failure> {
    Proposals::of_user().ok_or_else(|| Failure::new("Your home folder is unknown."))
}

fn resolve(path: &str) -> Option<String> {
    let path = Path::new(path).canonicalize().ok()?;
    let is_file = path.is_file();
    path.into_os_string().into_string().ok().filter(|_| is_file)
}

fn path_kind(path: &str) -> Option<PathKind> {
    let metadata = Path::new(path).metadata().ok()?;
    Some(if metadata.is_dir() {
        PathKind::Folder
    } else {
        PathKind::File
    })
}
