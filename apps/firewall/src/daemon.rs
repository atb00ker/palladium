//! `palladium-firewalld daemon`: loads the rules into `table inet palladium`, answers the two queues,
//! records Activity from the log group and serves the local API.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use nix::fcntl::{Flock, FlockArg};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use nix::unistd::{Gid, Group, Uid, User, getgrouplist};

use crate::activity;
use crate::apps::{self, Cgroup, Processes};
use crate::control::{self, Response};
use crate::netlink::{FAIL_OPEN, Log, OWNER, Queue, Queued};
use crate::ruleset::{self, ALLOWED_LOG_GROUP, CLASSIFY_QUEUE, DNS_QUEUE, Inputs, LOG_GROUP};
use crate::state::{self, Enforcer, Resolved, Routes, State, lock};
use crate::system;
use palladium_firewall::contract::{ActivityChange, ActivityFilter, Request};
use palladium_firewall::packet;
use palladium_firewall::rules::{Policy, Reason};
use palladium_firewall::verdict::{Connection, Scope};

pub struct Options {
    pub firewall: state::Options,
    pub socket: PathBuf,
    pub group: String,
    pub cgroup_root: PathBuf,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            firewall: state::Options {
                rules: PathBuf::from("/var/lib/palladium/firewall/rules.json"),
                state: PathBuf::from("/var/lib/palladium/firewall"),
                confirm: Duration::from_secs(60),
            },
            socket: PathBuf::from("/run/palladium/firewall.sock"),
            group: "palladium".into(),
            cgroup_root: PathBuf::from("/sys/fs/cgroup"),
        }
    }
}

/// `table inet palladium`, and the cgroups in it.
struct Nftables {
    cgroup_root: PathBuf,
    cgroups: HashMap<String, Cgroup>,
    routes: Routes,
    uid_min: u32,
    exit_node_active: bool,
    capture_available: bool,
    allowed_activity: bool,
    activity_apps: BTreeMap<u64, (String, String)>,
    next_activity_app: u64,
    networks: Option<[BTreeSet<String>; 2]>,
    vpns: Option<BTreeSet<String>>,
}

type Shared = state::Shared<Nftables>;

impl Nftables {
    fn routed_policy<'a>(&self, policy: &'a Policy) -> Cow<'a, Policy> {
        if self.exit_node_active || !policy.apps.iter().any(|app| app.skip_exit) {
            return Cow::Borrowed(policy);
        }
        let mut policy = policy.clone();
        for app in &mut policy.apps {
            app.skip_exit = false;
        }
        Cow::Owned(policy)
    }

    fn forget_gone(&mut self) {
        let root = &self.cgroup_root;
        self.cgroups.retain(|path, _| apps::exists(root, path));
    }

    fn learn_activity_app(&mut self, owner: &Cgroup, app: &str) {
        // Shared or deeper-than-supported scopes can have several distinct socket owners.
        if self.activity_apps.len() >= 512
            || owner.app_ids.is_empty()
            || apps::shared(&owner.path)
            || apps::level(&owner.path) > *ruleset::LEVELS.end()
            || self
                .activity_apps
                .values()
                .any(|(path, _)| path == &owner.path)
        {
            return;
        }
        let id = self.next_activity_app;
        if let Some(commands) = ruleset::add_activity_app(&owner.path, id)
            && system::nft(&commands).is_ok()
        {
            self.activity_apps
                .insert(id, (owner.path.clone(), app.to_owned()));
            self.next_activity_app += 1;
        }
    }
}

impl Enforcer for Nftables {
    /// If a cgroup vanished in between, the table is loaded again without the learned entries;
    /// they come back through the queues.
    fn load(&mut self, policy: &Policy, resolved: &[Resolved]) -> Result<(), String> {
        self.forget_gone();
        self.activity_apps
            .retain(|_, (path, _)| apps::exists(&self.cgroup_root, path));
        let cgroups: Vec<Cgroup> = self.cgroups.values().cloned().collect();
        let routed = self.routed_policy(policy);
        let full = Inputs {
            policy: &routed,
            routes: &self.routes,
            cgroups: &cgroups,
            resolved,
            uid_min: self.uid_min,
            allowed_activity: self.allowed_activity,
            activity_apps: &self.activity_apps,
        };
        if system::nft(&ruleset::generate(&full)).is_ok() {
            return Ok(());
        }
        let no_activity_apps = Inputs {
            activity_apps: &BTreeMap::new(),
            ..full
        };
        if !self.activity_apps.is_empty()
            && system::nft(&ruleset::generate(&no_activity_apps)).is_ok()
        {
            self.activity_apps.clear();
            return Ok(());
        }
        let enforcement_only = Inputs {
            allowed_activity: false,
            ..no_activity_apps
        };
        if self.allowed_activity && system::nft(&ruleset::generate(&enforcement_only)).is_ok() {
            self.allowed_activity = false;
            self.activity_apps.clear();
            return Ok(());
        }
        self.cgroups.clear();
        let bare = Inputs {
            cgroups: &[],
            resolved: &[],
            ..no_activity_apps
        };
        if system::nft(&ruleset::generate(&bare)).is_ok() {
            self.activity_apps.clear();
            return Ok(());
        }
        let enforcement_only = Inputs {
            allowed_activity: false,
            ..bare
        };
        system::nft(&ruleset::generate(&enforcement_only))
            .map_err(|error| format!("nftables refused the rules: {error}"))?;
        self.allowed_activity = false;
        self.activity_apps.clear();
        Ok(())
    }

    fn open(&mut self, policy: &Policy, resolved: &[Resolved]) -> Result<(), String> {
        let commands = ruleset::add_resolved(policy, resolved);
        if commands.is_empty() {
            return Ok(());
        }
        system::nft(&commands)
    }

    fn enforcing(&self, policy: &Policy) -> bool {
        system::table_loaded(ruleset::needs_attribution(&self.routed_policy(policy)))
    }

    fn known(&self) -> usize {
        self.cgroups.len()
    }
}

impl State<Nftables> {
    /// The verdict for a queued packet from a cgroup the table did not know; the cgroup is
    /// added to the table so its next packets do not wait.
    fn classify(&mut self, cgroup: Cgroup, flow: &packet::Flow) -> bool {
        let found = self
            .policy
            .lookup(&cgroup.app_ids, cgroup.executable.as_deref())
            .map(|(index, app)| (index, app.app.clone()));
        let path_rules_may_match = self.policy.apps.iter().any(|app| app.app.starts_with('/'));
        if found.is_none()
            && cgroup.executable.is_none()
            && (cgroup.app_ids.is_empty() || path_rules_may_match)
        {
            return !ruleset::restrictive(&self.policy);
        }
        if let Some(commands) =
            ruleset::add_cgroup(&self.enforcer.routed_policy(&self.policy), &cgroup)
            && system::nft(&commands).is_err()
        {
            tracing::debug!("firewall.cgroup.add_failed");
        }
        if self.enforcer.allowed_activity
            && let Some(app) = cgroup.app_ids.first()
        {
            self.enforcer.learn_activity_app(&cgroup, app);
        }
        self.enforcer.cgroups.insert(cgroup.path.clone(), cgroup);
        let (index, app) = found.unzip();
        let verdict = self.policy.verdict(&Connection {
            app,
            destination: flow.destination,
            domain: self.domain(flow.destination),
            path: Scope::Internet,
            network: None,
        });
        if let (false, Some(index), Some(reason)) = (verdict.allow, index, verdict.reason) {
            self.blocked(index, flow.destination, reason);
        }
        verdict.allow
    }

    /// An entry from the log group: `palladium <app index> <reason>`.
    fn logged(&mut self, prefix: &str, payload: &[u8]) {
        let mut words = prefix.split_whitespace();
        if words.next() != Some("palladium") {
            return;
        }
        let index: Option<usize> = words.next().and_then(|index| index.parse().ok());
        let reason = match words.next() {
            Some("app") => Reason::App,
            Some("sites") => Reason::Sites,
            _ => return,
        };
        if let (Some(index), Some((flow, _))) = (index, packet::parse(payload)) {
            self.blocked(index, flow.destination, reason);
        }
    }
}

pub fn run(options: Options) -> Result<(), String> {
    system::requirements(&options.cgroup_root)?;
    let group = Group::from_name(&options.group)
        .ok()
        .flatten()
        .map(|group| group.gid);
    if group.is_none() {
        tracing::warn!(group = %options.group, "firewall.group.missing");
    }
    let directory = &options.firewall.state;
    fs::create_dir_all(directory).map_err(|error| format!("{}: {error}", directory.display()))?;

    fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
        .map_err(|error| error.to_string())?;
    let activity_controls = Arc::new(Mutex::new(()));

    let lock_file = fs::File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(directory.join("daemon.lock"))
        .map_err(|error| error.to_string())?;
    let _daemon_lock = Flock::lock(lock_file, FlockArg::LockExclusiveNonblock)
        .map_err(|(_, error)| format!("Cannot acquire the firewall service lock: {error}"))?;

    // The queues and the log group are bound before the table exists, so no packet waits in a
    // queue nobody reads.
    let classify = Queue::open(CLASSIFY_QUEUE, 256, OWNER)
        .map_err(|error| format!("cannot bind queue {CLASSIFY_QUEUE}: {error}"))?;
    let dns = Queue::open(DNS_QUEUE, 0xffff, FAIL_OPEN)
        .map_err(|error| format!("cannot bind queue {DNS_QUEUE}: {error}"))?;
    let log = Log::open(LOG_GROUP, 128)
        .map_err(|error| format!("cannot bind log group {LOG_GROUP}: {error}"))?;

    let allowed_log = Log::open(ALLOWED_LOG_GROUP, 128).ok();
    let socket = options.socket;
    let nftables = Nftables {
        cgroup_root: options.cgroup_root,
        cgroups: HashMap::new(),
        routes: system::routes(),
        uid_min: system::uid_min(),
        exit_node_active: system::tailscale_exit_active(),
        capture_available: allowed_log.is_some(),
        allowed_activity: allowed_log.is_some() && activity::settings_from(directory).allowed,
        activity_apps: BTreeMap::new(),
        next_activity_app: 0,
        networks: system::default_routes(),
        vpns: system::vpn_links(),
    };
    match fs::symlink_metadata(&socket) {
        Ok(metadata) => {
            use std::os::unix::fs::FileTypeExt;
            if !metadata.file_type().is_socket() {
                return Err("The firewall socket path is occupied by a non-socket file.".into());
            }
            fs::remove_file(&socket).map_err(|error| error.to_string())?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.to_string()),
    }
    let listener =
        UnixListener::bind(&socket).map_err(|error| format!("{}: {error}", socket.display()))?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o660))
        .map_err(|error| error.to_string())?;

    let state = State::open(options.firewall, nftables)?;
    let shared: Shared = Arc::new(Mutex::new(state));

    spawn("classify", {
        let shared = shared.clone();
        move || classify_loop(classify, &shared)
    });
    spawn("dns", {
        let shared = shared.clone();
        move || dns_loop(dns, &shared)
    });
    spawn("log", {
        let shared = shared.clone();
        move || log_loop(log, &shared)
    });
    if let Some(allowed_log) = allowed_log {
        let capture_state = shared.clone();
        if thread::Builder::new()
            .name("allowed-log".into())
            .spawn(move || {
                if allowed_log_loop(allowed_log, &capture_state).is_err() {
                    stop_allowed_capture(&capture_state);
                }
            })
            .is_err()
        {
            stop_allowed_capture(&shared);
        }
    }
    spawn("timer", {
        let shared = shared.clone();
        move || timer_loop(&shared)
    });
    crate::linux::notify_ready().map_err(|error| error.to_string())?;

    let connections = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if connections
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                (count < 16).then_some(count + 1)
            })
            .is_err()
        {
            continue;
        }
        let shared = shared.clone();
        let in_flight = Arc::clone(&connections);
        let activity_controls = Arc::clone(&activity_controls);
        if thread::Builder::new()
            .spawn(move || {
                serve(&stream, &shared, group, &activity_controls);
                in_flight.fetch_sub(1, Ordering::Relaxed);
            })
            .is_err()
        {
            connections.fetch_sub(1, Ordering::Relaxed);
        }
    }
    Ok(())
}

fn spawn(name: &str, work: impl FnOnce() -> io::Result<()> + Send + 'static) {
    let name = name.to_string();
    let _ = thread::Builder::new().name(name.clone()).spawn(move || {
        if let Err(error) = work() {
            // A dead reader would leave packets waiting forever; systemd restarts the helper.
            tracing::error!(%error, thread = %name, "firewall.thread.failed");
            std::process::exit(1);
        }
        Ok::<(), io::Error>(())
    });
}

fn classify_loop(mut queue: Queue, shared: &Shared) -> io::Result<()> {
    let processes = Processes::new();
    loop {
        for Queued { id, uid, payload } in queue.receive()? {
            let accept = packet::parse(&payload).is_some_and(|(flow, _)| {
                // The /proc search runs outside the lock.
                let owner = processes.owner(&flow, uid);
                let mut state = lock(shared);
                match owner {
                    Some(cgroup) => state.classify(cgroup, &flow),
                    None => !ruleset::restrictive(&state.policy),
                }
            });
            queue.verdict(id, accept)?;
        }
    }
}

fn dns_loop(mut queue: Queue, shared: &Shared) -> io::Result<()> {
    loop {
        for Queued { id, payload, .. } in queue.receive()? {
            if let Some(answer) =
                packet::parse(&payload).and_then(|(flow, data)| packet::dns(&flow, data))
            {
                lock(shared).learn(answer);
            }
            queue.verdict(id, true)?;
        }
    }
}

fn log_loop(mut log: Log, shared: &Shared) -> io::Result<()> {
    loop {
        for entry in logged_packets(&mut log)? {
            lock(shared).logged(&entry.prefix, &entry.payload);
        }
    }
}

fn logged_packets(log: &mut Log) -> io::Result<Vec<crate::netlink::Logged>> {
    match log.receive() {
        // The socket can lag under a burst. Network decisions do not wait for these events.
        Err(error) if error.raw_os_error() == Some(nix::libc::ENOBUFS) => Ok(Vec::new()),
        result => result,
    }
}

fn stop_allowed_capture(shared: &Shared) {
    let mut state = lock(shared);
    state.enforcer.capture_available = false;
    if state.enforcer.allowed_activity {
        state.enforcer.allowed_activity = false;
        // Even if the table cannot be replaced, the existing NFLOG rule never holds a packet.
        let _ = state.load();
    }
}

fn allowed_log_loop(mut log: Log, shared: &Shared) -> io::Result<()> {
    let processes = Processes::new();
    loop {
        for entry in logged_packets(&mut log)? {
            let Some((flow, _)) = packet::parse(&entry.payload) else {
                continue;
            };
            let app_id = entry
                .prefix
                .strip_prefix("palladium allowed ")
                .and_then(|id| id.parse::<u64>().ok());
            // Only the fallback for a scope without its own chain needs the socket lookup.
            let owner = (entry.prefix == "palladium allowed")
                .then(|| processes.owner(&flow, entry.uid))
                .flatten();
            let mut state = lock(shared);
            if !state.enforcer.allowed_activity {
                continue;
            }
            let app = app_id
                .and_then(|id| state.enforcer.activity_apps.get(&id))
                .map(|(_, app)| app.clone())
                .or_else(|| {
                    owner.as_ref().and_then(|owner| {
                        owner
                            .app_ids
                            .first()
                            .cloned()
                            .or_else(|| owner.executable.clone())
                    })
                });
            if let Some(app) = app {
                state.activity.connection(
                    &app,
                    flow.destination,
                    state.domain(flow.destination),
                    None,
                );
                if let Some(owner) = owner {
                    state.enforcer.learn_activity_app(&owner, &app);
                }
            }
        }
    }
}

/// Rolls back unconfirmed remote changes, puts back rules that are gone, follows route changes and forgets
/// cgroups that are gone.
fn timer_loop(shared: &Shared) -> io::Result<()> {
    let mut tick: u64 = 0;
    loop {
        thread::sleep(Duration::from_secs(1));
        tick += 1;
        let network = tick.is_multiple_of(15).then(|| {
            (
                system::routes(),
                system::tailscale_exit_active(),
                system::default_routes(),
                system::vpn_links(),
            )
        });
        let mut state = lock(shared);
        state.expire();
        if tick.is_multiple_of(5) {
            state.restore();
        }
        if let Some((routes, exit_node_active, networks, vpns)) = network {
            if let Some(networks) = networks {
                if state.enforcer.networks.as_ref().is_some_and(|current| {
                    current != &networks || state.enforcer.routes.lan != routes.lan
                }) {
                    state.activity.change(ActivityChange::Network);
                }
                state.enforcer.networks = Some(networks);
            }
            if let Some(vpns) = vpns {
                if let Some(current) = &state.enforcer.vpns {
                    if !vpns.is_subset(current) {
                        state.activity.change(ActivityChange::VpnUp);
                    }
                    if !current.is_subset(&vpns) {
                        state.activity.change(ActivityChange::VpnDown);
                    }
                }
                state.enforcer.vpns = Some(vpns);
            }
            if routes != state.enforcer.routes
                || exit_node_active != state.enforcer.exit_node_active
                || state
                    .enforcer
                    .activity_apps
                    .values()
                    .any(|(path, _)| !apps::exists(&state.enforcer.cgroup_root, path))
            {
                let previous_routes = std::mem::replace(&mut state.enforcer.routes, routes);
                let previous_exit =
                    std::mem::replace(&mut state.enforcer.exit_node_active, exit_node_active);
                if state.load().is_err() {
                    state.enforcer.routes = previous_routes;
                    state.enforcer.exit_node_active = previous_exit;
                    tracing::error!("firewall.routes.reload_failed");
                }
            }
            state.enforcer.forget_gone();
            state.forget_expired();
        }
    }
}

/// Whether a user may change rules: root, or a member of the `palladium` group.
fn authorized(uid: u32, group: Option<Gid>) -> bool {
    if uid == 0 {
        return true;
    }
    let Some(group) = group else { return false };
    let Ok(Some(user)) = User::from_uid(Uid::from_raw(uid)) else {
        return false;
    };
    let Ok(name) = CString::new(user.name) else {
        return false;
    };
    getgrouplist(&name, user.gid).is_ok_and(|groups| groups.contains(&group))
}

fn serve(stream: &UnixStream, shared: &Shared, group: Option<Gid>, activity_controls: &Mutex<()>) {
    let timeout = Some(Duration::from_secs(10));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);
    let Ok(credentials) = getsockopt(stream, PeerCredentials) else {
        return;
    };
    let (uid, pid) = (
        credentials.uid(),
        u32::try_from(credentials.pid()).unwrap_or(0),
    );
    let response = if !authorized(uid, group) {
        tracing::warn!(uid, "firewall.control.denied");
        Response::failure(
            "only root and members of the palladium group may use the firewall helper",
        )
    } else {
        match control::read_request(stream) {
            Ok(Request::Activity { filter }) => {
                let activity = lock(shared).activity.clone();
                activity_response(shared, activity.list(filter))
            }
            Ok(Request::ClearActivity) => {
                let activity = lock(shared).activity.clone();
                activity_response(shared, activity.clear())
            }
            Ok(Request::SetActivity { settings }) => {
                let _control = activity_controls
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                activity_response(shared, set_activity(shared, settings))
            }
            Ok(request) => {
                let local = system::local_caller(pid, uid);
                lock(shared).handle(request, local)
            }
            Err(error) => Response::failure(format!("unreadable request: {error}")),
        }
    };
    let _ = control::write_response(stream, &response);
}

fn activity_response(
    shared: &Shared,
    result: Result<palladium_firewall::contract::Activity, String>,
) -> Response {
    match result {
        Ok(mut activity) => {
            activity.settings.allowed &= lock(shared).enforcer.allowed_activity;
            Response::success(activity)
        }
        Err(error) => Response::failure(error),
    }
}

fn set_activity(
    shared: &Shared,
    settings: palladium_firewall::contract::ActivitySettings,
) -> Result<palladium_firewall::contract::Activity, String> {
    let settings = settings.validate()?;
    let (activity, previous) = {
        let mut state = lock(shared);
        if settings.allowed && !state.enforcer.capture_available {
            return Err("The system could not start allowed-connection recording.".into());
        }
        let previous = state.enforcer.allowed_activity;
        if previous != settings.allowed {
            state.enforcer.allowed_activity = settings.allowed;
            if let Err(error) = state.load() {
                state.enforcer.allowed_activity = previous;
                return Err(error);
            }
            if state.enforcer.allowed_activity != settings.allowed {
                return Err("The system could not configure allowed-connection recording.".into());
            }
        }
        (state.activity.clone(), previous)
    };
    match activity.set_settings(settings) {
        Ok(()) => activity.list(ActivityFilter::default()),
        Err(error) => {
            let mut state = lock(shared);
            let restore = previous && state.enforcer.capture_available;
            if state.enforcer.allowed_activity != restore {
                state.enforcer.allowed_activity = restore;
                if state.load().is_err() {
                    tracing::error!("firewall.activity.capture_restore_failed");
                }
            }
            Err(error)
        }
    }
}
