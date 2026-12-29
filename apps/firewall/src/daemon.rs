//! `palladium-firewalld daemon`: loads the rules into `table inet palladium`, answers the two queues,
//! records Activity from the log group and serves the local API.

use std::borrow::Cow;
use std::collections::HashMap;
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

use crate::apps::{self, Cgroup, Processes};
use crate::control::{self, Response};
use crate::netlink::{FAIL_OPEN, Log, OWNER, Queue, Queued};
use crate::ruleset::{self, CLASSIFY_QUEUE, DNS_QUEUE, Inputs, LOG_GROUP};
use crate::state::{self, Enforcer, Resolved, Routes, State, lock};
use crate::system;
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
}

impl Enforcer for Nftables {
    /// If a cgroup vanished in between, the table is loaded again without the learned entries;
    /// they come back through the queues.
    fn load(&mut self, policy: &Policy, resolved: &[Resolved]) -> Result<(), String> {
        self.forget_gone();
        let cgroups: Vec<Cgroup> = self.cgroups.values().cloned().collect();
        let routed = self.routed_policy(policy);
        let full = Inputs {
            policy: &routed,
            routes: &self.routes,
            cgroups: &cgroups,
            resolved,
            uid_min: self.uid_min,
        };
        if system::nft(&ruleset::generate(&full)).is_ok() {
            return Ok(());
        }
        self.cgroups.clear();
        let bare = Inputs {
            cgroups: &[],
            resolved: &[],
            ..full
        };
        system::nft(&ruleset::generate(&bare))
            .map_err(|error| format!("nftables refused the rules: {error}"))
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

    let socket = options.socket;
    let nftables = Nftables {
        cgroup_root: options.cgroup_root,
        cgroups: HashMap::new(),
        routes: system::routes(),
        uid_min: system::uid_min(),
        exit_node_active: system::tailscale_exit_active(),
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
        if thread::Builder::new()
            .spawn(move || {
                serve(&stream, &shared, group);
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
        for entry in log.receive()? {
            lock(shared).logged(&entry.prefix, &entry.payload);
        }
    }
}

/// Rolls back unconfirmed remote changes, puts back rules that are gone, follows route changes, saves Activity and forgets
/// cgroups that are gone.
fn timer_loop(shared: &Shared) -> io::Result<()> {
    let mut tick: u64 = 0;
    loop {
        thread::sleep(Duration::from_secs(1));
        tick += 1;
        let mut state = lock(shared);
        state.expire();
        if tick.is_multiple_of(5) {
            state.restore();
        }
        if tick.is_multiple_of(15) {
            let routes = system::routes();
            let exit_node_active = system::tailscale_exit_active();
            if routes != state.enforcer.routes
                || exit_node_active != state.enforcer.exit_node_active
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
        if tick.is_multiple_of(60) {
            state.save_activity();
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

fn serve(stream: &UnixStream, shared: &Shared, group: Option<Gid>) {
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
            Ok(request) => {
                let local = system::local_caller(pid, uid);
                lock(shared).handle(request, local)
            }
            Err(error) => Response::failure(format!("unreadable request: {error}")),
        }
    };
    let _ = control::write_response(stream, &response);
}
