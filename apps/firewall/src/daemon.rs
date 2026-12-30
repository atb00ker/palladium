//! `palladium-firewalld daemon`: loads the rules into `table inet palladium`, answers the two queues,
//! records Activity from the log group and serves the local API.

mod host_control;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use nix::fcntl::{Flock, FlockArg};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use nix::unistd::{Gid, Group, Uid, User, getgrouplist};
use serde_json::{Value, json};

use crate::apps::{self, Cgroup, Processes};
use crate::control::{self, Incoming, Response};
use crate::grants::Store;
use crate::netlink::{Log, OWNER, Queue, Queued};
use crate::ruleset::{
    self, ALLOWED_LOG_GROUP, CLASSIFY_QUEUE, Inputs, LOG_GROUP, SITE_INPUT_QUEUE,
};
use crate::sessions::{Principal, Sessions};
use crate::site::{self, SiteFlow};
use crate::state::{self, Enforcer, Routes, State, lock};
use crate::system;
use crate::{activity, api};
use palladium_firewall::contract::v2::{self, ErrorCode, Grant, Operation};
use palladium_firewall::contract::{ActivityChange, ActivityFilter, Request};
use palladium_firewall::packet::{self, Flow, Tcp};
use palladium_firewall::policy::PolicyVersion;
use palladium_firewall::rules::{Mode, Network, Policy, Reason};
use palladium_firewall::tls::Hostname;

pub struct Options {
    pub firewall: state::Options,
    pub socket: PathBuf,
    pub grants: PathBuf,
    pub group: String,
    pub cgroup_root: PathBuf,
    pub host_control: PathBuf,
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
            grants: PathBuf::from("/etc/palladium/firewall-grants.json"),
            group: "palladium".into(),
            cgroup_root: PathBuf::from("/sys/fs/cgroup"),
            host_control: PathBuf::from("/etc/palladium/firewall-host-control.json"),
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
    watched: HashMap<Flow, String>,
    site_flows: HashMap<Flow, SiteFlow>,
    held: usize,
    deferred: Vec<u32>,
    policy: Option<Policy>,
    version: PolicyVersion,
    reconnect: HashMap<Flow, (String, u32)>,
    queued_marks: HashMap<u32, u32>,
    loopback: Option<u32>,
    host_control: host_control::Settings,
    control_identities: Vec<(String, u64)>,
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

impl Nftables {
    fn watch(&mut self, flow: Flow, app: &str) -> bool {
        if let Some(known) = self.watched.get_mut(&flow) {
            *known = app.to_owned();
            return true;
        }
        if self.watched.len() >= ruleset::MAX_INPUT_WATCHES
            || system::nft(&ruleset::input_watch(&flow, true)).is_err()
        {
            return false;
        }
        self.watched.insert(flow, app.to_owned());
        true
    }

    fn unwatch(&mut self, flow: &Flow) -> bool {
        if !self.watched.contains_key(flow) {
            return true;
        }
        if system::nft(&ruleset::input_watch(flow, false)).is_err() {
            return false;
        }
        self.watched.remove(flow);
        true
    }

    fn approve(&mut self, flow: &Flow, index: usize) -> bool {
        let mut commands = ruleset::approved_flow(index, flow, true);
        if self.watched.contains_key(flow) {
            commands.push_str(&ruleset::input_watch(flow, false));
        }
        if system::nft(&commands).is_err() {
            return false;
        }
        self.watched.remove(flow);
        true
    }

    fn forget_approval(&self, flow: &Flow) -> bool {
        !self.site_flows.get(flow).is_some_and(|site| {
            site.verdict == Some(true)
                && system::nft(&ruleset::approved_flow(site.app, flow, false)).is_err()
        })
    }

    fn update_policy(&mut self, policy: &Policy, version: PolicyVersion) {
        if self.policy.as_ref() == Some(policy) && self.version == version {
            return;
        }
        let unchanged_rule = |name: &str| {
            self.policy
                .as_ref()
                .and_then(|old| old.find(name))
                .map(|(_, rule)| rule)
                == policy.find(name).map(|(_, rule)| rule)
        };
        self.reconnect.retain(|_, (app, _)| unchanged_rule(app));
        for (flow, site) in self.site_flows.drain() {
            if let Some(app) = self.policy.as_ref().and_then(|old| old.apps.get(site.app))
                && unchanged_rule(&app.app)
                && site.verdict != Some(true)
            {
                self.reconnect.insert(flow, (app.app.clone(), site.syn));
            }
            self.deferred.extend(site.pending);
        }
        self.held = 0;
        self.watched.retain(|flow, app| {
            policy.find(app).is_some_and(|(_, rule)| {
                rule.mode == Mode::Limit && rule.needs_flow_name(flow.destination)
            })
        });
        self.policy = Some(policy.clone());
        self.version = version;
    }

    /// If a cgroup vanished in between, the table is loaded again without the learned entries;
    /// they come back through the queues.
    fn replace_rules(
        &mut self,
        policy: &Policy,
        version: PolicyVersion,
        control: &ruleset::HostControl<'_>,
    ) -> Result<(), String> {
        self.forget_gone();
        self.activity_apps
            .retain(|_, (path, _)| apps::exists(&self.cgroup_root, path));
        let cgroups: Vec<Cgroup> = self.cgroups.values().cloned().collect();
        let routed = self.routed_policy(policy);
        let watched: Vec<_> = self
            .watched
            .iter()
            .filter_map(|(flow, app)| {
                policy
                    .find(app)
                    .is_some_and(|(_, rule)| {
                        rule.mode == Mode::Limit && rule.needs_flow_name(flow.destination)
                    })
                    .then_some(*flow)
            })
            .collect();
        let approved: Vec<_> = if self.policy.as_ref() == Some(policy) && self.version == version {
            self.site_flows
                .iter()
                .filter_map(|(flow, site)| {
                    (site.verdict == Some(true)).then_some((site.app, *flow))
                })
                .collect()
        } else {
            Vec::new()
        };
        let full = Inputs {
            policy: &routed,
            routes: &self.routes,
            cgroups: &cgroups,
            watched: &watched,
            approved: &approved,
            uid_min: self.uid_min,
            allowed_activity: self.allowed_activity,
            activity_apps: &self.activity_apps,
        };
        let generate = |inputs| ruleset::generate_for_version(inputs, version, control);
        if system::nft(&generate(&full)).is_ok() {
            return Ok(());
        }
        let no_activity_apps = Inputs {
            activity_apps: &BTreeMap::new(),
            ..full
        };
        if !self.activity_apps.is_empty() && system::nft(&generate(&no_activity_apps)).is_ok() {
            self.activity_apps.clear();
            return Ok(());
        }
        let enforcement_only = Inputs {
            allowed_activity: false,
            ..no_activity_apps
        };
        if self.allowed_activity && system::nft(&generate(&enforcement_only)).is_ok() {
            self.allowed_activity = false;
            self.activity_apps.clear();
            return Ok(());
        }
        self.cgroups.clear();
        let bare = Inputs {
            cgroups: &[],
            ..no_activity_apps
        };
        if system::nft(&generate(&bare)).is_ok() {
            self.activity_apps.clear();
            return Ok(());
        }
        let enforcement_only = Inputs {
            allowed_activity: false,
            ..bare
        };
        system::nft(&generate(&enforcement_only))
            .map_err(|error| format!("nftables refused the rules: {error}"))?;
        self.allowed_activity = false;
        self.activity_apps.clear();
        Ok(())
    }
}

impl Enforcer for Nftables {
    fn load(&mut self, policy: &Policy, version: PolicyVersion) -> Result<(), String> {
        let control = self.host_control.active(&self.cgroup_root);
        control.generate(|control| self.replace_rules(policy, version, control))?;
        self.control_identities = control.identities().cloned().collect();
        self.update_policy(policy, version);
        Ok(())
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
    fn classify(&mut self, cgroup: Cgroup) -> Result<Option<usize>, ()> {
        let found = self
            .policy
            .lookup(&cgroup.app_ids, cgroup.executable.as_deref())
            .map(|(index, _)| index);
        let path_rules_may_match = self.policy.apps.iter().any(|app| app.app.starts_with('/'));
        if found.is_none()
            && cgroup.executable.is_none()
            && (cgroup.app_ids.is_empty() || path_rules_may_match)
        {
            return if ruleset::restrictive(&self.policy) {
                Err(())
            } else {
                Ok(None)
            };
        }
        if !self
            .enforcer
            .cgroups
            .get(&cgroup.path)
            .is_some_and(|known| known == &cgroup)
        {
            if let Some(commands) = ruleset::add_cgroup_for_version(
                &self.enforcer.routed_policy(&self.policy),
                &cgroup,
                self.version,
            ) && system::nft(&commands).is_err()
            {
                tracing::debug!("firewall.cgroup.add_failed");
                return Ok(found);
            }
            if self.enforcer.allowed_activity
                && let Some(app) = cgroup.app_ids.first()
            {
                self.enforcer.learn_activity_app(&cgroup, app);
            }
            self.enforcer.cgroups.insert(cgroup.path.clone(), cgroup);
        }
        Ok(found)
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
            Some("except") => Reason::Except,
            _ => return,
        };
        if let (Some(index), Some((flow, _))) = (index, packet::parse(payload)) {
            self.blocked(index, flow.destination, None, reason);
        }
    }
}

pub fn run(options: Options) -> Result<(), String> {
    let mut cache = api::cache::from_env()?;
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
    let classify = Queue::open(CLASSIFY_QUEUE, 0xffff, OWNER)
        .map_err(|error| format!("cannot bind queue {CLASSIFY_QUEUE}: {error}"))?;
    classify
        .timeout(Duration::from_millis(100))
        .map_err(|error| error.to_string())?;
    let site_input = Queue::open(SITE_INPUT_QUEUE, 256, 0)
        .map_err(|error| format!("cannot bind queue {SITE_INPUT_QUEUE}: {error}"))?;
    let log = Log::open(LOG_GROUP, 128)
        .map_err(|error| format!("cannot bind log group {LOG_GROUP}: {error}"))?;

    let host_control = host_control::Settings::read(&options.host_control)?;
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
        watched: HashMap::new(),
        site_flows: HashMap::new(),
        held: 0,
        deferred: Vec::new(),
        policy: None,
        version: PolicyVersion::V1,
        reconnect: HashMap::new(),
        queued_marks: HashMap::new(),
        host_control,
        control_identities: Vec::new(),
        loopback: fs::read_to_string("/sys/class/net/lo/ifindex")
            .ok()
            .and_then(|index| index.trim().parse().ok()),
    };
    #[cfg(test)]
    if let Some(probe) = api::inventory::installed_pause::take()? {
        let mut state = State::open(options.firewall, nftables)?;
        cache.generation = state.api_epoch().to_owned();
        state.cache = cache;
        let shared: Shared = Arc::new(Mutex::new(state));
        return probe.verify(&shared).map_err(|error| error.to_string());
    }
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

    let mut grants = Store::new(options.grants, socket);
    grants.refresh(|uid| authorized(uid, group));
    let grants = Arc::new(Mutex::new(grants));
    let sessions = Arc::new(Mutex::new(Sessions::default()));
    let history = Arc::new(Mutex::new(api::history::History::default()));
    let mut state = State::open(options.firewall, nftables)?;
    cache.generation = state.api_epoch().to_owned();
    state.cache = cache;
    let shared: Shared = Arc::new(Mutex::new(state));
    spawn("container-inventory", {
        let inventory = lock(&shared).inventory.clone();
        move || inventory.watch()
    });

    spawn("classify", {
        let shared = shared.clone();
        move || classify_loop(classify, &shared)
    });
    spawn("site-input", move || site_input_loop(site_input));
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
        let grants = Arc::clone(&grants);
        let sessions = Arc::clone(&sessions);
        move || timer_loop(&shared, &grants, &sessions, group)
    });
    spawn("history-expiry", {
        let activity = lock(&shared).activity.clone();
        let history = Arc::clone(&history);
        let grants = Arc::clone(&grants);
        let sessions = Arc::clone(&sessions);
        move || history_expiry(&activity, &history, &grants, &sessions, group)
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
        let grants = Arc::clone(&grants);
        let sessions = Arc::clone(&sessions);
        let history = Arc::clone(&history);
        if thread::Builder::new()
            .spawn(move || {
                serve(
                    &stream,
                    &shared,
                    group,
                    &grants,
                    &sessions,
                    &history,
                    &activity_controls,
                );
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
    let mut last_sweep = Instant::now();
    let mut last_reap = last_sweep;
    loop {
        let packets = match queue.receive() {
            Ok(packets) => packets,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Vec::new(),
            Err(error) => return Err(error),
        };
        for packet in packets {
            verdicts_for_packet(&mut queue, shared, &processes, packet)?;
        }
        if last_sweep.elapsed() >= Duration::from_millis(100) {
            let mut state = lock(shared);
            let verdicts = state.expire_sites(Instant::now());
            state.enforcer.deliver(&mut queue, verdicts)?;
            last_sweep = Instant::now();
        }
        if last_reap.elapsed() >= Duration::from_secs(10) {
            let has_sites = {
                let state = lock(shared);
                !state.enforcer.site_flows.is_empty()
                    || !state.enforcer.watched.is_empty()
                    || !state.enforcer.reconnect.is_empty()
            };
            if has_sites && let Ok(sockets) = processes.active_tcp() {
                let mut state = lock(shared);
                let verdicts = state.reap_sites(&sockets);
                state.enforcer.deliver(&mut queue, verdicts)?;
            }
            last_reap = Instant::now();
        }
    }
}

fn verdicts_for_packet(
    queue: &mut Queue,
    shared: &Shared,
    processes: &Processes,
    packet: Queued,
) -> io::Result<()> {
    let Some((flow, _)) = packet::parse(&packet.payload) else {
        return queue.verdict(packet.id, false);
    };
    let tcp = packet::tcp(&packet.payload);
    let mut state = lock(shared);
    if let Some(tcp) = &tcp {
        if let Some((_, syn)) = state.enforcer.reconnect.get(&flow) {
            if tcp.syn && !tcp.ack && tcp.sequence != *syn {
                state.enforcer.reconnect.remove(&flow);
            } else {
                return queue.verdict(packet.id, false);
            }
        }
        let known_app = state
            .enforcer
            .site_flows
            .get(&flow)
            .filter(|known| !tcp.syn || tcp.ack || known.syn == tcp.sequence)
            .map(|site| site.app);
        if let Some(app) = known_app {
            state.mark_for_skip(app, &flow, &packet);
            let verdicts = state.inspect_site(tcp, packet.id, Instant::now());
            return state.enforcer.deliver(queue, verdicts);
        }
    }
    let version = state.version;
    drop(state);
    let mut owner = processes.owner_for_version(&flow, packet.uid, tcp.as_ref(), version);
    let mut state = lock(shared);
    if state.version != version {
        owner = processes.owner_for_version(&flow, packet.uid, tcp.as_ref(), state.version);
    }
    let verdicts = state.new_packet(flow, tcp.as_ref(), &packet, owner);
    state.enforcer.deliver(queue, verdicts)
}

impl Nftables {
    fn deliver(&mut self, queue: &mut Queue, verdicts: Vec<(u32, bool)>) -> io::Result<()> {
        for (id, allow) in verdicts {
            queue.verdict_with_mark(id, allow, self.queued_marks.remove(&id))?;
        }
        Ok(())
    }
}

fn bypass_destination(routes: &Routes, address: IpAddr) -> bool {
    static TAILNET_NETWORKS: LazyLock<Vec<Network>> = LazyLock::new(|| {
        state::TAILNET
            .iter()
            .filter_map(|text| Network::parse(text))
            .collect()
    });
    let reserved = match address {
        IpAddr::V4(address) => {
            address.is_link_local() || address.is_multicast() || address.is_broadcast()
        }
        IpAddr::V6(address) => address.is_unicast_link_local() || address.is_multicast(),
    };
    !address.is_loopback()
        && !reserved
        && !routes
            .lan
            .iter()
            .chain(&routes.tailnet)
            .chain(TAILNET_NETWORKS.iter())
            .any(|network| {
                network.is_ipv4() == address.is_ipv4()
                    && Network::new(address, network.prefix) == *network
            })
}

impl State<Nftables> {
    fn mark_for_skip(&mut self, index: usize, flow: &Flow, packet: &Queued) {
        let app = &self.policy.apps[index];
        if self.version == PolicyVersion::V2
            && app.skip_exit
            && app.mode != Mode::Block
            && self.enforcer.exit_node_active
            && self
                .enforcer
                .loopback
                .zip(packet.outdev)
                .is_some_and(|(lo, out)| lo != out)
            && bypass_destination(&self.enforcer.routes, flow.destination)
        {
            self.enforcer
                .queued_marks
                .insert(packet.id, ruleset::skip_mark(packet.mark));
        }
    }

    fn new_packet(
        &mut self,
        flow: Flow,
        tcp: Option<&Tcp<'_>>,
        packet: &Queued,
        owner: Option<Cgroup>,
    ) -> Vec<(u32, bool)> {
        let id = packet.id;
        let index = match owner {
            Some(owner) => self.classify(owner),
            None if !ruleset::restrictive(&self.policy) => Ok(None),
            None => Err(()),
        };
        let index = match index {
            Err(()) => return vec![(id, false)],
            Ok(None) => return vec![(id, true)],
            Ok(Some(index)) => index,
        };
        self.mark_for_skip(index, &flow, packet);
        let app = &self.policy.apps[index];
        if let Some(tcp) =
            tcp.filter(|tcp| tcp.syn && !tcp.ack && app.needs_flow_name(flow.destination))
        {
            if !self.enforcer.forget_approval(&flow) {
                return vec![(id, false)];
            }
            let now = Instant::now();
            let previous = self.enforcer.site_flows.remove(&flow);
            let mut verdicts = previous
                .into_iter()
                .flat_map(|flow| flow.pending)
                .map(|held| (held, false))
                .collect::<Vec<_>>();
            self.enforcer.held -= verdicts.len();
            if self.enforcer.site_flows.len() + self.enforcer.reconnect.len() < site::MAX_FLOWS
                && if app.mode == Mode::Limit {
                    self.enforcer.watch(flow, &app.app)
                } else {
                    self.enforcer.unwatch(&flow)
                }
            {
                self.enforcer
                    .site_flows
                    .insert(flow, SiteFlow::new(index, tcp.sequence));
                verdicts.extend(self.inspect_site(tcp, id, now));
                return verdicts;
            }
            let reason = app.block_reason(flow.destination, None);
            if let Some(reason) = reason {
                self.blocked(index, flow.destination, None, reason);
            }
            verdicts.push((id, reason.is_none()));
            return verdicts;
        }
        let reason = app.block_reason(flow.destination, None);
        if let Some(reason) = reason {
            self.blocked(index, flow.destination, None, reason);
        }
        vec![(id, reason.is_none())]
    }

    fn inspect_site(&mut self, tcp: &Tcp<'_>, id: u32, now: Instant) -> Vec<(u32, bool)> {
        let flow = &tcp.flow;
        if tcp.reset && tcp.payload.is_empty() && !self.enforcer.forget_approval(flow) {
            return vec![(id, false)];
        }
        let Some(site) = self.enforcer.site_flows.get_mut(flow) else {
            return vec![(id, false)];
        };
        if tcp.reset && tcp.payload.is_empty() {
            let pending = site.settle(false);
            self.enforcer.held -= pending.len();
            self.enforcer.site_flows.remove(flow);
            let _ = self.enforcer.unwatch(flow);
            return pending
                .into_iter()
                .map(|id| (id, false))
                .chain([(id, true)])
                .collect();
        }
        if tcp.fin && tcp.payload.is_empty() && site.verdict.is_none() {
            let mut verdicts = self.finish_site(flow, None, None);
            verdicts.push((id, true));
            return verdicts;
        }
        if tcp.payload.is_empty() {
            return vec![(id, true)];
        }
        if let Some(allow) = site.verdict {
            return vec![(id, allow)];
        }
        match site.inspect(tcp, id, self.enforcer.held < site::MAX_HELD, now) {
            Hostname::Incomplete => {
                self.enforcer.held += 1;
                Vec::new()
            }
            Hostname::Unknown => self.finish_site(flow, None, Some(id)),
            Hostname::Visible(name) => self.finish_site(flow, Some(name), Some(id)),
        }
    }

    fn finish_site(
        &mut self,
        flow: &Flow,
        domain: Option<String>,
        id: Option<u32>,
    ) -> Vec<(u32, bool)> {
        let Some(site) = self.enforcer.site_flows.get(flow) else {
            return id.into_iter().map(|id| (id, false)).collect();
        };
        let index = site.app;
        let app = &self.policy.apps[index];
        let reason = app.block_reason(flow.destination, domain.as_deref());
        let allow = reason.is_none() && self.enforcer.approve(flow, index);
        if allow && self.enforcer.allowed_activity {
            self.activity
                .connection(&app.app, flow.destination, domain, None);
        } else if let Some(reason) = reason {
            self.blocked(index, flow.destination, domain, reason);
        }
        let pending = self
            .enforcer
            .site_flows
            .get_mut(flow)
            .expect("the flow stays in the table")
            .settle(allow);
        self.enforcer.held -= pending.len();
        pending
            .into_iter()
            .chain(id)
            .map(|id| (id, allow))
            .collect()
    }

    fn expire_sites(&mut self, now: Instant) -> Vec<(u32, bool)> {
        let mut verdicts: Vec<_> = std::mem::take(&mut self.enforcer.deferred)
            .into_iter()
            .map(|id| (id, false))
            .collect();
        let timed_out: Vec<_> = self
            .enforcer
            .site_flows
            .iter()
            .filter_map(|(flow, site)| site.timed_out(now).then_some(*flow))
            .collect();
        for flow in timed_out {
            verdicts.extend(self.finish_site(&flow, None, None));
        }
        verdicts
    }

    fn reap_sites(&mut self, sockets: &HashSet<Flow>) -> Vec<(u32, bool)> {
        self.enforcer
            .reconnect
            .retain(|flow, _| sockets.contains(flow));
        let mut commands = String::new();
        for flow in self
            .enforcer
            .watched
            .keys()
            .filter(|flow| !sockets.contains(flow))
        {
            commands.push_str(&ruleset::input_watch(flow, false));
        }
        for (flow, site) in &self.enforcer.site_flows {
            if !sockets.contains(flow) && site.verdict == Some(true) {
                commands.push_str(&ruleset::approved_flow(site.app, flow, false));
            }
        }
        if !commands.is_empty() && system::nft(&commands).is_err() {
            return Vec::new();
        }
        self.enforcer
            .watched
            .retain(|flow, _| sockets.contains(flow));
        let mut verdicts = Vec::new();
        self.enforcer.site_flows.retain(|flow, site| {
            if sockets.contains(flow) {
                return true;
            }
            verdicts.extend(site.pending.iter().map(|&id| (id, false)));
            false
        });
        self.enforcer.held -= verdicts.len();
        verdicts
    }
}

fn site_input_loop(mut queue: Queue) -> io::Result<()> {
    loop {
        for Queued { id, payload, .. } in queue.receive()? {
            queue.verdict(
                id,
                packet::tcp(&payload).is_some_and(|tcp| tcp.payload.is_empty()),
            )?;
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
            if !state.enforcer.allowed_activity || state.enforcer.site_flows.contains_key(&flow) {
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
                state
                    .activity
                    .connection(&app, flow.destination, None, None);
                if let Some(owner) = owner {
                    state.enforcer.learn_activity_app(&owner, &app);
                }
            }
        }
    }
}

/// Rolls back unconfirmed remote changes, puts back rules that are gone, follows route changes and forgets
/// cgroups that are gone.
fn timer_loop(
    shared: &Shared,
    grants: &Mutex<Store>,
    sessions: &Mutex<Sessions>,
    group: Option<Gid>,
) -> io::Result<()> {
    let mut tick: u64 = 0;
    loop {
        thread::sleep(Duration::from_secs(1));
        tick += 1;
        check_trials(shared, grants, sessions, group);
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
            if state.version == PolicyVersion::V2
                && !state
                    .enforcer
                    .host_control
                    .active(&state.enforcer.cgroup_root)
                    .identities()
                    .eq(state.enforcer.control_identities.iter())
                && let Err(error) = state.load()
            {
                tracing::warn!(%error, "firewall.host_control.reload_failed");
            }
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

fn check_trials(
    shared: &Shared,
    grants: &Mutex<Store>,
    sessions: &Mutex<Sessions>,
    group: Option<Gid>,
) {
    let store = refresh_grants(grants, group);
    let sessions = sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let trial = lock(shared)
        .trial_session()
        .map(|(token, owner)| (token.to_owned(), owner));
    let Some((token, owner)) = trial else {
        return;
    };
    let valid = sessions.valid_for(&token, owner, Instant::now())
        && match owner.grant_generation {
            Some(generation) => {
                generation == store.generation()
                    && store
                        .grants_for(owner.uid)
                        .is_some_and(|grants| grants.contains(&Grant::PolicyManage))
            }
            None => authorized(owner.uid, group),
        };
    if !valid {
        let _ =
            lock(shared).revoke_trial(|current, principal| principal != owner || current != token);
    }
}

fn refresh_grants(grants: &Mutex<Store>, group: Option<Gid>) -> std::sync::MutexGuard<'_, Store> {
    let mut store = grants
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    store.refresh(|uid| authorized(uid, group));
    store
}

const ADMIN_GRANTS: [Grant; 7] = [
    Grant::StatusRead,
    Grant::PolicyRead,
    Grant::DestinationsRead,
    Grant::PolicyManage,
    Grant::ActivityRead,
    Grant::ActivityManage,
    Grant::LifecycleManage,
];

fn serve(
    stream: &UnixStream,
    shared: &Shared,
    group: Option<Gid>,
    grants: &Arc<Mutex<Store>>,
    sessions: &Arc<Mutex<Sessions>>,
    history: &Mutex<api::history::History>,
    activity_controls: &Mutex<()>,
) {
    let timeout = Duration::from_secs(10);
    let _ = stream.set_write_timeout(Some(timeout));
    let Ok(credentials) = getsockopt(stream, PeerCredentials) else {
        return;
    };
    let uid = credentials.uid();
    let pid = u32::try_from(credentials.pid()).unwrap_or(0);
    let request = control::read_request(stream, timeout);
    let administrator = authorized(uid, group);
    let store = refresh_grants(grants, group);
    let generation = store.generation();
    let scopes: BTreeSet<_> = if administrator {
        ADMIN_GRANTS.into()
    } else {
        store.grants_for(uid).cloned().unwrap_or_default()
    };
    let owner = Principal {
        uid,
        grant_generation: (!administrator).then_some(generation),
    };
    let attached = match &request {
        Ok(Incoming::Versioned(Ok(request))) => request.session.as_deref(),
        _ => None,
    };
    let scopes = if let Some(token) = attached {
        let effective = sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .effective(token, owner, Instant::now(), &scopes);
        let Some(effective) = effective else {
            let response = v2::Reply::<Value>::failure(
                ErrorCode::PermissionDenied,
                "The firewall session is unavailable.",
            );
            let _ = control::write_versioned_response(stream, &response);
            return;
        };
        effective
    } else {
        scopes
    };
    match request {
        Ok(Incoming::Versioned(Ok(v2::Request {
            operation: operation @ (Operation::Activity { .. } | Operation::ActivityChanges { .. }),
            session,
            ..
        }))) => {
            drop(store);
            let session_live = |token: &str| {
                sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .permits(token, owner, Instant::now(), Grant::ActivityRead)
            };
            let response = match session.as_deref() {
                Some(token) if scopes.contains(&Grant::ActivityRead) && session_live(token) => {
                    let access = api::history::Access {
                        owner,
                        session: token,
                        filter: match &operation {
                            Operation::Activity { filter, .. } => filter.clone(),
                            _ => ActivityFilter::default(),
                        },
                        destinations: scopes.contains(&Grant::DestinationsRead),
                    };
                    let (activity, page) = serve_history(shared, history, access, operation);
                    let token = token.to_owned();
                    let grants = Arc::clone(grants);
                    let sessions = Arc::clone(sessions);
                    let result = page.and_then(|page| {
                        api::history::still_retained(&activity, page, move || {
                            activity_granted(
                                &grants,
                                &sessions,
                                group,
                                owner,
                                &token,
                                Grant::ActivityRead,
                            )
                        })
                    });
                    match result {
                        Ok(page) => v2::Reply::success(page),
                        Err(error) => v2::Reply::failure(error.code, error.message),
                    }
                }
                _ => v2::Reply::failure(
                    ErrorCode::PermissionDenied,
                    "Activity read access and an authorized session are required.",
                ),
            };
            let _ = control::write_versioned_response(stream, &response);
        }
        Ok(Incoming::Versioned(Ok(v2::Request {
            operation:
                operation @ (Operation::ActivitySettings {}
                | Operation::SetActivity { .. }
                | Operation::ClearActivity { .. }),
            session,
            ..
        }))) => {
            drop(store);
            let response = match session {
                Some(token) if scopes.contains(&Grant::ActivityManage) => {
                    let grants = Arc::clone(grants);
                    let sessions = Arc::clone(sessions);
                    let permitted = move || {
                        activity_granted(
                            &grants,
                            &sessions,
                            group,
                            owner,
                            &token,
                            Grant::ActivityManage,
                        )
                    };
                    manage_activity(shared, activity_controls, history, operation, permitted)
                }
                _ => v2::Reply::failure(
                    ErrorCode::PermissionDenied,
                    "Activity management and an authorized session are required.",
                ),
            };
            let _ = control::write_versioned_response(stream, &response);
        }
        Ok(Incoming::Versioned(request)) => {
            let live_session = request.as_ref().ok().and_then(|request| {
                (!matches!(request.operation, Operation::CloseSession {}))
                    .then(|| request.session.clone())
                    .flatten()
            });
            let response = match request {
                Ok(request) if !scopes.is_empty() => {
                    let mut sessions = sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let caller = api::Caller {
                        scopes: &scopes,
                        generation,
                        owner,
                        local: administrator && system::local_caller(pid, uid),
                        reauthorize: &|| {
                            if administrator {
                                authorized(uid, group)
                            } else {
                                store.current_on_disk()
                            }
                        },
                    };
                    let ending = matches!(request.operation, Operation::CloseSession {})
                        .then(|| request.session.clone())
                        .flatten();
                    let reply = api::serve(&mut lock(shared), caller, &mut sessions, request);
                    if reply.is_ok()
                        && let Some(token) = ending
                        && let Ok(mut history) = history.try_lock()
                    {
                        history.end_session(&token);
                    }
                    reply
                }
                Ok(_) => v2::Reply::failure(
                    ErrorCode::PermissionDenied,
                    "This caller has no local firewall grants.",
                ),
                Err(_) => v2::Reply::failure(
                    ErrorCode::InvalidRequest,
                    "Invalid versioned firewall request.",
                ),
            };
            drop(store);
            let current = refresh_grants(grants, group);
            let unchanged = if administrator {
                authorized(uid, group)
            } else {
                current.generation() == generation
            };
            drop(current);
            let session_live = live_session.as_ref().is_none_or(|token| {
                sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .valid_for(token, owner, Instant::now())
            });
            let response = if unchanged && session_live {
                response
            } else {
                v2::Reply::failure(
                    ErrorCode::PermissionDenied,
                    "Firewall access changed. Reconnect and negotiate permissions again.",
                )
            };
            let _ = control::write_versioned_response(stream, &response);
        }
        request => {
            drop(store);
            let response = if !administrator {
                tracing::warn!(uid, "firewall.control.denied");
                Response::failure(
                    "only root and members of the palladium group may use the firewall helper",
                )
            } else {
                match request {
                    Ok(Incoming::Legacy(request)) => {
                        serve_legacy(request, shared, activity_controls, history, pid, uid)
                    }
                    Ok(Incoming::Versioned(_)) => unreachable!("versioned requests handled above"),
                    Err(error) => Response::failure(format!("unreadable request: {error}")),
                }
            };
            let _ = control::write_response(stream, &response);
        }
    }
}

fn history_expiry(
    activity: &activity::Activity,
    history: &Mutex<api::history::History>,
    grants: &Mutex<Store>,
    sessions: &Mutex<Sessions>,
    group: Option<Gid>,
) -> io::Result<()> {
    loop {
        thread::sleep(Duration::from_secs(1));
        if !history.try_lock().is_ok_and(|history| !history.is_empty()) {
            continue;
        }
        let mark = activity.history_mark().ok();
        let store = refresh_grants(grants, group);
        let sessions = sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Ok(mut history) = history.try_lock() {
            let now = Instant::now();
            history.prune(mark, now, |token, owner| {
                sessions.valid_for(token, owner, now)
                    && match owner.grant_generation {
                        None => authorized(owner.uid, group),
                        Some(generation) => {
                            generation == store.generation()
                                && store
                                    .grants_for(owner.uid)
                                    .is_some_and(|grants| grants.contains(&Grant::ActivityRead))
                        }
                    }
            });
        }
    }
}

fn activity_granted(
    grants: &Mutex<Store>,
    sessions: &Mutex<Sessions>,
    group: Option<Gid>,
    owner: Principal,
    token: &str,
    required: Grant,
) -> bool {
    let store = refresh_grants(grants, group);
    let allowed = match owner.grant_generation {
        None => authorized(owner.uid, group),
        Some(generation) => {
            generation == store.generation()
                && store
                    .grants_for(owner.uid)
                    .is_some_and(|grants| grants.contains(&required))
                && store.current_on_disk()
        }
    };
    allowed
        && sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .permits(token, owner, Instant::now(), required)
}

fn manage_activity(
    shared: &Shared,
    controls: &Mutex<()>,
    history: &Mutex<api::history::History>,
    operation: Operation,
    permitted: impl Fn() -> bool + Send + 'static,
) -> v2::Reply<Value> {
    let _control = controls
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let denied = || {
        v2::Reply::failure(
            ErrorCode::PermissionDenied,
            "Activity management and an authorized session are required.",
        )
    };
    if !permitted() {
        return denied();
    }
    match operation {
        Operation::ActivitySettings {} => {
            let state = lock(shared);
            let mut settings = state.activity.settings();
            settings.allowed &= state.enforcer.allowed_activity;
            drop(state);
            if permitted() {
                v2::Reply::success(json!({"settings": settings}))
            } else {
                denied()
            }
        }
        Operation::SetActivity { settings } => {
            let settings = match settings.validate() {
                Ok(settings) => settings,
                Err(error) => return v2::Reply::failure(ErrorCode::InvalidRequest, error),
            };
            match set_activity(shared, settings, &permitted) {
                _ if !permitted() => denied(),
                Ok(settings) => v2::Reply::success(json!({"settings": settings})),
                Err(error) => v2::Reply::failure(ErrorCode::Unavailable, error),
            }
        }
        Operation::ClearActivity {
            expected_generation,
            confirm,
        } => {
            if !confirm {
                return v2::Reply::failure(
                    ErrorCode::InvalidRequest,
                    "Explicitly confirm before clearing Activity.",
                );
            }
            let (activity, epoch) = {
                let state = lock(shared);
                (state.activity.clone(), state.api_epoch().to_owned())
            };
            let stale = || {
                v2::Reply::failure(
                    ErrorCode::StaleRevision,
                    "The Activity generation changed. Refresh before clearing records.",
                )
            };
            let Some(expected) = api::history::expected_generation(&epoch, &expected_generation)
            else {
                return stale();
            };
            match activity.clear_checked(expected, permitted) {
                Ok(activity::ClearResult::Cleared(generation)) => {
                    if let Ok(mut history) = history.try_lock() {
                        history.clear();
                    }
                    v2::Reply::success(json!({
                        "cleared": true,
                        "generation": api::history::generation(&epoch, generation),
                    }))
                }
                Ok(activity::ClearResult::Stale) => stale(),
                Ok(activity::ClearResult::Denied) => denied(),
                Ok(activity::ClearResult::Expired) => v2::Reply::failure(
                    ErrorCode::Unavailable,
                    "Activity clear timed out before deleting any records.",
                ),
                Err(error) => v2::Reply::failure(ErrorCode::Unavailable, error),
            }
        }
        _ => unreachable!("only Activity management operations reach this handler"),
    }
}

fn serve_history(
    shared: &Shared,
    history: &Mutex<api::history::History>,
    access: api::history::Access<'_>,
    operation: Operation,
) -> (
    activity::Activity,
    Result<api::history::RenderedPage, v2::Error>,
) {
    let (activity, epoch) = {
        let state = lock(shared);
        (state.activity.clone(), state.api_epoch().to_owned())
    };
    let mut history = history
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let page = match operation {
        Operation::Activity { before, limit, .. } => {
            history.read(&activity, &epoch, access, before.as_deref(), limit)
        }
        Operation::ActivityChanges { cursor, limit } => {
            history.read_changes(&activity, &epoch, &access, &cursor, limit)
        }
        _ => unreachable!("only Activity reads reach this handler"),
    };
    (activity, page)
}

fn serve_legacy(
    request: Request,
    shared: &Shared,
    activity_controls: &Mutex<()>,
    history: &Mutex<api::history::History>,
    pid: u32,
    uid: u32,
) -> Response {
    match request {
        Request::Activity { filter } => {
            let activity = lock(shared).activity.clone();
            activity_response(shared, activity.list(filter))
        }
        Request::ClearActivity => {
            let activity = lock(shared).activity.clone();
            let cleared = activity.clear();
            if cleared.is_ok()
                && let Ok(mut history) = history.try_lock()
            {
                history.clear();
            }
            activity_response(shared, cleared)
        }
        Request::SetActivity { settings } => {
            let _control = activity_controls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let result = set_activity(shared, settings, || true).and_then(|_| {
                let activity = lock(shared).activity.clone();
                activity.list(ActivityFilter::default())
            });
            activity_response(shared, result)
        }
        request => {
            let local = system::local_caller(pid, uid);
            lock(shared).handle(request, local)
        }
    }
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
    permitted: impl Fn() -> bool,
) -> Result<palladium_firewall::contract::ActivitySettings, String> {
    let mut settings = settings.validate()?;
    if !permitted() {
        return Err("The caller cannot manage firewall Activity.".into());
    }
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
    let saved = if permitted() {
        activity.set_settings(settings)
    } else {
        Err("Activity permissions changed before saving.".into())
    };
    match saved {
        Ok(()) => {
            settings.allowed &= lock(shared).enforcer.allowed_activity;
            Ok(settings)
        }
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
