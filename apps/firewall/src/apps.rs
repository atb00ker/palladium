//! Which app a packet belongs to: the socket behind the packet (`/proc/net`), the process that
//! holds it (`/proc/<pid>/fd`), and that process's cgroup and executable. Desktop environments
//! start each app in its own systemd unit under the user's `app.slice`, so the unit name
//! carries the application ID.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use palladium_firewall::packet::{Flow, ICMP, ICMPV6, TCP, Tcp, UDP};
use palladium_firewall::policy::PolicyVersion;

/// Where snapd keeps the desktop files of snaps.
const SNAP_MENU: &str = "/var/lib/snapd/desktop/applications";

/// How many processes to ask for the AppImage they run from.
const MAX_PARENTS: usize = 8;

/// A cgroup the helper has seen sockets in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cgroup {
    /// Relative to the cgroup2 root, without the leading slash.
    pub path: String,
    /// The application IDs of the app the unit belongs to: the one in an app unit's name, or
    /// those of a snap's desktop files.
    pub app_ids: Vec<String>,
    /// The executable of the process the helper looked at.
    pub executable: Option<String>,
}

/// The process side of `/proc`, rooted at `/proc` in production and at a directory in tests.
pub struct Processes {
    pub root: PathBuf,
    pub snap_menu: PathBuf,
}

impl Processes {
    pub fn new() -> Self {
        Self {
            root: PathBuf::from("/proc"),
            snap_menu: PathBuf::from(SNAP_MENU),
        }
    }

    /// Local TCP flows that still have a receiving socket. Either failing to read a
    /// table or seeing a live socket keeps the corresponding inbound watch in place.
    pub fn active_tcp(&self) -> io::Result<HashSet<Flow>> {
        let mut active = HashSet::new();
        for table in ["tcp", "tcp6"] {
            let content = match fs::read_to_string(self.root.join("net").join(table)) {
                Ok(content) => content,
                Err(error) if table == "tcp6" && error.kind() == io::ErrorKind::NotFound => {
                    continue;
                }
                Err(error) => return Err(error),
            };
            for line in content.lines().skip(1) {
                let mut fields = line.split_whitespace().skip(1);
                let Some(((source, source_port), (destination, destination_port), state)) =
                    (|| {
                        Some((
                            endpoint(fields.next()?)?,
                            endpoint(fields.next()?)?,
                            fields.next()?,
                        ))
                    })()
                else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid TCP socket table",
                    ));
                };
                if !matches!(state, "06" | "07" | "0A") {
                    active.insert(Flow {
                        protocol: TCP,
                        source,
                        source_port,
                        destination,
                        destination_port,
                    });
                }
            }
        }
        Ok(active)
    }

    /// The cgroup of the process holding the socket that sent `flow`.
    pub fn owner(&self, flow: &Flow, uid: Option<u32>) -> Option<Cgroup> {
        self.owner_for_version(flow, uid, None, PolicyVersion::V1)
    }

    pub fn owner_for_version(
        &self,
        flow: &Flow,
        uid: Option<u32>,
        tcp: Option<&Tcp<'_>>,
        version: PolicyVersion,
    ) -> Option<Cgroup> {
        let inode = self.socket_inode(flow, uid);
        if version == PolicyVersion::V2 && tcp.is_some_and(|tcp| loopback_syn_ack(flow, tcp)) {
            if let Some(inode) = inode {
                return self.unique_socket_owner(inode);
            }
            // A normal SYN-ACK carries an inode-less TCP request socket. Resolve its
            // actual request tuple and a single listener before looking at descriptors.
            let listener = self.listener_inode(flow, uid)?;
            let owner = self.unique_socket_owner(listener)?;
            return (self.listener_inode(flow, uid) == Some(listener)).then_some(owner);
        }
        self.process_owner(self.holder(inode?, uid)?)
    }

    fn process_owner(&self, pid: u32) -> Option<Cgroup> {
        let process = self.root.join(pid.to_string());
        let cgroup = fs::read_to_string(process.join("cgroup")).ok()?;
        let path = cgroup
            .lines()
            .find_map(|line| line.strip_prefix("0::/"))?
            .trim_end()
            .to_string();
        Some(Cgroup {
            app_ids: match snap_of(&path) {
                Some((snap, app)) => snap_ids(&self.snap_menu, snap, app),
                None => app_id(&path).into_iter().collect(),
            },
            path,
            executable: self.executable(pid),
        })
    }

    fn listener_inode(&self, flow: &Flow, uid: Option<u32>) -> Option<u64> {
        let ipv4 = if flow.source.is_ipv4() {
            Some(fs::read_to_string(self.root.join("net/tcp")).ok()?)
        } else {
            None
        };
        let ipv6 = match fs::read_to_string(self.root.join("net/tcp6")) {
            Ok(content) => Some(content),
            Err(error) if flow.source.is_ipv4() && error.kind() == io::ErrorKind::NotFound => None,
            Err(_) => return None,
        };
        find_listener_inode(
            [(false, ipv4.as_deref()), (true, ipv6.as_deref())]
                .into_iter()
                .filter_map(|(ipv6, table)| Some((ipv6, table?))),
            flow,
            uid,
        )
    }

    fn unique_socket_owner(&self, inode: u64) -> Option<Cgroup> {
        let target = PathBuf::from(format!("socket:[{inode}]"));
        let mut found = None;
        for entry in fs::read_dir(&self.root).ok()? {
            let entry = entry.ok()?;
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse().ok())
            else {
                continue;
            };
            // A listener can have been inherited or passed to a different UID.
            if !holds_socket(&entry.path(), &target).ok()? {
                continue;
            }
            let owner = self.process_owner(pid)?;
            if owner.executable.is_none() || found.as_ref().is_some_and(|known| known != &owner) {
                return None;
            }
            found = Some(owner);
        }
        found
    }

    /// The program a process runs. A program inside an AppImage counts as the AppImage's file.
    fn executable(&self, pid: u32) -> Option<String> {
        let path = fs::read_link(self.root.join(pid.to_string()).join("exe")).ok()?;
        let path = path.to_string_lossy();
        let path = path.trim_end_matches(" (deleted)");
        Some(
            self.app_image(pid, path)
                .unwrap_or_else(|| path.to_string()),
        )
    }

    /// The AppImage a running program came from. An AppImage mounts itself on a new directory
    /// at every start and tells its programs both paths. Some programs write over their own
    /// environment, so the ones that started them are asked too.
    fn app_image(&self, pid: u32, executable: &str) -> Option<String> {
        let mut pid = pid;
        for _ in 0..MAX_PARENTS {
            let process = self.root.join(pid.to_string());
            let environment = fs::read(process.join("environ")).unwrap_or_default();
            if let Some(image) = image_of(&environment, executable) {
                return Some(image);
            }
            pid = parent(&fs::read_to_string(process.join("stat")).ok()?)?;
        }
        None
    }

    /// The inode of the local socket bound to the flow's source.
    fn socket_inode(&self, flow: &Flow, uid: Option<u32>) -> Option<u64> {
        let tables: &[&str] = match (flow.protocol, flow.source.is_ipv4()) {
            (TCP, true) => &["tcp", "tcp6"],
            (TCP, false) => &["tcp6"],
            (UDP, true) => &["udp", "udp6"],
            (UDP, false) => &["udp6"],
            (ICMP, _) => &["icmp"],
            (ICMPV6, _) => &["icmp6"],
            _ => return None,
        };
        let mut contents = Vec::new();
        for table in tables {
            match fs::read_to_string(self.root.join("net").join(table)) {
                Ok(content) => contents.push(content),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return None,
            }
        }
        find_inode(contents.iter().map(String::as_str), flow, uid)
    }

    /// The first process with a descriptor for the socket. Only processes of the socket owner
    /// are searched when the kernel named the owner.
    fn holder(&self, inode: u64, uid: Option<u32>) -> Option<u32> {
        let target = format!("socket:[{inode}]");
        for entry in fs::read_dir(&self.root).ok()?.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            if uid.is_some_and(|uid| {
                entry.metadata().map(|metadata| metadata.uid()).ok() != Some(uid)
            }) {
                continue;
            }
            let Ok(descriptors) = fs::read_dir(entry.path().join("fd")) else {
                continue;
            };
            let holds = descriptors.flatten().any(|descriptor| {
                fs::read_link(descriptor.path())
                    .is_ok_and(|link| link.as_os_str() == target.as_str())
            });
            if holds {
                return Some(pid);
            }
        }
        None
    }
}

fn loopback_syn_ack(flow: &Flow, tcp: &Tcp<'_>) -> bool {
    flow == &tcp.flow
        && flow.protocol == TCP
        && flow.source.is_loopback()
        && flow.destination.is_loopback()
        && flow.source.is_ipv4() == flow.destination.is_ipv4()
        && tcp.syn
        && tcp.ack
        && !tcp.fin
        && !tcp.reset
        && tcp.payload.is_empty()
}

fn vanished(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
        || error.raw_os_error() == Some(nix::errno::Errno::ESRCH as i32)
}

fn holds_socket(process: &Path, target: &Path) -> io::Result<bool> {
    let descriptors = match fs::read_dir(process.join("fd")) {
        Ok(descriptors) => descriptors,
        Err(error) if vanished(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    for descriptor in descriptors {
        match fs::read_link(descriptor?.path()) {
            Ok(link) if link == target => return Ok(true),
            Ok(_) => (),
            Err(error) if vanished(&error) => (),
            Err(error) => return Err(error),
        }
    }
    Ok(false)
}

struct TcpSocket {
    local: (IpAddr, u16),
    remote: (IpAddr, u16),
    state: u8,
    uid: u32,
    inode: u64,
}

impl TcpSocket {
    fn parse(line: &str) -> Option<Self> {
        let mut fields = line.split_whitespace().skip(1);
        Some(Self {
            local: endpoint(fields.next()?)?,
            remote: endpoint(fields.next()?)?,
            state: u8::from_str_radix(fields.next()?, 16).ok()?,
            uid: fields.nth(3)?.parse().ok()?,
            inode: fields.nth(1)?.parse().ok()?,
        })
    }
}

fn find_listener_inode<'a>(
    tables: impl Iterator<Item = (bool, &'a str)>,
    flow: &Flow,
    uid: Option<u32>,
) -> Option<u64> {
    let mut request = None;
    let mut listeners = Vec::new();
    for (ipv6, contents) in tables {
        for line in contents.lines().skip(1) {
            let row = TcpSocket::parse(line)?;
            if row.local.1 != flow.source_port {
                continue;
            }
            match row.state {
                // Linux writes both the request and its parent listener in the
                // listener's address-family table, even for mapped IPv4 clients.
                0x03 if row.inode == 0
                    && row.local.0 == flow.source
                    && row.remote == (flow.destination, flow.destination_port) =>
                {
                    if request.replace((ipv6, row.uid)).is_some() {
                        return None;
                    }
                }
                0x0a if row.inode != 0
                    && (row.local.0 == flow.source || row.local.0.is_unspecified())
                    && row.remote.0.is_unspecified()
                    && row.remote.1 == 0 =>
                {
                    listeners.push((ipv6, row.uid, row.inode));
                }
                _ => (),
            }
        }
    }
    let (family, socket_uid) = request?;
    if uid.is_some_and(|uid| uid != socket_uid) {
        return None;
    }
    let mut compatible = listeners
        .into_iter()
        .filter(|(ipv6, uid, _)| *ipv6 == family && *uid == socket_uid);
    let (_, _, inode) = compatible.next()?;
    compatible.next().is_none().then_some(inode)
}

/// `APPIMAGE` of a process environment, when `executable` lies in that image's `APPDIR`.
fn image_of(environment: &[u8], executable: &str) -> Option<String> {
    let value = |name: &str| {
        environment.split(|byte| *byte == 0).find_map(|entry| {
            let entry = std::str::from_utf8(entry).ok()?;
            entry.strip_prefix(name)?.strip_prefix('=')
        })
    };
    let (image, directory) = (value("APPIMAGE")?, value("APPDIR")?);
    let mounted = directory.len() > 1 && Path::new(executable).starts_with(directory);
    (mounted && image.starts_with('/')).then(|| image.to_string())
}

/// The parent in `/proc/<pid>/stat`. The name before it may hold spaces and parentheses.
fn parent(stat: &str) -> Option<u32> {
    let (_, fields) = stat.rsplit_once(')')?;
    fields.split_whitespace().nth(1)?.parse().ok()
}

/// Resolves a queued flow to one socket. Established flows must match their
/// remote tuple. An unconnected datagram socket is a fallback only if unique.
fn find_inode<'a>(
    tables: impl Iterator<Item = &'a str>,
    flow: &Flow,
    uid: Option<u32>,
) -> Option<u64> {
    let mut exact = std::collections::BTreeSet::new();
    let mut unconnected = std::collections::BTreeSet::new();
    for line in tables.flat_map(|table| table.lines().skip(1)) {
        let mut fields = line.split_whitespace();
        let _index = fields.next();
        let Some(local) = fields.next().and_then(endpoint) else {
            continue;
        };
        let Some(remote) = fields.next().and_then(endpoint) else {
            continue;
        };
        let owner = fields.nth(4).and_then(|owner| owner.parse().ok());
        let Some(inode) = fields.nth(1).and_then(|inode| inode.parse::<u64>().ok()) else {
            continue;
        };
        if inode == 0
            || uid.is_some_and(|uid| owner != Some(uid))
            || local.1 != flow.source_port
            || !(local.0 == flow.source || local.0.is_unspecified())
        {
            continue;
        }
        if remote == (flow.destination, flow.destination_port) {
            exact.insert(inode);
        } else if flow.protocol != TCP && remote.0.is_unspecified() && remote.1 == 0 {
            unconnected.insert(inode);
        }
    }
    let candidates = if exact.is_empty() { unconnected } else { exact };
    if candidates.len() == 1 {
        candidates.into_iter().next()
    } else {
        None
    }
}

fn endpoint(value: &str) -> Option<(IpAddr, u16)> {
    let (address, port) = value.split_once(':')?;
    let address = match proc_address(address)? {
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map_or(IpAddr::V6(address), IpAddr::V4),
        address => address,
    };
    Some((address, u16::from_str_radix(port, 16).ok()?))
}

/// The kernel prints addresses as 32-bit words in host byte order.
fn proc_address(hex: &str) -> Option<IpAddr> {
    let words: Vec<u32> = (0..hex.len() / 8)
        .map(|index| u32::from_str_radix(hex.get(index * 8..index * 8 + 8)?, 16).ok())
        .collect::<Option<_>>()?;
    let octets: Vec<u8> = words.iter().flat_map(|word| word.to_ne_bytes()).collect();
    match words.len() {
        1 => Some(IpAddr::from(<[u8; 4]>::try_from(octets).ok()?)),
        4 => Some(IpAddr::from(<[u8; 16]>::try_from(octets).ok()?)),
        _ => None,
    }
}

/// The application ID of an app's unit: the cgroup component right below a user's
/// `user@<uid>.service/app.slice`, named `app[-<launcher>]-<id>[-<random>].scope`,
/// `app[-<launcher>]-<id>[@<random>].service` or `app[-<launcher>]-<id>.slice`.
pub fn app_id(path: &str) -> Option<String> {
    let parts: Vec<&str> = path.split('/').collect();
    let position = parts.windows(2).position(|pair| {
        pair[0].starts_with("user@") && pair[0].ends_with(".service") && pair[1] == "app.slice"
    })?;
    let unit = parts.get(position + 2)?;
    let (name, random) = if let Some(name) = unit.strip_suffix(".scope") {
        (name, true)
    } else if let Some(name) = unit.strip_suffix(".service") {
        (name.split_once('@').map_or(name, |(name, _)| name), false)
    } else {
        (unit.strip_suffix(".slice")?, false)
    };
    let mut fields: Vec<&str> = name.strip_prefix("app-")?.split('-').collect();
    if random && fields.len() > 1 {
        fields.pop();
    }
    let id = unescape(fields.last()?)?;
    // dbus-broker names a unit after the connection and the service it starts:
    // `app-dbus\x2d:1.2\x2dorg.example.App.slice`. It escapes the service's name itself first.
    let id = match id.strip_prefix("dbus-:") {
        Some(rest) => unescape(rest.split_once('-')?.1)?,
        None => id,
    };
    Some(id).filter(|id| !id.is_empty())
}

/// Whether a cgroup is the unit dbus-daemon starts its services in, where many apps share one
/// unit, so that no verdict for the unit fits them all.
pub fn shared(path: &str) -> bool {
    path.contains("/user@") && path.ends_with("/dbus.service")
}

/// The snap and its app in the unit snapd moves a snap's processes into:
/// `snap.<snap>.<app>-<uuid>.scope`, or `snap.<snap>.<app>.service`.
pub fn snap_of(path: &str) -> Option<(&str, &str)> {
    path.split('/').find_map(|unit| {
        let tag = unit.strip_prefix("snap.")?;
        let tag = match tag.strip_suffix(".scope") {
            Some(tag) => without_uuid(tag),
            None => tag.strip_suffix(".service")?,
        };
        tag.split_once('.')
    })
}

fn without_uuid(tag: &str) -> &str {
    let uuid = |text: &str| {
        text.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
    };
    match tag
        .len()
        .checked_sub(37)
        .and_then(|at| tag.split_at_checked(at))
    {
        Some((name, end)) if end.starts_with(['-', '.']) && uuid(&end[1..]) => name,
        _ => tag,
    }
}

/// The IDs of the desktop files that start this app of this snap. The file's name can differ
/// from the app's, so the fields inside decide.
fn snap_ids(menu: &Path, snap: &str, app: &str) -> Vec<String> {
    let mut ids: Vec<String> = fs::read_dir(menu)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let id = name.to_str()?.strip_suffix(".desktop")?;
            let text = fs::read_to_string(entry.path()).ok()?;
            starts(&text, snap, app).then(|| id.to_string())
        })
        .collect();
    ids.sort_unstable();
    ids
}

/// Whether a snap's desktop file starts `app` of `snap`. snapd writes both names into it;
/// without the app's name, the command it runs under `/snap/bin` tells.
fn starts(desktop_file: &str, snap: &str, app: &str) -> bool {
    let value = |key: &str| {
        desktop_file
            .lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
    };
    if value("X-SnapInstanceName") != Some(snap) {
        return false;
    }
    if let Some(name) = value("X-SnapAppName") {
        return name == app;
    }
    let command = format!("/snap/bin/{snap}.{app}");
    let short = format!("/snap/bin/{snap}");
    value("Exec").is_some_and(|exec| {
        exec.split_whitespace()
            .any(|word| word == command || (snap == app && word == short))
    })
}

/// Undoes systemd's unit name escaping (`\x2d` for `-`).
fn unescape(text: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&first, tail)) = rest.split_first() {
        if first == b'\\' && tail.first() == Some(&b'x') && tail.len() >= 3 {
            let hex = std::str::from_utf8(&tail[1..3]).ok()?;
            bytes.push(u8::from_str_radix(hex, 16).ok()?);
            rest = &tail[3..];
        } else {
            bytes.push(first);
            rest = tail;
        }
    }
    String::from_utf8(bytes).ok()
}

/// Escapes a string for a systemd unit name the way `systemd-escape` does.
pub fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for (index, byte) in text.bytes().enumerate() {
        let plain = byte.is_ascii_alphanumeric()
            || matches!(byte, b':' | b'_')
            || (byte == b'.' && index > 0);
        if plain {
            escaped.push(char::from(byte));
        } else {
            escaped.push_str(&format!("\\x{byte:02x}"));
        }
    }
    escaped
}

/// Whether a cgroup still exists under the cgroup2 root.
pub fn exists(root: &Path, path: &str) -> bool {
    root.join(path).is_dir()
}

/// How deep a cgroup sits: `user.slice` is level 1.
pub fn level(path: &str) -> usize {
    path.split('/').filter(|part| !part.is_empty()).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_application_ids_from_units() {
        let base = "user.slice/user-1000.slice/user@1000.service/app.slice";
        let cases = [
            ("app-gnome-firefox-4321.scope", Some("firefox")),
            (
                "app-flatpak-org.mozilla.firefox-12.scope",
                Some("org.mozilla.firefox"),
            ),
            (
                "app-gnome-google\\x2dchrome-99.scope",
                Some("google-chrome"),
            ),
            (
                "app-org.gnome.Terminal.slice/vte-spawn-1.scope",
                Some("org.gnome.Terminal"),
            ),
            (
                "app-gnome-org.gnome.Nautilus@3.service",
                Some("org.gnome.Nautilus"),
            ),
            ("app-firefox-7.scope", Some("firefox")),
            (
                "app-palladium-\\x2fusr\\x2fbin\\x2fcurl-5.scope",
                Some("/usr/bin/curl"),
            ),
            ("dbus.socket", None),
        ];
        for (unit, expected) in cases {
            assert_eq!(
                app_id(&format!("{base}/{unit}")).as_deref(),
                expected,
                "{unit}"
            );
        }
        assert_eq!(app_id("user.slice/user-1000.slice/session-2.scope"), None);
        assert_eq!(app_id("system.slice/sshd.service"), None);
    }

    #[test]
    fn finds_the_same_app_however_it_was_started() {
        let base = "user.slice/user-1000.slice/user@1000.service/app.slice";
        for unit in [
            "app-gnome-org.example.App-4321.scope",
            "app-dbus\\x2d:1.2\\x2dorg.example.App.slice/dbus-:1.2-org.example.App@0.service",
            "app-org.example.App@1.service",
        ] {
            assert_eq!(
                app_id(&format!("{base}/{unit}")).as_deref(),
                Some("org.example.App"),
                "{unit}"
            );
        }

        let dashed = "app-dbus\\x2d:1.2\\x2dorg.example.font\\x5cx2dviewer.slice";
        assert_eq!(
            app_id(&format!("{base}/{dashed}")).as_deref(),
            Some("org.example.font-viewer")
        );

        let menu = std::env::temp_dir().join(format!("palladium-snaps-{}", std::process::id()));
        fs::create_dir_all(&menu).expect("menu");
        for (file, text) in [
            (
                "firefox_firefox.desktop",
                "[Desktop Entry]\nX-SnapInstanceName=firefox\nX-SnapAppName=firefox\nExec=/snap/bin/firefox %u\n",
            ),
            (
                "snap-store_ubuntu-software.desktop",
                "[Desktop Entry]\nX-SnapInstanceName=snap-store\nExec=env A=1 /snap/bin/snap-store.ubuntu-software %U\n",
            ),
            (
                "spotify_spotify.desktop",
                "[Desktop Entry]\nX-SnapInstanceName=spotify\nExec=/snap/bin/spotify\n",
            ),
        ] {
            fs::write(menu.join(file), text).expect("desktop file");
        }
        let ids = |unit: &str| {
            let path = format!("{base}/{unit}");
            let (snap, app) = snap_of(&path).expect("snap");
            snap_ids(&menu, snap, app)
        };
        assert_eq!(
            ids("snap.firefox.firefox-4706fe54-7802-4808-aa7e-ae8b567239e0.scope"),
            ["firefox_firefox"]
        );
        assert_eq!(
            ids("snap.snap-store.ubuntu-software.4706fe54-7802-4808-aa7e-ae8b567239e0.scope"),
            ["snap-store_ubuntu-software"]
        );
        assert_eq!(ids("snap.spotify.spotify.service"), ["spotify_spotify"]);
        assert!(ids("snap.firefox.geckodriver.service").is_empty());
        assert_eq!(snap_of(&format!("{base}/snapshot.scope")), None);
        assert!(shared(&format!("{base}/dbus.service")));
        assert!(!shared("system.slice/dbus.service"));
        fs::remove_dir_all(&menu).expect("clean");
    }

    #[test]
    fn finds_the_app_image_of_a_program() {
        let environment = b"HOME=/home/sam\0APPDIR=/tmp/.mount_PaintXYZ\0APPIMAGE=/home/sam/Apps/Paint.AppImage\0";
        let image = |executable| image_of(environment, executable);
        assert_eq!(
            image("/tmp/.mount_PaintXYZ/usr/bin/paint").as_deref(),
            Some("/home/sam/Apps/Paint.AppImage")
        );
        // A browser the AppImage opened inherits its environment, but is not part of it.
        assert_eq!(image("/usr/bin/firefox"), None);
        assert_eq!(image("/tmp/.mount_PaintXYZ2/paint"), None);
        assert_eq!(image_of(b"APPDIR=/\0APPIMAGE=/a\0", "/usr/bin/curl"), None);
        assert_eq!(image_of(b"APPIMAGE=/a\0", "/usr/bin/curl"), None);
        assert_eq!(parent("42 (a) b (c) S 7 42 42 0"), Some(7));
    }

    #[test]
    fn asks_the_parent_when_a_program_wrote_over_its_environment() {
        let root = std::env::temp_dir().join(format!("palladium-proc-{}", std::process::id()));
        for (pid, parent, executable, environment) in [
            (
                "7",
                "1",
                "/tmp/.mount_P1/paint",
                "APPDIR=/tmp/.mount_P1\0APPIMAGE=/opt/P.AppImage\0",
            ),
            ("8", "7", "/tmp/.mount_P1/paint", "--type=utility"),
            ("9", "7", "/usr/bin/curl (deleted)", ""),
        ] {
            let process = root.join(pid);
            fs::create_dir_all(&process).expect("process");
            std::os::unix::fs::symlink(executable, process.join("exe")).expect("exe");
            fs::write(process.join("environ"), environment).expect("environ");
            fs::write(process.join("stat"), format!("{pid} (x) S {parent} 0")).expect("stat");
        }
        let processes = Processes {
            root: root.clone(),
            snap_menu: root.join("menu"),
        };
        assert_eq!(processes.executable(7).as_deref(), Some("/opt/P.AppImage"));
        assert_eq!(processes.executable(8).as_deref(), Some("/opt/P.AppImage"));
        assert_eq!(processes.executable(9).as_deref(), Some("/usr/bin/curl"));
        assert_eq!(processes.executable(10), None);
        fs::remove_dir_all(&root).expect("clean");
    }

    #[test]
    fn escapes_like_systemd() {
        assert_eq!(escape("google-chrome"), "google\\x2dchrome");
        assert_eq!(escape("/usr/bin/curl"), "\\x2fusr\\x2fbin\\x2fcurl");
        assert_eq!(escape(".hidden.app"), "\\x2ehidden.app");
        assert_eq!(unescape(&escape("a-b/c d")).as_deref(), Some("a-b/c d"));
    }

    #[test]
    fn finds_sockets_in_proc_tables() {
        let tcp = "header
            0: 0200000A:9C40 08080808:01BB 01 00000000:00000000 00:00000000 00000000 4242 0 42
            1: 0200000A:9C40 09090909:01BB 01 00000000:00000000 00:00000000 00000000 4242 0 43
            2: 0200000A:9C40 08080808:01BB 01 00000000:00000000 00:00000000 00000000 4243 0 44
";
        let flow = Flow {
            protocol: TCP,
            source: IpAddr::from([10, 0, 0, 2]),
            source_port: 40000,
            destination: IpAddr::from([8, 8, 8, 8]),
            destination_port: 443,
        };
        let lookup = |flow: &Flow, uid| find_inode(std::iter::once(tcp), flow, uid);
        assert_eq!(lookup(&flow, Some(4242)), Some(42));
        assert_eq!(lookup(&flow, None), None);
        assert_eq!(
            lookup(
                &Flow {
                    destination: IpAddr::from([9, 9, 9, 9]),
                    ..flow
                },
                Some(4242)
            ),
            Some(43)
        );
        assert_eq!(
            lookup(
                &Flow {
                    destination_port: 53,
                    ..flow
                },
                Some(4242)
            ),
            None
        );

        let wildcard = "header
 0: 00000000:9C40 00000000:0000 07 0 0 0 4242 0 50
";
        let other = "header
 0: 00000000000000000000000000000000:9C40 00000000000000000000000000000000:0000 07 0 0 0 4242 0 51
";
        let udp = Flow {
            protocol: UDP,
            ..flow
        };
        assert_eq!(
            find_inode([wildcard].into_iter(), &udp, Some(4242)),
            Some(50)
        );
        assert_eq!(
            find_inode([wildcard, other].into_iter(), &udp, Some(4242)),
            None
        );
        assert_eq!(find_inode([wildcard].into_iter(), &flow, Some(4242)), None);
    }

    #[test]
    fn loopback_syn_ack_needs_a_unique_listener_in_the_request_family() {
        let addresses = [
            ("127.0.0.1", "0100007F", "00000000", false),
            (
                "::1",
                "00000000000000000000000001000000",
                "00000000000000000000000000000000",
                true,
            ),
            (
                "127.0.0.1",
                "0000000000000000FFFF00000100007F",
                "00000000000000000000000000000000",
                true,
            ),
        ];
        for (address, local, wildcard, ipv6) in addresses {
            let address = address.parse().expect("address");
            let flow = Flow {
                protocol: TCP,
                source: address,
                source_port: 18080,
                destination: address,
                destination_port: 40000,
            };
            let listen = format!("0: {wildcard}:46A0 {wildcard}:0000 0A 0 0 0 4242 0 42\n");
            let request = format!("1: {local}:46A0 {local}:9C40 03 0 0 0 4242 0 0\n");
            let correct = format!("header\n{listen}{request}");
            let other_family = format!("header\n{listen}");
            assert_eq!(
                find_listener_inode(
                    [(ipv6, correct.as_str()), (!ipv6, other_family.as_str())].into_iter(),
                    &flow,
                    None
                ),
                Some(42)
            );
            for table in [
                other_family,
                format!(
                    "header\n{listen}{request}2: {local}:46A0 {wildcard}:0000 0A 0 0 0 4242 0 43\n"
                ),
            ] {
                assert_eq!(
                    find_listener_inode([(ipv6, table.as_str())].into_iter(), &flow, None),
                    None
                );
            }
            assert_eq!(
                find_listener_inode([(ipv6, correct.as_str())].into_iter(), &flow, Some(4243)),
                None
            );
        }
    }

    #[test]
    fn v2_listener_attribution_never_selects_an_unrelated_sibling() {
        let fixture = tempfile::tempdir().expect("proc fixture");
        let root = fixture.path();
        fs::create_dir(root.join("net")).expect("network directory");
        fs::write(
            root.join("net/tcp"),
            concat!(
                "header\n",
                "0: 0100007F:46A0 00000000:0000 0A 0 0 0 4242 0 42\n",
                "1: 0100007F:46A0 0100007F:9C40 03 0 0 0 4242 0 0\n",
            ),
        )
        .expect("socket table");
        for (pid, executable, inode) in
            [("7", "/usr/bin/server", 42), ("8", "/usr/bin/sibling", 43)]
        {
            let process = root.join(pid);
            fs::create_dir_all(process.join("fd")).expect("descriptor directory");
            fs::write(process.join("cgroup"), "0::/user.slice/session.scope\n").expect("cgroup");
            std::os::unix::fs::symlink(executable, process.join("exe")).expect("exe");
            std::os::unix::fs::symlink(format!("socket:[{inode}]"), process.join("fd/4"))
                .expect("socket descriptor");
        }
        let processes = Processes {
            root: root.into(),
            snap_menu: root.join("menu"),
        };
        let flow = Flow {
            protocol: TCP,
            source: "127.0.0.1".parse().expect("address"),
            source_port: 18080,
            destination: "127.0.0.1".parse().expect("address"),
            destination_port: 40000,
        };
        let tcp = Tcp {
            flow,
            sequence: 0,
            syn: true,
            ack: true,
            fin: false,
            reset: false,
            payload: &[],
        };
        let owner =
            |tcp: &Tcp<'_>| processes.owner_for_version(&flow, None, Some(tcp), PolicyVersion::V2);
        assert!(processes.owner(&flow, None).is_none());
        assert_eq!(
            owner(&tcp).and_then(|owner| owner.executable).as_deref(),
            Some("/usr/bin/server")
        );
        assert!(
            owner(&Tcp {
                payload: b"payload",
                ..tcp
            })
            .is_none()
        );
        std::os::unix::fs::symlink("socket:[42]", root.join("8/fd/5"))
            .expect("inherited listener descriptor");
        assert!(owner(&tcp).is_none());
    }

    /// Run in fresh user, PID and network namespaces with loopback up. The test namespace
    /// must queue only loopback TCP SYN-ACK packets on queue 43123 at nftables output.
    #[test]
    #[ignore = "requires an isolated Linux NFQUEUE fixture"]
    fn live_loopback_syn_ack_owner() {
        use std::net::{TcpListener, TcpStream};
        use std::time::Duration;

        use palladium_firewall::packet;

        use crate::netlink::{OWNER, Queue};

        let processes = Processes::new();
        let executable = std::env::current_exe().expect("test executable");
        let mut queue = Queue::open(43123, 0xffff, OWNER).expect("queue");
        queue.timeout(Duration::from_secs(3)).expect("timeout");
        for (server_address, client_address) in [
            ("127.0.0.1", "127.0.0.1"),
            ("::1", "::1"),
            ("::", "127.0.0.1"),
        ] {
            let listener = TcpListener::bind((server_address, 0)).expect("listener");
            let port = listener.local_addr().expect("listening address").port();
            let client = std::thread::spawn(move || TcpStream::connect((client_address, port)));
            let packets = queue.receive().expect("receive SYN-ACK");
            assert_eq!(packets.len(), 1);
            let queued = &packets[0];
            let tcp = packet::tcp(&queued.payload).expect("TCP packet");
            assert!(loopback_syn_ack(&tcp.flow, &tcp));
            assert!(processes.owner(&tcp.flow, queued.uid).is_none());
            let owner = processes
                .owner_for_version(&tcp.flow, queued.uid, Some(&tcp), PolicyVersion::V2)
                .expect("v2 listener owner");
            assert_eq!(
                owner.executable.as_deref().map(Path::new),
                Some(executable.as_path())
            );
            queue.verdict(queued.id, true).expect("accept SYN-ACK");
            client.join().expect("client thread").expect("connected");
            listener.accept().expect("accepted connection");
        }
    }

    #[test]
    fn active_tcp_preserves_receiving_sockets_and_omits_time_wait() {
        let fixture = tempfile::tempdir().expect("proc fixture");
        let root = fixture.path();
        fs::create_dir(root.join("net")).expect("network directory");
        fs::write(
            root.join("net/tcp"),
            "header\n0: 0200000A:9C40 08080808:01BB 01\n1: 0200000A:9C41 08080808:01BB 06\n",
        )
        .expect("table");
        let processes = Processes {
            root: root.into(),
            snap_menu: root.join("menu"),
        };
        let active = processes.active_tcp().expect("active sockets");
        assert_eq!(active.len(), 1);
        assert!(active.iter().any(|flow| flow.source_port == 40000));
        fs::write(root.join("net/tcp"), "header\ntruncated row\n").expect("bad table");
        assert!(processes.active_tcp().is_err());
    }

    #[test]
    fn levels_count_components() {
        assert_eq!(level("user.slice"), 1);
        assert_eq!(
            level("user.slice/user-1000.slice/user@1000.service/app.slice/app-a-1.scope"),
            5
        );
    }
}
