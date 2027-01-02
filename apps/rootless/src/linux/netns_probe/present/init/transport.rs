//! After init, observe one exact foreground helper supervised by the
//! disposable guest driver. No network mode or launch decision consumes this.
use std::fs::{self, File};
use std::os::unix::fs::{FileTypeExt, MetadataExt};

use rustix::fs::OFlags;

use crate::linux::netns_probe::present::Presented;
use crate::linux::netns_probe::present::init::{announce, message};
use crate::linux::netns_probe::present::shared::token_name;
use crate::linux::netns_probe::{Process, Request, file_id, peer};

fn parent(process: &Process) -> u32 {
    process
        .text("status")
        .lines()
        .find_map(|line| line.strip_prefix("PPid:"))
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

fn driver_group(driver: &Process) -> File {
    let cgroup = driver.text("cgroup");
    let scope = cgroup
        .strip_prefix("0::/")
        .unwrap()
        .strip_suffix('\n')
        .unwrap();
    assert!(
        scope
            .split('/')
            .all(|part| !matches!(part, "" | "." | ".."))
    );
    let path = format!("/sys/fs/cgroup/{scope}");
    let group = peer::open(&path, OFlags::PATH | OFlags::DIRECTORY).unwrap();
    assert_eq!(group.metadata().unwrap().uid(), 0);
    group
}

fn binaries() -> Vec<File> {
    let mut files = Vec::new();
    for path in ["/usr/bin/pasta", "/usr/bin/pasta.avx2"] {
        let path = match fs::canonicalize(path) {
            Ok(path) => path,
            Err(error) if !files.is_empty() && error.kind() == std::io::ErrorKind::NotFound => {
                continue;
            }
            Err(error) => panic!("Missing stock pasta: {error}"),
        };
        let path = path.to_str().unwrap();
        assert!(matches!(
            path,
            "/usr/bin/pasta" | "/usr/bin/passt" | "/usr/bin/pasta.avx2" | "/usr/bin/passt.avx2"
        ));
        let meta = peer::trusted(path).unwrap();
        assert!(meta.is_file());
        let file = peer::open(path, OFlags::PATH).unwrap();
        assert_eq!(file_id(&file), peer::identity(&meta));
        files.push(file);
    }
    files
}

fn interfaces(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .filter_map(|line| line.strip_prefix("iff:").map(str::trim))
}

fn tap_descriptor(process: &Process, expected: &str) -> u32 {
    let mut found = None;
    for entry in fs::read_dir(format!("{}/fdinfo", process.path)).unwrap() {
        let fd: u32 = entry
            .unwrap()
            .file_name()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        for interface in interfaces(&process.text(&format!("fdinfo/{fd}"))) {
            assert_eq!(interface, expected);
            assert!(found.replace(fd).is_none());
        }
    }
    let fd = found.expect("Missing supervised TAP");
    let file = process.file(&format!("fd/{fd}"), OFlags::PATH);
    let meta = file.metadata().unwrap();
    assert!(meta.file_type().is_char_device());
    assert_eq!(meta.rdev(), fs::metadata("/dev/net/tun").unwrap().rdev());
    fd
}

pub(super) fn observe(
    request: &Request,
    views: &Presented<'_>,
    nonce: [u8; 16],
    retained: impl Fn(),
) {
    let trusted = binaries();
    let driver_pid = parent(views.host);
    assert!(driver_pid > 1);
    let driver = Process::pin(driver_pid);
    let cgroup = driver.ns("cgroup");
    let group = driver_group(&driver);
    let driver_check = || {
        assert_eq!(parent(views.host), driver_pid);
        assert_eq!(file_id(&driver.ns("cgroup")), file_id(&cgroup));
        assert_eq!(file_id(&views.host.ns("cgroup")), file_id(&cgroup));
        assert_eq!(file_id(&driver_group(&driver)), file_id(&group));
        driver.check();
    };
    driver_check();
    let pid: u32 = serde_json::from_slice(&message(35)).unwrap();
    assert!(pid > 1);
    let helper = Process::pin(pid);
    let binary = helper.file("exe", OFlags::PATH);
    assert!(
        trusted
            .iter()
            .any(|entry| file_id(entry) == file_id(&binary))
    );
    let tap = format!("pdt{}", &token_name(nonce)[..12]);
    let descriptor = tap_descriptor(&helper, &tap);
    let verify = || {
        helper.check();
        helper.verify_ids(request);
        assert_eq!(parent(&helper), driver_pid);
        assert_eq!(file_id(&helper.ns("cgroup")), file_id(&cgroup));
        assert_eq!(helper.text("cgroup"), driver.text("cgroup"));
        assert_eq!(file_id(&driver_group(&helper)), file_id(&group));
        driver_check();
        assert_eq!(file_id(&helper.file("exe", OFlags::PATH)), file_id(&binary));
        assert_eq!(file_id(&helper.ns("user")), file_id(views.user));
        assert_eq!(file_id(&helper.ns("net")), file_id(&views.host.ns("net")));
        assert_eq!(tap_descriptor(&helper, &tap), descriptor);
        crate::linux::tapproof::verify(
            &helper.pidfd,
            i32::try_from(descriptor).unwrap(),
            &tap,
            file_id(views.network),
        )
        .unwrap();
        helper.check();
        assert_eq!(tap_descriptor(&helper, &tap), descriptor);
    };
    verify();
    retained();
    verify();
    announce("PALLADIUM_TAP_HELD");
    assert_eq!(message(30), b"ROUTES_VERIFIED\n");
    verify();
    retained();
    verify();
    announce("PALLADIUM_REAP");
    assert_eq!(message(30), b"REAPED\n");
    assert!(
        !helper.alive(),
        "Expected the original helper pidfd to report exit"
    );
    driver_check();
    retained();
    announce("PALLADIUM_HELPER_GONE");
}

#[test]
fn exact_interface_fields() {
    let info = "pos:\t0\nflags:\t0100002\niff:\tpdt0123456789ab\n";
    assert!(interfaces(info).eq(["pdt0123456789ab"]));
    assert!(interfaces("other_iff: pdt0123456789ab").next().is_none());
    assert!(!interfaces("iff: pdt1\niff: pdt1\n").eq(["pdt1"]));
}
