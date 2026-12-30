use std::fs::File;

use rustix::fs::{AtFlags, StatxFlags, statx};

use crate::linux::netns_probe::Process;

type View<'a> = (&'a Process, &'a File);

#[derive(Clone, Copy)]
pub(super) enum MountMode {
    Private,
    HostSlave,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum MountProof {
    Private(u64),
    HostSlave {
        host: u64,
        owner: u64,
        shared_group: u32,
    },
}

impl MountMode {
    pub(super) fn prove(self, host: View<'_>, owner: View<'_>) -> MountProof {
        let owner = Mount::read(owner);
        match self {
            Self::Private => {
                let propagation = owner.tags.iter().find(|field| {
                    ["shared:", "master:", "propagate_from:"]
                        .iter()
                        .any(|prefix| field.starts_with(prefix))
                });
                assert!(
                    propagation.is_none(),
                    "Expected a private owner mount, found {propagation:?}"
                );
                MountProof::Private(owner.id)
            }
            Self::HostSlave => {
                let host = Mount::read(host);
                direct_slave(&host, &owner).unwrap_or_else(|| {
                    panic!("Expected a direct one-way slave of the host mount, found host {host:?}, owner {owner:?}")
                })
            }
        }
    }
}

#[derive(Debug)]
struct Mount {
    id: u64,
    tags: Vec<String>,
}

impl Mount {
    fn read((process, file): View<'_>) -> Self {
        let mount = statx(file, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID).unwrap();
        assert_ne!(mount.stx_mask & StatxFlags::MNT_ID.bits(), 0);
        let info = process.text("mountinfo");
        Self::parse(mount.stx_mnt_id, &info).expect("Expected one mountinfo row for the held file")
    }

    fn parse(id: u64, info: &str) -> Option<Self> {
        if id == 0 {
            return None;
        }
        let id_text = id.to_string();
        let mut rows = info
            .lines()
            .filter(|line| line.split_whitespace().next() == Some(id_text.as_str()));
        let (fields, _) = rows.next()?.split_once(" - ")?;
        if rows.next().is_some() {
            return None;
        }
        let mut fields = fields.split_whitespace();
        fields.nth(5)?;
        let tags = fields.map(str::to_owned).collect();
        Some(Self { id, tags })
    }
}

fn direct_slave(host: &Mount, owner: &Mount) -> Option<MountProof> {
    let [shared] = host.tags.as_slice() else {
        return None;
    };
    let [master] = owner.tags.as_slice() else {
        return None;
    };
    let group = shared.strip_prefix("shared:")?;
    let shared_group = group.parse::<u32>().ok()?;
    (host.id != owner.id
        && shared_group != 0
        && shared_group.to_string() == group
        && master.strip_prefix("master:")? == group)
        .then_some(MountProof::HostSlave {
            host: host.id,
            owner: owner.id,
            shared_group,
        })
}

#[cfg(test)]
mod tests {
    use crate::linux::netns_probe::present::mounts::{Mount, MountProof, direct_slave};

    fn mount(id: u64, tags: &str) -> Mount {
        let row = format!("{id} 1 0:14 / /run rw,nosuid {tags} - tmpfs tmpfs rw");
        Mount::parse(id, &row).unwrap()
    }

    #[test]
    fn accepts_only_a_distinct_slave_of_the_exact_host_shared_group() {
        let host = mount(10, "shared:5");
        assert_eq!(
            direct_slave(&host, &mount(21, "master:5")),
            Some(MountProof::HostSlave {
                host: 10,
                owner: 21,
                shared_group: 5
            })
        );
        for owner in [
            "",
            "master:6",
            "master:5 master:5",
            "shared:9 master:5",
            "master:5 propagate_from:8",
            "master:5 unbindable",
        ] {
            assert!(direct_slave(&host, &mount(21, owner)).is_none(), "{owner}");
        }
        assert!(direct_slave(&host, &mount(10, "master:5")).is_none());
        assert!(direct_slave(&mount(10, "shared:5 master:2"), &mount(21, "master:5")).is_none());
        assert!(direct_slave(&mount(10, "shared:0"), &mount(21, "master:0")).is_none());
    }

    #[test]
    fn rejects_missing_or_ambiguous_mountinfo_rows() {
        let row = "21 1 0:14 / /run rw,nosuid master:5 - tmpfs tmpfs rw";
        assert!(Mount::parse(20, row).is_none());
        assert!(Mount::parse(21, &format!("{row}\n{row}")).is_none());
        assert!(Mount::parse(21, "21 1 - tmpfs tmpfs rw").is_none());
    }
}
