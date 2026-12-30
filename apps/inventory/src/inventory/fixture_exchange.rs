//! One fixture exchange. The caller retains the exclusive fixture FD for offline evidence.
use std::io::{self, BufRead, Cursor, Write};
use std::path::Path;

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::inventory::config::full_id;
use crate::inventory::fixture_pause::Held;
use crate::inventory::stream::{FRAME_BYTES, Frame};
use crate::inventory::{Config, Inventory, Report, Runtime};

mod handoff;
#[cfg(feature = "fixture-watcher-exchange")]
pub(super) mod socket;

const CHALLENGE_BYTES: usize = 64 * 1024;
const BASELINE: u64 = 1;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct SourceSet {
    instance: String,
    targets: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    version: u8,
    boot: String,
    watcher: String,
    owner: u32,
    sources: Vec<SourceSet>,
    held: Held,
    flushed: u64,
    nonce: [u8; 16],
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Message<'a> {
    Ready {
        boot: &'a str,
        watcher: &'a str,
        frame: Frame<'a>,
    },
    #[cfg(feature = "fixture-watcher-exchange")]
    LiveReady {
        boot: &'a str,
        watcher: &'a str,
        frame: Frame<'a>,
    },
    #[cfg(feature = "fixture-watcher-exchange")]
    Released { echo: &'a Challenge },
    #[cfg(feature = "fixture-watcher-resume")]
    Resumed {
        echo: &'a Challenge,
        descriptor: i32,
        frame: Frame<'a>,
    },
    Evidence {
        echo: &'a Challenge,
        frame: Frame<'a>,
    },
}

fn selected(config: &Config, owner: u32) -> io::Result<Vec<SourceSet>> {
    let mut sources = Vec::new();
    for source in &config.instances {
        if source.runtime != Runtime::Podman || source.owner_uid != owner {
            continue;
        }
        let mut targets = source
            .bindings
            .iter()
            .map(|binding| source.target_id(binding.target_key()))
            .collect::<io::Result<Vec<_>>>()?;
        if targets.is_empty() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        targets.sort_unstable();
        sources.push(SourceSet {
            instance: source.id.clone(),
            targets,
        });
    }
    if owner == 0 || sources.is_empty() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    sources.sort_unstable_by(|left, right| left.instance.cmp(&right.instance));
    Ok(sources)
}

fn offline(report: &Report, owner: u32, expected: &[SourceSet]) -> bool {
    exact_report(report, owner, expected, false)
}

fn exact_report(report: &Report, owner: u32, expected: &[SourceSet], live: bool) -> bool {
    let (endpoint, coverage, reason) = if live {
        ("online", "unsupported", "first_packet_unverified")
    } else {
        ("offline", "offline", "runtime_offline")
    };
    let mut actual = expected.to_vec();
    if expected
        .iter()
        .any(|source| report.endpoints.get(&source.instance) != Some(&endpoint))
    {
        return false;
    }
    for row in &report.workloads {
        let source = actual
            .iter_mut()
            .find(|source| source.instance == row.instance);
        if source.is_none() && (row.owner_uid != owner || row.runtime != Runtime::Podman) {
            continue;
        }
        if row.owner_uid != owner
            || row.runtime != Runtime::Podman
            || row.target.kind != "container"
            || row.coverage != coverage
            || row.reason != reason
            || if live {
                !row.incarnation.as_deref().is_some_and(full_id)
            } else {
                row.incarnation.is_some()
            }
        {
            return false;
        }
        let Some(source) = source else { return false };
        let Ok(index) = source.targets.binary_search(&row.target.id) else {
            return false;
        };
        source.targets.remove(index);
    }
    actual.iter().all(|source| source.targets.is_empty())
}

fn request<T: DeserializeOwned>(input: impl BufRead) -> io::Result<T> {
    let mut line = Vec::new();
    input
        .take((CHALLENGE_BYTES + 1) as u64)
        .read_until(b'\n', &mut line)?;
    if line.len() > CHALLENGE_BYTES || !line.ends_with(b"\n") {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(serde_json::from_slice(&line)?)
}

fn emit(output: &mut impl Write, message: Message<'_>) -> io::Result<()> {
    let mut buffer = vec![0; FRAME_BYTES];
    let mut cursor = Cursor::new(buffer.as_mut_slice());
    serde_json::to_writer(&mut cursor, &message)?;
    cursor.write_all(b"\n")?;
    let size = cursor.position() as usize;
    output.write_all(&buffer[..size])?;
    output.flush()
}

struct Producer {
    boot: String,
    watcher: String,
    owner: u32,
    config: Config,
    config_path: Option<&'static Path>,
    inventory: Inventory,
}

fn same_config(expected: &Config, observed: &Config) -> bool {
    expected.instances.len() == observed.instances.len()
        && expected
            .instances
            .iter()
            .zip(&observed.instances)
            .all(|(previous, current)| previous.same_configuration(current))
}

impl Producer {
    fn held(&self) -> io::Result<Held> {
        self.inventory
            .pause
            .as_ref()
            .ok_or(io::ErrorKind::PermissionDenied)?
            .held(self.owner)
    }

    fn check_config(&self) -> io::Result<()> {
        if let Some(path) = self.config_path
            && !same_config(&self.config, &Config::read(path)?)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    async fn snapshot(&mut self, scope: &Challenge) -> io::Result<Report> {
        self.check_config()?;
        if self.held()? != scope.held {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.inventory.refresh(self.config.clone()).await?;
        let report = self.inventory.report()?;
        self.check_config()?;
        if !offline(&report, self.owner, &scope.sources) || self.held()? != scope.held {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(report)
    }

    async fn exchange(
        mut self,
        input: impl BufRead,
        mut output: impl Write,
    ) -> io::Result<Inventory> {
        let mut expected = Challenge {
            version: 1,
            boot: self.boot.clone(),
            watcher: self.watcher.clone(),
            owner: self.owner,
            sources: selected(&self.config, self.owner)?,
            held: self.held()?,
            flushed: BASELINE,
            nonce: [0; 16],
        };
        let baseline = self.snapshot(&expected).await?;
        emit(
            &mut output,
            Message::Ready {
                boot: &self.boot,
                watcher: &self.watcher,
                frame: Frame::snapshot(BASELINE, &baseline),
            },
        )?;
        let request: Challenge = request(input)?;
        if request.nonce == expected.nonce {
            return Err(io::ErrorKind::InvalidData.into());
        }
        expected.nonce = request.nonce;
        if request != expected {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let forced = self.snapshot(&expected).await?;
        emit(
            &mut output,
            Message::Evidence {
                echo: &request,
                frame: Frame::snapshot(BASELINE + 1, &forced),
            },
        )?;
        Ok(self.inventory)
    }
}

#[cfg(test)]
mod tests;
