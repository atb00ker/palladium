//! Windows service composition. Only the SCM process opens WFP and private files.

mod dns;
mod store;

use std::io;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use palladium_firewall::contract::{ActivityChange, Changed, Damage, Request, Response, Status};
use palladium_firewall::rules::{Policy, same_app};
use palladium_firewall_windows::{WindowsFirewall, watch_connections, watch_dns};
use palladium_firewall_windows_control::{
    CallerIdentity, Peer, Pipe, Service, ask, data_directory, require_elevated,
    require_service_stopped, run_service,
};

use crate::activity::Activity;
use crate::cli;
use store::Saved;

const CONFIRM_WITHIN: Duration = Duration::from_secs(60);

pub fn run(args: Vec<String>) -> Result<(), String> {
    match args.as_slice() {
        [command] if command == "service" => run_service(serve).map_err(|error| error.to_string()),
        [command] if command == "cleanup" => cleanup().map_err(|error| error.to_string()),
        _ => cli::firewall(&args, |request| {
            let response = ask(request)
                .map_err(|error| format!("Cannot reach Palladium's firewall service: {error}"))?;
            if !response.ok {
                return Err(response
                    .error
                    .unwrap_or_else(|| "Palladium refused the request.".into()));
            }
            Ok(response.result.unwrap_or(serde_json::Value::Null))
        }),
    }
}

fn cleanup() -> io::Result<()> {
    require_elevated()?;
    require_service_stopped()?;
    let _pipe = Pipe::bind()?;
    WindowsFirewall::remove()
}

fn serve(service: Service) -> io::Result<()> {
    // Bind before opening the writable directory or applying a policy. Only one service
    // instance may own the firewall and its saved configuration.
    let mut pipe = Pipe::bind()?;
    let directory = data_directory()?;
    let mut engine = WindowsFirewall::new()?;
    let (saved, damaged) = match Saved::load(&directory).map_err(io::Error::other)? {
        Some(loaded) => loaded,
        None if engine.has_filters()? => {
            return Err(io::Error::other(
                "Palladium has active filters but its saved policy is missing.",
            ));
        }
        None => (Saved::default(), None),
    };
    let policy = saved.policy().map_err(io::Error::other)?;
    engine.apply(&policy)?;

    let (connections, observations) = mpsc::sync_channel(1024);
    let watch = watch_connections(connections).ok();
    let mut state = State {
        activity: Activity::open(&directory),
        engine,
        directory,
        saved,
        policy,
        kernel_verified: true,
        damaged,
        pending: None,
        connections_available: watch.is_some(),
        allowed_supported: watch
            .as_ref()
            .is_some_and(|watch| watch.allowed_supported()),
    };

    let (dns_answers, answers) = mpsc::sync_channel(512);
    let _dns_watch = watch_dns(dns_answers.clone()).ok();
    let mut dns = dns::Cache::start(dns_answers)?;
    service.set_running()?;
    let mut reconcile_at = Instant::now() + Duration::from_secs(30);
    while !service.is_stopping() {
        for event in observations.try_iter().take(256) {
            if let Some((app, reason)) = state.engine.connection(&event)
                && (reason.is_some() || state.allowed_supported)
            {
                state.activity.connection(app, event.address, None, reason);
            }
        }
        if Instant::now() >= reconcile_at {
            let revision = state.engine.route_revision();
            match state.engine.apply(&state.policy) {
                Ok(()) => {
                    state.kernel_verified = true;
                    if revision != state.engine.route_revision() {
                        state.activity.change(ActivityChange::Network);
                    }
                }
                Err(error) => tracing::warn!(%error, "firewall.windows.reconcile_failed"),
            }
            dns.invalidate();
            reconcile_at = Instant::now() + Duration::from_secs(30);
        }
        if !state.kernel_verified {
            dns.invalidate();
        }
        dns.update(&state.policy, &answers, &mut state.engine);
        pipe.serve_one(&service, Duration::from_millis(250), |peer, request| {
            state.handle(peer, request)
        })?;
    }
    // Dropping the engine removes dynamic DNS grants. Static filters stay in WFP.
    service.set_stopping()
}

struct Pending {
    saved: Saved,
    peer: CallerIdentity,
    deadline: Instant,
}

struct State {
    engine: WindowsFirewall,
    directory: PathBuf,
    policy: Policy,
    kernel_verified: bool,
    saved: Saved,
    damaged: Option<Damage>,
    pending: Option<Pending>,
    activity: Activity,
    allowed_supported: bool,
    connections_available: bool,
}

impl State {
    fn handle(&mut self, peer: Peer, request: Request) -> Response {
        if self
            .pending
            .as_ref()
            .is_some_and(|candidate| candidate.deadline <= Instant::now())
        {
            self.pending = None;
        }
        match request {
            Request::Status => self.status(),
            Request::Rules => Response::success(&self.saved.rules),
            Request::Activity { filter } => result(self.activity.list(filter).map(|mut view| {
                view.settings.allowed &= self.allowed_supported;
                view
            })),
            Request::SetActivity { settings } => {
                if settings.allowed && !self.allowed_supported {
                    return Response::failure(
                        "Windows is not reporting attributable allowed connections.",
                    );
                }
                result(
                    settings
                        .validate()
                        .and_then(|settings| self.activity.set_settings(settings)),
                )
            }
            Request::ClearActivity => result(self.activity.clear().map(|mut view| {
                view.settings.allowed &= self.allowed_supported;
                view
            })),
            Request::Confirm => result(self.confirm(peer)),
            change => result(self.change(peer, change)),
        }
    }

    fn status(&self) -> Response {
        #[derive(serde::Serialize)]
        struct WindowsStatus {
            #[serde(flatten)]
            status: Status,
            activity_allowed_supported: bool,
            activity_connections_available: bool,
        }

        Response::success(WindowsStatus {
            status: Status {
                on: self.saved.on,
                enforcing: self.saved.on && self.kernel_verified && self.engine.is_enforcing(),
                apps: self.saved.rules.apps.len(),
                cgroups: self.engine.known(),
                damaged: self.damaged,
                pending: self.pending.as_ref().map(|candidate| {
                    candidate
                        .deadline
                        .saturating_duration_since(Instant::now())
                        .as_secs()
                }),
            },
            activity_allowed_supported: self.allowed_supported,
            activity_connections_available: self.connections_available,
        })
    }

    fn confirm(&mut self, peer: Peer) -> Result<Changed, String> {
        let candidate = self
            .pending
            .as_ref()
            .ok_or("There is no change waiting for confirmation.")?;
        if !peer.active_console && candidate.peer != peer.identity {
            return Err("This change needs confirmation from the session that requested it or the active console.".into());
        }
        let saved = candidate.saved.clone();
        let reply = self.commit(saved)?;
        self.pending = None;
        Ok(reply)
    }

    fn change(&mut self, peer: Peer, request: Request) -> Result<Changed, String> {
        let mut saved = self.saved.clone();
        match request {
            Request::Replace { rules } => saved.rules = rules,
            Request::Switch { on } => saved.on = on,
            Request::Put { rule } => {
                if let Some(existing) = saved
                    .rules
                    .apps
                    .iter_mut()
                    .find(|existing| same_app(&existing.app, &rule.app))
                {
                    *existing = rule;
                } else {
                    saved.rules.apps.push(rule);
                }
            }
            Request::Remove { app } => {
                let before = saved.rules.apps.len();
                saved.rules.apps.retain(|rule| !same_app(&rule.app, &app));
                if before == saved.rules.apps.len() {
                    return Err(format!("{app} has no rule."));
                }
            }
            _ => return Err("Unsupported firewall change.".into()),
        }
        saved.policy()?;
        if peer.active_console {
            let reply = self.commit(saved)?;
            self.pending = None;
            return Ok(reply);
        }
        if self.pending.is_some() {
            return Err("A firewall change already waits for confirmation.".into());
        }
        self.pending = Some(Pending {
            saved,
            peer: peer.identity,
            deadline: Instant::now() + CONFIRM_WITHIN,
        });
        Ok(Changed {
            pending: Some(CONFIRM_WITHIN.as_secs()),
        })
    }

    fn commit(&mut self, saved: Saved) -> Result<Changed, String> {
        if self.saved != saved || self.damaged.is_some() || !self.kernel_verified {
            let policy = saved.policy()?;
            let applied = saved.commit(
                &self.directory,
                &mut self.engine,
                |engine| engine.apply(&policy),
                |engine| engine.apply(&self.policy),
            );
            self.kernel_verified = applied.is_ok();
            applied?;
            if self.saved.rules != saved.rules {
                self.activity.change(ActivityChange::Rules);
            }
            if self.saved.on != saved.on {
                self.activity.change(if saved.on {
                    ActivityChange::FirewallOn
                } else {
                    ActivityChange::FirewallOff
                });
            }
            self.policy = policy;
            self.saved = saved;
            self.damaged = None;
        }
        Ok(Changed { pending: None })
    }
}

fn result<T: serde::Serialize>(result: Result<T, String>) -> Response {
    match result {
        Ok(value) => Response::success(value),
        Err(error) => Response::failure(error),
    }
}
