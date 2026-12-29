mod cache;
mod config;
mod control;
mod credentials;
mod http;
mod local;

use std::fs;
use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Semaphore, watch};
use tokio::time::{interval, timeout};

use crate::linux::config::{Config, GATE, root_file};
use crate::linux::http::Web;

pub fn run(args: Vec<String>) -> Result<(), String> {
    let words: Vec<_> = args.iter().map(String::as_str).collect();
    if words == ["serve"] {
        let uid = nix::unistd::User::from_name("palladium-web")
            .ok()
            .flatten()
            .map(|user| user.uid)
            .ok_or("The Palladium web service account is missing.")?;
        if uid.is_root() || nix::unistd::geteuid() != uid {
            return Err("Run the listener through the unprivileged Palladium web service.".into());
        }
        if root_file(Path::new(GATE), 32).map_err(|error| error.to_string())? != b"enabled\n" {
            return Err("Web access is disabled. Enable it locally first.".into());
        }
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|error| error.to_string())?
            .block_on(serve())
    } else {
        control::command(&words)
    }
}

pub fn disable_gate() -> io::Result<()> {
    let marker = Path::new(GATE);
    match fs::remove_file(marker) {
        Ok(()) => fs::File::open(marker.parent().expect("fixed gate directory"))?.sync_all(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

async fn serve() -> Result<(), String> {
    let config = Config::load()?;
    let tls = config.tls_acceptor()?;
    let listener = TcpListener::bind(config.bind)
        .await
        .map_err(|error| error.to_string())?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|error| error.to_string())?;
    let (stop, mut shutdown) = watch::channel(false);
    let (drained, drain_state) = watch::channel(None);
    let (disconnect, connection_stop) = watch::channel(false);
    let web = Arc::new(Web::new(config, stop, drain_state));
    let capacity = Arc::new(Semaphore::new(64));
    notify_ready().map_err(|error| error.to_string())?;
    let mut expire = interval(Duration::from_secs(10));
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = terminate.recv() => break,
            _ = connections.join_next(), if !connections.is_empty() => {},
            _ = expire.tick() => {
                let web = Arc::clone(&web);
                tokio::spawn(async move { web.expire().await; });
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted.map_err(|error| error.to_string())?;
                if let Ok(permit) = Arc::clone(&capacity).try_acquire_owned() {
                    let tls = tls.clone();
                    let web = Arc::clone(&web);
                    let shutdown = connection_stop.clone();
                    connections.spawn(async move {
                        let _permit = permit;
                        if let Some(tls) = tls {
                            if let Ok(Ok(stream)) = timeout(Duration::from_secs(5), tls.accept(stream)).await {
                                connection(stream, web, shutdown).await;
                            }
                        } else {
                            connection(stream, web, shutdown).await;
                        }
                    });
                }
            }
        }
    }
    drop(listener);
    let _ = drained.send(Some(web.drain().await));
    let _ = disconnect.send(true);
    let _ = timeout(Duration::from_secs(2), async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

async fn connection<T: AsyncRead + AsyncWrite + Unpin + Send>(
    stream: T,
    web: Arc<Web>,
    mut stop: watch::Receiver<bool>,
) {
    let io = TokioIo::new(stream);
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(8))
        .max_headers(40)
        .max_buf_size(32 * 1024);
    let connection = builder.serve_connection(
        io,
        service_fn(move |request| Arc::clone(&web).serve(request)),
    );
    tokio::pin!(connection);
    tokio::select! {
        _ = stop.changed() => {
            connection.as_mut().graceful_shutdown();
            let _ = timeout(Duration::from_secs(1), &mut connection).await;
        }
        _ = &mut connection => {}
    }
}

fn notify_ready() -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;

    let Some(address) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    let address = if let Some(name) = address.as_bytes().strip_prefix(b"@") {
        SocketAddr::from_abstract_name(name)?
    } else {
        SocketAddr::from_pathname(address)?
    };
    UnixDatagram::unbound()?.send_to_addr(b"READY=1", &address)?;
    Ok(())
}
