use std::net::SocketAddr;
#[cfg(unix)]
use std::path::{Path, PathBuf};

use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::config::DialOptions;
use crate::dialer::Dialer;
use crate::error::Result;
use crate::instance::InstanceConnectionName;

/// In-process ephemeral local proxy that forwards local loopback TCP (or Unix Domain Socket)
/// connections over mTLS 1.3 to a Google Cloud SQL instance via [`Dialer`].
///
/// Automatically stops accepting new connections and cleans up its listener (and UDS socket file,
/// if applicable) when dropped.
pub struct LocalProxy {
    local_addr: Option<SocketAddr>,
    #[cfg(unix)]
    unix_path: Option<PathBuf>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for LocalProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalProxy")
            .field("local_addr", &self.local_addr)
            .finish()
    }
}

impl LocalProxy {
    /// Bind a loopback TCP listener (`127.0.0.1:<port>`, or ephemeral when `port == 0`)
    /// forwarding to `instance`.
    pub(crate) async fn bind_tcp_on_port(
        dialer: Dialer,
        instance: InstanceConnectionName,
        options: DialOptions,
        port: u16,
    ) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", port)).await?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let instance_str = instance.to_string();

        debug!(
            instance = %instance_str,
            addr = %local_addr,
            "started in-process Cloud SQL loopback proxy"
        );

        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((mut local_stream, peer)) => {
                                let _ = local_stream.set_nodelay(true);
                                let dialer = dialer.clone();
                                let inst = instance_str.clone();
                                let opts = options.clone();
                                tokio::spawn(async move {
                                    match dialer.connect_with_options(&inst, &opts).await {
                                        Ok(mut remote_stream) => {
                                            if let Err(err) = tokio::io::copy_bidirectional(
                                                &mut local_stream,
                                                &mut remote_stream,
                                            ).await {
                                                debug!(
                                                    instance = %inst,
                                                    peer = %peer,
                                                    error = %err,
                                                    "local proxy stream closed"
                                                );
                                            }
                                        }
                                        Err(err) => {
                                            warn!(
                                                instance = %inst,
                                                peer = %peer,
                                                error = %err,
                                                "local proxy failed to dial Cloud SQL"
                                            );
                                        }
                                    }
                                });
                            }
                            Err(err) => {
                                warn!(instance = %instance_str, error = %err, "local proxy accept error");
                            }
                        }
                    }
                }
            }
            debug!(instance = %instance_str, "stopped in-process Cloud SQL loopback proxy");
        });

        Ok(Self {
            local_addr: Some(local_addr),
            #[cfg(unix)]
            unix_path: None,
            shutdown_tx,
            accept_task: Some(accept_task),
        })
    }

    /// Bind a Unix Domain Socket listener at `path` forwarding to `instance`.
    #[cfg(unix)]
    pub async fn bind_unix(
        dialer: Dialer,
        instance: InstanceConnectionName,
        options: DialOptions,
        path: impl AsRef<Path>,
    ) -> Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        if path_buf.exists() {
            let _ = std::fs::remove_file(&path_buf);
        }
        let listener = UnixListener::bind(&path_buf)?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let instance_str = instance.to_string();

        debug!(
            instance = %instance_str,
            socket = %path_buf.display(),
            "started in-process Cloud SQL Unix socket proxy"
        );

        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((mut local_stream, _)) => {
                                let dialer = dialer.clone();
                                let inst = instance_str.clone();
                                let opts = options.clone();
                                tokio::spawn(async move {
                                    match dialer.connect_with_options(&inst, &opts).await {
                                        Ok(mut remote_stream) => {
                                            let _ = tokio::io::copy_bidirectional(
                                                &mut local_stream,
                                                &mut remote_stream,
                                            ).await;
                                        }
                                        Err(err) => {
                                            warn!(
                                                instance = %inst,
                                                error = %err,
                                                "Unix proxy failed to dial Cloud SQL"
                                            );
                                        }
                                    }
                                });
                            }
                            Err(err) => {
                                warn!(instance = %instance_str, error = %err, "Unix proxy accept error");
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            local_addr: None,
            unix_path: Some(path_buf),
            shutdown_tx,
            accept_task: Some(accept_task),
        })
    }

    /// Local TCP socket address (`127.0.0.1:<port>`) when bound via TCP.
    pub fn addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    /// Ephemeral TCP port when bound via TCP.
    pub fn port(&self) -> Option<u16> {
        self.local_addr.map(|a| a.port())
    }

    /// Unix socket file path when bound via Unix Domain Socket.
    #[cfg(unix)]
    pub fn unix_path(&self) -> Option<&Path> {
        self.unix_path.as_deref()
    }

    /// Stop accepting new local connections.
    pub fn shutdown(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.accept_task.take() {
            handle.abort();
        }
    }
}

impl Drop for LocalProxy {
    fn drop(&mut self) {
        self.shutdown();
        #[cfg(unix)]
        if let Some(path) = self.unix_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}
