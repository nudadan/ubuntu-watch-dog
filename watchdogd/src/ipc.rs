//! Bidirectional newline-delimited JSON IPC server over Unix Domain Socket.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use tracing::{debug, info, warn};

use crate::models::{ClientMessage, ServerMessage};

pub struct IpcBroadcaster {
    clients: Mutex<HashMap<u64, UnixStream>>,
    next_id: AtomicU64,
}

impl IpcBroadcaster {
    pub fn new() -> Self {
        Self {
            clients: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
        }
    }

    pub fn add_client(&self, stream: UnixStream) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut map) = self.clients.lock() {
            map.insert(id, stream);
        }
        id
    }

    pub fn remove_client(&self, id: u64) {
        if let Ok(mut map) = self.clients.lock() {
            map.remove(&id);
        }
    }

    pub fn client_count(&self) -> usize {
        self.clients.lock().map(|m| m.len()).unwrap_or(0)
    }

    pub fn send_to(&self, client_id: u64, msg: &ServerMessage) {
        let Ok(mut line) = serde_json::to_string(msg) else {
            return;
        };
        line.push('\n');
        let bytes = line.as_bytes();

        let mut dead = false;
        if let Ok(mut map) = self.clients.lock() {
            if let Some(stream) = map.get_mut(&client_id) {
                if stream.write_all(bytes).is_err() {
                    dead = true;
                }
            }
            if dead {
                map.remove(&client_id);
            }
        }
    }

    pub fn broadcast(&self, msg: &ServerMessage) {
        let Ok(mut line) = serde_json::to_string(msg) else {
            return;
        };
        line.push('\n');
        let bytes = line.as_bytes();

        if let Ok(mut map) = self.clients.lock() {
            let mut dead_ids = Vec::new();
            for (&id, stream) in map.iter_mut() {
                if stream.write_all(bytes).is_err() {
                    dead_ids.push(id);
                }
            }
            for id in dead_ids {
                map.remove(&id);
            }
        }
    }
}

pub fn start_ipc_server<F, G>(
    socket_path: PathBuf,
    shutdown: Arc<AtomicBool>,
    broadcaster: Arc<IpcBroadcaster>,
    on_connect: Arc<G>,
    on_message: Arc<F>,
) -> Result<thread::JoinHandle<()>>
where
    F: Fn(u64, ClientMessage) + Send + Sync + 'static,
    G: Fn(u64) + Send + Sync + 'static,
{
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create socket directory {:?}", parent))?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o755));
    }
    if socket_path.exists() {
        let _ = fs::remove_file(&socket_path);
    }

    let listener = UnixListener::bind(&socket_path)
        .with_context(|| format!("Failed to bind IPC socket {:?}", socket_path))?;
    // Allow non-root desktop GUI user to connect to the root daemon socket
    let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o666));
    listener.set_nonblocking(true)?;

    info!("IPC server listening on {:?}", socket_path);

    let handle = thread::spawn(move || {
        while !shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    let Ok(write_clone) = stream.try_clone() else {
                        continue;
                    };
                    let client_id = broadcaster.add_client(write_clone);
                    info!("UI client #{client_id} connected");
                    on_connect(client_id);

                    let bc = Arc::clone(&broadcaster);
                    let handler = Arc::clone(&on_message);
                    let sd = Arc::clone(&shutdown);
                    thread::spawn(move || {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut reader = BufReader::new(stream);
                        let mut line = String::new();
                        while !sd.load(Ordering::Relaxed) {
                            line.clear();
                            match reader.read_line(&mut line) {
                                Ok(0) => break, // EOF
                                Ok(_) => {
                                    let trimmed = line.trim();
                                    if trimmed.is_empty() {
                                        continue;
                                    }
                                    match serde_json::from_str::<ClientMessage>(trimmed) {
                                        Ok(msg) => handler(client_id, msg),
                                        Err(e) => {
                                            warn!("Invalid IPC JSON from client #{client_id}: {e}");
                                            bc.send_to(
                                                client_id,
                                                &ServerMessage::Ack {
                                                    request_id: None,
                                                    ok: false,
                                                    message: format!("Invalid JSON: {e}"),
                                                },
                                            );
                                        }
                                    }
                                }
                                Err(e)
                                    if e.kind() == std::io::ErrorKind::WouldBlock
                                        || e.kind() == std::io::ErrorKind::TimedOut =>
                                {
                                    continue;
                                }
                                Err(e) => {
                                    debug!("Client #{client_id} read error: {e}");
                                    break;
                                }
                            }
                        }
                        bc.remove_client(client_id);
                        info!("UI client #{client_id} disconnected");
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(80));
                }
                Err(e) => {
                    warn!("IPC accept error: {e}");
                    thread::sleep(Duration::from_millis(200));
                }
            }
        }
        cleanup_socket(&socket_path);
    });

    Ok(handle)
}

pub fn cleanup_socket(path: &Path) {
    if path.exists() {
        let _ = fs::remove_file(path);
    }
}
