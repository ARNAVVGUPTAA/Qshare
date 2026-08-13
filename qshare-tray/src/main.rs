//! # qshare-tray — QShare system tray application
//!
//! Provides a native AppIndicator/StatusNotifierItem tray icon (via `ksni`)
//! that communicates with the `qshared` daemon over D-Bus. Features:
//!
//! - "Send File…" menu item → native file picker via `rfd`
//! - Incoming transfer prompts (accept / reject)
//! - Transfer progress display
//! - Visible peer list
//! - Quit action
//!
//! The architecture uses a `tokio::sync::mpsc` channel to bridge between
//! the ksni thread (synchronous menu callbacks) and the tokio runtime
//! (async D-Bus calls).

use std::sync::{Arc, Mutex};

use ksni::menu::*;
use ksni::{Tray, TrayService};
use tokio::sync::mpsc;
use tracing::{error, info, warn};

use qshare_proto::dbus_iface::{
    IncomingTransferInfo, PeerInfo, QShareManagerProxy,
};
use qshare_proto::DBUS_BUS_NAME;

// ---------------------------------------------------------------------------
// Tray ↔ async runtime commands
// ---------------------------------------------------------------------------

/// Commands sent from ksni menu callbacks to the tokio runtime.
#[derive(Debug)]
enum TrayCommand {
    /// User clicked a peer — open a file picker and send to `peer_id`.
    SendFileTo { peer_id: String },
    /// User accepted a pending incoming transfer.
    AcceptTransfer {
        transfer_id: String,
        save_directory: String,
    },
    /// User rejected a pending incoming transfer.
    RejectTransfer { transfer_id: String },
    /// User clicked Quit.
    Quit,
}

// ---------------------------------------------------------------------------
// ksni Tray implementation
// ---------------------------------------------------------------------------

/// State held inside the ksni tray (runs on ksni's own thread).
struct QShareTray {
    /// Channel to send commands to the tokio runtime.
    cmd_tx: mpsc::UnboundedSender<TrayCommand>,
    /// Snapshot of visible peers (updated from the D-Bus signal listener).
    peers: Arc<Mutex<Vec<PeerInfo>>>,
    /// Current transfer status line shown in the tooltip / submenu.
    status_line: Arc<Mutex<String>>,
}

impl Tray for QShareTray {
    fn id(&self) -> String {
        "qshare-tray".into()
    }

    fn icon_name(&self) -> String {
        // Try theme icon first; GNOME AppIndicator may not resolve it,
        // but icon_pixmap below provides a guaranteed fallback.
        "preferences-system-sharing".into()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        // Embedded 22×22 ARGB icon — blue circle with white share arrows.
        // Guarantees visibility even when icon theme lookup fails.
        let size: i32 = 22;
        let mut pixels = vec![0u8; (size * size * 4) as usize];
        let cx = size / 2;
        let cy = size / 2;
        let r = size / 2 - 1;
        for y in 0..size {
            for x in 0..size {
                let dx = x - cx;
                let dy = y - cy;
                let idx = ((y * size + x) * 4) as usize;
                if dx * dx + dy * dy <= r * r {
                    // Blue circle: ARGB = (255, 66, 133, 244) — Google Blue
                    pixels[idx] = 255;     // A
                    pixels[idx + 1] = 66;  // R
                    pixels[idx + 2] = 133; // G
                    pixels[idx + 3] = 244; // B
                    // White arrow pattern in center
                    let ax = (x - cx).abs();
                    let ay = (y - cy).abs();
                    if (ax <= 1 && ay <= 4) || (ay <= 1 && ax <= 4)
                        || (ax == ay && ax <= 3)
                    {
                        pixels[idx + 1] = 255; // R
                        pixels[idx + 2] = 255; // G
                        pixels[idx + 3] = 255; // B
                    }
                }
            }
        }
        vec![ksni::Icon {
            width: size,
            height: size,
            data: pixels,
        }]
    }

    fn title(&self) -> String {
        "QShare".into()
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        let status = self
            .status_line
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        ksni::ToolTip {
            title: "QShare — Quick Share for Linux".into(),
            description: if status.is_empty() {
                "Ready to receive".into()
            } else {
                status
            },
            icon_name: String::new(),
            icon_pixmap: Vec::new(),
        }
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let mut items: Vec<MenuItem<Self>> = Vec::new();

        // ---- Status line ----
        let status = self
            .status_line
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if !status.is_empty() {
            items.push(
                StandardItem {
                    label: status,
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
            items.push(MenuItem::Separator);
        }

        // ---- Nearby Devices submenu ----
        let peers = self
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        if !peers.is_empty() {
            let peer_items: Vec<MenuItem<Self>> = peers
                .iter()
                .map(|p| {
                    let tx = self.cmd_tx.clone();
                    let peer_id = p.peer_id.clone();
                    StandardItem {
                        label: format!("Send to {} ({})", p.device_name, p.address),
                        activate: Box::new(move |_| {
                            let _ = tx.send(TrayCommand::SendFileTo {
                                peer_id: peer_id.clone(),
                            });
                        }),
                        ..Default::default()
                    }
                    .into()
                })
                .collect();

            items.push(
                SubMenu {
                    label: format!("Nearby Devices ({})", peers.len()),
                    submenu: peer_items,
                    ..Default::default()
                }
                .into(),
            );
        } else {
            items.push(
                StandardItem {
                    label: "No nearby devices".into(),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        }

        items.push(MenuItem::Separator);

        // ---- Quit ----
        let tx = self.cmd_tx.clone();
        items.push(
            StandardItem {
                label: "Quit".into(),
                activate: Box::new(move |_| {
                    let _ = tx.send(TrayCommand::Quit);
                }),
                ..Default::default()
            }
            .into(),
        );

        items
    }
}

// ---------------------------------------------------------------------------
// D-Bus signal listeners
// ---------------------------------------------------------------------------

/// Subscribe to daemon signals and update tray state accordingly.
async fn listen_for_signals(
    connection: zbus::Connection,
    peers: Arc<Mutex<Vec<PeerInfo>>>,
    status_line: Arc<Mutex<String>>,
    tray_handle: ksni::Handle<QShareTray>,
) {
    // --- peers_changed ---
    {
        let conn = connection.clone();
        let peers_clone = Arc::clone(&peers);
        let handle_clone = tray_handle.clone();
        tokio::spawn(async move {
            let proxy = match QShareManagerProxy::new(&conn).await {
                Ok(p) => p,
                Err(e) => { warn!("proxy error: {e}"); return; }
            };
            let mut stream = match proxy.receive_peers_changed().await {
                Ok(s) => s,
                Err(e) => { warn!("failed to subscribe to peers_changed: {e}"); return; }
            };
            use futures_util::StreamExt;
            while let Some(signal) = stream.next().await {
                if let Ok(args) = signal.args() {
                    let new_peers: Vec<PeerInfo> = args.peers().to_vec();
                    info!(count = new_peers.len(), "peers changed");
                    *peers_clone.lock().unwrap_or_else(|e| e.into_inner()) = new_peers;
                    handle_clone.update(|_tray| {});
                }
            }
        });
    }

    // --- transfer_progress ---
    {
        let conn = connection.clone();
        let status_clone = Arc::clone(&status_line);
        let handle_clone = tray_handle.clone();
        tokio::spawn(async move {
            let proxy = match QShareManagerProxy::new(&conn).await {
                Ok(p) => p,
                Err(e) => { warn!("proxy error: {e}"); return; }
            };
            let mut stream = match proxy.receive_transfer_progress().await {
                Ok(s) => s,
                Err(e) => { warn!("failed to subscribe to transfer_progress: {e}"); return; }
            };
            use futures_util::StreamExt;
            while let Some(signal) = stream.next().await {
                if let Ok(args) = signal.args() {
                    let progress = args.progress();
                    let pct = if progress.total_bytes > 0 {
                        (progress.bytes_transferred * 100) / progress.total_bytes
                    } else {
                        0
                    };
                    let line = if progress.is_complete {
                        if progress.error_message.is_empty() {
                            "Transfer complete ✓".to_string()
                        } else {
                            format!("Transfer failed: {}", progress.error_message)
                        }
                    } else {
                        format!("Transferring… {pct}%")
                    };
                    *status_clone.lock().unwrap_or_else(|e| e.into_inner()) = line;
                    handle_clone.update(|_tray| {});
                }
            }
        });
    }

    // --- incoming_transfer ---
    {
        let conn = connection.clone();
        tokio::spawn(async move {
            let proxy = match QShareManagerProxy::new(&conn).await {
                Ok(p) => p,
                Err(e) => { warn!("proxy error: {e}"); return; }
            };
            let mut stream = match proxy.receive_incoming_transfer().await {
                Ok(s) => s,
                Err(e) => { warn!("failed to subscribe to incoming_transfer: {e}"); return; }
            };
            use futures_util::StreamExt;
            while let Some(signal) = stream.next().await {
                if let Ok(args) = signal.args() {
                    let info: &IncomingTransferInfo = args.info();
                    info!(
                        transfer_id = %info.transfer_id,
                        peer = %info.peer_name,
                        file = %info.file_name,
                        size = info.file_size,
                        "incoming transfer notification"
                    );
                    // TODO: Show a desktop notification prompting accept/reject.
                }
            }
        });
    }
}

// ---------------------------------------------------------------------------
// Command processor
// ---------------------------------------------------------------------------

/// Process commands from the tray UI in the tokio runtime.
async fn process_commands(
    mut rx: mpsc::UnboundedReceiver<TrayCommand>,
    proxy: QShareManagerProxy<'_>,
) {
    while let Some(cmd) = rx.recv().await {
        match cmd {
            TrayCommand::SendFileTo { peer_id } => {
                info!(%peer_id, "opening file picker to send to peer…");

                // `rfd::AsyncFileDialog` works on the current runtime.
                let file = rfd::AsyncFileDialog::new()
                    .set_title("Select a file to send via Quick Share")
                    .pick_file()
                    .await;

                if let Some(file) = file {
                    let path = file.path().to_string_lossy().to_string();
                    info!(path = %path, "file selected");

                    match proxy.send_file(&peer_id, &path).await {
                        Ok(tid) => info!(transfer_id = %tid, "send initiated"),
                        Err(e) => error!("send_file failed: {e}"),
                    }
                } else {
                    info!("file picker cancelled");
                }
            }

            TrayCommand::AcceptTransfer {
                transfer_id,
                save_directory,
            } => {
                match proxy.accept_transfer(&transfer_id, &save_directory).await {
                    Ok(dest) => info!(dest = %dest, "transfer accepted"),
                    Err(e) => error!("accept_transfer failed: {e}"),
                }
            }

            TrayCommand::RejectTransfer { transfer_id } => {
                match proxy.reject_transfer(&transfer_id).await {
                    Ok(()) => info!("transfer rejected"),
                    Err(e) => error!("reject_transfer failed: {e}"),
                }
            }

            TrayCommand::Quit => {
                info!("quit requested");
                std::process::exit(0);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Entrypoint
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "qshare_tray=info".into()),
        )
        .init();

    info!("qshare-tray starting");

    // -----------------------------------------------------------------------
    // 1. Connect to the daemon's D-Bus interface
    // -----------------------------------------------------------------------
    let connection = zbus::Connection::session().await?;

    info!(
        bus = DBUS_BUS_NAME,
        "connected to qshared D-Bus session bus"
    );

    // -----------------------------------------------------------------------
    // 2. Set up the command channel (tray thread → tokio runtime)
    // -----------------------------------------------------------------------
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<TrayCommand>();

    // Shared state updated by signal listeners, read by tray menu.
    let peers: Arc<Mutex<Vec<PeerInfo>>> = Arc::new(Mutex::new(Vec::new()));
    let status_line: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));

    // -----------------------------------------------------------------------
    // 3. Spawn the ksni system tray (runs on its own thread)
    // -----------------------------------------------------------------------
    let tray = QShareTray {
        cmd_tx,
        peers: Arc::clone(&peers),
        status_line: Arc::clone(&status_line),
    };

    let service = TrayService::new(tray);
    let tray_handle = service.handle();
    service.spawn();

    info!("system tray icon registered");

    // -----------------------------------------------------------------------
    // 4. Start D-Bus signal listeners
    // -----------------------------------------------------------------------
    listen_for_signals(connection.clone(), peers, status_line, tray_handle).await;

    // -----------------------------------------------------------------------
    // 5. Process commands from the tray UI
    // -----------------------------------------------------------------------
    let proxy = QShareManagerProxy::new(&connection).await?;
    process_commands(cmd_rx, proxy).await;

    Ok(())
}
