//! # qshared — QShare background daemon
//!
//! Headless service that:
//! 1. Claims the `org.qshare.Daemon` name on the session D-Bus.
//! 2. Serves the `org.qshare.Manager1` interface for the tray to consume.
//! 3. Runs a tokio mDNS discovery loop to detect Quick Share broadcasts.
//! 4. Listens for incoming TCP connections for file transport.

mod ble;
mod discovery;
mod transfer;

use std::collections::HashMap;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::{broadcast, RwLock};
use tracing::{info, warn};
use zbus::connection::Builder as ConnectionBuilder;
use zbus::{interface, SignalContext};

use qshare_proto::dbus_iface::{
    ClipboardPayload, IncomingTransferInfo, PeerInfo, TransferProgressInfo,
};
use qshare_proto::{DBUS_BUS_NAME, DBUS_OBJECT_PATH};

use crate::discovery::DiscoveredPeer;

// ---------------------------------------------------------------------------
// Shared daemon state
// ---------------------------------------------------------------------------

/// Central state shared between the D-Bus interface, discovery loop, and
/// transfer handlers via `Arc<RwLock<_>>`.
#[derive(Debug)]
pub struct DaemonState {
    /// Currently visible Quick Share peers, keyed by `peer_id`.
    pub peers: HashMap<String, PeerInfo>,
    /// Pending incoming transfers awaiting user accept/reject.
    pub pending_transfers: HashMap<String, IncomingTransferInfo>,
    /// Clipboard cache for bidirectional sync.
    pub clipboard: Option<ClipboardPayload>,
}

impl DaemonState {
    fn new() -> Self {
        Self {
            peers: HashMap::new(),
            pending_transfers: HashMap::new(),
            clipboard: None,
        }
    }
}

// ---------------------------------------------------------------------------
// D-Bus interface implementation
// ---------------------------------------------------------------------------

/// The daemon-side implementation of `org.qshare.Manager1`.
///
/// This struct is served over the session bus and handles method calls from
/// the tray application.
pub struct QShareService {
    state: Arc<RwLock<DaemonState>>,
}

#[interface(name = "org.qshare.Manager1")]
impl QShareService {
    /// Accept a pending incoming transfer.
    async fn accept_transfer(
        &self,
        transfer_id: &str,
        save_directory: &str,
    ) -> zbus::fdo::Result<String> {
        let mut state = self.state.write().await;
        if let Some(info) = state.pending_transfers.remove(transfer_id) {
            info!(transfer_id, file = %info.file_name, "transfer accepted");
            // TODO: Signal the transfer handler to begin receiving data,
            //       write to `save_directory`, and stream progress signals.
            let dest = format!("{}/{}", save_directory, info.file_name);
            Ok(dest)
        } else {
            Err(zbus::fdo::Error::InvalidArgs(format!(
                "no pending transfer with id '{transfer_id}'"
            )))
        }
    }

    /// Reject or cancel a transfer.
    async fn reject_transfer(&self, transfer_id: &str) -> zbus::fdo::Result<()> {
        let mut state = self.state.write().await;
        if state.pending_transfers.remove(transfer_id).is_some() {
            info!(transfer_id, "transfer rejected");
            // TODO: Send a REJECT ConnectionResponse to the peer and close the connection.
            Ok(())
        } else {
            Err(zbus::fdo::Error::InvalidArgs(format!(
                "no pending transfer with id '{transfer_id}'"
            )))
        }
    }

    /// Initiate an outgoing file transfer.
    async fn send_file(
        &self,
        peer_id: &str,
        file_path: &str,
    ) -> zbus::fdo::Result<String> {
        let state = self.state.read().await;
        if let Some(peer) = state.peers.get(peer_id) {
            info!(peer_id, file_path, peer_name = %peer.device_name, "initiating send");
            
            let transfer_id = format!("tx-{}", uuid_v4_short());
            
            let peer_clone = peer.clone();
            let file_path_clone = file_path.to_string();
            let transfer_id_clone = transfer_id.clone();
            let state_clone = Arc::clone(&self.state);
            
            tokio::spawn(async move {
                if let Err(e) = crate::transfer::run_outbound_transfer(
                    state_clone,
                    peer_clone,
                    file_path_clone,
                    transfer_id_clone,
                ).await {
                    warn!("outbound transfer failed: {e}");
                }
            });
            
            Ok(transfer_id)
        } else {
            Err(zbus::fdo::Error::InvalidArgs(format!(
                "unknown peer '{peer_id}'"
            )))
        }
    }

    /// List currently visible Quick Share peers.
    async fn list_peers(&self) -> zbus::fdo::Result<Vec<PeerInfo>> {
        let state = self.state.read().await;
        Ok(state.peers.values().cloned().collect())
    }

    // ---- Clipboard sync stubs (future-proofing) ----

    async fn get_clipboard(&self) -> zbus::fdo::Result<ClipboardPayload> {
        let state = self.state.read().await;
        state.clipboard.clone().ok_or_else(|| {
            zbus::fdo::Error::Failed("no clipboard content available".into())
        })
    }

    async fn set_clipboard(
        &self,
        mime_type: &str,
        data: &[u8],
    ) -> zbus::fdo::Result<()> {
        let mut state = self.state.write().await;
        state.clipboard = Some(ClipboardPayload {
            mime_type: mime_type.to_owned(),
            data: data.to_vec(),
        });
        info!(mime_type, bytes = data.len(), "clipboard updated");
        Ok(())
    }

    // ---- Signals ----

    /// Emitted when a remote device offers a file transfer.
    #[zbus(signal)]
    async fn incoming_transfer(
        ctxt: &SignalContext<'_>,
        info: IncomingTransferInfo,
    ) -> zbus::Result<()>;

    /// Emitted periodically during an active transfer.
    #[zbus(signal)]
    async fn transfer_progress(
        ctxt: &SignalContext<'_>,
        progress: TransferProgressInfo,
    ) -> zbus::Result<()>;

    /// Emitted when the set of visible peers changes.
    #[zbus(signal)]
    async fn peers_changed(
        ctxt: &SignalContext<'_>,
        peers: Vec<PeerInfo>,
    ) -> zbus::Result<()>;
}

// ---------------------------------------------------------------------------
// Entrypoint
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Initialise structured logging — respects RUST_LOG env var.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "qshared=info,qshare_proto=info".into()),
        )
        .init();

    info!("qshared starting");

    // Shared state accessible from all tasks.
    let state = Arc::new(RwLock::new(DaemonState::new()));

    // Channel for discovery events → state updater.
    let (peer_tx, _peer_rx) = broadcast::channel::<DiscoveredPeer>(64);

    // -----------------------------------------------------------------------
    // 1. Claim our well-known name and serve the D-Bus interface
    // -----------------------------------------------------------------------
    let service = QShareService {
        state: Arc::clone(&state),
    };

    let dbus_conn = ConnectionBuilder::session()?
        .name(DBUS_BUS_NAME)?
        .serve_at(DBUS_OBJECT_PATH, service)?
        .build()
        .await?;

    info!(
        bus_name = DBUS_BUS_NAME,
        object_path = DBUS_OBJECT_PATH,
        "D-Bus interface registered on session bus"
    );

    // -----------------------------------------------------------------------
    // 2. Bind TCP listener early so we know the port for mDNS advertising
    // -----------------------------------------------------------------------
    let listener = TcpListener::bind("0.0.0.0:0").await?;
    let listen_port = listener.local_addr()?.port();
    info!(port = listen_port, "TCP transfer listener bound");

    // -----------------------------------------------------------------------
    // 3. Spawn mDNS discovery + advertisement loop
    // -----------------------------------------------------------------------
    let discovery_state = Arc::clone(&state);
    let discovery_conn = dbus_conn.clone();
    let discovery_handle = tokio::spawn(async move {
        if let Err(e) = discovery::run_discovery_loop(
            discovery_state,
            peer_tx,
            discovery_conn,
            listen_port,
        ).await {
            warn!("mDNS discovery loop exited with error: {e}");
        }
    });

    // -----------------------------------------------------------------------
    // 3.5. Spawn BLE Advertiser (Wake-up trigger for Android devices)
    // -----------------------------------------------------------------------
    let _ble_handle = tokio::spawn(async move {
        if let Err(e) = ble::run_ble_advertiser().await {
            warn!("BLE advertiser exited with error: {e}");
        }
    });

    // -----------------------------------------------------------------------
    // 4. Spawn TCP transfer server (pass the pre-bound listener)
    // -----------------------------------------------------------------------
    let transfer_state = Arc::clone(&state);
    let transfer_handle = tokio::spawn(async move {
        if let Err(e) = transfer::run_transfer_server(transfer_state, listener).await {
            warn!("transfer server exited with error: {e}");
        }
    });

    // -----------------------------------------------------------------------
    // 5. Wait for shutdown signal (SIGINT / SIGTERM)
    // -----------------------------------------------------------------------
    info!("qshared ready — waiting for connections");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("received SIGINT, shutting down");
        }
        result = discovery_handle => {
            warn!("discovery task exited unexpectedly: {result:?}");
        }
        result = transfer_handle => {
            warn!("transfer server exited unexpectedly: {result:?}");
        }
    }

    // The zbus connection drops here, releasing the bus name.
    // Keep the connection alive so the compiler doesn't warn about unused.
    drop(dbus_conn);

    info!("qshared stopped");
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Quick 8-character pseudo-unique ID (not a real UUID; good enough for transfer IDs).
fn uuid_v4_short() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    format!("{nanos:08x}")
}
