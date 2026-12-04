//! # qshared — QShare background daemon
//!
//! Headless service that:
//! 1. Claims the `org.qshare.Daemon` name on the session D-Bus.
//! 2. Serves the `org.qshare.Manager1` interface for clients to consume.
//! 3. Runs a tokio mDNS discovery loop to detect Quick Share broadcasts, and
//!    advertises this device when visibility allows.
//! 4. Listens for incoming TCP connections for file transport.

// BLE advertising needs BlueZ, so it exists only on Linux. Everything else in
// the daemon builds anywhere, which keeps it checkable off-platform.
#[cfg(target_os = "linux")]
mod ble;
mod discovery;
mod settings;
mod transfer;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch, RwLock};
use tracing::{info, warn};
use zbus::connection::Builder as ConnectionBuilder;
use zbus::{interface, SignalContext};

use qshare_proto::dbus_iface::{
    ClipboardPayload, PeerInfo, Settings, TextPayload, TransferDirection, TransferInfo,
    TransferState, Visibility,
};
use qshare_proto::{DBUS_BUS_NAME, DBUS_OBJECT_PATH};

use crate::discovery::{Advertisement, DiscoveredPeer};
use crate::transfer::{TransferDecision, TransferRecord};

// ---------------------------------------------------------------------------
// Shared daemon state
// ---------------------------------------------------------------------------

/// Central state shared between the D-Bus interface, discovery loop, and
/// transfer handlers via `Arc<RwLock<_>>`.
pub struct DaemonState {
    /// Currently visible Quick Share peers, keyed by `peer_id`.
    pub peers: HashMap<String, PeerInfo>,
    /// Transfers in flight or waiting for consent, keyed by `transfer_id`.
    ///
    /// A transfer is dropped as soon as it reaches a final state; clients keep
    /// their own history from the `TransferProgress` signal.
    pub transfers: HashMap<String, TransferRecord>,
    /// User configuration, mirrored to disk whenever it changes.
    pub settings: Settings,
    /// Most recent text received from a peer.
    pub clipboard: Option<ClipboardPayload>,
    /// Tells the discovery loop to rebuild or drop the mDNS advertisement.
    pub advertisement: watch::Sender<Advertisement>,
}

impl DaemonState {
    fn new(settings: Settings, advertisement: watch::Sender<Advertisement>) -> Self {
        Self {
            peers: HashMap::new(),
            transfers: HashMap::new(),
            settings,
            clipboard: None,
            advertisement,
        }
    }

    /// Push the current device name and visibility to the discovery loop.
    pub fn publish_advertisement(&self) {
        let advertisement = Advertisement {
            device_name: self.settings.device_name.clone(),
            visibility: Visibility::parse(&self.settings.visibility)
                .unwrap_or(Visibility::Visible),
        };
        // A send error only means the discovery loop has stopped, which is
        // already being reported elsewhere.
        let _ = self.advertisement.send(advertisement);
    }
}

// ---------------------------------------------------------------------------
// D-Bus interface implementation
// ---------------------------------------------------------------------------

/// The daemon-side implementation of `org.qshare.Manager1`.
pub struct QShareService {
    state: Arc<RwLock<DaemonState>>,
}

#[interface(name = "org.qshare.Manager1")]
impl QShareService {
    // ---- Transfers ----

    /// Accept a transfer that is waiting for consent.
    ///
    /// An empty `save_directory` means "use the configured download directory".
    /// Returns the directory the files will be written to.
    async fn accept_transfer(
        &self,
        transfer_id: &str,
        save_directory: &str,
    ) -> zbus::fdo::Result<String> {
        let (description, decision_tx, configured_directory) = {
            let mut state = self.state.write().await;
            let configured = state.settings.download_directory.clone();
            let record = state.transfers.get_mut(transfer_id).ok_or_else(|| {
                zbus::fdo::Error::InvalidArgs(format!("no transfer with id '{transfer_id}'"))
            })?;
            let decision_tx = record.decision.take().ok_or_else(|| {
                zbus::fdo::Error::Failed(format!(
                    "transfer '{transfer_id}' is not waiting for consent"
                ))
            })?;
            (record.info.description.clone(), decision_tx, configured)
        };

        let save_directory = if save_directory.is_empty() {
            PathBuf::from(configured_directory)
        } else {
            PathBuf::from(save_directory)
        };

        info!(
            transfer_id,
            offer = %description,
            directory = %save_directory.display(),
            "transfer accepted"
        );

        let reply = save_directory.to_string_lossy().into_owned();
        decision_tx
            .send(TransferDecision::Accept { save_directory })
            .map_err(|_| {
                zbus::fdo::Error::Failed(format!(
                    "the connection for transfer '{transfer_id}' has already closed"
                ))
            })?;

        Ok(reply)
    }

    /// Decline a transfer that has not started yet.
    async fn reject_transfer(&self, transfer_id: &str) -> zbus::fdo::Result<()> {
        let decision_tx = {
            let mut state = self.state.write().await;
            let record = state.transfers.get_mut(transfer_id).ok_or_else(|| {
                zbus::fdo::Error::InvalidArgs(format!("no transfer with id '{transfer_id}'"))
            })?;
            record.decision.take().ok_or_else(|| {
                zbus::fdo::Error::Failed(format!(
                    "transfer '{transfer_id}' has already started; use CancelTransfer"
                ))
            })?
        };

        info!(transfer_id, "transfer rejected");
        // A closed channel means the connection is already gone, which is the
        // outcome the caller wanted anyway.
        let _ = decision_tx.send(TransferDecision::Reject);
        Ok(())
    }

    /// Stop a transfer in either direction, running or not.
    async fn cancel_transfer(&self, transfer_id: &str) -> zbus::fdo::Result<()> {
        let state = self.state.read().await;
        let record = state.transfers.get(transfer_id).ok_or_else(|| {
            zbus::fdo::Error::InvalidArgs(format!("no transfer with id '{transfer_id}'"))
        })?;

        info!(transfer_id, "transfer cancelled");
        // Ignore the send result: no receiver means the task has already ended.
        let _ = record.cancel.send(true);
        Ok(())
    }

    /// Start sending a file to `peer_id`.
    ///
    /// The signal context is taken for its connection, which the spawned
    /// transfer needs in order to report progress.
    async fn send_file(
        &self,
        #[zbus(signal_context)] ctxt: SignalContext<'_>,
        peer_id: &str,
        file_path: &str,
    ) -> zbus::fdo::Result<String> {
        let transfer_id = format!("tx-{}", uuid_v4_short());
        let description = Path::new(file_path)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| file_path.to_owned());

        let (cancel_tx, cancel_rx) = watch::channel(false);

        let peer = {
            let mut state = self.state.write().await;
            let peer = state
                .peers
                .get(peer_id)
                .cloned()
                .ok_or_else(|| {
                    zbus::fdo::Error::InvalidArgs(format!("unknown peer '{peer_id}'"))
                })?;

            // Register before spawning so ListTransfers is consistent the
            // moment this call returns.
            state.transfers.insert(
                transfer_id.clone(),
                TransferRecord {
                    info: TransferInfo {
                        transfer_id: transfer_id.clone(),
                        direction: TransferDirection::Outgoing.to_string(),
                        peer_name: peer.device_name.clone(),
                        kind: "file".to_owned(),
                        description,
                        state: TransferState::Transferring.to_string(),
                        bytes_transferred: 0,
                        total_bytes: 0,
                        mime_type: String::new(),
                        error_message: String::new(),
                    },
                    cancel: cancel_tx,
                    decision: None,
                },
            );
            peer
        };

        info!(peer_id, file_path, peer_name = %peer.device_name, "initiating send");

        let state = Arc::clone(&self.state);
        let dbus_conn = ctxt.connection().clone();
        let file_path = file_path.to_owned();
        let spawned_id = transfer_id.clone();

        tokio::spawn(async move {
            transfer::run_outbound_transfer(
                state,
                dbus_conn,
                peer,
                file_path,
                spawned_id,
                cancel_rx,
            )
            .await;
        });

        Ok(transfer_id)
    }

    /// Every transfer currently in flight or waiting for consent.
    async fn list_transfers(&self) -> zbus::fdo::Result<Vec<TransferInfo>> {
        let state = self.state.read().await;
        Ok(state
            .transfers
            .values()
            .map(|record| record.info.clone())
            .collect())
    }

    // ---- Discovery ----

    /// List currently visible Quick Share peers.
    async fn list_peers(&self) -> zbus::fdo::Result<Vec<PeerInfo>> {
        let state = self.state.read().await;
        Ok(state.peers.values().cloned().collect())
    }

    // ---- Settings ----

    async fn get_settings(&self) -> zbus::fdo::Result<Settings> {
        let state = self.state.read().await;
        Ok(state.settings.clone())
    }

    /// Replace the settings wholesale.
    ///
    /// Rejected as a unit if anything is invalid, so a bad value cannot leave
    /// the daemon half-configured.
    async fn set_settings(
        &self,
        #[zbus(signal_context)] ctxt: SignalContext<'_>,
        settings: Settings,
    ) -> zbus::fdo::Result<()> {
        settings::validate(&settings).map_err(zbus::fdo::Error::InvalidArgs)?;

        {
            let mut state = self.state.write().await;
            if state.settings == settings {
                return Ok(());
            }
            state.settings = settings.clone();
            state.publish_advertisement();
        }

        // A settings file we cannot write is worth reporting, but the running
        // daemon has already accepted the change.
        if let Err(e) = settings::save(&settings) {
            warn!("settings applied but not saved: {e}");
        }

        info!(
            device_name = %settings.device_name,
            visibility = %settings.visibility,
            "settings updated"
        );

        Self::settings_changed(&ctxt, settings)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(format!("settings applied, signal failed: {e}")))?;
        Ok(())
    }

    // ---- Clipboard ----

    async fn get_clipboard(&self) -> zbus::fdo::Result<ClipboardPayload> {
        let state = self.state.read().await;
        state
            .clipboard
            .clone()
            .ok_or_else(|| zbus::fdo::Error::Failed("no clipboard content available".into()))
    }

    async fn set_clipboard(&self, mime_type: &str, data: &[u8]) -> zbus::fdo::Result<()> {
        let mut state = self.state.write().await;
        state.clipboard = Some(ClipboardPayload {
            mime_type: mime_type.to_owned(),
            data: data.to_vec(),
        });
        info!(mime_type, bytes = data.len() as u64, "clipboard updated");
        Ok(())
    }

    // ---- Signals ----

    /// Emitted when a remote device offers a transfer.
    #[zbus(signal)]
    async fn incoming_transfer(ctxt: &SignalContext<'_>, info: TransferInfo)
        -> zbus::Result<()>;

    /// Emitted whenever a transfer advances, in either direction.
    #[zbus(signal)]
    async fn transfer_progress(ctxt: &SignalContext<'_>, info: TransferInfo)
        -> zbus::Result<()>;

    /// Emitted when accepted text, a link, an address, or a phone number has
    /// arrived in full.
    #[zbus(signal)]
    async fn text_received(ctxt: &SignalContext<'_>, payload: TextPayload) -> zbus::Result<()>;

    /// Emitted when the set of visible peers changes.
    #[zbus(signal)]
    async fn peers_changed(ctxt: &SignalContext<'_>, peers: Vec<PeerInfo>) -> zbus::Result<()>;

    /// Emitted when settings change, including when temporary visibility
    /// lapses on its own.
    #[zbus(signal)]
    async fn settings_changed(ctxt: &SignalContext<'_>, settings: Settings)
        -> zbus::Result<()>;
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

    let settings = settings::load();
    info!(
        device_name = %settings.device_name,
        download_directory = %settings.download_directory,
        visibility = %settings.visibility,
        "settings loaded"
    );

    let (advertisement_tx, advertisement_rx) = watch::channel(Advertisement {
        device_name: settings.device_name.clone(),
        visibility: Visibility::parse(&settings.visibility).unwrap_or(Visibility::Visible),
    });
    // The BLE advertiser follows the same visibility as mDNS.
    #[cfg(target_os = "linux")]
    let ble_advertisement_rx = advertisement_tx.subscribe();

    let state = Arc::new(RwLock::new(DaemonState::new(settings, advertisement_tx)));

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
    // Discovery is supervised rather than trusted to stay up. The mDNS library
    // runs its own thread and can die on a malformed packet from *any* device
    // on the network — one badly formed announcement from a printer or a camera
    // used to close its channels and take the whole daemon down with it.
    // Losing discovery must at worst cost visibility, and only until it is back.
    let discovery_state = Arc::clone(&state);
    let discovery_conn = dbus_conn.clone();
    let _discovery_handle = tokio::spawn(async move {
        let mut backoff = Duration::from_secs(1);
        loop {
            match discovery::run_discovery_loop(
                Arc::clone(&discovery_state),
                peer_tx.clone(),
                discovery_conn.clone(),
                listen_port,
                advertisement_rx.clone(),
            )
            .await
            {
                Ok(()) => warn!("mDNS discovery stopped"),
                Err(e) => warn!("mDNS discovery failed: {e}"),
            }

            // Anything we discovered is stale once the browser is gone.
            {
                let mut daemon_state = discovery_state.write().await;
                daemon_state.peers.clear();
            }

            warn!(seconds = backoff.as_secs(), "restarting mDNS discovery");
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    });

    // -----------------------------------------------------------------------
    // 3.5. Spawn BLE Advertiser (Wake-up trigger for Android devices)
    // -----------------------------------------------------------------------
    #[cfg(target_os = "linux")]
    let _ble_handle = tokio::spawn(async move {
        if let Err(e) = ble::run_ble_advertiser(ble_advertisement_rx).await {
            warn!("BLE advertiser exited with error: {e}");
        }
    });

    // -----------------------------------------------------------------------
    // 4. Spawn TCP transfer server (pass the pre-bound listener)
    // -----------------------------------------------------------------------
    let transfer_state = Arc::clone(&state);
    let transfer_conn = dbus_conn.clone();
    let transfer_handle = tokio::spawn(async move {
        if let Err(e) =
            transfer::run_transfer_server(transfer_state, listener, transfer_conn).await
        {
            warn!("transfer server exited with error: {e}");
        }
    });

    // -----------------------------------------------------------------------
    // 5. Wait for shutdown signal (SIGINT / SIGTERM)
    // -----------------------------------------------------------------------
    // Only the transfer server is load-bearing: it is what receives files.
    // Discovery supervises itself above, so its state never ends the process.
    info!("qshared ready — waiting for connections");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("received SIGINT, shutting down");
        }
        result = transfer_handle => {
            warn!("transfer server exited unexpectedly: {result:?}");
        }
    }

    // The zbus connection drops here, releasing the bus name.
    drop(dbus_conn);

    info!("qshared stopped");
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Quick 8-character pseudo-unique ID (not a real UUID; good enough for transfer IDs).
pub fn uuid_v4_short() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    format!("{nanos:08x}")
}
