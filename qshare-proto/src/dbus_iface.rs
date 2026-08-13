//! D-Bus interface definitions for QShare IPC.
//!
//! This module defines:
//! - Shared transfer types that travel across the D-Bus boundary
//! - The `QShareManagerProxy` (generated via `#[zbus::proxy]`) consumed by the tray client
//!
//! The daemon-side `#[zbus::interface]` implementation lives in `qshare-daemon`.

use serde::{Deserialize, Serialize};
use zbus::zvariant::Type;

// ---------------------------------------------------------------------------
// Shared D-Bus types
// ---------------------------------------------------------------------------

/// Describes an incoming file transfer pending user acceptance.
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct IncomingTransferInfo {
    /// Unique identifier for this transfer session.
    pub transfer_id: String,
    /// Human-readable name of the sending device (e.g. "Pixel 9").
    pub peer_name: String,
    /// Name of the file being offered.
    pub file_name: String,
    /// Total size in bytes.
    pub file_size: u64,
    /// MIME type, if known.
    pub mime_type: String,
}

/// Snapshot of an in-progress transfer for UI display.
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct TransferProgressInfo {
    pub transfer_id: String,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    /// True when the transfer has finished (successfully or not).
    pub is_complete: bool,
    /// Non-empty if the transfer failed.
    pub error_message: String,
}

/// A discovered Quick Share peer on the local network.
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct PeerInfo {
    /// Opaque identifier for this peer (derived from mDNS instance name).
    pub peer_id: String,
    /// Human-readable device name.
    pub device_name: String,
    /// Peer's IP address.
    pub address: String,
    /// Peer's listening port.
    pub port: u16,
}

/// Clipboard payload for bidirectional clipboard sync (future-proofing).
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct ClipboardPayload {
    /// MIME type of the clipboard content (e.g. "text/plain", "image/png").
    pub mime_type: String,
    /// Raw clipboard data.
    pub data: Vec<u8>,
}

// ---------------------------------------------------------------------------
// zbus proxy — used by qshare-tray to talk to the daemon
// ---------------------------------------------------------------------------

/// Auto-generated D-Bus proxy for the QShare manager interface.
///
/// The daemon serves the corresponding `#[zbus::interface]` implementation.
/// The tray calls these methods and subscribes to these signals.
#[zbus::proxy(
    interface = "org.qshare.Manager1",
    default_service = "org.qshare.Daemon",
    default_path = "/org/qshare/Manager"
)]
pub trait QShareManager {
    // ---- Methods (called by the tray → handled by the daemon) ----

    /// Accept a pending incoming transfer.
    ///
    /// `save_directory` — where to write the received file.
    /// Returns the final file path on success.
    fn accept_transfer(
        &self,
        transfer_id: &str,
        save_directory: &str,
    ) -> zbus::Result<String>;

    /// Reject / cancel a pending or in-progress transfer.
    fn reject_transfer(&self, transfer_id: &str) -> zbus::Result<()>;

    /// Initiate an outgoing file transfer to `peer_id`.
    ///
    /// Returns a `transfer_id` that can be used to track progress.
    fn send_file(
        &self,
        peer_id: &str,
        file_path: &str,
    ) -> zbus::Result<String>;

    /// List currently visible Quick Share peers.
    fn list_peers(&self) -> zbus::Result<Vec<PeerInfo>>;

    // ---- Clipboard sync (skeleton — future-proofing) ----

    /// Retrieve the clipboard content shared from a remote peer.
    fn get_clipboard(&self) -> zbus::Result<ClipboardPayload>;

    /// Push local clipboard content to connected peers.
    fn set_clipboard(
        &self,
        mime_type: &str,
        data: &[u8],
    ) -> zbus::Result<()>;

    // ---- Signals (emitted by the daemon → received by the tray) ----

    /// Emitted when a remote device offers a file transfer.
    #[zbus(signal)]
    fn incoming_transfer(
        &self,
        info: IncomingTransferInfo,
    ) -> zbus::Result<()>;

    /// Emitted periodically during an active transfer to report progress.
    #[zbus(signal)]
    fn transfer_progress(
        &self,
        progress: TransferProgressInfo,
    ) -> zbus::Result<()>;

    /// Emitted when the set of visible peers changes.
    #[zbus(signal)]
    fn peers_changed(&self, peers: Vec<PeerInfo>) -> zbus::Result<()>;
}
