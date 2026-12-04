//! D-Bus interface definitions for QShare IPC.
//!
//! This module defines:
//! - Shared types that travel across the D-Bus boundary
//! - The `QShareManagerProxy` (generated via `#[zbus::proxy]`) consumed by clients
//!
//! The daemon-side `#[zbus::interface]` implementation lives in `qshare-daemon`.
//!
//! Enumerated values travel as strings rather than integers so the interface
//! stays readable from `busctl` and `gdbus`. The Rust enums below are the
//! authority on which strings are valid.

use serde::{Deserialize, Serialize};
use zbus::zvariant::Type;

// ---------------------------------------------------------------------------
// Vocabulary
// ---------------------------------------------------------------------------

/// Which way a transfer is going.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDirection {
    Incoming,
    Outgoing,
}

impl TransferDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Incoming => "incoming",
            Self::Outgoing => "outgoing",
        }
    }
}

impl std::fmt::Display for TransferDirection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lifecycle of a transfer, carried as [`TransferInfo::state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferState {
    /// Offered to the user; waiting for accept or reject.
    WaitingForConsent,
    /// Accepted, bytes are moving.
    Transferring,
    /// Finished, everything arrived.
    Complete,
    /// Ended badly; see [`TransferInfo::error_message`].
    Failed,
    /// Stopped by the local user after it had started.
    Cancelled,
    /// Declined by the local user before it started.
    Rejected,
}

impl TransferState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WaitingForConsent => "waiting_for_consent",
            Self::Transferring => "transferring",
            Self::Complete => "complete",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Rejected => "rejected",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "waiting_for_consent" => Some(Self::WaitingForConsent),
            "transferring" => Some(Self::Transferring),
            "complete" => Some(Self::Complete),
            "failed" => Some(Self::Failed),
            "cancelled" => Some(Self::Cancelled),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }

    /// True once no further updates will arrive for this transfer.
    pub const fn is_final(self) -> bool {
        matches!(
            self,
            Self::Complete | Self::Failed | Self::Cancelled | Self::Rejected
        )
    }
}

impl std::fmt::Display for TransferState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether this device advertises itself to nearby senders.
///
/// Quick Share on Android also offers "Contacts only", which needs the contact
/// certificates QShare has no way to obtain. It is deliberately absent rather
/// than present and non-functional.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Visibility {
    /// Discoverable until told otherwise.
    Visible,
    /// Not advertised. Sending still works.
    Hidden,
    /// Discoverable, reverting to [`Visibility::Hidden`] after
    /// [`Settings::temporary_visibility_seconds`].
    Temporary,
}

impl Visibility {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Visible => "visible",
            Self::Hidden => "hidden",
            Self::Temporary => "temporary",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "visible" => Some(Self::Visible),
            "hidden" => Some(Self::Hidden),
            "temporary" => Some(Self::Temporary),
            _ => None,
        }
    }

    /// Whether the mDNS advertisement should be registered in this state.
    pub const fn is_advertising(self) -> bool {
        matches!(self, Self::Visible | Self::Temporary)
    }
}

impl std::fmt::Display for Visibility {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// Shared D-Bus types
// ---------------------------------------------------------------------------

/// A transfer in either direction, at whatever point it has reached.
///
/// The same struct announces an offer, reports progress, and appears in
/// `ListTransfers`, so a client has one shape to render.
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct TransferInfo {
    /// Unique identifier for this transfer.
    pub transfer_id: String,
    /// `incoming` or `outgoing`; see [`TransferDirection`].
    pub direction: String,
    /// Human-readable name of the other device (e.g. "Pixel 9").
    pub peer_name: String,
    /// What is being moved: `file`, `text`, `url`, `address`, or `phone`.
    ///
    /// Anything other than `file` is delivered by the [`text_received`] signal
    /// once accepted; files are written to disk.
    ///
    /// [`text_received`]: QShareManagerProxy::receive_text_received
    pub kind: String,
    /// One line naming the transfer: a file name, a file count, or a text title.
    pub description: String,
    /// Where it has got to; see [`TransferState`].
    pub state: String,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    /// MIME type. Set only when a single file is involved.
    pub mime_type: String,
    /// Non-empty only when `state` is `failed`.
    pub error_message: String,
}

/// Text, a link, an address, or a phone number received from a peer.
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct TextPayload {
    /// Identifies the transfer this arrived on.
    pub transfer_id: String,
    /// One of `text`, `url`, `address`, `phone` — matches the `kind` of the
    /// [`TransferInfo`] that announced it.
    pub kind: String,
    /// Title the sender attached. Often empty.
    pub title: String,
    /// The content itself.
    pub text: String,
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

/// Everything a user can configure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct Settings {
    /// Name shown to nearby devices.
    pub device_name: String,
    /// Absolute path received files are written to.
    pub download_directory: String,
    /// `visible`, `hidden`, or `temporary`; see [`Visibility`].
    pub visibility: String,
    /// How long `temporary` visibility lasts.
    pub temporary_visibility_seconds: u32,
}

/// Clipboard payload for bidirectional clipboard sync.
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct ClipboardPayload {
    /// MIME type of the clipboard content (e.g. "text/plain", "image/png").
    pub mime_type: String,
    /// Raw clipboard data.
    pub data: Vec<u8>,
}

// ---------------------------------------------------------------------------
// zbus proxy — used by clients to talk to the daemon
// ---------------------------------------------------------------------------

/// Auto-generated D-Bus proxy for the QShare manager interface.
///
/// The daemon serves the corresponding `#[zbus::interface]` implementation.
#[zbus::proxy(
    interface = "org.qshare.Manager1",
    default_service = "org.qshare.Daemon",
    default_path = "/org/qshare/Manager"
)]
pub trait QShareManager {
    // ---- Transfers ----

    /// Accept a transfer that is waiting for consent.
    ///
    /// An empty `save_directory` means "use the configured download directory".
    /// Returns the directory files will be written to.
    fn accept_transfer(
        &self,
        transfer_id: &str,
        save_directory: &str,
    ) -> zbus::Result<String>;

    /// Decline a transfer that has not started yet.
    ///
    /// Fails if it is already running — use [`cancel_transfer`] for that.
    ///
    /// [`cancel_transfer`]: QShareManagerProxy::cancel_transfer
    fn reject_transfer(&self, transfer_id: &str) -> zbus::Result<()>;

    /// Stop a transfer, whichever direction it is going and whether or not it
    /// has started moving bytes.
    fn cancel_transfer(&self, transfer_id: &str) -> zbus::Result<()>;

    /// Start sending a file to `peer_id`.
    ///
    /// Returns a `transfer_id` that later appears in `TransferProgress`.
    fn send_file(&self, peer_id: &str, file_path: &str) -> zbus::Result<String>;

    /// Every transfer currently in flight or waiting for consent.
    ///
    /// Finished transfers are not retained — clients keep their own history
    /// from `TransferProgress`.
    fn list_transfers(&self) -> zbus::Result<Vec<TransferInfo>>;

    // ---- Discovery ----

    /// List currently visible Quick Share peers.
    fn list_peers(&self) -> zbus::Result<Vec<PeerInfo>>;

    // ---- Settings ----

    fn get_settings(&self) -> zbus::Result<Settings>;

    /// Replace the settings wholesale. Read, modify, write.
    fn set_settings(&self, settings: Settings) -> zbus::Result<()>;

    // ---- Clipboard ----

    /// Retrieve the most recent text content shared from a remote peer.
    fn get_clipboard(&self) -> zbus::Result<ClipboardPayload>;

    /// Store clipboard content.
    fn set_clipboard(&self, mime_type: &str, data: &[u8]) -> zbus::Result<()>;

    // ---- Signals ----

    /// Emitted when a remote device offers a transfer. The transfer is in the
    /// `waiting_for_consent` state until accepted, rejected, or cancelled.
    #[zbus(signal)]
    fn incoming_transfer(&self, info: TransferInfo) -> zbus::Result<()>;

    /// Emitted whenever a transfer advances, in either direction. The last
    /// emission for a transfer carries a final state.
    #[zbus(signal)]
    fn transfer_progress(&self, info: TransferInfo) -> zbus::Result<()>;

    /// Emitted when accepted text, a link, an address, or a phone number has
    /// arrived in full. Files do not use this — they are written to disk.
    ///
    /// The content is also cached, so a client that starts late can still fetch
    /// it with `get_clipboard`.
    #[zbus(signal)]
    fn text_received(&self, payload: TextPayload) -> zbus::Result<()>;

    /// Emitted when the set of visible peers changes.
    #[zbus(signal)]
    fn peers_changed(&self, peers: Vec<PeerInfo>) -> zbus::Result<()>;

    /// Emitted when settings change, including when temporary visibility
    /// lapses on its own.
    #[zbus(signal)]
    fn settings_changed(&self, settings: Settings) -> zbus::Result<()>;
}
