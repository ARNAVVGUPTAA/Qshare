//! TCP transport for Quick Share file transfers.
//!
//! Every frame on the wire is `[4-byte big-endian length][payload]`. A transfer
//! runs in two halves:
//!
//! 1. **Plaintext**: a `ConnectionRequest`, then the UKEY2 handshake, then a
//!    `ConnectionResponse` from each side.
//! 2. **Encrypted**: everything after that is a `SecureMessage` wrapping an
//!    `OfflineFrame`. Sharing-layer frames (paired key, introduction, response)
//!    travel inside BYTES payloads; file contents travel inside FILE payloads.
//!
//! Both directions are implemented here: [`run_outbound_transfer`] sends, and
//! [`run_transfer_server`] receives.

use std::collections::HashMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context as _};
use prost::Message;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, RwLock};
use tracing::{debug, error, info, warn, Instrument};

use qshare_proto::crypto::{Role, SecureSession, Ukey2Handshake};
use qshare_proto::dbus_iface::{
    ClipboardPayload, TextPayload, TransferDirection, TransferInfo, TransferState,
};
use qshare_proto::endpoint_info::{self, DeviceType};
use qshare_proto::nearby::{
    connection_response_frame::ResponseStatus, offline_frame::Version, payload_header::PayloadType,
    payload_transfer_frame::PacketType, v1_frame::FrameType, ConnectionRequestFrame,
    ConnectionResponseFrame, DisconnectionFrame, KeepAliveFrame, OfflineFrame, OsInfo,
    PayloadChunk, PayloadHeader, PayloadTransferFrame, V1Frame,
};
use qshare_proto::sharing_nearby::{
    self, connection_response_frame::Status as SharingStatus, paired_key_result_frame,
    file_metadata::Type as SharingFileType, text_metadata,
    v1_frame::FrameType as SharingFrameType, Frame as SharingFrame, IntroductionFrame,
    PairedKeyEncryptionFrame, PairedKeyResultFrame, V1Frame as SharingV1Frame,
};
use qshare_proto::DBUS_OBJECT_PATH;

use crate::DaemonState;

/// Refuse to allocate for a frame larger than this. File payloads arrive in
/// chunks well under it, so a bigger claim means a corrupt or hostile peer.
const MAX_FRAME_LEN: usize = 5 * 1024 * 1024;

/// How often progress is reported while a file streams in.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(200);

/// Bit 0 of `PayloadChunk.flags` marks the final chunk of a payload.
const LAST_CHUNK: i32 = 1;

// ---------------------------------------------------------------------------
// Transfer registry
// ---------------------------------------------------------------------------

/// A transfer the daemon is tracking, plus the handles needed to steer it.
///
/// The task running the transfer owns the record's lifetime: it inserts on
/// start and removes on exit. Nothing else may remove it, because dropping
/// `cancel` would close the channel the task is still listening on.
pub struct TransferRecord {
    /// What clients see, kept current as the transfer advances.
    pub info: TransferInfo,
    /// Set to `true` to stop the transfer.
    pub cancel: watch::Sender<bool>,
    /// Present only while an incoming transfer is waiting for consent.
    pub decision: Option<oneshot::Sender<TransferDecision>>,
}

/// Apply an update to a tracked transfer and tell clients about it.
///
/// Silently does nothing if the transfer is already gone, which is the normal
/// outcome of a late progress report racing a cancellation.
async fn update_transfer(
    state: &Arc<RwLock<DaemonState>>,
    dbus_conn: &zbus::Connection,
    transfer_id: &str,
    apply: impl FnOnce(&mut TransferInfo),
) {
    let info = {
        let mut daemon_state = state.write().await;
        let Some(record) = daemon_state.transfers.get_mut(transfer_id) else {
            return;
        };
        apply(&mut record.info);
        record.info.clone()
    };

    emit_transfer_progress(dbus_conn, info).await;
}

/// Drop a transfer from the registry now that its task is finished.
async fn forget_transfer(state: &Arc<RwLock<DaemonState>>, transfer_id: &str) {
    state.write().await.transfers.remove(transfer_id);
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// Start the TCP listener for incoming transfers.
///
/// Accepts a pre-bound `TcpListener` so the caller can read the assigned port
/// for the mDNS advertisement before the accept loop starts.
pub async fn run_transfer_server(
    state: Arc<RwLock<DaemonState>>,
    listener: TcpListener,
    dbus_conn: zbus::Connection,
) -> anyhow::Result<()> {
    let local_addr = listener.local_addr()?;
    info!(%local_addr, "transfer server listening");

    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let conn_state = Arc::clone(&state);
        let conn_dbus = dbus_conn.clone();

        // One task per connection, so several transfers can run at once.
        tokio::spawn(
            async move {
                if let Err(e) = handle_connection(stream, peer_addr, conn_state, conn_dbus).await {
                    error!(%peer_addr, "connection handler failed: {e:#}");
                }
            }
            .instrument(tracing::info_span!("conn", peer = %peer_addr)),
        );
    }
}

// ---------------------------------------------------------------------------
// Inbound transfers
// ---------------------------------------------------------------------------

/// The user's answer to an incoming transfer prompt, delivered from the D-Bus
/// interface to the connection task that is holding the socket open.
#[derive(Debug)]
pub enum TransferDecision {
    Accept { save_directory: PathBuf },
    Reject,
}

/// A file the peer offered, tracked from the introduction frame until its last
/// chunk lands.
#[derive(Debug)]
struct IncomingFile {
    /// Name as offered by the peer, already sanitised.
    name: String,
    /// Size the peer announced, in bytes.
    announced_size: i64,
    bytes_written: i64,
    /// Set once the user accepts and the file is created on disk.
    destination: Option<(std::fs::File, PathBuf)>,
}

/// A text, link, address, or phone number the peer offered. Unlike files this
/// never touches disk — it is delivered over D-Bus once it arrives.
#[derive(Debug)]
struct PendingText {
    /// `text`, `url`, `address`, or `phone`.
    kind: &'static str,
    /// Title the sender attached. Often empty.
    title: String,
}

/// What the frame loop should do next.
enum FrameOutcome {
    Continue,
    Finished,
}

/// Map a Quick Share text type onto the `kind` string used across D-Bus.
fn text_kind(text_type: text_metadata::Type) -> &'static str {
    match text_type {
        text_metadata::Type::Url => "url",
        text_metadata::Type::Address => "address",
        text_metadata::Type::PhoneNumber => "phone",
        text_metadata::Type::Text | text_metadata::Type::Unknown => "text",
    }
}

/// Guess a file's MIME type and Quick Share category from its extension.
///
/// The receiving device uses both to decide how to open what it is given.
/// Announcing everything as an unknown `application/octet-stream` is why even
/// a plain text file arrives as "unsupported". A small table beats a
/// dependency here: the list only has to cover what people actually share.
fn describe_file(file_name: &str) -> (&'static str, SharingFileType) {
    let extension = Path::new(file_name)
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    match extension.as_str() {
        "jpg" | "jpeg" => ("image/jpeg", SharingFileType::Image),
        "png" => ("image/png", SharingFileType::Image),
        "gif" => ("image/gif", SharingFileType::Image),
        "webp" => ("image/webp", SharingFileType::Image),
        "heic" => ("image/heic", SharingFileType::Image),
        "bmp" => ("image/bmp", SharingFileType::Image),
        "svg" => ("image/svg+xml", SharingFileType::Image),

        "mp4" => ("video/mp4", SharingFileType::Video),
        "mkv" => ("video/x-matroska", SharingFileType::Video),
        "webm" => ("video/webm", SharingFileType::Video),
        "mov" => ("video/quicktime", SharingFileType::Video),
        "3gp" => ("video/3gpp", SharingFileType::Video),

        "mp3" => ("audio/mpeg", SharingFileType::Audio),
        "m4a" => ("audio/mp4", SharingFileType::Audio),
        "ogg" | "oga" => ("audio/ogg", SharingFileType::Audio),
        "opus" => ("audio/opus", SharingFileType::Audio),
        "wav" => ("audio/wav", SharingFileType::Audio),
        "flac" => ("audio/flac", SharingFileType::Audio),

        "apk" => (
            "application/vnd.android.package-archive",
            SharingFileType::App,
        ),

        // Everything below opens by MIME type rather than by category.
        "txt" | "log" => ("text/plain", SharingFileType::Unknown),
        "md" => ("text/markdown", SharingFileType::Unknown),
        "html" | "htm" => ("text/html", SharingFileType::Unknown),
        "csv" => ("text/csv", SharingFileType::Unknown),
        "json" => ("application/json", SharingFileType::Unknown),
        "xml" => ("application/xml", SharingFileType::Unknown),
        "pdf" => ("application/pdf", SharingFileType::Unknown),
        "zip" => ("application/zip", SharingFileType::Unknown),
        "gz" => ("application/gzip", SharingFileType::Unknown),
        "tar" => ("application/x-tar", SharingFileType::Unknown),
        "7z" => ("application/x-7z-compressed", SharingFileType::Unknown),
        "rar" => ("application/vnd.rar", SharingFileType::Unknown),
        "doc" => ("application/msword", SharingFileType::Unknown),
        "docx" => (
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            SharingFileType::Unknown,
        ),
        "xls" => ("application/vnd.ms-excel", SharingFileType::Unknown),
        "xlsx" => (
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            SharingFileType::Unknown,
        ),
        "ppt" => ("application/vnd.ms-powerpoint", SharingFileType::Unknown),
        "pptx" => (
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            SharingFileType::Unknown,
        ),

        _ => ("application/octet-stream", SharingFileType::Unknown),
    }
}

/// Fallback description for a text offer that arrived without a title.
fn describe_kind(kind: &str) -> &'static str {
    match kind {
        "url" => "A link",
        "address" => "An address",
        "phone" => "A phone number",
        _ => "A message",
    }
}

/// Handle a single incoming connection through the whole protocol.
async fn handle_connection(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    state: Arc<RwLock<DaemonState>>,
    dbus_conn: zbus::Connection,
) -> anyhow::Result<()> {
    info!(%peer_addr, "accepted incoming connection");

    // ---- Plaintext: connection request ----
    let request = read_frame(&mut stream).await.context("reading connection request")?;
    let peer_name = parse_connection_request(&request)?;
    info!(%peer_addr, peer = %peer_name, "connection request received");

    // ---- Plaintext: UKEY2 ----
    // The peer sends ClientInit as its own frame; `handshake_data` on the
    // request has been unused since Quick Share v2.
    let client_init = read_frame(&mut stream).await.context("reading UKEY2 ClientInit")?;
    let mut handshake = Ukey2Handshake::new(Role::Responder)?;
    let server_init = handshake.process_client_init(&client_init)?;
    write_frame(&mut stream, &server_init).await?;

    let client_finished = read_frame(&mut stream).await.context("reading UKEY2 ClientFinished")?;
    handshake.process_client_finished(&client_finished)?;

    // ---- Plaintext: connection responses ----
    // The peer answers first, then we accept the connection itself. Accepting
    // the *connection* is not accepting the transfer — that comes later, once
    // the user has seen what is being offered.
    let peer_response = read_frame(&mut stream).await.context("reading ConnectionResponse")?;
    expect_connection_response(&peer_response)?;
    write_frame(&mut stream, &connection_response_accept().encode_to_vec()).await?;

    let mut session = handshake.into_secure_session()?;
    info!(%peer_addr, peer = %peer_name, "UKEY2 session established");

    // ---- Encrypted ----
    // Reading moves to its own task so the frame loop can wait on the socket
    // and on the user's decision at the same time without risking a half-read
    // frame if one of them is cancelled.
    let (reader, mut writer) = stream.into_split();
    let (frame_tx, mut frame_rx) = mpsc::channel::<Vec<u8>>(8);
    let reader_task = tokio::spawn(forward_frames(reader, frame_tx));

    // We open the sharing-layer conversation.
    send_sharing_frame(&mut writer, &mut session, &paired_key_encryption()).await?;

    let (decision_tx, decision_rx) = oneshot::channel::<TransferDecision>();
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let transfer_id = format!("rx-{}", crate::uuid_v4_short());
    let mut transfer = InboundTransfer {
        transfer_id: transfer_id.clone(),
        peer_name,
        state: Arc::clone(&state),
        dbus_conn,
        decision_tx: Some(decision_tx),
        cancel_tx: Some(cancel_tx),
        payload_buffers: HashMap::new(),
        files: HashMap::new(),
        texts: HashMap::new(),
        announced: false,
        finished: false,
        total_bytes: 0,
        received_bytes: 0,
        last_progress: Instant::now(),
    };

    let result = transfer
        .run(&mut writer, &mut session, &mut frame_rx, decision_rx, cancel_rx)
        .await;
    reader_task.abort();

    if let Err(e) = &result {
        transfer.finish(TransferState::Failed, &format!("{e:#}")).await;
    }

    // The task owns the record; nothing else is allowed to remove it.
    forget_transfer(&state, &transfer_id).await;
    result
}

/// State for one inbound transfer, from the introduction frame to the last byte.
struct InboundTransfer {
    transfer_id: String,
    peer_name: String,
    state: Arc<RwLock<DaemonState>>,
    dbus_conn: zbus::Connection,
    /// Handed to the D-Bus interface when the user is asked to decide.
    decision_tx: Option<oneshot::Sender<TransferDecision>>,
    /// Handed to the registry when the transfer becomes cancellable.
    cancel_tx: Option<watch::Sender<bool>>,
    /// Partially received BYTES payloads, keyed by payload id.
    payload_buffers: HashMap<i64, Vec<u8>>,
    /// Files still expected, keyed by payload id.
    files: HashMap<i64, IncomingFile>,
    /// Text payloads still expected, keyed by payload id.
    texts: HashMap<i64, PendingText>,
    /// Set once an introduction has been seen. Before that there is nothing to
    /// report to the user, however the connection ends.
    announced: bool,
    /// Set once a final state has been reported, so it is reported only once.
    finished: bool,
    total_bytes: u64,
    received_bytes: u64,
    last_progress: Instant,
}

impl InboundTransfer {
    /// Drive the encrypted phase until the transfer finishes or the peer leaves.
    async fn run<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        session: &mut SecureSession,
        frames: &mut mpsc::Receiver<Vec<u8>>,
        mut decision_rx: oneshot::Receiver<TransferDecision>,
        mut cancel_rx: watch::Receiver<bool>,
    ) -> anyhow::Result<()> {
        let mut decided = false;
        let mut cancellable = true;

        loop {
            tokio::select! {
                biased;

                // The user asked to stop, whether or not bytes are moving.
                changed = cancel_rx.changed(), if cancellable => {
                    if changed.is_err() {
                        // Only reachable once this task's own record is gone.
                        cancellable = false;
                        continue;
                    }
                    if !*cancel_rx.borrow() {
                        continue;
                    }

                    info!(transfer_id = %self.transfer_id, "transfer cancelled");
                    // Best effort: the peer may already be gone, and the
                    // cancellation stands either way.
                    let _ = send_sharing_frame(writer, session, &cancel_frame()).await;
                    let _ = send_encrypted(writer, session, &disconnection()).await;
                    self.finish(TransferState::Cancelled, "").await;
                    return Ok(());
                }

                // The user answered the prompt.
                decision = &mut decision_rx, if !decided => {
                    decided = true;
                    match decision {
                        Ok(TransferDecision::Accept { save_directory }) => {
                            self.start_receiving(writer, session, save_directory).await?;
                        }
                        // A dropped sender means the prompt went away; treat it
                        // the same as a refusal so the peer is told either way.
                        Ok(TransferDecision::Reject) | Err(_) => {
                            info!(transfer_id = %self.transfer_id, "transfer declined");
                            self.send_response(writer, session, SharingStatus::Reject).await?;
                            self.finish(TransferState::Rejected, "").await;
                            return Ok(());
                        }
                    }
                }

                // A frame arrived from the peer.
                frame = frames.recv() => {
                    let Some(frame) = frame else {
                        // Peers routinely open a connection and walk away
                        // without offering anything; that is not a failure.
                        if !self.announced {
                            debug!(transfer_id = %self.transfer_id, "peer closed the connection");
                            return Ok(());
                        }
                        bail!("peer closed the connection before the transfer finished");
                    };
                    match self.handle_frame(writer, session, &frame).await? {
                        FrameOutcome::Continue => {}
                        FrameOutcome::Finished => return Ok(()),
                    }
                }
            }
        }
    }

    /// Decrypt one frame and dispatch on its type.
    async fn handle_frame<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        session: &mut SecureSession,
        frame: &[u8],
    ) -> anyhow::Result<FrameOutcome> {
        let plaintext = session.decrypt(frame)?;
        let offline = OfflineFrame::decode(&plaintext[..])?;
        let v1 = offline.v1.ok_or_else(|| anyhow!("offline frame carried no v1 body"))?;

        match v1.r#type() {
            FrameType::KeepAlive => {
                // Answering matters: the peer drops the connection otherwise,
                // and there is a lot of idle time while the user decides.
                send_encrypted(writer, session, &keep_alive(true)).await?;
                Ok(FrameOutcome::Continue)
            }
            FrameType::Disconnection => {
                let outstanding = self.files.len() + self.texts.len();
                if outstanding > 0 {
                    bail!("peer disconnected with {outstanding} payload(s) still incoming");
                }
                info!(transfer_id = %self.transfer_id, "peer disconnected");
                Ok(FrameOutcome::Finished)
            }
            FrameType::PayloadTransfer => {
                let payload = v1
                    .payload_transfer
                    .ok_or_else(|| anyhow!("payload transfer frame carried no payload"))?;
                let header = payload
                    .payload_header
                    .ok_or_else(|| anyhow!("payload transfer frame carried no header"))?;
                let Some(chunk) = payload.payload_chunk else {
                    // CONTROL packets have no chunk; nothing for us to do.
                    return Ok(FrameOutcome::Continue);
                };

                match header.r#type() {
                    PayloadType::Bytes => self.handle_bytes_chunk(writer, session, &header, chunk).await,
                    PayloadType::File => self.handle_file_chunk(writer, session, &header, chunk).await,
                    other => {
                        warn!(?other, "ignoring unsupported payload type");
                        Ok(FrameOutcome::Continue)
                    }
                }
            }
            other => {
                debug!(?other, "ignoring frame");
                Ok(FrameOutcome::Continue)
            }
        }
    }

    /// Reassemble a BYTES payload.
    ///
    /// Once complete it is either the content of an offered text payload or a
    /// sharing-layer control frame; the introduction tells us which ids are text.
    async fn handle_bytes_chunk<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        session: &mut SecureSession,
        header: &PayloadHeader,
        chunk: PayloadChunk,
    ) -> anyhow::Result<FrameOutcome> {
        let payload_id = header.id();
        let is_text = self.texts.contains_key(&payload_id);

        if header.total_size() > MAX_FRAME_LEN as i64 {
            self.payload_buffers.remove(&payload_id);
            bail!("peer announced a {} byte control payload", header.total_size());
        }

        let buffered = self.payload_buffers.entry(payload_id).or_default().len();
        if chunk.offset() != buffered as i64 {
            self.payload_buffers.remove(&payload_id);
            bail!(
                "chunk for payload {payload_id} claims offset {} but {buffered} bytes have arrived",
                chunk.offset(),
            );
        }

        let body_len = chunk.body.as_ref().map_or(0, |body| body.len());
        if let Some(body) = &chunk.body {
            self.payload_buffers
                .entry(payload_id)
                .or_default()
                .extend_from_slice(body);
        }
        // Only the offered payloads count towards the announced total; the
        // paired-key frames are protocol overhead the user never asked for.
        if is_text {
            self.received_bytes += body_len as u64;
        }

        if (chunk.flags() & LAST_CHUNK) == 0 {
            return Ok(FrameOutcome::Continue);
        }

        let buffer = self.payload_buffers.remove(&payload_id).unwrap_or_default();
        if is_text {
            return self.handle_text_payload(writer, session, payload_id, buffer).await;
        }

        let frame = SharingFrame::decode(buffer.as_slice())
            .context("decoding a sharing-layer frame")?;
        self.handle_sharing_frame(writer, session, frame).await
    }

    /// Deliver a completed text payload and close out the transfer.
    async fn handle_text_payload<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        session: &mut SecureSession,
        payload_id: i64,
        buffer: Vec<u8>,
    ) -> anyhow::Result<FrameOutcome> {
        let pending = self
            .texts
            .remove(&payload_id)
            .ok_or_else(|| anyhow!("no text payload {payload_id} was offered"))?;

        // Lossy: a peer that sends invalid UTF-8 should not sink the transfer.
        let text = String::from_utf8_lossy(&buffer).into_owned();
        info!(
            transfer_id = %self.transfer_id,
            kind = pending.kind,
            bytes = text.len() as u64,
            "text received"
        );

        // Cache it so a client that starts after the signal can still fetch it.
        {
            let mut state = self.state.write().await;
            state.clipboard = Some(ClipboardPayload {
                mime_type: "text/plain".to_owned(),
                data: text.clone().into_bytes(),
            });
        }

        emit_text_received(
            &self.dbus_conn,
            TextPayload {
                transfer_id: self.transfer_id.clone(),
                kind: pending.kind.to_owned(),
                title: pending.title,
                text,
            },
        )
        .await;

        self.finish_if_complete(writer, session).await
    }

    /// Wrap up once nothing is outstanding.
    async fn finish_if_complete<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        session: &mut SecureSession,
    ) -> anyhow::Result<FrameOutcome> {
        if !self.files.is_empty() || !self.texts.is_empty() {
            return Ok(FrameOutcome::Continue);
        }

        info!(transfer_id = %self.transfer_id, bytes = self.received_bytes, "transfer complete");
        self.finish(TransferState::Complete, "").await;
        send_encrypted(writer, session, &disconnection()).await?;
        Ok(FrameOutcome::Finished)
    }

    /// Handle the sharing-layer conversation: paired key exchange, then the
    /// introduction that describes what is being sent.
    async fn handle_sharing_frame<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        session: &mut SecureSession,
        frame: SharingFrame,
    ) -> anyhow::Result<FrameOutcome> {
        let v1 = frame
            .v1
            .ok_or_else(|| anyhow!("sharing frame carried no v1 body"))?;

        match v1.r#type() {
            SharingFrameType::PairedKeyEncryption => {
                // QShare has no contact certificates, so the honest answer to
                // "can you verify this pairing?" is no.
                send_sharing_frame(writer, session, &paired_key_result()).await?;
                Ok(FrameOutcome::Continue)
            }
            SharingFrameType::PairedKeyResult => Ok(FrameOutcome::Continue),
            SharingFrameType::Introduction => {
                let introduction = v1
                    .introduction
                    .ok_or_else(|| anyhow!("introduction frame carried no content"))?;
                self.handle_introduction(writer, session, introduction).await
            }
            SharingFrameType::Cancel => {
                info!(transfer_id = %self.transfer_id, "peer cancelled the transfer");
                Ok(FrameOutcome::Finished)
            }
            other => {
                debug!(?other, "ignoring sharing frame");
                Ok(FrameOutcome::Continue)
            }
        }
    }

    /// Record what is being offered and ask the user to decide.
    async fn handle_introduction<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        session: &mut SecureSession,
        introduction: IntroductionFrame,
    ) -> anyhow::Result<FrameOutcome> {
        if !introduction.wifi_credentials_metadata.is_empty() {
            warn!(
                transfer_id = %self.transfer_id,
                "peer offered Wi-Fi credentials, which QShare cannot receive yet"
            );
            self.send_response(writer, session, SharingStatus::UnsupportedAttachmentType)
                .await?;
            return Ok(FrameOutcome::Finished);
        }

        let mut names = Vec::with_capacity(introduction.file_metadata.len());
        for file in &introduction.file_metadata {
            let name = sanitize_file_name(file.name());
            self.total_bytes += file.size().max(0) as u64;
            names.push(name.clone());
            self.files.insert(
                file.payload_id(),
                IncomingFile {
                    name,
                    announced_size: file.size(),
                    bytes_written: 0,
                    destination: None,
                },
            );
        }

        for text in &introduction.text_metadata {
            self.total_bytes += text.size().max(0) as u64;
            self.texts.insert(
                text.payload_id(),
                PendingText {
                    kind: text_kind(text.r#type()),
                    title: text.text_title().to_owned(),
                },
            );
        }

        if self.files.is_empty() && self.texts.is_empty() {
            self.send_response(writer, session, SharingStatus::UnsupportedAttachmentType)
                .await?;
            bail!("peer offered nothing we can receive");
        }

        // Files lead the description when both are present, which in practice
        // never happens — Quick Share sends one or the other.
        let (kind, description) = match introduction.text_metadata.first() {
            Some(text) if names.is_empty() => {
                let kind = text_kind(text.r#type());
                let title = text.text_title();
                let description = if title.is_empty() {
                    describe_kind(kind).to_owned()
                } else {
                    title.to_owned()
                };
                (kind, description)
            }
            _ => ("file", summarize_file_names(&names)),
        };

        let mime_type = if introduction.file_metadata.len() == 1 {
            introduction.file_metadata[0].mime_type().to_owned()
        } else {
            String::new()
        };

        let info = TransferInfo {
            transfer_id: self.transfer_id.clone(),
            direction: TransferDirection::Incoming.to_string(),
            peer_name: self.peer_name.clone(),
            kind: kind.to_owned(),
            description,
            state: TransferState::WaitingForConsent.to_string(),
            bytes_transferred: 0,
            total_bytes: self.total_bytes,
            mime_type,
            error_message: String::new(),
        };
        self.announced = true;

        info!(
            transfer_id = %self.transfer_id,
            peer = %self.peer_name,
            kind,
            files = names.len() as u64,
            texts = introduction.text_metadata.len() as u64,
            bytes = self.total_bytes,
            "incoming transfer offered"
        );

        let cancel_tx = self
            .cancel_tx
            .take()
            .ok_or_else(|| anyhow!("peer sent a second introduction frame"))?;
        let mut pending_decision = self.decision_tx.take();

        if auto_accept_enabled() {
            let directory =
                PathBuf::from(self.state.read().await.settings.download_directory.clone());
            info!(
                directory = %directory.display(),
                "QSHARE_AUTO_ACCEPT is set — accepting without prompting"
            );
            // Answer through the same channel the D-Bus interface would use,
            // so acceptance has exactly one code path.
            if let Some(decision_tx) = pending_decision.take() {
                let _ = decision_tx.send(TransferDecision::Accept {
                    save_directory: directory,
                });
            }
        }

        // Register before announcing, so a client that answers immediately
        // cannot arrive ahead of its own prompt.
        self.state.write().await.transfers.insert(
            self.transfer_id.clone(),
            TransferRecord {
                info: info.clone(),
                cancel: cancel_tx,
                decision: pending_decision,
            },
        );

        emit_incoming_transfer(&self.dbus_conn, info).await;
        Ok(FrameOutcome::Continue)
    }

    /// Create the destination files and tell the peer to start sending.
    ///
    /// A text-only transfer touches no disk at all.
    async fn start_receiving<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        session: &mut SecureSession,
        save_directory: PathBuf,
    ) -> anyhow::Result<()> {
        if !self.files.is_empty() {
            std::fs::create_dir_all(&save_directory).with_context(|| {
                format!("creating save directory {}", save_directory.display())
            })?;
        }

        for file in self.files.values_mut() {
            let (handle, path) = create_new_file(&save_directory, &file.name)
                .with_context(|| format!("creating '{}'", file.name))?;
            info!(path = %path.display(), bytes = file.announced_size, "receiving file");
            file.destination = Some((handle, path));
        }

        self.last_progress = Instant::now();
        update_transfer(&self.state, &self.dbus_conn, &self.transfer_id, |info| {
            info.state = TransferState::Transferring.to_string();
        })
        .await;

        self.send_response(writer, session, SharingStatus::Accept).await
    }

    /// Append a chunk of file content to disk.
    async fn handle_file_chunk<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        session: &mut SecureSession,
        header: &PayloadHeader,
        chunk: PayloadChunk,
    ) -> anyhow::Result<FrameOutcome> {
        let payload_id = header.id();
        // Read the accessors before taking the body: unwrap_or_default moves it
        // out of `chunk`, leaving nothing to call flags() or offset() on.
        let is_last = (chunk.flags() & LAST_CHUNK) != 0;
        let offset = chunk.offset();
        let body = chunk.body.unwrap_or_default();

        {
            let file = self
                .files
                .get_mut(&payload_id)
                .ok_or_else(|| anyhow!("peer sent content for unknown payload {payload_id}"))?;
            let (handle, _) = file.destination.as_mut().ok_or_else(|| {
                anyhow!("peer sent content for payload {payload_id} before it was accepted")
            })?;

            if offset != file.bytes_written {
                bail!(
                    "chunk for '{}' claims offset {offset} but {} bytes have been written",
                    file.name,
                    file.bytes_written
                );
            }
            if file.bytes_written + body.len() as i64 > file.announced_size {
                bail!(
                    "'{}' is larger than the announced {} bytes",
                    file.name,
                    file.announced_size
                );
            }

            if !body.is_empty() {
                handle.write_all(&body)?;
                file.bytes_written += body.len() as i64;
            }
            if is_last {
                handle.flush()?;
            }
        }

        if !body.is_empty() {
            self.received_bytes += body.len() as u64;
            if self.last_progress.elapsed() >= PROGRESS_INTERVAL {
                self.last_progress = Instant::now();
                self.report_progress().await;
            }
        }

        if !is_last {
            return Ok(FrameOutcome::Continue);
        }

        if let Some(file) = self.files.remove(&payload_id) {
            let path = file
                .destination
                .as_ref()
                .map(|(_, path)| path.display().to_string())
                .unwrap_or_default();
            info!(file = %file.name, path = %path, "file received");
        }

        self.finish_if_complete(writer, session).await
    }

    /// Accept or refuse the offer.
    async fn send_response<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        session: &mut SecureSession,
        status: SharingStatus,
    ) -> anyhow::Result<()> {
        let frame = SharingFrame {
            version: Some(sharing_nearby::frame::Version::V1 as i32),
            v1: Some(SharingV1Frame {
                r#type: Some(SharingFrameType::Response as i32),
                connection_response: Some(sharing_nearby::ConnectionResponseFrame {
                    status: Some(status as i32),
                }),
                ..Default::default()
            }),
        };
        send_sharing_frame(writer, session, &frame).await
    }

    /// Record a terminal state, exactly once.
    ///
    /// Silent when nothing was ever offered: a connection that dies during the
    /// handshake was never visible to the user.
    async fn finish(&mut self, state: TransferState, error_message: &str) {
        if self.finished || !self.announced {
            self.finished = true;
            return;
        }
        self.finished = true;

        if state == TransferState::Failed {
            warn!(transfer_id = %self.transfer_id, "transfer failed: {error_message}");
        }

        let bytes = self.received_bytes;
        let error_message = error_message.to_owned();
        update_transfer(&self.state, &self.dbus_conn, &self.transfer_id, move |info| {
            info.state = state.to_string();
            info.bytes_transferred = bytes;
            info.error_message = error_message;
        })
        .await;
    }

    /// Report how far along we are, without changing the state.
    async fn report_progress(&self) {
        let bytes = self.received_bytes;
        update_transfer(&self.state, &self.dbus_conn, &self.transfer_id, move |info| {
            info.bytes_transferred = bytes;
        })
        .await;
    }
}

/// Read frames off the socket and hand them to the transfer loop.
///
/// Runs as its own task so a frame is never left half-read by a cancelled
/// `select!` branch.
async fn forward_frames(mut reader: tokio::net::tcp::OwnedReadHalf, frames: mpsc::Sender<Vec<u8>>) {
    loop {
        match read_frame(&mut reader).await {
            Ok(frame) => {
                if frames.send(frame).await.is_err() {
                    return;
                }
            }
            Err(e) => {
                debug!("inbound stream ended: {e}");
                return;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Inbound helpers
// ---------------------------------------------------------------------------

/// Pull the peer's device name out of its connection request.
fn parse_connection_request(frame: &[u8]) -> anyhow::Result<String> {
    let offline = OfflineFrame::decode(frame).context("decoding the connection request")?;
    let v1 = offline
        .v1
        .ok_or_else(|| anyhow!("connection request carried no v1 body"))?;

    if v1.r#type() != FrameType::ConnectionRequest {
        bail!("expected a connection request, got {:?}", v1.r#type());
    }

    let request = v1
        .connection_request
        .ok_or_else(|| anyhow!("connection request frame was empty"))?;
    let info = request.endpoint_info.unwrap_or_default();

    Ok(endpoint_info::decode_name(&info).unwrap_or_else(|| "Unknown device".to_owned()))
}

/// Check that the peer accepted the connection.
fn expect_connection_response(frame: &[u8]) -> anyhow::Result<()> {
    let offline = OfflineFrame::decode(frame).context("decoding the connection response")?;
    let v1 = offline
        .v1
        .ok_or_else(|| anyhow!("connection response carried no v1 body"))?;

    if v1.r#type() != FrameType::ConnectionResponse {
        bail!("expected a connection response, got {:?}", v1.r#type());
    }

    let response = v1
        .connection_response
        .ok_or_else(|| anyhow!("connection response frame was empty"))?;
    if response.response() == ResponseStatus::Reject {
        bail!("peer rejected the connection");
    }

    Ok(())
}

/// Keep only the final path component so a peer cannot write outside the save
/// directory, and never return something the filesystem will reject.
fn sanitize_file_name(name: &str) -> String {
    let candidate = Path::new(name)
        .file_name()
        .map(|component| component.to_string_lossy().into_owned())
        .unwrap_or_default();
    let candidate = candidate.replace(['/', '\\', '\0'], "_");
    let candidate = candidate.trim();

    if candidate.is_empty() || candidate == "." || candidate == ".." {
        "quickshare-file".to_owned()
    } else {
        candidate.to_owned()
    }
}

/// Create `file_name` in `directory`, adding ` (n)` until the name is free.
///
/// Uses `create_new` so two transfers landing at once cannot claim the same path.
fn create_new_file(directory: &Path, file_name: &str) -> std::io::Result<(std::fs::File, PathBuf)> {
    let stem = Path::new(file_name)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| file_name.to_owned());
    let extension = Path::new(file_name)
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();

    for counter in 0..1000 {
        let path = if counter == 0 {
            directory.join(file_name)
        } else {
            directory.join(format!("{stem} ({counter}){extension}"))
        };

        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => return Ok((file, path)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }

    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!(
            "no free name for '{file_name}' in {}",
            directory.display()
        ),
    ))
}

/// One line describing the offer, for the tray prompt.
fn summarize_file_names(names: &[String]) -> String {
    match names {
        [] => "No files".to_owned(),
        [only] => only.clone(),
        [first, rest @ ..] => format!("{first} and {} more", rest.len()),
    }
}

/// Whether the daemon should accept transfers without asking.
///
/// Useful headless, where there is no tray to answer the prompt.
fn auto_accept_enabled() -> bool {
    std::env::var("QSHARE_AUTO_ACCEPT")
        .map(|value| matches!(value.as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// D-Bus signals
// ---------------------------------------------------------------------------

async fn emit_incoming_transfer(dbus_conn: &zbus::Connection, info: TransferInfo) {
    let iface = match dbus_conn
        .object_server()
        .interface::<_, crate::QShareService>(DBUS_OBJECT_PATH)
        .await
    {
        Ok(iface) => iface,
        Err(e) => {
            warn!("cannot emit IncomingTransfer: {e}");
            return;
        }
    };
    if let Err(e) = crate::QShareService::incoming_transfer(iface.signal_context(), info).await {
        warn!("failed to emit IncomingTransfer: {e}");
    }
}

async fn emit_text_received(dbus_conn: &zbus::Connection, payload: TextPayload) {
    let iface = match dbus_conn
        .object_server()
        .interface::<_, crate::QShareService>(DBUS_OBJECT_PATH)
        .await
    {
        Ok(iface) => iface,
        Err(e) => {
            warn!("cannot emit TextReceived: {e}");
            return;
        }
    };
    if let Err(e) = crate::QShareService::text_received(iface.signal_context(), payload).await {
        warn!("failed to emit TextReceived: {e}");
    }
}

async fn emit_transfer_progress(dbus_conn: &zbus::Connection, info: TransferInfo) {
    let iface = match dbus_conn
        .object_server()
        .interface::<_, crate::QShareService>(DBUS_OBJECT_PATH)
        .await
    {
        Ok(iface) => iface,
        Err(e) => {
            warn!("cannot emit TransferProgress: {e}");
            return;
        }
    };
    if let Err(e) = crate::QShareService::transfer_progress(iface.signal_context(), info).await {
        warn!("failed to emit TransferProgress: {e}");
    }
}

// ---------------------------------------------------------------------------
// Frame builders shared by both directions
// ---------------------------------------------------------------------------

fn offline_frame(frame_type: FrameType, v1: V1Frame) -> OfflineFrame {
    OfflineFrame {
        version: Some(Version::V1 as i32),
        v1: Some(V1Frame {
            r#type: Some(frame_type as i32),
            ..v1
        }),
    }
}

fn connection_response_accept() -> OfflineFrame {
    offline_frame(
        FrameType::ConnectionResponse,
        V1Frame {
            connection_response: Some(ConnectionResponseFrame {
                status: Some(0),
                response: Some(ResponseStatus::Accept as i32),
                os_info: Some(OsInfo {
                    r#type: Some(qshare_proto::nearby::os_info::OsType::Linux as i32),
                }),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
}

fn keep_alive(ack: bool) -> OfflineFrame {
    offline_frame(
        FrameType::KeepAlive,
        V1Frame {
            keep_alive: Some(KeepAliveFrame { ack: Some(ack) }),
            ..Default::default()
        },
    )
}

fn disconnection() -> OfflineFrame {
    offline_frame(
        FrameType::Disconnection,
        V1Frame {
            disconnection: Some(DisconnectionFrame::default()),
            ..Default::default()
        },
    )
}

fn paired_key_encryption() -> SharingFrame {
    SharingFrame {
        version: Some(sharing_nearby::frame::Version::V1 as i32),
        v1: Some(SharingV1Frame {
            r#type: Some(SharingFrameType::PairedKeyEncryption as i32),
            paired_key_encryption: Some(PairedKeyEncryptionFrame {
                // We hold no contact certificates, so these are placeholders of
                // the shapes the peer expects.
                secret_id_hash: Some(random_bytes(6)),
                signed_data: Some(random_bytes(72)),
                ..Default::default()
            }),
            ..Default::default()
        }),
    }
}

/// Tell the peer we are abandoning the transfer.
fn cancel_frame() -> SharingFrame {
    SharingFrame {
        version: Some(sharing_nearby::frame::Version::V1 as i32),
        v1: Some(SharingV1Frame {
            r#type: Some(SharingFrameType::Cancel as i32),
            ..Default::default()
        }),
    }
}

fn paired_key_result() -> SharingFrame {
    SharingFrame {
        version: Some(sharing_nearby::frame::Version::V1 as i32),
        v1: Some(SharingV1Frame {
            r#type: Some(SharingFrameType::PairedKeyResult as i32),
            paired_key_result: Some(PairedKeyResultFrame {
                status: Some(paired_key_result_frame::Status::Unable as i32),
            }),
            ..Default::default()
        }),
    }
}

fn random_bytes(len: usize) -> Vec<u8> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = vec![0u8; len];
    let _ = SystemRandom::new().fill(&mut bytes);
    bytes
}

// ---------------------------------------------------------------------------
// Encrypted send helpers
// ---------------------------------------------------------------------------

/// Encrypt an `OfflineFrame` into the session and write it.
async fn send_encrypted<W: AsyncWrite + Unpin>(
    writer: &mut W,
    session: &mut SecureSession,
    frame: &OfflineFrame,
) -> anyhow::Result<()> {
    let encrypted = session.encrypt(&frame.encode_to_vec())?;
    write_frame(writer, &encrypted).await
}

/// Wrap a sharing-layer frame in a BYTES payload and send it.
///
/// A payload is always two frames: the body, then an empty chunk flagged as the
/// last one.
async fn send_sharing_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    session: &mut SecureSession,
    frame: &SharingFrame,
) -> anyhow::Result<()> {
    let body = frame.encode_to_vec();
    let body_len = body.len() as i64;

    let header = PayloadHeader {
        id: Some(random_payload_id()),
        r#type: Some(PayloadType::Bytes as i32),
        total_size: Some(body_len),
        is_sensitive: Some(false),
        ..Default::default()
    };

    send_encrypted(
        writer,
        session,
        &payload_transfer(
            header.clone(),
            PayloadChunk {
                offset: Some(0),
                flags: Some(0),
                body: Some(body),
            },
        ),
    )
    .await?;

    send_encrypted(
        writer,
        session,
        &payload_transfer(
            header,
            PayloadChunk {
                offset: Some(body_len),
                flags: Some(LAST_CHUNK),
                body: Some(Vec::new()),
            },
        ),
    )
    .await
}

fn payload_transfer(header: PayloadHeader, chunk: PayloadChunk) -> OfflineFrame {
    offline_frame(
        FrameType::PayloadTransfer,
        V1Frame {
            payload_transfer: Some(PayloadTransferFrame {
                packet_type: Some(PacketType::Data as i32),
                payload_header: Some(header),
                payload_chunk: Some(chunk),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
}

fn random_payload_id() -> i64 {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 8];
    let _ = SystemRandom::new().fill(&mut bytes);
    i64::from_be_bytes(bytes)
}

// ---------------------------------------------------------------------------
// Outbound transfers
// ---------------------------------------------------------------------------

/// How an outbound transfer ended.
enum Outcome {
    Complete,
    Cancelled,
    /// The peer said no.
    Declined,
}

/// Send a file to a Quick Share peer, reporting progress as it goes.
///
/// Failures are recorded against the transfer rather than returned: the caller
/// is a spawned task with nowhere to propagate them.
pub async fn run_outbound_transfer(
    state: Arc<RwLock<DaemonState>>,
    dbus_conn: zbus::Connection,
    peer: qshare_proto::dbus_iface::PeerInfo,
    file_path: String,
    transfer_id: String,
    cancel_rx: watch::Receiver<bool>,
) {
    info!(
        transfer_id = %transfer_id,
        peer_id = %peer.peer_id,
        file_path = %file_path,
        "outbound transfer started"
    );

    let outcome = send_to_peer(
        &state,
        &dbus_conn,
        &peer,
        &file_path,
        &transfer_id,
        cancel_rx,
    )
    .await;

    let (final_state, error_message) = match outcome {
        Ok(Outcome::Complete) => {
            info!(transfer_id = %transfer_id, "outbound transfer complete");
            (TransferState::Complete, String::new())
        }
        Ok(Outcome::Cancelled) => {
            info!(transfer_id = %transfer_id, "outbound transfer cancelled");
            (TransferState::Cancelled, String::new())
        }
        Ok(Outcome::Declined) => {
            info!(transfer_id = %transfer_id, "peer declined the transfer");
            (TransferState::Rejected, String::new())
        }
        Err(e) => {
            let message = format!("{e:#}");
            warn!(transfer_id = %transfer_id, "outbound transfer failed: {message}");
            (TransferState::Failed, message)
        }
    };

    update_transfer(&state, &dbus_conn, &transfer_id, move |info| {
        info.state = final_state.to_string();
        info.error_message = error_message;
    })
    .await;

    // The task owns the record; nothing else is allowed to remove it.
    forget_transfer(&state, &transfer_id).await;
}

async fn send_to_peer(
    state: &Arc<RwLock<DaemonState>>,
    dbus_conn: &zbus::Connection,
    peer: &qshare_proto::dbus_iface::PeerInfo,
    file_path: &str,
    transfer_id: &str,
    mut cancel_rx: watch::Receiver<bool>,
) -> anyhow::Result<Outcome> {
    let peer_addr = format!("{}:{}", peer.address, peer.port);
    let mut stream = TcpStream::connect(&peer_addr).await?;
    info!(%peer_addr, "connected to peer");

    // 1. UKEY2 handshake (initiator).
    let mut handshake = Ukey2Handshake::new(Role::Initiator)?;
    let client_init_data = handshake.create_client_init()?;

    // 2. ConnectionRequest. `handshake_data` is unused in the modern flow — the
    //    ClientInit goes out as its own frame below.
    let device_name = state.read().await.settings.device_name.clone();
    let local_endpoint_info = endpoint_info::encode(DeviceType::Laptop, &device_name);

    let conn_req = ConnectionRequestFrame {
        endpoint_id: Some("ABCD".to_string()),
        endpoint_name: Some(device_name.clone().into_bytes()),
        handshake_data: Some(vec![]),
        nonce: Some(12345678),
        endpoint_info: Some(local_endpoint_info),
    };
    let offline_request = offline_frame(
        FrameType::ConnectionRequest,
        V1Frame {
            connection_request: Some(conn_req),
            ..Default::default()
        },
    );
    write_frame(&mut stream, &offline_request.encode_to_vec()).await?;
    info!("sent ConnectionRequestFrame");

    // 3. UKEY2 ClientInit.
    write_frame(&mut stream, &client_init_data).await?;
    info!("sent UKEY2 ClientInit");

    // 4. UKEY2 ServerInit.
    let server_init_data = read_frame(&mut stream).await?;
    let client_finished_data = handshake.process_server_init(&server_init_data)?;
    info!("processed ServerInit, derived shared secret");

    // 5. UKEY2 ClientFinished.
    write_frame(&mut stream, &client_finished_data).await?;
    info!("sent UKEY2 ClientFinished");

    // 6. Connection responses, ours then theirs.
    write_frame(&mut stream, &connection_response_accept().encode_to_vec()).await?;
    info!("sent ConnectionResponse (Accept)");

    let recv_buf = read_frame(&mut stream).await?;
    expect_connection_response(&recv_buf)?;
    info!("received ConnectionResponse (Accept)");

    // 7. Secure session.
    let mut session = handshake.into_secure_session()?;
    info!("UKEY2 secure session established");

    send_sharing_frame(&mut stream, &mut session, &paired_key_encryption()).await?;
    info!("sent PairedKeyEncryptionFrame");

    // 8. Work through the paired-key exchange until the peer accepts the offer.
    let path = std::path::Path::new(file_path);
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow!("'{file_path}' has no file name"))?
        .to_string_lossy()
        .into_owned();
    let total_size = std::fs::metadata(path)
        .with_context(|| format!("reading metadata for {file_path}"))?
        .len() as i64;
    let file_payload_id = random_payload_id();
    let (mime_type, file_kind) = describe_file(&file_name);
    info!(file = %file_name, mime_type, ?file_kind, "offering file");

    let announced_size = total_size.max(0) as u64;
    update_transfer(state, dbus_conn, transfer_id, move |info| {
        info.total_bytes = announced_size;
    })
    .await;

    // Waiting for the person on the other device can take a while, so this
    // stretch has to stay cancellable.
    let mut cancellable = true;

    loop {
        let recv_buf = tokio::select! {
            biased;

            changed = cancel_rx.changed(), if cancellable => {
                if changed.is_err() {
                    // Only reachable once this task's own record is gone.
                    cancellable = false;
                    continue;
                }
                if !*cancel_rx.borrow() {
                    continue;
                }
                let _ = send_sharing_frame(&mut stream, &mut session, &cancel_frame()).await;
                return Ok(Outcome::Cancelled);
            }

            // Not cancel-safe, but the only thing that cancels it is the
            // branch above, which abandons the connection outright.
            frame = read_frame(&mut stream) => frame?,
        };

        // An unencrypted OfflineFrame starts with field 1 (0x08); a SecureMessage
        // starts with a length-delimited field 1 (0x0A).
        if recv_buf.first() == Some(&0x08) {
            debug!(bytes = recv_buf.len() as u64, "ignoring unencrypted frame");
            continue;
        }

        let decrypted = session.decrypt(&recv_buf)?;
        let offline = OfflineFrame::decode(&decrypted[..])?;
        let Some(v1) = offline.v1 else { continue };

        if v1.r#type() == FrameType::KeepAlive {
            send_encrypted(&mut stream, &mut session, &keep_alive(true)).await?;
            continue;
        }
        if v1.r#type() != FrameType::PayloadTransfer {
            continue;
        }

        let Some(payload) = v1.payload_transfer else { continue };
        let Some(header) = payload.payload_header else { continue };
        if header.r#type() != PayloadType::Bytes {
            continue;
        }
        let Some(body) = payload.payload_chunk.and_then(|chunk| chunk.body) else {
            continue;
        };
        if body.is_empty() {
            continue;
        }

        let Some(sharing_v1) = SharingFrame::decode(body.as_slice())?.v1 else {
            continue;
        };

        match sharing_v1.r#type() {
            SharingFrameType::PairedKeyEncryption => {
                info!("received PairedKeyEncryption, sending PairedKeyResult");
                send_sharing_frame(&mut stream, &mut session, &paired_key_result()).await?;
            }
            SharingFrameType::PairedKeyResult => {
                info!("received PairedKeyResult, sending IntroductionFrame");
                let introduction = SharingFrame {
                    version: Some(sharing_nearby::frame::Version::V1 as i32),
                    v1: Some(SharingV1Frame {
                        r#type: Some(SharingFrameType::Introduction as i32),
                        introduction: Some(IntroductionFrame {
                            file_metadata: vec![sharing_nearby::FileMetadata {
                                payload_id: Some(file_payload_id),
                                name: Some(file_name.clone()),
                                size: Some(total_size),
                                mime_type: Some(mime_type.to_string()),
                                r#type: Some(file_kind as i32),
                                ..Default::default()
                            }],
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                };
                send_sharing_frame(&mut stream, &mut session, &introduction).await?;
            }
            SharingFrameType::Response => {
                let status = sharing_v1
                    .connection_response
                    .as_ref()
                    .map(|response| response.status())
                    .unwrap_or(SharingStatus::Unknown);
                if status != SharingStatus::Accept {
                    info!(?status, "peer declined the transfer");
                    return Ok(Outcome::Declined);
                }
                info!("peer accepted, sending file");
                break;
            }
            other => debug!(?other, "ignoring sharing frame"),
        }
    }

    // 9. Stream the file.
    use std::io::Read;
    let mut file = std::fs::File::open(file_path)?;
    let mut buffer = vec![0u8; 512 * 1024];
    let mut offset = 0i64;
    let mut last_progress = Instant::now();

    let payload_header = PayloadHeader {
        id: Some(file_payload_id),
        r#type: Some(PayloadType::File as i32),
        total_size: Some(total_size),
        is_sensitive: Some(false),
        file_name: Some(file_name),
        ..Default::default()
    };

    loop {
        // Chunks are small enough that checking between them is prompt
        // enough, and it avoids interrupting a half-written frame.
        if *cancel_rx.borrow() {
            let _ = send_sharing_frame(&mut stream, &mut session, &cancel_frame()).await;
            return Ok(Outcome::Cancelled);
        }

        let bytes_read = file.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        }

        send_encrypted(
            &mut stream,
            &mut session,
            &payload_transfer(
                payload_header.clone(),
                PayloadChunk {
                    offset: Some(offset),
                    flags: Some(0),
                    body: Some(buffer[..bytes_read].to_vec()),
                },
            ),
        )
        .await?;

        offset += bytes_read as i64;
        debug!(bytes_read = bytes_read as u64, offset, total_size, "sent file chunk");

        if last_progress.elapsed() >= PROGRESS_INTERVAL {
            last_progress = Instant::now();
            let sent = offset.max(0) as u64;
            update_transfer(state, dbus_conn, transfer_id, move |info| {
                info.bytes_transferred = sent;
            })
            .await;
        }
    }

    send_encrypted(
        &mut stream,
        &mut session,
        &payload_transfer(
            payload_header,
            PayloadChunk {
                offset: Some(offset),
                flags: Some(LAST_CHUNK),
                body: Some(Vec::new()),
            },
        ),
    )
    .await?;

    let sent = offset.max(0) as u64;
    update_transfer(state, dbus_conn, transfer_id, move |info| {
        info.bytes_transferred = sent;
    })
    .await;

    // Give the peer a moment to drain before the socket drops.
    tokio::time::sleep(Duration::from_millis(500)).await;

    Ok(Outcome::Complete)
}

// ---------------------------------------------------------------------------
// Framing
// ---------------------------------------------------------------------------

/// Read a length-prefixed frame: `[4-byte big-endian length][payload]`.
async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> anyhow::Result<Vec<u8>> {
    let len = reader.read_u32().await? as usize;
    if len > MAX_FRAME_LEN {
        bail!("peer announced a {len} byte frame, which is beyond the {MAX_FRAME_LEN} byte limit");
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Write a length-prefixed frame.
async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, data: &[u8]) -> anyhow::Result<()> {
    writer.write_u32(data.len() as u32).await?;
    writer.write_all(data).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitized_names_cannot_escape_the_save_directory() {
        assert_eq!(sanitize_file_name("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_file_name("/etc/shadow"), "shadow");
        assert_eq!(sanitize_file_name(".."), "quickshare-file");
        assert_eq!(sanitize_file_name(""), "quickshare-file");
        assert_eq!(sanitize_file_name("holiday.jpg"), "holiday.jpg");
    }

    #[test]
    fn summarizes_one_file_and_many() {
        assert_eq!(summarize_file_names(&["a.txt".into()]), "a.txt");
        assert_eq!(
            summarize_file_names(&["a.txt".into(), "b.txt".into(), "c.txt".into()]),
            "a.txt and 2 more"
        );
    }
}
