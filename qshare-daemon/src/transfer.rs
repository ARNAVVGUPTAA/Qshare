//! TCP transport for incoming Quick Share file transfers.
//!
//! The daemon listens on an OS-assigned port and advertises it via the mDNS
//! TXT record. Incoming connections go through:
//!
//! 1. UKEY2 handshake (via `qshare_proto::crypto`)
//! 2. Protobuf frame decoding (via `qshare_proto::nearby`)
//! 3. Introduction frame → signal incoming transfer via D-Bus
//! 4. On user accept → receive payload chunks → write to disk
//! 5. Stream progress signals to the tray via D-Bus

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;
use tracing::{error, info, warn, Instrument};

use crate::DaemonState;

/// Start the TCP listener for incoming transfers.
///
/// Accepts a pre-bound `TcpListener` (so the caller can read the assigned port
/// for mDNS advertisement before starting the accept loop).
pub async fn run_transfer_server(
    state: Arc<RwLock<DaemonState>>,
    listener: TcpListener,
) -> anyhow::Result<()> {
    let local_addr = listener.local_addr()?;
    info!(%local_addr, "transfer server listening");

    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let conn_state = Arc::clone(&state);

        // Spawn a task per connection so we can handle multiple transfers concurrently.
        tokio::spawn(
            async move {
                if let Err(e) = handle_connection(stream, peer_addr, conn_state).await {
                    error!(%peer_addr, "connection handler failed: {e}");
                }
            }
            .instrument(tracing::info_span!("conn", peer = %peer_addr)),
        );
    }
}

use prost::Message;
use qshare_proto::crypto::{Role, Ukey2Handshake};
use qshare_proto::nearby::{
    connection_response_frame::ResponseStatus, v1_frame::FrameType, ConnectionRequestFrame,
    ConnectionResponseFrame, OfflineFrame, V1Frame,
};

/// Initiate an outbound file transfer to a Quick Share peer.
pub async fn run_outbound_transfer(
    _state: Arc<RwLock<DaemonState>>,
    peer: qshare_proto::dbus_iface::PeerInfo,
    file_path: String,
    transfer_id: String,
) -> anyhow::Result<()> {
    info!(
        transfer_id = %transfer_id,
        peer_id = %peer.peer_id,
        file_path = %file_path,
        "outbound transfer started"
    );

    let peer_addr = format!("{}:{}", peer.address, peer.port);
    let mut stream = TcpStream::connect(&peer_addr).await?;
    info!(%peer_addr, "connected to peer");

    // 1. UKEY2 Handshake (Client role)
    let mut handshake = Ukey2Handshake::new(Role::Initiator)?;
    let client_init_data = handshake.create_client_init()?;

    // 2. Send OfflineFrame with ConnectionRequest (NO handshake_data)
    let device_name = "charismatic".to_string(); // Our laptop's generic name
    let header: [u8; 17] = [
        0x32, 0x61, 0xaa, 0xf1, 0xeb, 0x45, 0x1b, 0xbb, 
        0x3b, 0x83, 0x40, 0xfb, 0xf2, 0x25, 0x72, 0x7d, 0xba
    ];
    let mut endpoint_info = Vec::with_capacity(17 + 1 + device_name.len());
    endpoint_info.extend_from_slice(&header);
    endpoint_info.push(device_name.len() as u8);
    endpoint_info.extend_from_slice(device_name.as_bytes());

    let conn_req = ConnectionRequestFrame {
        endpoint_id: Some("ABCD".to_string()), // Random 4-byte string
        endpoint_name: Some(device_name.clone()),
        handshake_data: Some(vec![]), // NOT sent here in modern flow
        nonce: Some(12345678),
        endpoint_info: Some(endpoint_info),
    };
    let v1 = V1Frame {
        r#type: Some(FrameType::ConnectionRequest as i32),
        connection_request: Some(conn_req),
        ..Default::default()
    };
    let offline_frame = OfflineFrame {
        version: Some(qshare_proto::nearby::offline_frame::Version::V1 as i32),
        v1: Some(v1),
    };

    let mut frame_buf = Vec::new();
    offline_frame.encode(&mut frame_buf)?;
    write_frame(&mut stream, &frame_buf).await?;
    info!("sent ConnectionRequestFrame");

    // 3. Send UKEY2 ClientInit (Naked)
    write_frame(&mut stream, &client_init_data).await?;
    info!("sent UKEY2 ClientInit");

    // 4. Receive UKEY2 ServerInit (Naked)
    let server_init_data = read_frame(&mut stream).await?;
    let client_finished_data = handshake.process_server_init(&server_init_data)?;
    info!("processed ServerInit, derived shared secret");

    // 5. Send UKEY2 ClientFinished (Naked)
    write_frame(&mut stream, &client_finished_data).await?;
    info!("sent UKEY2 ClientFinished");

    // 5.5 Send ConnectionResponse (Accept)
    let my_conn_resp = OfflineFrame {
        version: Some(qshare_proto::nearby::offline_frame::Version::V1 as i32),
        v1: Some(V1Frame {
            r#type: Some(FrameType::ConnectionResponse as i32),
            connection_response: Some(ConnectionResponseFrame {
                status: Some(0),
                response: Some(qshare_proto::nearby::connection_response_frame::ResponseStatus::Accept as i32),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    write_frame(&mut stream, &my_conn_resp.encode_to_vec()).await?;
    info!("sent ConnectionResponse (Accept)");

    // 6. Receive OfflineFrame with ConnectionResponse (Accept)
    let recv_buf = read_frame(&mut stream).await?;
    let resp_frame = OfflineFrame::decode(&recv_buf[..])?;
    let v1_resp = resp_frame.v1.ok_or_else(|| anyhow::anyhow!("missing v1 frame"))?;
    
    let _conn_resp = v1_resp.connection_response.as_ref()
        .ok_or_else(|| anyhow::anyhow!("expected ConnectionResponse, got frame type: {:?}", v1_resp.r#type()))?;
    info!("received ConnectionResponse (Accept)");

    // 5. Upgrade to SecureSession
    let mut session = handshake.into_secure_session()?;
    info!("UKEY2 secure session established!");

    // 6. Send PairedKeyEncryption
    use qshare_proto::sharing_nearby::{Frame as SharingFrame, V1Frame as SharingV1Frame, v1_frame::FrameType as SharingFrameType, PairedKeyEncryptionFrame, PairedKeyResultFrame, paired_key_result_frame, IntroductionFrame, FileMetadata, file_metadata};
    
    let paired_encryption = SharingFrame {
        version: Some(qshare_proto::sharing_nearby::frame::Version::V1.into()),
        v1: Some(SharingV1Frame {
            r#type: Some(SharingFrameType::PairedKeyEncryption.into()),
            paired_key_encryption: Some(PairedKeyEncryptionFrame {
                secret_id_hash: Some(vec![1, 2, 3, 4, 5, 6]),
                signed_data: Some(vec![0; 72]),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    send_encrypted_frame(&mut stream, &mut session, &paired_encryption).await?;
    info!("sent PairedKeyEncryptionFrame");

    // 7. Receive until we get PairedKeyEncryption, send PairedKeyResult
    loop {
        let recv_buf = read_frame(&mut stream).await?;
        
        // If the frame starts with 0x08, it's an unencrypted OfflineFrame (like KeepAlive) 
        // rather than a SecureMessage (which starts with 0x0A for LengthDelimited field 1).
        if recv_buf.first() == Some(&0x08) {
            info!("ignoring unencrypted OfflineFrame (likely KeepAlive): {} bytes", recv_buf.len());
            continue;
        }

        let decrypted = session.decrypt(&recv_buf)?;
        let resp_frame = OfflineFrame::decode(&decrypted[..])?;
        if let Some(v1) = resp_frame.v1 {
            if v1.r#type() == FrameType::PayloadTransfer {
                if let Some(ptf) = v1.payload_transfer {
                    if let Some(header) = &ptf.payload_header {
                        if header.r#type() == qshare_proto::nearby::payload_header::PayloadType::Bytes {
                            if let Some(chunk) = ptf.payload_chunk {
                                if let Some(body) = chunk.body {
                                    if !body.is_empty() {
                                        let sharing_frame = SharingFrame::decode(body.as_slice())?;
                                        if let Some(sv1) = sharing_frame.v1 {
                                            if sv1.r#type() == SharingFrameType::PairedKeyEncryption {
                                                info!("received PairedKeyEncryption, sending PairedKeyResult");
                                                let paired_result = SharingFrame {
                                                    version: Some(qshare_proto::sharing_nearby::frame::Version::V1.into()),
                                                    v1: Some(SharingV1Frame {
                                                        r#type: Some(SharingFrameType::PairedKeyResult.into()),
                                                        paired_key_result: Some(PairedKeyResultFrame {
                                                            status: Some(paired_key_result_frame::Status::Unable.into()),
                                                        }),
                                                        ..Default::default()
                                                    }),
                                                };
                                            send_encrypted_frame(&mut stream, &mut session, &paired_result).await?;
                                        } else if sv1.r#type() == SharingFrameType::PairedKeyResult {
                                            info!("received PairedKeyResult, sending IntroductionFrame");
                                            
                                            // 8. Send IntroductionFrame
                                            let path = std::path::Path::new(&file_path);
                                            let fname = path.file_name().unwrap().to_string_lossy().into_owned();
                                            let fmeta = std::fs::metadata(path)?;
                                            
                                            let file_meta = FileMetadata {
                                                payload_id: Some(12345),
                                                name: Some(fname),
                                                size: Some(fmeta.len() as i64),
                                                mime_type: Some("application/octet-stream".to_string()),
                                                r#type: Some(file_metadata::Type::Unknown.into()),
                                                ..Default::default()
                                            };
                                            
                                            let introduction = SharingFrame {
                                                version: Some(qshare_proto::sharing_nearby::frame::Version::V1.into()),
                                                v1: Some(SharingV1Frame {
                                                    r#type: Some(SharingFrameType::Introduction.into()),
                                                    introduction: Some(IntroductionFrame {
                                                        file_metadata: vec![file_meta],
                                                        ..Default::default()
                                                    }),
                                                    ..Default::default()
                                                }),
                                            };
                                            send_encrypted_frame(&mut stream, &mut session, &introduction).await?;
                                        } else if sv1.r#type() == SharingFrameType::Response {
                                            info!("received Response to Introduction, sending file chunks!");
                                            break;
                                        }
                                    }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    
    // 9. Stream file chunks!
    use std::io::Read;
    let mut f = std::fs::File::open(&file_path)?;
    let mut buffer = vec![0u8; 512 * 1024]; // 512KB chunks
    let mut offset = 0;
    let total_size = std::fs::metadata(&file_path)?.len() as i64;
    
    let file_payload_id = 12345;
    
    let payload_header = qshare_proto::nearby::PayloadHeader {
        id: Some(file_payload_id),
        r#type: Some(qshare_proto::nearby::payload_header::PayloadType::File as i32),
        total_size: Some(total_size),
        is_sensitive: Some(false),
        file_name: Some(std::path::Path::new(&file_path).file_name().unwrap().to_string_lossy().into_owned()),
        ..Default::default()
    };

    loop {
        let bytes_read = f.read(&mut buffer)?;
        if bytes_read == 0 && offset == total_size {
            // Send LAST_CHUNK
            let payload_transfer = qshare_proto::nearby::PayloadTransferFrame {
                packet_type: Some(qshare_proto::nearby::payload_transfer_frame::PacketType::Data as i32),
                payload_chunk: Some(qshare_proto::nearby::PayloadChunk {
                    offset: Some(offset),
                    flags: Some(1), // LAST_CHUNK
                    body: Some(vec![]),
                }),
                payload_header: Some(payload_header.clone()),
                ..Default::default()
            };
            
            let offline_frame = OfflineFrame {
                version: Some(qshare_proto::nearby::offline_frame::Version::V1 as i32),
                v1: Some(qshare_proto::nearby::V1Frame {
                    r#type: Some(qshare_proto::nearby::v1_frame::FrameType::PayloadTransfer as i32),
                    payload_transfer: Some(payload_transfer),
                    ..Default::default()
                }),
            };
            
            let encrypted = session.encrypt(&offline_frame.encode_to_vec())?;
            write_frame(&mut stream, &encrypted).await?;
            info!("sent file LAST_CHUNK");
            break;
        }

        let chunk = &buffer[..bytes_read];
        
        let payload_transfer = qshare_proto::nearby::PayloadTransferFrame {
            packet_type: Some(qshare_proto::nearby::payload_transfer_frame::PacketType::Data as i32),
            payload_chunk: Some(qshare_proto::nearby::PayloadChunk {
                offset: Some(offset),
                flags: Some(0),
                body: Some(chunk.to_vec()),
            }),
            payload_header: Some(payload_header.clone()),
            ..Default::default()
        };
        
        let offline_frame = OfflineFrame {
            version: Some(qshare_proto::nearby::offline_frame::Version::V1 as i32),
            v1: Some(qshare_proto::nearby::V1Frame {
                r#type: Some(qshare_proto::nearby::v1_frame::FrameType::PayloadTransfer as i32),
                payload_transfer: Some(payload_transfer),
                ..Default::default()
            }),
        };
        
        let encrypted = session.encrypt(&offline_frame.encode_to_vec())?;
        write_frame(&mut stream, &encrypted).await?;
        
        offset += bytes_read as i64;
        info!(bytes_read, offset, total_size, "sent file chunk");
    }

    info!("outbound transfer complete!");
    
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    Ok(())
}

async fn send_encrypted_frame(
    stream: &mut TcpStream,
    session: &mut qshare_proto::crypto::SecureSession,
    frame: &qshare_proto::sharing_nearby::Frame,
) -> anyhow::Result<()> {
    use qshare_proto::nearby::{PayloadTransferFrame, PayloadChunk, PayloadHeader, payload_header::PayloadType, payload_transfer_frame::PacketType};
    use prost::Message;

    let frame_bytes = frame.encode_to_vec();
    
    let payload_header = PayloadHeader {
        id: Some(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64),
        r#type: Some(qshare_proto::nearby::payload_header::PayloadType::Bytes as i32),
        total_size: Some(frame_bytes.len() as i64),
        is_sensitive: Some(false),
        ..Default::default()
    };
    
    let frame_len = frame_bytes.len();
    let payload_transfer = PayloadTransferFrame {
        packet_type: Some(qshare_proto::nearby::payload_transfer_frame::PacketType::Data as i32),
        payload_chunk: Some(PayloadChunk {
            offset: Some(0),
            flags: Some(0),
            body: Some(frame_bytes),
        }),
        payload_header: Some(payload_header.clone()),
        ..Default::default()
    };
    
    let offline_frame = OfflineFrame {
        version: Some(qshare_proto::nearby::offline_frame::Version::V1 as i32),
        v1: Some(V1Frame {
            r#type: Some(qshare_proto::nearby::v1_frame::FrameType::PayloadTransfer as i32),
            payload_transfer: Some(payload_transfer),
            ..Default::default()
        }),
    };
    
    let encrypted = session.encrypt(&offline_frame.encode_to_vec())?;
    write_frame(stream, &encrypted).await?;
    
    // Send last chunk (flags = 1)
    let payload_transfer_last = PayloadTransferFrame {
        packet_type: Some(qshare_proto::nearby::payload_transfer_frame::PacketType::Data as i32),
        payload_chunk: Some(PayloadChunk {
            offset: Some(frame_len as i64),
            flags: Some(1), // LAST CHUNK
            body: Some(vec![]),
        }),
        payload_header: Some(payload_header),
        ..Default::default()
    };
    let offline_frame_last = OfflineFrame {
        version: Some(qshare_proto::nearby::offline_frame::Version::V1 as i32),
        v1: Some(V1Frame {
            r#type: Some(qshare_proto::nearby::v1_frame::FrameType::PayloadTransfer as i32),
            payload_transfer: Some(payload_transfer_last),
            ..Default::default()
        }),
    };
    
    let encrypted_last = session.encrypt(&offline_frame_last.encode_to_vec())?;
    write_frame(stream, &encrypted_last).await?;

    Ok(())
}

/// Handle a single incoming TCP connection from a Quick Share sender.
async fn handle_connection(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    _state: Arc<RwLock<DaemonState>>,
) -> anyhow::Result<()> {
    info!(%peer_addr, "accepted incoming connection");

    // -----------------------------------------------------------------------
    // Step 1: Read the initial framing header.
    //
    // Nearby Connections uses a 4-byte big-endian length prefix followed by
    // the serialized OfflineFrame protobuf.
    // -----------------------------------------------------------------------
    let frame_len = stream.read_u32().await? as usize;
    let mut frame_buf = vec![0u8; frame_len];
    stream.read_exact(&mut frame_buf).await?;

    info!(
        %peer_addr,
        frame_bytes = frame_len,
        "received initial frame"
    );

    // -----------------------------------------------------------------------
    // Step 2: Decode the OfflineFrame and extract the ConnectionRequest.
    //
    // TODO: Use prost::Message::decode to parse the frame, extract the
    //       handshake_data for UKEY2, and the endpoint_name for display.
    //
    //   let offline_frame = qshare_proto::nearby::OfflineFrame::decode(&frame_buf[..])?;
    //   let conn_request = offline_frame.v1.connection_request;
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // Step 3: UKEY2 key exchange.
    //
    // TODO: Feed handshake_data into Ukey2Handshake::new(Role::Responder),
    //       exchange ServerInit / ClientFinished messages, derive SecureSession.
    //
    //   let mut handshake = qshare_proto::crypto::Ukey2Handshake::new(Role::Responder)?;
    //   let server_init = handshake.process_client_init(&conn_request.handshake_data)?;
    //   send_frame(&mut stream, &server_init).await?;
    //   let client_finished_buf = read_frame(&mut stream).await?;
    //   handshake.process_client_finished(&client_finished_buf)?;
    //   let session = handshake.into_secure_session()?;
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // Step 4: Receive the introduction frame.
    //
    // After the secure channel is established, the sender transmits a BYTES
    // payload containing an IntroductionFrame that describes the files being
    // offered.
    //
    // TODO: Decrypt the next frame with session.decrypt(), decode as
    //       IntroductionFrame, and signal IncomingTransfer via D-Bus.
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // Step 5: Wait for user accept/reject (via D-Bus method call from tray).
    //
    // TODO: Insert into DaemonState.pending_transfers, wait on a oneshot channel
    //       that fires when accept_transfer() or reject_transfer() is called.
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // Step 6: Receive payload chunks and write to disk.
    //
    // TODO: Loop reading PayloadTransferFrame messages, decrypt, write chunks
    //       to file, emit TransferProgress D-Bus signals.
    // -----------------------------------------------------------------------

    // For now, log and close.
    warn!(%peer_addr, "protocol handling not yet implemented — closing connection");
    stream.shutdown().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Read a length-prefixed frame from the stream.
///
/// Format: `[4-byte big-endian length][payload]`
#[allow(dead_code)]
async fn read_frame(stream: &mut TcpStream) -> anyhow::Result<Vec<u8>> {
    let len = stream.read_u32().await? as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Write a length-prefixed frame to the stream.
#[allow(dead_code)]
async fn write_frame(stream: &mut TcpStream, data: &[u8]) -> anyhow::Result<()> {
    stream.write_u32(data.len() as u32).await?;
    stream.write_all(data).await?;
    stream.flush().await?;
    Ok(())
}
