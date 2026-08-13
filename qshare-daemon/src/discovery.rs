//! mDNS service discovery **and advertisement** for Quick Share / Nearby Connections.
//!
//! - **Browsing**: discovers `_FC9F5ED42C8A._tcp.local.` peers on the LAN.
//! - **Advertising**: registers our own service so Android/ChromeOS devices can see us.
//! - **Signal emission**: notifies the tray (via D-Bus) whenever the peer list changes.

use std::net::{IpAddr, UdpSocket};
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::sync::{broadcast, RwLock};
use tracing::{debug, info, warn};

use qshare_proto::dbus_iface::PeerInfo;
use qshare_proto::{DBUS_OBJECT_PATH, QUICK_SHARE_MDNS_SERVICE};

use crate::DaemonState;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// A peer discovered (or lost) via mDNS, sent over the broadcast channel.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub enum DiscoveredPeer {
    /// A new Quick Share device was resolved on the network.
    Found(PeerInfo),
    /// A previously-seen device has gone away.
    Lost { peer_id: String },
}

// ---------------------------------------------------------------------------
// mDNS service advertisement (makes us visible to Pixel / Android)
// ---------------------------------------------------------------------------

/// Register our own Quick Share service on the local network.
///
/// This makes us discoverable by Android, ChromeOS, and other Quick Share clients.
fn advertise_service(mdns: &ServiceDaemon, listen_port: u16) -> anyhow::Result<()> {
    // -- Device name --
    let device_name = std::fs::read_to_string("/etc/hostname")
        .unwrap_or_else(|_| "QShare Linux".into())
        .trim()
        .to_string();

    // Quick Share (V2) Endpoint Info format for "Everyone" mode:
    // [17-byte binary header] [1-byte name length] [UTF-8 name string]
    // We use a known-good 17-byte header that identifies as a valid Quick Share peer.
    let header: [u8; 17] = [
        0x32, 0x61, 0xaa, 0xf1, 0xeb, 0x45, 0x1b, 0xbb, 
        0x3b, 0x83, 0x40, 0xfb, 0xf2, 0x25, 0x72, 0x7d, 0xba
    ];
    let mut endpoint_info = Vec::with_capacity(17 + 1 + device_name.len());
    endpoint_info.extend_from_slice(&header);
    endpoint_info.push(device_name.len() as u8);
    endpoint_info.extend_from_slice(device_name.as_bytes());
    let n_value = URL_SAFE_NO_PAD.encode(&endpoint_info);

    // -- Random instance name (mimics Android format: "I" + base64url(random) + "AAA") --
    let rng = SystemRandom::new();
    let mut id_bytes = [0u8; 8];
    rng.fill(&mut id_bytes)
        .map_err(|_| anyhow::anyhow!("RNG failure"))?;
    let instance_name = format!("I{}AAA", URL_SAFE_NO_PAD.encode(&id_bytes));

    // -- Hostname --
    let hostname = format!("{}.local.", device_name.replace(' ', "-").to_lowercase());

    // -- Local IP (auto-detect via UDP trick) --
    let local_ip = get_local_ipv4().unwrap_or_else(|| "0.0.0.0".into());

    // -- TXT properties --
    let properties = [
        ("n".to_string(), n_value),
        ("f".to_string(), "512".to_string()), // features: WiFi LAN
    ];

    let service_info = ServiceInfo::new(
        QUICK_SHARE_MDNS_SERVICE,
        &instance_name,
        &hostname,
        local_ip.as_str(),
        listen_port,
        Some(properties.into_iter().collect()),
    )?
    .enable_addr_auto();

    mdns.register(service_info)?;

    info!(
        name = %device_name,
        instance = %instance_name,
        ip = %local_ip,
        port = listen_port,
        "registered Quick Share mDNS service — visible to nearby devices"
    );

    Ok(())
}

/// Detect the local IPv4 address by "connecting" a UDP socket to a public address.
fn get_local_ipv4() -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    Some(socket.local_addr().ok()?.ip().to_string())
}

// ---------------------------------------------------------------------------
// Device name decoding
// ---------------------------------------------------------------------------

/// Try to extract a human-readable device name from the "n" TXT record.
///
/// The "n" value is base64url-encoded endpoint info:
///   `[version_visibility] [device_type] [device_name_utf8...]`
///
/// Returns `None` if the value is encrypted (newer Quick Share versions) or malformed.
fn decode_device_name_from_txt(n_value: &str) -> Option<String> {
    // Pad the base64url string if necessary
    let mut padded = n_value.to_string();
    while padded.len() % 4 != 0 {
        padded.push('=');
    }
    
    let bytes = base64::engine::general_purpose::URL_SAFE.decode(padded).ok()?;
    
    // Quick Share Endpoint Info format (when visible / Everyone mode):
    // [17-byte binary header] [1-byte name length] [UTF-8 name string]
    if bytes.len() > 18 {
        let name_len = bytes[17] as usize;
        if bytes.len() == 18 + name_len {
            let name_bytes = &bytes[18..18 + name_len];
            if let Ok(name) = String::from_utf8(name_bytes.to_vec()) {
                return Some(name);
            }
        }
    }
    
    // Fallback for our own daemon's simple format: [version] [type] [name...]
    if bytes.len() > 2 {
        let name_bytes = &bytes[2..];
        if let Ok(name) = String::from_utf8(name_bytes.to_vec()) {
            let printable_ratio = name.chars().filter(|c| !c.is_control()).count() as f64
                / name.len().max(1) as f64;
            if printable_ratio > 0.8 && !name.is_empty() {
                return Some(name);
            }
        }
    }
    
    None
}

/// Extract a human-readable device name from the mDNS full service name.
///
/// Full names look like `MyPixel._FC9F5ED42C8A._tcp.local.`; we want "MyPixel".
fn extract_instance_name(fullname: &str) -> String {
    fullname
        .split('.')
        .next()
        .unwrap_or("Unknown Device")
        .replace('_', " ")
}

// ---------------------------------------------------------------------------
// Signal emission helper
// ---------------------------------------------------------------------------

/// Emit the `PeersChanged` D-Bus signal with the current peer list.
async fn emit_peers_changed(
    dbus_conn: &zbus::Connection,
    state: &RwLock<DaemonState>,
) {
    let peers: Vec<PeerInfo> = state.read().await.peers.values().cloned().collect();
    let iface_ref = match dbus_conn
        .object_server()
        .interface::<_, crate::QShareService>(DBUS_OBJECT_PATH)
        .await
    {
        Ok(r) => r,
        Err(e) => {
            warn!("failed to get interface ref for signal: {e}");
            return;
        }
    };
    let ctxt = iface_ref.signal_context();
    if let Err(e) = crate::QShareService::peers_changed(ctxt, peers).await {
        warn!("failed to emit PeersChanged signal: {e}");
    }
}

// ---------------------------------------------------------------------------
// Discovery loop
// ---------------------------------------------------------------------------

/// Run the mDNS browse loop, updating shared state as peers appear and disappear.
///
/// Also registers our own Quick Share mDNS service for inbound discovery.
pub async fn run_discovery_loop(
    state: Arc<RwLock<DaemonState>>,
    peer_tx: broadcast::Sender<DiscoveredPeer>,
    dbus_conn: zbus::Connection,
    listen_port: u16,
) -> anyhow::Result<()> {
    info!(
        service_type = QUICK_SHARE_MDNS_SERVICE,
        "starting mDNS discovery"
    );

    // Create the mDNS daemon — this spawns background threads for socket I/O.
    let mdns = ServiceDaemon::new()?;

    // Advertise our own service so nearby devices (Pixel, etc.) can see us.
    if let Err(e) = advertise_service(&mdns, listen_port) {
        warn!("failed to advertise Quick Share service: {e}");
    }

    // Begin browsing for Quick Share service advertisements.
    let receiver = mdns.browse(QUICK_SHARE_MDNS_SERVICE)?;

    info!("mDNS browse active, listening for Quick Share devices…");

    loop {
        let event = match receiver.recv_async().await {
            Ok(ev) => ev,
            Err(e) => {
                warn!("mDNS receiver channel closed: {e}");
                break;
            }
        };

        match event {
            // -----------------------------------------------------------------
            // A service instance has been fully resolved.
            // -----------------------------------------------------------------
            ServiceEvent::ServiceResolved(info) => {
                let peer_id = info.get_fullname().to_string();

                // Try to get the real device name from the "n" TXT record.
                let device_name = match info
                    .get_properties()
                    .iter()
                    .find(|p| p.key() == "n")
                    .and_then(|p| decode_device_name_from_txt(p.val_str()))
                {
                    Some(name) => name,
                    None => {
                        debug!(peer_id = %info.get_fullname(), "ignoring peer with encrypted/unresolvable name");
                        continue;
                    }
                };

                // Prefer the first IPv4 address; fall back to any address.
                let address = info
                    .get_addresses()
                    .iter()
                    .find(|a| matches!(a, IpAddr::V4(_)))
                    .or_else(|| info.get_addresses().iter().next())
                    .map(|a| a.to_string())
                    .unwrap_or_default();

                let port = info.get_port();

                let peer_info = PeerInfo {
                    peer_id: peer_id.clone(),
                    device_name: device_name.clone(),
                    address: address.clone(),
                    port,
                };

                info!(
                    peer_id = %peer_id,
                    device = %device_name,
                    addr = %address,
                    port,
                    "discovered Quick Share peer"
                );

                // Log TXT record properties.
                for property in info.get_properties().iter() {
                    debug!(
                        key = property.key(),
                        val = ?property.val_str(),
                        "  TXT record"
                    );
                }

                // Update shared state.
                {
                    let mut st = state.write().await;
                    st.peers.insert(peer_id.clone(), peer_info.clone());
                }

                // Notify broadcast subscribers.
                let _ = peer_tx.send(DiscoveredPeer::Found(peer_info));

                // Emit D-Bus signal → tray updates its menu.
                emit_peers_changed(&dbus_conn, &state).await;
            }

            // -----------------------------------------------------------------
            // A previously-resolved service instance has disappeared.
            // -----------------------------------------------------------------
            ServiceEvent::ServiceRemoved(_, fullname) => {
                info!(peer_id = %fullname, "Quick Share peer left");

                {
                    let mut st = state.write().await;
                    st.peers.remove(&fullname);
                }

                let _ = peer_tx.send(DiscoveredPeer::Lost {
                    peer_id: fullname,
                });

                // Emit D-Bus signal → tray updates its menu.
                emit_peers_changed(&dbus_conn, &state).await;
            }

            // -----------------------------------------------------------------
            // Informational events.
            // -----------------------------------------------------------------
            ServiceEvent::SearchStarted(service_type) => {
                debug!(service_type, "mDNS search started");
            }
            ServiceEvent::ServiceFound(service_type, instance) => {
                debug!(service_type, instance, "mDNS service found (resolving…)");
            }
            other => {
                debug!(?other, "mDNS event");
            }
        }
    }

    mdns.shutdown()?;
    info!("mDNS discovery stopped");
    Ok(())
}
