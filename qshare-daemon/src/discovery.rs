//! mDNS service discovery **and advertisement** for Quick Share / Nearby Connections.
//!
//! - **Browsing**: discovers `_FC9F5ED42C8A._tcp.local.` peers on the LAN.
//! - **Advertising**: registers our own service so Android/ChromeOS devices can
//!   see us, for as long as the configured visibility allows.
//! - **Signal emission**: notifies clients (via D-Bus) whenever the peer list
//!   or the settings change.

use std::net::UdpSocket;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::sync::{broadcast, watch, RwLock};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use qshare_proto::dbus_iface::{PeerInfo, Settings, Visibility};
use qshare_proto::endpoint_info;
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

/// What this device should be broadcasting right now.
///
/// Pushed from the D-Bus interface whenever settings change; the discovery loop
/// rebuilds or drops its advertisement to match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advertisement {
    pub device_name: String,
    pub visibility: Visibility,
}

// ---------------------------------------------------------------------------
// mDNS service advertisement (makes us visible to Pixel / Android)
// ---------------------------------------------------------------------------

/// Build the mDNS instance name.
///
/// Quick Share clients decode this and drop any advertisement whose service-id
/// hash does not match, so the layout is not free-form:
///
/// ```text
/// byte 0      PCP (0x23)
/// bytes 1..5  our endpoint id
/// bytes 5..8  the Quick Share service-id hash
/// bytes 8..10 reserved
/// ```
fn build_instance_name(endpoint_id: [u8; 4]) -> String {
    const PCP: u8 = 0x23;
    const SERVICE_ID_HASH: [u8; 3] = [0xFC, 0x9F, 0x5E];

    let mut name = Vec::with_capacity(10);
    name.push(PCP);
    name.extend_from_slice(&endpoint_id);
    name.extend_from_slice(&SERVICE_ID_HASH);
    name.extend_from_slice(&[0x00, 0x00]);

    URL_SAFE_NO_PAD.encode(&name)
}

/// Generate an endpoint id the way real Quick Share devices do.
///
/// Nearby Connections declares `endpoint_id` as a *string*, and the devices
/// observed on the wire all use four upper-case alphanumerics — decoding their
/// instance names gives ids like "3BKH", "AJN1", "8NSZ". Four raw random bytes
/// are usually not valid UTF-8, so a peer that reads the field as text can
/// reject the advertisement outright.
fn random_endpoint_id() -> anyhow::Result<[u8; 4]> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    let mut raw = [0u8; 4];
    SystemRandom::new()
        .fill(&mut raw)
        .map_err(|_| anyhow::anyhow!("RNG failure"))?;

    let mut endpoint_id = [0u8; 4];
    for (slot, byte) in endpoint_id.iter_mut().zip(raw) {
        // The modulo bias is irrelevant for a collision-avoidance nonce.
        *slot = ALPHABET[byte as usize % ALPHABET.len()];
    }
    Ok(endpoint_id)
}

/// Describe our Quick Share service so nearby devices can find us.
///
/// Building is separate from registering: visibility decides whether this is
/// ever handed to the mDNS daemon.
fn build_service(device_name: &str, listen_port: u16) -> anyhow::Result<ServiceInfo> {
    let n_value = URL_SAFE_NO_PAD.encode(endpoint_info::encode(
        endpoint_info::DeviceType::Laptop,
        device_name,
    ));

    let endpoint_id = random_endpoint_id()?;
    let instance_name = build_instance_name(endpoint_id);

    let hostname = format!("{}.local.", device_name.replace(' ', "-").to_lowercase());
    let local_ip = get_local_ipv4().unwrap_or_else(|| "0.0.0.0".into());
    let properties = [("n".to_string(), n_value)];

    let service_info = ServiceInfo::new(
        QUICK_SHARE_MDNS_SERVICE,
        &instance_name,
        &hostname,
        local_ip.as_str(),
        listen_port,
        Some(properties.into_iter().collect()),
    )?
    .enable_addr_auto();

    debug!(
        name = %device_name,
        instance = %instance_name,
        ip = %local_ip,
        port = listen_port,
        "built Quick Share mDNS service"
    );

    Ok(service_info)
}

/// Detect the local IPv4 address by "connecting" a UDP socket to a public address.
fn get_local_ipv4() -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    Some(socket.local_addr().ok()?.ip().to_string())
}

/// Holds whichever service is currently registered with the mDNS daemon.
///
/// Registering the same instance twice just re-announces it, but the fullname
/// is needed to unregister, so the registered `ServiceInfo` is kept around.
struct Broadcast {
    registered: Option<ServiceInfo>,
}

impl Broadcast {
    fn new() -> Self {
        Self { registered: None }
    }

    /// Match the mDNS daemon's state to `advertisement`.
    fn apply(
        &mut self,
        mdns: &ServiceDaemon,
        advertisement: &Advertisement,
        listen_port: u16,
    ) -> anyhow::Result<()> {
        if !advertisement.visibility.is_advertising() {
            self.stop(mdns);
            return Ok(());
        }

        // The device name is baked into the TXT record, so a rename means a
        // fresh registration rather than an update.
        self.stop(mdns);
        let service_info = build_service(&advertisement.device_name, listen_port)?;
        mdns.register(service_info.clone())?;
        self.registered = Some(service_info);

        info!(
            name = %advertisement.device_name,
            visibility = %advertisement.visibility,
            "advertising on the local network"
        );
        Ok(())
    }

    fn stop(&mut self, mdns: &ServiceDaemon) {
        let Some(service_info) = self.registered.take() else {
            return;
        };
        // The confirmation receiver is dropped rather than waited on: blocking
        // here would stall the runtime, and the mDNS daemon processes commands
        // in order, so a re-register cannot overtake this goodbye.
        match mdns.unregister(service_info.get_fullname()) {
            Ok(_) => info!("stopped advertising on the local network"),
            Err(e) => warn!("failed to unregister the mDNS service: {e}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Device name decoding
// ---------------------------------------------------------------------------

/// Extract the device name from the base64url-encoded "n" TXT record.
///
/// Returns `None` when the record is encrypted — which is what a device set to
/// "Contacts only" advertises — or is otherwise unreadable.
fn decode_device_name_from_txt(n_value: &str) -> Option<String> {
    // Android advertises unpadded, but accept padding rather than drop a peer
    // over an encoding detail.
    let bytes = URL_SAFE_NO_PAD
        .decode(n_value)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(n_value))
        .ok()?;

    endpoint_info::decode_name(&bytes)
}

// ---------------------------------------------------------------------------
// Signal emission helpers
// ---------------------------------------------------------------------------

/// Emit the `PeersChanged` D-Bus signal with the current peer list.
async fn emit_peers_changed(dbus_conn: &zbus::Connection, state: &RwLock<DaemonState>) {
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
    if let Err(e) = crate::QShareService::peers_changed(iface_ref.signal_context(), peers).await {
        warn!("failed to emit PeersChanged signal: {e}");
    }
}

/// Emit `SettingsChanged` after the daemon has altered settings on its own.
async fn emit_settings_changed(dbus_conn: &zbus::Connection, settings: Settings) {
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
    if let Err(e) =
        crate::QShareService::settings_changed(iface_ref.signal_context(), settings).await
    {
        warn!("failed to emit SettingsChanged signal: {e}");
    }
}

/// Drop back to hidden once temporary visibility runs out.
async fn expire_temporary_visibility(
    state: &Arc<RwLock<DaemonState>>,
    dbus_conn: &zbus::Connection,
) {
    let settings = {
        let mut daemon_state = state.write().await;
        daemon_state.settings.visibility = Visibility::Hidden.to_string();
        daemon_state.publish_advertisement();
        daemon_state.settings.clone()
    };

    info!("temporary visibility expired, now hidden");
    if let Err(e) = crate::settings::save(&settings) {
        warn!("could not persist the expired visibility: {e}");
    }
    emit_settings_changed(dbus_conn, settings).await;
}

// ---------------------------------------------------------------------------
// Discovery loop
// ---------------------------------------------------------------------------

/// Run the mDNS browse loop, updating shared state as peers appear and disappear.
///
/// Also owns this device's own advertisement, following `advertisement_rx`.
pub async fn run_discovery_loop(
    state: Arc<RwLock<DaemonState>>,
    peer_tx: broadcast::Sender<DiscoveredPeer>,
    dbus_conn: zbus::Connection,
    listen_port: u16,
    mut advertisement_rx: watch::Receiver<Advertisement>,
) -> anyhow::Result<()> {
    info!(
        service_type = QUICK_SHARE_MDNS_SERVICE,
        "starting mDNS discovery"
    );

    // Create the mDNS daemon — this spawns background threads for socket I/O.
    let mdns = ServiceDaemon::new()?;
    let mut broadcast_state = Broadcast::new();

    // Apply whatever visibility we start with, then follow changes below.
    // The borrow is bound first: holding a watch guard across an await would
    // block every future send on the channel.
    let initial = advertisement_rx.borrow_and_update().clone();
    let mut expires_at =
        apply_advertisement(&mdns, &mut broadcast_state, &initial, listen_port, &state).await;

    // Begin browsing for Quick Share service advertisements. Browsing runs
    // regardless of visibility — being hidden does not stop us sending.
    let receiver = mdns.browse(QUICK_SHARE_MDNS_SERVICE)?;
    info!("mDNS browse active, listening for Quick Share devices…");

    loop {
        tokio::select! {
            // -----------------------------------------------------------------
            // Visibility or device name changed.
            // -----------------------------------------------------------------
            changed = advertisement_rx.changed() => {
                if changed.is_err() {
                    debug!("advertisement channel closed, stopping discovery");
                    break;
                }
                let advertisement = advertisement_rx.borrow_and_update().clone();
                expires_at = apply_advertisement(
                    &mdns,
                    &mut broadcast_state,
                    &advertisement,
                    listen_port,
                    &state,
                )
                .await;
            }

            // -----------------------------------------------------------------
            // Temporary visibility ran out.
            // -----------------------------------------------------------------
            _ = tokio::time::sleep_until(expires_at.unwrap_or_else(Instant::now)),
                if expires_at.is_some() =>
            {
                expires_at = None;
                expire_temporary_visibility(&state, &dbus_conn).await;
            }

            // -----------------------------------------------------------------
            // An mDNS event arrived.
            // -----------------------------------------------------------------
            event = receiver.recv_async() => {
                let Ok(event) = event else {
                    warn!("mDNS receiver channel closed");
                    break;
                };
                handle_event(event, &state, &peer_tx, &dbus_conn).await;
            }
        }
    }

    broadcast_state.stop(&mdns);
    mdns.shutdown()?;
    info!("mDNS discovery stopped");
    Ok(())
}

/// Apply an advertisement and work out when it lapses, if ever.
async fn apply_advertisement(
    mdns: &ServiceDaemon,
    broadcast_state: &mut Broadcast,
    advertisement: &Advertisement,
    listen_port: u16,
    state: &Arc<RwLock<DaemonState>>,
) -> Option<Instant> {
    if let Err(e) = broadcast_state.apply(mdns, advertisement, listen_port) {
        warn!("failed to apply the mDNS advertisement: {e}");
    }

    if advertisement.visibility != Visibility::Temporary {
        return None;
    }

    let seconds = state
        .read()
        .await
        .settings
        .temporary_visibility_seconds
        .max(1);
    info!(seconds, "visible temporarily");
    Some(Instant::now() + Duration::from_secs(u64::from(seconds)))
}

/// Fold a single mDNS event into shared state.
async fn handle_event(
    event: ServiceEvent,
    state: &Arc<RwLock<DaemonState>>,
    peer_tx: &broadcast::Sender<DiscoveredPeer>,
    dbus_conn: &zbus::Connection,
) {
    match event {
        // ---------------------------------------------------------------
        // A service instance has been fully resolved.
        // ---------------------------------------------------------------
        ServiceEvent::ServiceResolved(info) => {
            let peer_id = info.get_fullname().to_string();

            let device_name = match info
                .get_properties()
                .iter()
                .find(|p| p.key() == "n")
                .and_then(|p| decode_device_name_from_txt(p.val_str()))
            {
                Some(name) => name,
                None => {
                    debug!(peer_id = %peer_id, "ignoring peer with encrypted/unresolvable name");
                    return;
                }
            };

            // Prefer the first IPv4 address; fall back to any address. The
            // scope id on a link-local IPv6 would not survive the round trip
            // through the string we hand out, so IPv4 is the useful one.
            let address = info
                .get_addresses()
                .iter()
                .find(|a| a.is_ipv4())
                .or_else(|| info.get_addresses().iter().next())
                .map(|a| a.to_ip_addr().to_string())
                .unwrap_or_default();

            let peer_info = PeerInfo {
                peer_id: peer_id.clone(),
                device_name: device_name.clone(),
                address: address.clone(),
                port: info.get_port(),
            };

            info!(
                peer_id = %peer_id,
                device = %device_name,
                addr = %address,
                port = peer_info.port,
                "discovered Quick Share peer"
            );

            state
                .write()
                .await
                .peers
                .insert(peer_id, peer_info.clone());

            let _ = peer_tx.send(DiscoveredPeer::Found(peer_info));
            emit_peers_changed(dbus_conn, state).await;
        }

        // ---------------------------------------------------------------
        // A previously-resolved service instance has disappeared.
        // ---------------------------------------------------------------
        ServiceEvent::ServiceRemoved(_, fullname) => {
            info!(peer_id = %fullname, "Quick Share peer left");

            state.write().await.peers.remove(&fullname);
            let _ = peer_tx.send(DiscoveredPeer::Lost { peer_id: fullname });
            emit_peers_changed(dbus_conn, state).await;
        }

        // ---------------------------------------------------------------
        // Informational events.
        // ---------------------------------------------------------------
        ServiceEvent::SearchStarted(service_type) => {
            debug!(service_type, "mDNS search started");
        }
        ServiceEvent::ServiceFound(service_type, instance) => {
            debug!(service_type, instance, "mDNS service found (resolving…)");
        }
        other => debug!(?other, "mDNS event"),
    }
}
