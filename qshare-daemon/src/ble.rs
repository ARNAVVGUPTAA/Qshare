//! BLE advertisement.
//!
//! Android sometimes misses the mDNS record if the service was already running
//! when Quick Share started discovering. A BLE beacon on the Fast Pair UUID
//! nudges nearby phones into looking. It follows the same visibility as mDNS —
//! being hidden on one transport and broadcasting on the other would be a lie.

use std::collections::BTreeMap;

use bluer::{adv::Advertisement as BluerAdvertisement, Session, UuidExt};
use tokio::sync::watch;
use tracing::{info, warn};

use qshare_proto::endpoint_info::{self, DeviceType};

use crate::discovery::Advertisement;

/// Fast Pair / Nearby Share service UUID.
const NEARBY_SHARE_UUID: u16 = 0xFE2C;

pub async fn run_ble_advertiser(
    mut advertisement_rx: watch::Receiver<Advertisement>,
) -> anyhow::Result<()> {
    info!("starting BLE advertiser");

    let session = Session::new().await?;
    let adapter = session.default_adapter().await?;

    if !adapter.is_powered().await? {
        warn!("Bluetooth adapter is not powered on");
        adapter.set_powered(true).await?;
    }

    // Dropping the handle is what stops an advertisement.
    let mut handle = None;

    loop {
        let advertisement = advertisement_rx.borrow_and_update().clone();

        if advertisement.visibility.is_advertising() {
            match adapter.advertise(build(&advertisement)).await {
                Ok(new_handle) => {
                    handle = Some(new_handle);
                    info!(
                        name = %advertisement.device_name,
                        "BLE advertisement active"
                    );
                }
                Err(e) => {
                    handle = None;
                    warn!("could not start the BLE advertisement: {e}");
                }
            }
        } else if handle.take().is_some() {
            info!("BLE advertisement stopped");
        }

        if advertisement_rx.changed().await.is_err() {
            break;
        }
    }

    Ok(())
}

fn build(advertisement: &Advertisement) -> BluerAdvertisement {
    let uuid = uuid::Uuid::from_u16(NEARBY_SHARE_UUID);

    // A BLE advertisement has roughly 31 bytes to spend and the endpoint info
    // header already takes 18, so the name here is deliberately short rather
    // than the full device name.
    let mut service_data = BTreeMap::new();
    service_data.insert(uuid, endpoint_info::encode(DeviceType::Laptop, "QShare"));

    BluerAdvertisement {
        advertisement_type: bluer::adv::Type::Peripheral,
        service_uuids: vec![uuid].into_iter().collect(),
        service_data,
        discoverable: Some(true),
        local_name: Some(advertisement.device_name.clone()),
        ..Default::default()
    }
}
