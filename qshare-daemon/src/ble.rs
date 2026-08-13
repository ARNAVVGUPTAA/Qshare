use bluer::{adv::Advertisement, Session, UuidExt};
use std::collections::BTreeMap;
use tracing::{info, warn};

pub async fn run_ble_advertiser() -> anyhow::Result<()> {
    info!("Starting BLE advertiser to wake up nearby Android devices...");

    let session = Session::new().await?;
    let adapter = session.default_adapter().await?;

    if !adapter.is_powered().await? {
        warn!("Bluetooth adapter is not powered on!");
        adapter.set_powered(true).await?;
    }

    // Nearby Share / Fast Pair Service UUID
    let uuid = uuid::Uuid::from_u16(0xFE2C);

    let mut service_data = BTreeMap::new();
    
    // Quick Share V2 Endpoint Info format for BLE.
    // Must fit within BLE advertisement limits.
    let header: [u8; 17] = [
        0x32, 0x61, 0xaa, 0xf1, 0xeb, 0x45, 0x1b, 0xbb, 
        0x3b, 0x83, 0x40, 0xfb, 0xf2, 0x25, 0x72, 0x7d, 0xba
    ];
    let short_name = "QShare"; // short enough to avoid BLE truncation
    let mut payload = Vec::with_capacity(17 + 1 + short_name.len());
    payload.extend_from_slice(&header);
    payload.push(short_name.len() as u8);
    payload.extend_from_slice(short_name.as_bytes());
    
    service_data.insert(uuid, payload);

    let le_advertisement = Advertisement {
        advertisement_type: bluer::adv::Type::Peripheral,
        service_uuids: vec![uuid].into_iter().collect(),
        service_data,
        discoverable: Some(true),
        local_name: Some("QShare Linux".to_string()),
        ..Default::default()
    };

    let _adv_handle = adapter.advertise(le_advertisement).await?;

    info!("BLE advertisement active (Service UUID: {:?})", uuid);

    // Keep the advertisement running forever
    std::future::pending::<()>().await;

    Ok(())
}
