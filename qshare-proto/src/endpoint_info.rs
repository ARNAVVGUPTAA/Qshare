//! Quick Share "endpoint info" — the small binary blob that advertises a
//! device's name and type.
//!
//! The same layout is used in three places:
//! - the `n` TXT record of the mDNS advertisement (base64url, unpadded)
//! - the BLE service data for `0xFE2C`
//! - `ConnectionRequestFrame.endpoint_info` on the wire
//!
//! ```text
//! byte 0       version(3 bits) | visibility(1 bit) | device type(3 bits) | reserved(1 bit)
//! bytes 1..17  16 salt bytes, which neither side reads
//! byte 17      length of the device name, in bytes
//! bytes 18..   device name, UTF-8
//! ```

use ring::rand::{SecureRandom, SystemRandom};

/// Offset of the device name; everything before it is fixed-size header.
pub const NAME_OFFSET: usize = 18;

/// The device classes Quick Share knows about. The value is what goes on the
/// wire, so the discriminants are not arbitrary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceType {
    Unknown = 0,
    Phone = 1,
    Tablet = 2,
    Laptop = 3,
}

impl DeviceType {
    fn from_bits(bits: u8) -> Self {
        match bits {
            1 => DeviceType::Phone,
            2 => DeviceType::Tablet,
            3 => DeviceType::Laptop,
            _ => DeviceType::Unknown,
        }
    }
}

/// Build the endpoint info blob advertised for this device.
pub fn encode(device_type: DeviceType, device_name: &str) -> Vec<u8> {
    // The length is a single byte, so trim to the last whole character that fits.
    let mut end = device_name.len().min(255);
    while end > 0 && !device_name.is_char_boundary(end) {
        end -= 1;
    }
    let name = &device_name.as_bytes()[..end];

    let mut info = Vec::with_capacity(NAME_OFFSET + name.len());
    info.push((device_type as u8) << 1);

    // Salt. A RNG failure here costs nothing — neither side reads these bytes.
    let mut salt = [0u8; 16];
    let _ = SystemRandom::new().fill(&mut salt);
    info.extend_from_slice(&salt);

    info.push(name.len() as u8);
    info.extend_from_slice(name);
    info
}

/// Read the device name out of an endpoint info blob.
///
/// Returns `None` when the blob is truncated, or when the name is not UTF-8 —
/// which is also what an encrypted advertisement from a "Contacts only" device
/// looks like from the outside.
pub fn decode_name(info: &[u8]) -> Option<String> {
    let name_len = *info.get(NAME_OFFSET - 1)? as usize;
    let name = info.get(NAME_OFFSET..NAME_OFFSET + name_len)?;
    String::from_utf8(name.to_vec()).ok()
}

/// Read the device class out of an endpoint info blob.
pub fn decode_device_type(info: &[u8]) -> DeviceType {
    DeviceType::from_bits(info.first().map_or(0, |first| (first >> 1) & 0x7))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_name_and_type() {
        let info = encode(DeviceType::Laptop, "Workshop Laptop");
        assert_eq!(decode_name(&info).as_deref(), Some("Workshop Laptop"));
        assert_eq!(decode_device_type(&info), DeviceType::Laptop);
    }

    #[test]
    fn rejects_a_truncated_blob() {
        let info = encode(DeviceType::Phone, "Pixel");
        assert_eq!(decode_name(&info[..NAME_OFFSET + 2]), None);
        assert_eq!(decode_name(&[]), None);
    }

    #[test]
    fn keeps_names_on_a_character_boundary() {
        let long_name = "é".repeat(200);
        let info = encode(DeviceType::Laptop, &long_name);
        let decoded = decode_name(&info).expect("name should still be valid UTF-8");
        assert!(long_name.starts_with(&decoded));
        assert!(decoded.len() <= 255);
    }
}
