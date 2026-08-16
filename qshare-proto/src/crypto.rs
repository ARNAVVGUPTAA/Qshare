//! Cryptographic scaffolding for the Nearby Connections transport layer.
//!
//! ## UKEY2 Key Exchange
//!
//! UKEY2 is the Diffie-Hellman key agreement protocol used by Nearby Connections
//! to establish a shared secret between two devices. The flow:
//!
//! 1. **Client → Server**: `ClientInit` (P-256 public key commitment)
//! 2. **Server → Client**: `ServerInit` (P-256 public key)
//! 3. **Client → Server**: `ClientFinished` (P-256 public key, completing the exchange)
//! 4. Both sides derive the shared secret via ECDH + HKDF-SHA256.
//!
//! ## AES-256-GCM Payload Encryption
//!
//! After UKEY2 completes, all subsequent frames are encrypted with AES-256-GCM
//! using keys derived from the shared secret.

use crate::ukey::{
    ukey2_client_init::CipherCommitment, ukey2_message::Type as MsgType, Ukey2ClientFinished,
    Ukey2ClientInit, Ukey2HandshakeCipher, Ukey2Message, Ukey2ServerInit,
};
use prost::Message;
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, ECDH_P256};
use ring::digest::{Context, SHA512};
use ring::hkdf::{self, HKDF_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use thiserror::Error;
use libaes::Cipher;
use hmac::{Hmac, Mac, KeyInit};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("UKEY2 handshake failed: {0}")]
    HandshakeFailed(String),

    #[error("encryption error: {0}")]
    EncryptionError(String),

    #[error("decryption error: {0}")]
    DecryptionError(String),

    #[error("invalid state transition: expected {expected}, got {actual}")]
    InvalidState {
        expected: &'static str,
        actual: &'static str,
    },

    #[error("key derivation failed: {0}")]
    KeyDerivation(String),
}

pub type Result<T> = std::result::Result<T, CryptoError>;

// ---------------------------------------------------------------------------
// UKEY2 handshake state machine
// ---------------------------------------------------------------------------

/// Which side of the handshake we are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

/// States of the UKEY2 handshake.
pub enum Ukey2State {
    Initial,

    AwaitingServerInit {
        private_key: EphemeralPrivateKey,
        client_init_msg: Vec<u8>,
        client_finished_msg: Vec<u8>,
    },

    AwaitingClientFinished {
        private_key: EphemeralPrivateKey,
        client_commitment: Vec<u8>,
        client_init_msg: Vec<u8>,
        server_init_msg: Vec<u8>,
    },

    Complete {
        shared_secret: Vec<u8>,
        client_init_msg: Vec<u8>,
        server_init_msg: Vec<u8>,
    },

    Failed(String),
}

pub struct Ukey2Handshake {
    role: Role,
    state: Ukey2State,
    rng: SystemRandom,
}

/// Encode an EC coordinate the way Java's `BigInteger.toByteArray()` does:
/// big-endian, with a leading zero byte when the top bit is set so the peer
/// never reads the value as negative.
fn encode_point(coordinate: &[u8]) -> Vec<u8> {
    let mut encoded = coordinate.to_vec();
    if encoded.first().map_or(false, |first| *first >= 0x80) {
        encoded.insert(0, 0x00);
    }
    encoded
}

/// Rebuild an uncompressed SEC1 point (`0x04 || X || Y`) from the signed
/// big-endian coordinates carried inside a `GenericPublicKey`.
///
/// Coordinates arrive with either a sign byte prepended or leading zeroes
/// stripped, so each one is trimmed or left-padded back to exactly 32 bytes.
fn decode_point(x: &[u8], y: &[u8]) -> Vec<u8> {
    let mut point = Vec::with_capacity(65);
    point.push(0x04);
    for coordinate in [x, y] {
        if coordinate.len() > 32 {
            point.extend_from_slice(&coordinate[coordinate.len() - 32..]);
        } else {
            point.extend(std::iter::repeat(0).take(32 - coordinate.len()));
            point.extend_from_slice(coordinate);
        }
    }
    point
}

impl Ukey2Handshake {
    pub fn new(role: Role) -> Result<Self> {
        Ok(Self {
            role,
            state: Ukey2State::Initial,
            rng: SystemRandom::new(),
        })
    }

    /// (Initiator) Generate the ClientInit message.
    pub fn create_client_init(&mut self) -> Result<Vec<u8>> {
        if self.role != Role::Initiator {
            return Err(CryptoError::HandshakeFailed(
                "create_client_init requires the initiator role".into(),
            ));
        }

        let private_key = EphemeralPrivateKey::generate(&ECDH_P256, &self.rng)
            .map_err(|_| CryptoError::HandshakeFailed("Failed to generate private key".into()))?;
        
        let public_key = private_key.compute_public_key()
            .map_err(|_| CryptoError::HandshakeFailed("Failed to compute public key".into()))?;
        let pk_bytes: &[u8] = public_key.as_ref();

        // 1. Construct our ClientFinished message first
        let generic_our_pubkey = crate::ukey::GenericPublicKey {
            r#type: crate::ukey::PublicKeyType::EcP256 as i32,
            ec_p256_public_key: Some(crate::ukey::EcP256PublicKey {
                x: encode_point(&pk_bytes[1..33]),
                y: encode_point(&pk_bytes[33..65]),
            }),
        };
        let mut generic_buf = Vec::new();
        generic_our_pubkey.encode(&mut generic_buf)
            .map_err(|_| CryptoError::HandshakeFailed("Encode generic pubkey failed".into()))?;

        let client_finished = Ukey2ClientFinished {
            public_key: Some(generic_buf),
        };

        let mut client_finished_buf = Vec::new();
        client_finished.encode(&mut client_finished_buf)
            .map_err(|_| CryptoError::HandshakeFailed("Encode client_finished failed".into()))?;

        let out_msg = Ukey2Message {
            message_type: Some(MsgType::ClientFinish as i32),
            message_data: Some(client_finished_buf),
        };

        let mut client_finished_msg = Vec::new();
        out_msg.encode(&mut client_finished_msg)
            .map_err(|_| CryptoError::HandshakeFailed("Encode out_msg failed".into()))?;

        // 2. The commitment is SHA512 of the encoded Ukey2Message containing ClientFinished.
        let mut ctx = Context::new(&SHA512);
        ctx.update(&client_finished_msg);
        let commitment = ctx.finish();

        let mut random_bytes = [0u8; 32];
        self.rng.fill(&mut random_bytes).map_err(|_| CryptoError::HandshakeFailed("RNG failed".into()))?;

        let client_init = Ukey2ClientInit {
            version: Some(1),
            random: Some(random_bytes.to_vec()),
            cipher_commitments: vec![CipherCommitment {
                handshake_cipher: Some(Ukey2HandshakeCipher::P256Sha512 as i32),
                commitment: Some(commitment.as_ref().to_vec()),
            }],
            next_protocol: Some("AES_256_CBC-HMAC_SHA256".to_string()),
        };

        let mut client_init_buf = Vec::new();
        client_init.encode(&mut client_init_buf)
            .map_err(|_| CryptoError::HandshakeFailed("Encode client_init failed".into()))?;

        let msg = Ukey2Message {
            message_type: Some(MsgType::ClientInit as i32),
            message_data: Some(client_init_buf),
        };

        let mut msg_buf = Vec::new();
        msg.encode(&mut msg_buf)
            .map_err(|_| CryptoError::HandshakeFailed("Encode ukey2 message failed".into()))?;

        self.state = Ukey2State::AwaitingServerInit { 
            private_key,
            client_init_msg: msg_buf.clone(),
            client_finished_msg 
        };

        Ok(msg_buf)
    }

    /// (Responder) Process a received ClientInit and produce the ServerInit to
    /// send back.
    ///
    /// `client_init_msg` must be the exact bytes read off the wire — they are
    /// retained verbatim because the session keys are derived over them.
    pub fn process_client_init(&mut self, client_init_msg: &[u8]) -> Result<Vec<u8>> {
        if self.role != Role::Responder {
            return Err(CryptoError::HandshakeFailed(
                "process_client_init requires the responder role".into(),
            ));
        }

        let msg = Ukey2Message::decode(client_init_msg)
            .map_err(|e| CryptoError::HandshakeFailed(format!("decode Ukey2Message: {e}")))?;

        if msg.message_type != Some(MsgType::ClientInit as i32) {
            return Err(CryptoError::HandshakeFailed(format!(
                "expected ClientInit, got message_type {:?}",
                msg.message_type
            )));
        }

        let client_init = Ukey2ClientInit::decode(msg.message_data.as_deref().unwrap_or(&[]))
            .map_err(|e| CryptoError::HandshakeFailed(format!("decode Ukey2ClientInit: {e}")))?;

        if client_init.version != Some(1) {
            return Err(CryptoError::HandshakeFailed(format!(
                "unsupported UKEY2 version {:?}",
                client_init.version
            )));
        }

        if client_init.random.as_deref().map_or(0, |r| r.len()) != 32 {
            return Err(CryptoError::HandshakeFailed(
                "ClientInit random must be 32 bytes".into(),
            ));
        }

        // We only speak P-256/SHA-512; the peer offers a commitment per cipher.
        let client_commitment = client_init
            .cipher_commitments
            .iter()
            .find(|c| c.handshake_cipher == Some(Ukey2HandshakeCipher::P256Sha512 as i32))
            .and_then(|c| c.commitment.clone())
            .ok_or_else(|| {
                CryptoError::HandshakeFailed("peer offered no P256_SHA512 commitment".into())
            })?;

        if client_init.next_protocol.as_deref() != Some("AES_256_CBC-HMAC_SHA256") {
            return Err(CryptoError::HandshakeFailed(format!(
                "unsupported next_protocol {:?}",
                client_init.next_protocol
            )));
        }

        let private_key = EphemeralPrivateKey::generate(&ECDH_P256, &self.rng)
            .map_err(|_| CryptoError::HandshakeFailed("failed to generate private key".into()))?;
        let public_key = private_key
            .compute_public_key()
            .map_err(|_| CryptoError::HandshakeFailed("failed to compute public key".into()))?;
        let pk_bytes: &[u8] = public_key.as_ref();

        let generic_public_key = crate::ukey::GenericPublicKey {
            r#type: crate::ukey::PublicKeyType::EcP256 as i32,
            ec_p256_public_key: Some(crate::ukey::EcP256PublicKey {
                x: encode_point(&pk_bytes[1..33]),
                y: encode_point(&pk_bytes[33..65]),
            }),
        };

        let mut random_bytes = [0u8; 32];
        self.rng
            .fill(&mut random_bytes)
            .map_err(|_| CryptoError::HandshakeFailed("RNG failed".into()))?;

        let server_init = Ukey2ServerInit {
            version: Some(1),
            random: Some(random_bytes.to_vec()),
            handshake_cipher: Some(Ukey2HandshakeCipher::P256Sha512 as i32),
            public_key: Some(generic_public_key.encode_to_vec()),
        };

        let server_init_msg = Ukey2Message {
            message_type: Some(MsgType::ServerInit as i32),
            message_data: Some(server_init.encode_to_vec()),
        }
        .encode_to_vec();

        self.state = Ukey2State::AwaitingClientFinished {
            private_key,
            client_commitment,
            client_init_msg: client_init_msg.to_vec(),
            server_init_msg: server_init_msg.clone(),
        };

        Ok(server_init_msg)
    }

    pub fn process_server_init(&mut self, server_init_msg: &[u8]) -> Result<Vec<u8>> {
        if self.role != Role::Initiator {
            return Err(CryptoError::HandshakeFailed(
                "process_server_init requires the initiator role".into(),
            ));
        }

        let msg = Ukey2Message::decode(server_init_msg)
            .map_err(|_| CryptoError::HandshakeFailed("Decode ukey2 message failed".into()))?;
            
        if msg.message_type != Some(MsgType::ServerInit as i32) {
            return Err(CryptoError::HandshakeFailed("Expected ServerInit".into()));
        }

        let server_init = Ukey2ServerInit::decode(msg.message_data.as_deref().unwrap_or(&[]))
            .map_err(|_| CryptoError::HandshakeFailed("Decode server_init failed".into()))?;

        let peer_public_key_bytes = server_init.public_key
            .ok_or_else(|| CryptoError::HandshakeFailed("ServerInit missing public key".into()))?;

        let generic_pubkey = crate::ukey::GenericPublicKey::decode(&peer_public_key_bytes[..])
            .map_err(|_| CryptoError::HandshakeFailed("Decode generic public key failed".into()))?;
            
        let ec_pubkey = generic_pubkey.ec_p256_public_key
            .ok_or_else(|| CryptoError::HandshakeFailed("Missing ec_p256_public_key".into()))?;

        let raw_peer_pubkey = decode_point(&ec_pubkey.x, &ec_pubkey.y);

        let state = std::mem::replace(&mut self.state, Ukey2State::Failed("Invalid transition".into()));
        let (private_key, client_init_msg, client_finished_msg) = match state {
            Ukey2State::AwaitingServerInit { private_key, client_init_msg, client_finished_msg } => {
                (private_key, client_init_msg, client_finished_msg)
            }
            _ => return Err(CryptoError::InvalidState { expected: "AwaitingServerInit", actual: "Other" }),
        };

        let peer_public_key = UnparsedPublicKey::new(&ECDH_P256, &raw_peer_pubkey);
        let shared_secret = agreement::agree_ephemeral(
            private_key,
            &peer_public_key,
            |key_material| key_material.to_vec(),
        ).map_err(|_| CryptoError::HandshakeFailed("ECDH agreement failed".into()))?;

        self.state = Ukey2State::Complete { 
            shared_secret,
            client_init_msg,
            server_init_msg: server_init_msg.to_vec(),
        };

        // We already constructed and hashed client_finished_msg in create_client_init.
        Ok(client_finished_msg)
    }

    /// (Responder) Process a received ClientFinished, completing the handshake.
    ///
    /// `client_finished_msg` must be the exact bytes read off the wire: the
    /// commitment the peer sent in ClientInit is a SHA-512 over them, and
    /// verifying it is what stops an attacker swapping in their own public key.
    pub fn process_client_finished(&mut self, client_finished_msg: &[u8]) -> Result<()> {
        if self.role != Role::Responder {
            return Err(CryptoError::HandshakeFailed(
                "process_client_finished requires the responder role".into(),
            ));
        }

        let state = std::mem::replace(
            &mut self.state,
            Ukey2State::Failed("invalid transition".into()),
        );
        let (private_key, client_commitment, client_init_msg, server_init_msg) = match state {
            Ukey2State::AwaitingClientFinished {
                private_key,
                client_commitment,
                client_init_msg,
                server_init_msg,
            } => (
                private_key,
                client_commitment,
                client_init_msg,
                server_init_msg,
            ),
            _ => {
                return Err(CryptoError::InvalidState {
                    expected: "AwaitingClientFinished",
                    actual: "other",
                })
            }
        };

        let mut ctx = Context::new(&SHA512);
        ctx.update(client_finished_msg);
        if ctx.finish().as_ref() != client_commitment.as_slice() {
            return Err(CryptoError::HandshakeFailed(
                "ClientFinished does not match the committed hash".into(),
            ));
        }

        let msg = Ukey2Message::decode(client_finished_msg)
            .map_err(|e| CryptoError::HandshakeFailed(format!("decode Ukey2Message: {e}")))?;

        if msg.message_type != Some(MsgType::ClientFinish as i32) {
            return Err(CryptoError::HandshakeFailed(format!(
                "expected ClientFinish, got message_type {:?}",
                msg.message_type
            )));
        }

        let client_finished = Ukey2ClientFinished::decode(msg.message_data.as_deref().unwrap_or(&[]))
            .map_err(|e| CryptoError::HandshakeFailed(format!("decode Ukey2ClientFinished: {e}")))?;

        let peer_public_key_bytes = client_finished.public_key.ok_or_else(|| {
            CryptoError::HandshakeFailed("ClientFinished missing public key".into())
        })?;

        let generic_pubkey = crate::ukey::GenericPublicKey::decode(&peer_public_key_bytes[..])
            .map_err(|e| CryptoError::HandshakeFailed(format!("decode GenericPublicKey: {e}")))?;

        let ec_pubkey = generic_pubkey.ec_p256_public_key.ok_or_else(|| {
            CryptoError::HandshakeFailed("peer public key is not EC P-256".into())
        })?;

        let raw_peer_pubkey = decode_point(&ec_pubkey.x, &ec_pubkey.y);
        let peer_public_key = UnparsedPublicKey::new(&ECDH_P256, &raw_peer_pubkey);
        let shared_secret = agreement::agree_ephemeral(private_key, &peer_public_key, |key_material| {
            key_material.to_vec()
        })
        .map_err(|_| CryptoError::HandshakeFailed("ECDH agreement failed".into()))?;

        self.state = Ukey2State::Complete {
            shared_secret,
            client_init_msg,
            server_init_msg,
        };

        Ok(())
    }

    /// Consume the completed handshake and produce a [`SecureSession`]
    pub fn into_secure_session(self) -> Result<SecureSession> {
        match self.state {
            Ukey2State::Complete { shared_secret, client_init_msg, server_init_msg } => {
                SecureSession::from_shared_secret(&shared_secret, &client_init_msg, &server_init_msg, self.role)
            }
            _ => Err(CryptoError::InvalidState {
                expected: "Complete",
                actual: "non-Complete",
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// Secure session — AES-256-CBC encrypt / decrypt
// ---------------------------------------------------------------------------

pub struct SecureSession {
    encrypt_key: [u8; 32],
    decrypt_key: [u8; 32],
    send_hmac_key: [u8; 32],
    recv_hmac_key: [u8; 32],
    send_seq: u32,
    recv_seq: u32,
}

fn hkdf_extract_expand(
    salt: &[u8],
    input: &[u8],
    info: &[u8],
) -> Result<[u8; 32]> {
    let prk = hkdf::Salt::new(HKDF_SHA256, salt).extract(input);
    let mut okm = [0u8; 32];
    prk.expand(&[info], HKDF_SHA256)
        .map_err(|_| CryptoError::KeyDerivation("HKDF expand failed".into()))?
        .fill(&mut okm)
        .map_err(|_| CryptoError::KeyDerivation("HKDF fill failed".into()))?;
    Ok(okm)
}

impl SecureSession {
    fn from_shared_secret(
        shared_secret: &[u8],
        client_init_msg: &[u8],
        server_init_msg: &[u8],
        role: Role,
    ) -> Result<Self> {
        use sha2::Digest;
        
        // Nearby Connections 2nd stage derivation
        let mut ukey_info = Vec::new();
        ukey_info.extend_from_slice(client_init_msg);
        ukey_info.extend_from_slice(server_init_msg);
        
        let derived_secret = Sha256::digest(shared_secret); // Wait, rquickshare hashes the DH secret!
        
        let next_secret = hkdf_extract_expand(b"UKEY2 v1 next", &derived_secret, &ukey_info)?;
        
        let salt = hex::decode("82AA55A0D397F88346CA1CEE8D3909B95F13FA7DEB1D4AB38376B8256DA85510").unwrap();
        let d2d_client = hkdf_extract_expand(&salt, &next_secret, b"client")?;
        let d2d_server = hkdf_extract_expand(&salt, &next_secret, b"server")?;
        
        let key_salt = hex::decode("BF9D2A53C63616D75DB0A7165B91C1EF73E537F2427405FA23610A4BE657642E").unwrap();
        let client_key = hkdf_extract_expand(&key_salt, &d2d_client, b"ENC:2")?;
        let client_hmac_key = hkdf_extract_expand(&key_salt, &d2d_client, b"SIG:1")?;
        let server_key = hkdf_extract_expand(&key_salt, &d2d_server, b"ENC:2")?;
        let server_hmac_key = hkdf_extract_expand(&key_salt, &d2d_server, b"SIG:1")?;
        
        let (encrypt_key, decrypt_key, send_hmac_key, recv_hmac_key) = match role {
            Role::Initiator => (client_key, server_key, client_hmac_key, server_hmac_key),
            Role::Responder => (server_key, client_key, server_hmac_key, client_hmac_key),
        };

        Ok(Self {
            encrypt_key,
            decrypt_key,
            send_hmac_key,
            recv_hmac_key,
            send_seq: 1,
            recv_seq: 1,
        })
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        use prost::Message;
        use crate::securemessage::{SecureMessage, HeaderAndBody, EncScheme, SigScheme};
        use crate::securegcm::{DeviceToDeviceMessage, Type, GcmMetadata};

        let seq = self.send_seq;
        self.send_seq += 1;

        let d2d_msg = DeviceToDeviceMessage {
            sequence_number: Some(seq as i32),
            message: Some(plaintext.to_vec()),
        };
        let d2d_data = d2d_msg.encode_to_vec();

        let mut iv = [0u8; 16];
        SystemRandom::new().fill(&mut iv).unwrap();

        let mut cipher = Cipher::new_256(&self.encrypt_key);
        cipher.set_auto_padding(true);
        let encrypted = cipher.cbc_encrypt(&iv, &d2d_data);

        let hb = HeaderAndBody {
            body: encrypted,
            header: crate::securemessage::Header {
                encryption_scheme: EncScheme::Aes256Cbc as i32,
                signature_scheme: SigScheme::HmacSha256 as i32,
                iv: Some(iv.to_vec()),
                public_metadata: Some(
                    GcmMetadata {
                        r#type: Type::DeviceToDeviceMessage as i32,
                        version: Some(1),
                    }.encode_to_vec()
                ),
                ..Default::default()
            },
        };

        let hb_data = hb.encode_to_vec();

        let mut hmac = HmacSha256::new_from_slice(&self.send_hmac_key).unwrap();
        hmac.update(&hb_data);
        let signature = hmac.finalize().into_bytes().to_vec();

        let smsg = SecureMessage {
            header_and_body: hb_data,
            signature,
        };

        Ok(smsg.encode_to_vec())
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        use prost::Message;
        use crate::securemessage::{SecureMessage, HeaderAndBody};
        use crate::securegcm::DeviceToDeviceMessage;

        let smsg = SecureMessage::decode(ciphertext)
            .map_err(|e| CryptoError::DecryptionError(e.to_string()))?;

        let mut hmac = HmacSha256::new_from_slice(&self.recv_hmac_key).unwrap();
        hmac.update(&smsg.header_and_body);
        if hmac.finalize().into_bytes().as_slice() != smsg.signature.as_slice() {
            return Err(CryptoError::DecryptionError("HMAC verification failed".into()));
        }

        let hb = HeaderAndBody::decode(smsg.header_and_body.as_slice())
            .map_err(|e| CryptoError::DecryptionError(e.to_string()))?;

        let iv = hb.header.iv.ok_or_else(|| CryptoError::DecryptionError("Missing IV".into()))?;
        if iv.len() != 16 {
            return Err(CryptoError::DecryptionError("Invalid IV length".into()));
        }
        let mut iv_arr = [0u8; 16];
        iv_arr.copy_from_slice(&iv);
        
        let mut cipher = Cipher::new_256(&self.decrypt_key);
        cipher.set_auto_padding(true);
        let decrypted = cipher.cbc_decrypt(&iv_arr, &hb.body);

        let d2d_msg = DeviceToDeviceMessage::decode(decrypted.as_slice())
            .map_err(|e| CryptoError::DecryptionError(e.to_string()))?;

        if d2d_msg.sequence_number.unwrap_or(0) != self.recv_seq as i32 {
            return Err(CryptoError::DecryptionError("Sequence number mismatch".into()));
        }
        self.recv_seq += 1;

        Ok(d2d_msg.message.unwrap_or_default())
    }
}

#[cfg(test)]
mod test {
    use libaes::Cipher;
    #[test]
    fn test_padding() {
        let key = [1u8; 32];
        let mut cipher = Cipher::new_256(&key);
        cipher.set_auto_padding(true);
        let iv = [0u8; 16];
        let encrypted = cipher.cbc_encrypt(&iv, &[1, 2, 3]);
        assert_eq!(encrypted.len(), 16);
    }
}
