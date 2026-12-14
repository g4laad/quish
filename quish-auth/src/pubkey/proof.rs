//! Tagged user proof v1. The wire layout and independent vector are in README.md.
use base64::prelude::{BASE64_STANDARD, Engine};
use p384::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::{Signer, Verifier},
};
use ssh_key::public::EcdsaPublicKey;

// '~' is a Bearer character outside both standard base64 and compact JWTs.
pub(crate) const PREFIX: &str = "qpk~";
const DOMAIN: &[u8] = b"quish-user-proof\0";
const VERSION: u8 = 1;
const P384: u8 = 1;
const POINT_LEN: usize = 97;
const SIGNATURE_LEN: usize = 96;
const MAX_BYTES: usize = 3 + u8::MAX as usize + POINT_LEN + 8 + SIGNATURE_LEN;

pub struct Proof {
    pub(super) username: String,
    pub(super) timestamp: u64,
    pub(super) key: EcdsaPublicKey,
    signature: Signature,
}

fn message(username: &str, point: &[u8], timestamp: u64, binding: &[u8; 32]) -> Vec<u8> {
    let mut bytes =
        Vec::with_capacity(DOMAIN.len() + 3 + username.len() + POINT_LEN + 8 + SIGNATURE_LEN);
    bytes.extend_from_slice(DOMAIN);
    bytes.extend_from_slice(&[VERSION, P384, username.len() as u8]);
    bytes.extend_from_slice(username.as_bytes());
    bytes.extend_from_slice(point);
    bytes.extend_from_slice(&timestamp.to_be_bytes());
    bytes.extend_from_slice(binding);
    bytes
}

fn valid_username(name: &str) -> bool {
    (1..=255).contains(&name.len()) && !name.contains('\0')
}

pub(super) fn sign(
    private: &[u8],
    public: &[u8],
    username: &str,
    binding: &[u8; 32],
    timestamp: u64,
) -> anyhow::Result<String> {
    anyhow::ensure!(valid_username(username), "invalid proof username");
    let key =
        SigningKey::from_slice(private).map_err(|_| anyhow::anyhow!("invalid P-384 secret"))?;
    anyhow::ensure!(
        key.verifying_key().to_sec1_point(false).as_bytes() == public,
        "mismatched P-384 keypair"
    );
    let mut bytes = message(username, public, timestamp, binding);
    let sig: Signature = key
        .try_sign(&bytes)
        .map_err(|_| anyhow::anyhow!("signing P-384 proof"))?;
    // Only the body and signature travel on the wire, never the exporter.
    bytes.truncate(bytes.len() - binding.len());
    bytes.extend_from_slice(&sig.to_bytes());
    let mut token = String::from(PREFIX);
    BASE64_STANDARD.encode_string(&bytes[DOMAIN.len()..], &mut token);
    Ok(token)
}

impl Proof {
    pub(crate) fn parse(encoded: &str) -> Option<Self> {
        if encoded.len() > MAX_BYTES.div_ceil(3) * 4 {
            return None;
        }
        let bytes = BASE64_STANDARD.decode(encoded).ok()?;
        let [VERSION, P384, len, rest @ ..] = bytes.as_slice() else {
            return None;
        };
        let (name, rest) = rest.split_at_checked(usize::from(*len))?;
        let username = std::str::from_utf8(name).ok()?;
        let (point, rest) = rest.split_at_checked(POINT_LEN)?;
        let (time, signature) = rest.split_at_checked(8)?;
        if !valid_username(username) || point[0] != 4 || signature.len() != SIGNATURE_LEN {
            return None;
        }
        Some(Self {
            username: username.to_owned(),
            timestamp: u64::from_be_bytes(time.try_into().ok()?),
            key: EcdsaPublicKey::from_sec1_bytes(point).ok()?,
            signature: Signature::from_slice(signature).ok()?,
        })
    }

    pub(super) fn verify(&self, binding: &[u8; 32]) -> bool {
        let Ok(key) = VerifyingKey::try_from(&self.key) else {
            return false;
        };
        let bytes = message(
            &self.username,
            self.key.as_sec1_bytes(),
            self.timestamp,
            binding,
        );
        key.verify(&bytes, &self.signature).is_ok()
    }
}
