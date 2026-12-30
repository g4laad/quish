//! Tagged user proof v1. The wire layout and independent vector are in README.md.
use base64::prelude::{BASE64_STANDARD, Engine};
use p384::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use ssh_key::{
    Algorithm,
    public::{EcdsaPublicKey, KeyData, MlDsa44Ed25519PublicKey as Composite},
};

// '~' is a Bearer character outside both standard base64 and compact JWTs.
pub(crate) const PREFIX: &str = "qpk~";
const DOMAIN: &[u8] = b"quish-user-proof\0";
const VERSION: u8 = 1;
const P384: u8 = 1;
const POINT_LEN: usize = 97;
const SIGNATURE_LEN: usize = 96;
const MLDSA44_ED25519: u8 = 2;
const MAX_BYTES: usize =
    3 + u8::MAX as usize + Composite::BYTE_SIZE + 8 + Composite::SIGNATURE_SIZE;

enum ProofSignature {
    P384(Signature),
    Composite(ssh_key::Signature),
}

pub struct Proof {
    pub(crate) username: String,
    pub(super) timestamp: u64,
    pub(super) key: KeyData,
    signature: ProofSignature,
}

fn message(
    algorithm: u8,
    username: &str,
    point: &[u8],
    timestamp: u64,
    binding: &[u8; 32],
) -> Vec<u8> {
    let mut bytes =
        Vec::with_capacity(DOMAIN.len() + 3 + username.len() + point.len() + 8 + binding.len());
    bytes.extend_from_slice(DOMAIN);
    bytes.extend_from_slice(&[VERSION, algorithm, username.len() as u8]);
    bytes.extend_from_slice(username.as_bytes());
    bytes.extend_from_slice(point);
    bytes.extend_from_slice(&timestamp.to_be_bytes());
    bytes.extend_from_slice(binding);
    bytes
}

fn valid_username(name: &str) -> bool {
    (1..=255).contains(&name.len()) && !name.contains('\0')
}

/// The bytes that a P-384 or composite key signs.
pub(super) fn message_for(
    key: &KeyData,
    username: &str,
    timestamp: u64,
    binding: &[u8; 32],
) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(valid_username(username), "invalid proof username");
    match key {
        KeyData::Ecdsa(key @ EcdsaPublicKey::NistP384(_)) => Ok(message(
            P384,
            username,
            key.as_sec1_bytes(),
            timestamp,
            binding,
        )),
        KeyData::MlDsa44Ed25519(key) => Ok(message(
            MLDSA44_ED25519,
            username,
            &key.to_bytes(),
            timestamp,
            binding,
        )),
        _ => anyhow::bail!("no proof format for this key type"),
    }
}

/// Turn a signed message into the Bearer token.
pub(super) fn token(message: Vec<u8>, signature: &ssh_key::Signature) -> anyhow::Result<String> {
    // SSH encodes ECDSA as two integers of variable length.
    if let Algorithm::Ecdsa { .. } = signature.algorithm() {
        let signature = Signature::try_from(signature)?;
        return Ok(encode(message, &signature.to_bytes()));
    }
    // draft-ietf-sshm-composite-sigs-01: the SSH signature already has both parts.
    Ok(encode(message, signature.as_bytes()))
}

fn encode(mut bytes: Vec<u8>, signature: &[u8]) -> String {
    // Only the body and signature travel on the wire, never the exporter.
    bytes.truncate(bytes.len() - 32);
    bytes.extend_from_slice(signature);
    let mut token = String::from(PREFIX);
    BASE64_STANDARD.encode_string(&bytes[DOMAIN.len()..], &mut token);
    token
}

impl Proof {
    pub(crate) fn parse(encoded: &str) -> Option<Self> {
        if encoded.len() > MAX_BYTES.div_ceil(3) * 4 {
            return None;
        }
        let bytes = BASE64_STANDARD.decode(encoded).ok()?;
        let [VERSION, algorithm, len, rest @ ..] = bytes.as_slice() else {
            return None;
        };
        let (name, rest) = rest.split_at_checked(usize::from(*len))?;
        let username = std::str::from_utf8(name).ok()?;
        let (key_len, sig_len) = match *algorithm {
            P384 => (POINT_LEN, SIGNATURE_LEN),
            MLDSA44_ED25519 => (Composite::BYTE_SIZE, Composite::SIGNATURE_SIZE),
            _ => return None,
        };
        if !valid_username(username) || rest.len() != key_len + 8 + sig_len {
            return None;
        }
        let (point, rest) = rest.split_at(key_len);
        let (time, sig) = rest.split_at(8);
        let (key, signature) = match *algorithm {
            P384 if point[0] == 4 => (
                KeyData::Ecdsa(EcdsaPublicKey::from_sec1_bytes(point).ok()?),
                ProofSignature::P384(Signature::from_slice(sig).ok()?),
            ),
            MLDSA44_ED25519 => (
                KeyData::MlDsa44Ed25519(Composite::new(point).ok()?),
                ProofSignature::Composite(
                    ssh_key::Signature::new(Algorithm::MlDsa44Ed25519, sig).ok()?,
                ),
            ),
            _ => return None,
        };
        Some(Self {
            username: username.to_owned(),
            timestamp: u64::from_be_bytes(time.try_into().ok()?),
            key,
            signature,
        })
    }

    pub(crate) fn is_composite(&self) -> bool {
        matches!(self.signature, ProofSignature::Composite(_))
    }

    pub(super) fn verify(&self, binding: &[u8; 32]) -> bool {
        let signed = |algorithm, public: &[u8]| {
            message(algorithm, &self.username, public, self.timestamp, binding)
        };
        match (&self.key, &self.signature) {
            (KeyData::Ecdsa(key), ProofSignature::P384(sig)) => VerifyingKey::try_from(key)
                .is_ok_and(|vk| vk.verify(&signed(P384, key.as_sec1_bytes()), sig).is_ok()),
            (KeyData::MlDsa44Ed25519(key), ProofSignature::Composite(sig)) => key
                .verify(&signed(MLDSA44_ED25519, &key.to_bytes()), sig)
                .is_ok(),
            _ => false,
        }
    }
}
