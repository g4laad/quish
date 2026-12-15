//! Tagged user proof v1. The wire layout and independent vector are in README.md.
use base64::prelude::{BASE64_STANDARD, Engine};
use p384::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::{Signer, Verifier},
};
use ssh_key::{
    Algorithm,
    private::MlDsa44Ed25519Keypair,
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
    pub(super) username: String,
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
    let bytes = message(P384, username, public, timestamp, binding);
    let sig: Signature = key
        .try_sign(&bytes)
        .map_err(|_| anyhow::anyhow!("signing P-384 proof"))?;
    Ok(encode(bytes, &sig.to_bytes()))
}

// draft-ietf-sshm-composite-sigs-01: delegate both components, including
// domain separation and prehashing, to the SSH composite signer.
pub(super) fn sign_composite(
    key: &MlDsa44Ed25519Keypair,
    username: &str,
    binding: &[u8; 32],
    timestamp: u64,
) -> anyhow::Result<String> {
    anyhow::ensure!(valid_username(username), "invalid proof username");
    let bytes = message(
        MLDSA44_ED25519,
        username,
        &key.public.to_bytes(),
        timestamp,
        binding,
    );
    let sig = key
        .try_sign(&bytes)
        .map_err(|_| anyhow::anyhow!("signing composite proof"))?;
    Ok(encode(bytes, sig.as_bytes()))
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
