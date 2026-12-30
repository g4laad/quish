use base64::prelude::{BASE64_STANDARD, Engine};
use quish_auth::pubkey::{Identity, KeyAlgorithm, KeyFile, generate_keypair, is_proof_of};
use tokio::net::UnixListener;

use super::*;

const LIMIT: Duration = Duration::from_secs(5);

fn encoded(parts: &[&[u8]]) -> Vec<u8> {
    let part = |part: &&[u8]| [&(part.len() as u32).to_be_bytes(), *part].concat();
    parts.iter().flat_map(part).collect()
}

fn frame(body: &[u8]) -> Vec<u8> {
    encoded(&[body])
}

fn listing(keys: &[&[u8]]) -> Vec<u8> {
    let count = (keys.len() as u32).to_be_bytes();
    let keys = keys.iter().flat_map(|key| encoded(&[key, b"comment"]));
    [&[IDENTITIES_ANSWER][..], &count]
        .concat()
        .into_iter()
        .chain(keys)
        .collect()
}

fn key(algorithm: KeyAlgorithm) -> PublicKey {
    let (pem, _) = generate_keypair("me", algorithm, None).unwrap();
    let identity = Identity::from_openssh(pem.as_bytes()).unwrap();
    identity.public().clone()
}

/// An agent that sends one of these raw replies per connection, and its directory.
fn fake(replies: Vec<Vec<u8>>) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("agent");
    let listener = UnixListener::bind(&socket).unwrap();
    tokio::spawn(async move {
        for reply in replies {
            let (mut stream, _) = listener.accept().await.unwrap();
            let len = stream.read_u32().await.unwrap();
            let mut request = vec![0; len as usize];
            stream.read_exact(&mut request).await.unwrap();
            stream.write_all(&reply).await.unwrap();
        }
    });
    (dir, socket)
}

/// What becomes of a login if the agent lists the key and then sends `reply`.
async fn sign(key: &PublicKey, reply: Vec<u8>) -> Result<String> {
    let list = frame(&listing(&[b"other", &key.to_wire().unwrap()]));
    let (_dir, socket) = fake(vec![list, reply]);
    let agent = Agent::at(socket, key, LIMIT).await.unwrap();
    agent.prove("alice", &[1; 32]).await
}

#[tokio::test]
async fn a_key_is_found_only_in_a_well_formed_list() {
    let key = key(KeyAlgorithm::Ed25519);
    let wire = key.to_wire().unwrap();
    let good = listing(&[b"other", &wire]);
    let find = async |reply: Vec<u8>| {
        let (_dir, socket) = fake(vec![reply]);
        Agent::at(socket, &key, LIMIT).await.map(drop)
    };
    find(frame(&good)).await.unwrap();

    for absent in [listing(&[]), listing(&[b"other"])] {
        let error = find(frame(&absent)).await.unwrap_err().to_string();
        assert!(error.contains("ssh-add") && error.contains("ssh-ed25519"));
    }
    let oversized = (MAX_REPLY as u32 + 1).to_be_bytes().to_vec();
    let error = format!("{:#}", find(oversized).await.unwrap_err());
    assert!(error.contains("too long"), "{error}");
    let cut_off = frame(&good)[..50].to_vec();
    let too_many = [
        &[IDENTITIES_ANSWER][..],
        &[0xff; 4],
        &encoded(&[&wire, b""]),
    ]
    .concat();
    for bad in [
        Vec::new(),
        cut_off,
        frame(&[]),
        frame(&good[..good.len() - 1]),
        frame(&[&good[..], &[0]].concat()),
        frame(&too_many),
        frame(&[FAILURE]),
    ] {
        assert!(find(bad.clone()).await.is_err(), "{bad:?}");
    }
}

#[tokio::test]
async fn a_silent_or_absent_agent_is_given_up() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("agent");
    let key = key(KeyAlgorithm::Ed25519);
    let absent = Agent::at(socket.clone(), &key, LIMIT).await.map(drop);
    let absent = absent.unwrap_err().to_string();
    assert!(absent.contains("no SSH agent at"), "{absent}");

    let _listener = UnixListener::bind(&socket).unwrap();
    let silent = Agent::at(socket, &key, Duration::from_millis(50)).await;
    let silent = silent.map(drop).unwrap_err().to_string();
    assert!(silent.contains("does not answer"), "{silent}");
}

#[tokio::test]
async fn only_a_valid_signature_becomes_a_login() {
    let key = key(KeyAlgorithm::Ed25519);
    let refused = sign(&key, frame(&[FAILURE])).await.unwrap_err();
    assert!(refused.to_string().contains("refused"), "{refused:#}");

    let response = |signature: &[u8]| [&[SIGN_RESPONSE][..], &encoded(&[signature])].concat();
    let forged = encoded(&[b"ssh-ed25519", &[1; 64]]);
    let other_type = encoded(&[b"ecdsa-sha2-nistp384", &encoded(&[&[1; 48], &[1; 48]])]);
    for bad in [
        Vec::new(),
        frame(&response(&forged))[..20].to_vec(),
        (MAX_REPLY as u32 + 1).to_be_bytes().to_vec(),
        frame(&[]),
        frame(&listing(&[])),
        frame(&[&response(&forged)[..], &[0]].concat()),
        frame(&response(&[])),
        frame(&response(&forged)),
        frame(&response(&other_type)),
    ] {
        assert!(sign(&key, bad.clone()).await.is_err(), "{bad:?}");
    }
}

/// The signature of the published vector, made by OpenSSH, as an agent would send it.
#[tokio::test]
async fn composite_signature_of_openssh_becomes_a_login() {
    let public = include_bytes!("../../../quish-auth/tests/fixtures/mldsa44-ed25519.pub");
    let file = KeyFile::from_openssh(public).unwrap();
    let key = file.public();
    let expected = include_str!("../../../quish-auth/tests/fixtures/mldsa44-ed25519.proof").trim();
    let proof = BASE64_STANDARD.decode(expected.strip_prefix("qpk~").unwrap());
    let proof = proof.unwrap();
    let signature = encoded(&[b"ssh-mldsa44-ed25519", &proof[proof.len() - 2484..]]);
    let response = [&[SIGN_RESPONSE][..], &encoded(&[&signature])].concat();
    let list = listing(&[&key.to_wire().unwrap()]);

    let (_dir, socket) = fake(vec![frame(&list), frame(&response)]);
    let agent = Agent::at(socket, key, LIMIT).await.unwrap();
    let binding = std::array::from_fn(|i| i as u8);
    let unsigned = key.unsigned_at("alice", &binding, 1_700_000_000).unwrap();
    let token = agent.sign(unsigned).await.unwrap();
    assert_eq!(token, expected);
    let header = quish_auth::bearer_header(&token);
    assert!(is_proof_of(&header, &key.fingerprint(), "alice", &binding));
}
