//! Actual TLS roundtrip with disposable local certificates. No real keys.
use ed25519_dalek::SigningKey;
use rustls::{pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName}, RootCertStore};
use spider_chain::{bft_phase2::{Ballot, Phase2VoteGuard}, codec, consensus::{Validator, ValidatorSet, VoteStep}, secured_reactor::v3_round_change::DOMAIN_PREFIX};
use spider_m01_native_mtls_rehearsal::{client_config, receive, send, server_config, Message, Peer, RoundInbox};
use std::{fs, net::TcpListener, path::{Path, PathBuf}, process::Command, thread, time::{Duration, SystemTime, UNIX_EPOCH}};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}
fn openssl(root: &Path, args: &[&str]) {
    let out = Command::new("openssl").current_dir(root).args(args).output().expect("openssl required for TLS acceptance");
    assert!(out.status.success(), "openssl failed: {}", String::from_utf8_lossy(&out.stderr));
}
fn leaf(root: &Path, name: &str) {
    let key = format!("{name}.key");
    let csr = format!("{name}.csr");
    let cert = format!("{name}.pem");
    let der = format!("{name}.der");
    let pkcs8 = format!("{name}.pk8");
    let subject = format!("/CN={name}");
    openssl(root, &["req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", &subject, "-keyout", &key, "-out", &csr]);
    openssl(root, &["x509", "-req", "-in", &csr, "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2", "-sha256", "-extfile", "leaf.ext", "-out", &cert]);
    openssl(root, &["x509", "-in", &cert, "-outform", "DER", "-out", &der]);
    openssl(root, &["pkcs8", "-topk8", "-nocrypt", "-in", &key, "-outform", "DER", "-out", &pkcs8]);
}
fn material(root: &Path, name: &str) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, String) {
    let bytes = fs::read(root.join(format!("{name}.der"))).unwrap();
    let pin = codec::hex_hash(&bytes);
    let key = fs::read(root.join(format!("{name}.pk8"))).unwrap();
    (vec![CertificateDer::from(bytes)], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)), pin)
}

#[test]
fn native_mtls_signed_vote_and_wrong_identity() {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let path = std::env::temp_dir().join(format!("spider-v3-tls-{}-{stamp}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let scratch = Scratch(path);
    let root = scratch.0.as_path();
    openssl(root, &["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Disposable V3 CA", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", "ca.key", "-out", "ca.pem"]);
    openssl(root, &["x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der"]);
    fs::write(root.join("leaf.ext"), "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:localhost\n").unwrap();
    leaf(root, "server");
    leaf(root, "client");
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(fs::read(root.join("ca.der")).unwrap())).unwrap();
    let (server_chain, server_key, server_pin) = material(root, "server");
    let (client_chain, client_key, client_pin) = material(root, "client");
    let server = server_config(roots.clone(), server_chain, server_key).unwrap();
    let client = client_config(roots, client_chain, client_key).unwrap();
    let keys: Vec<_> = (1u8..=4).map(|i| SigningKey::from_bytes(&[i; 32])).collect();
    let set = ValidatorSet::new(format!("{DOMAIN_PREFIX}tls"), "aa".repeat(32), keys.iter().map(|k| Validator { public_key: hex::encode(k.verifying_key().to_bytes()), power: 1 }).collect()).unwrap();
    let destination = Peer { certificate_sha256: server_pin, validator: hex::encode(keys[0].verifying_key().to_bytes()) };
    let source = Peer { certificate_sha256: client_pin, validator: hex::encode(keys[1].verifying_key().to_bytes()) };
    let guard = Phase2VoteGuard::open(root.join("votes")).unwrap();
    let mut inbox = RoundInbox::new(set.clone(), 1, 0).unwrap();
    for i in 0..4 {
        let key = &keys[i];
        let target = if i < 2 { "11".repeat(32) } else { "22".repeat(32) };
        let vote = guard.prevote(&set, key, 1, 0, Ballot::Block(target)).unwrap();
        let peer = Peer { certificate_sha256: codec::hex_hash(&[i as u8]), validator: vote.signer.clone() };
        let message = Message::Vote(vote);
        assert!(inbox.observe(&peer, message.clone()).unwrap());
        assert!(!inbox.observe(&peer, message).unwrap());
    }
    assert!(inbox.vote_qc(VoteStep::Prevote, &Ballot::Block("11".repeat(32))).unwrap().is_none());
    assert!(inbox.vote_qc(VoteStep::Prevote, &Ballot::Block("22".repeat(32))).unwrap().is_none());
    // Separate durable fixture slot: the real TLS test must not reuse the split votes.
    for index in [1usize, 2] {
        let vote = guard.prevote(&set, &keys[index], 2, 0, Ballot::Block("11".repeat(32))).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = server.clone();
        let source = source.clone();
        let server_set = set.clone();
        let worker = thread::spawn(move || {
            let stream = listener.accept().unwrap().0;
            receive(stream, server, &[source], &server_set, 2, 0, Duration::from_secs(5))
        });
        let result = send(address, ServerName::try_from("localhost".to_owned()).unwrap(), client.clone(), &destination, &set, &Message::Vote(vote.clone()), Duration::from_secs(5));
        let received = worker.join().unwrap();
        if index == 1 {
            assert!(result.is_ok());
            assert!(matches!(received.unwrap(), Message::Vote(actual) if actual == vote));
        } else {
            assert!(result.is_err());
            assert!(received.is_err());
        }
    }
}
