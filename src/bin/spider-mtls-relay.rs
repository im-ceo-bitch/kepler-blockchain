//! Native static private-DEVNET TLS relay. One existing length-prefixed BFT
//! frame per connection. Transport delivery is not a consensus acknowledgement.
#![forbid(unsafe_code)]
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    server::WebPkiClientVerifier,
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    error::Error,
    fs,
    io::{self, BufReader, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const MAX_FRAME: usize = 4 * 1024 * 1024;
const MAX_CLIENTS: usize = 32;
const TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

struct Deadline {
    stream: TcpStream,
    end: Instant,
}
impl Deadline {
    fn new(stream: TcpStream, end: Instant) -> Self {
        Self { stream, end }
    }
    fn remaining(&self) -> io::Result<Duration> {
        self.end
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "relay deadline"))
    }
}
impl Read for Deadline {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(buf)
    }
}
impl Write for Deadline {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.remaining()?;
        self.stream.flush()
    }
}
fn connect(addr: SocketAddr, end: Instant) -> Result<Deadline> {
    let left = end
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or("relay deadline")?;
    Ok(Deadline::new(
        TcpStream::connect_timeout(&addr, left.min(CONNECT_TIMEOUT))?,
        end,
    ))
}
fn endpoint(s: &str, local: bool) -> Result<SocketAddr> {
    let (host, port) = s.split_once(':').ok_or("expected IPv4 hostname:port")?;
    let port: u16 = port.parse()?;
    if host.is_empty() || port == 0 || (local && host != "127.0.0.1") {
        return Err("invalid endpoint or non-loopback plaintext endpoint".into());
    }
    // Resolve once at startup, not inside a session deadline. Static topology.
    (host, port)
        .to_socket_addrs()?
        .find(SocketAddr::is_ipv4)
        .ok_or_else(|| "no IPv4 address".into())
}
fn pin(s: &str) -> Result<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid certificate pin".into());
    }
    hex::decode(s)?
        .try_into()
        .map_err(|_| "invalid certificate pin length".into())
}
fn verify_peer(certs: Option<&[CertificateDer<'_>]>, pins: &[[u8; 32]]) -> Result<()> {
    let cert = certs
        .and_then(|c| c.first())
        .ok_or("missing peer certificate")?;
    let digest: [u8; 32] = Sha256::digest(cert.as_ref()).into();
    let found = pins
        .iter()
        .fold(subtle::Choice::from(0), |ok, p| ok | digest.ct_eq(p));
    if !bool::from(found) {
        return Err("unapproved peer certificate".into());
    }
    Ok(())
}
fn read_frame(source: &mut impl Read) -> Result<Vec<u8>> {
    let mut header = [0u8; 4];
    source.read_exact(&mut header)?;
    let len = u32::from_be_bytes(header) as usize;
    if !(1..=MAX_FRAME).contains(&len) {
        return Err("invalid frame size".into());
    }
    let mut data = vec![0; len + 4];
    data[..4].copy_from_slice(&header);
    source.read_exact(&mut data[4..])?;
    Ok(data)
}
fn pem(path: &str, private: bool) -> Result<BufReader<io::Cursor<Vec<u8>>>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.len() > 1024 * 1024 {
        return Err("invalid TLS file".into());
    }
    let file = fs::File::open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() {
        return Err("invalid TLS file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.ino() != meta.ino()
            || opened.dev() != meta.dev()
            || (private && opened.mode() & 0o077 != 0)
        {
            return Err("TLS key must be private and files must not be replaced".into());
        }
    }
    #[cfg(not(unix))]
    if private {
        return Err("TLS private-key permission validation requires Unix".into());
    }
    let mut bytes = Vec::new();
    file.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 1024 * 1024 {
        return Err("oversized TLS file".into());
    }
    Ok(BufReader::new(io::Cursor::new(bytes)))
}
fn certs(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    let chain = rustls_pemfile::certs(&mut pem(path, false)?)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if chain.is_empty() {
        return Err("empty certificate chain".into());
    }
    Ok(chain)
}
fn key(path: &str) -> Result<PrivateKeyDer<'static>> {
    let mut reader = pem(path, true)?;
    let key = rustls_pemfile::private_key(&mut reader)?.ok_or("missing private key")?;
    if rustls_pemfile::private_key(&mut reader)?.is_some() {
        return Err("multiple private keys".into());
    }
    Ok(key)
}
#[derive(Clone)]
enum Mode {
    Server(Arc<ServerConfig>),
    Client(Arc<ClientConfig>, ServerName<'static>),
}
struct Config {
    mode: Mode,
    forward: SocketAddr,
    pins: Vec<[u8; 32]>,
}
fn handle(stream: TcpStream, cfg: &Config, end: Instant) -> Result<()> {
    let mut local = Deadline::new(stream, end);
    match &cfg.mode {
        Mode::Server(config) => {
            let mut conn = ServerConnection::new(config.clone())?;
            while conn.is_handshaking() {
                conn.complete_io(&mut local)?;
            }
            verify_peer(conn.peer_certificates(), &cfg.pins)?;
            let mut tls = StreamOwned::new(conn, local);
            let frame = read_frame(&mut tls)?;
            let mut target = connect(cfg.forward, end)?;
            target.write_all(&frame)?;
            target.stream.shutdown(Shutdown::Write)?;
            tls.conn.send_close_notify();
            tls.flush()?;
            let mut extra = [0; 1];
            if tls.read(&mut extra)? != 0 {
                return Err("unexpected additional TLS data".into());
            }
        }
        Mode::Client(config, name) => {
            let frame = read_frame(&mut local)?;
            let mut remote = connect(cfg.forward, end)?;
            let mut conn = ClientConnection::new(config.clone(), name.clone())?;
            while conn.is_handshaking() {
                conn.complete_io(&mut remote)?;
            }
            verify_peer(conn.peer_certificates(), &cfg.pins)?;
            let mut tls = StreamOwned::new(conn, remote);
            tls.write_all(&frame)?;
            tls.conn.send_close_notify();
            tls.flush()?;
            let mut extra = [0; 1];
            if tls.read(&mut extra)? != 0 {
                return Err("unexpected TLS response data".into());
            }
        }
    }
    Ok(())
}
struct Slot(Arc<AtomicUsize>);
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
fn run() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mode = args.next().ok_or("server or client required")?;
    if mode == "--help" {
        println!("spider-mtls-relay server|client --listen HOST:PORT --forward HOST:PORT --ca CA.pem --cert PEER.pem --key PEER.key --peer-sha256 HEX [--peer-sha256 HEX ...] [--server-name DNS]");
        return Ok(());
    }
    let server = match mode.as_str() {
        "server" => true,
        "client" => false,
        _ => return Err("server or client required".into()),
    };
    let mut opts = BTreeMap::new();
    let mut pins = Vec::new();
    while let Some(k) = args.next() {
        let v = args.next().ok_or("missing argument value")?;
        if k == "--peer-sha256" {
            let p = pin(&v)?;
            if pins.len() >= 32 || pins.contains(&p) {
                return Err("duplicate or too many peer pins".into());
            }
            pins.push(p);
        } else if !matches!(
            k.as_str(),
            "--listen" | "--forward" | "--ca" | "--cert" | "--key" | "--server-name"
        ) || opts.insert(k, v).is_some()
        {
            return Err("unknown or duplicate argument".into());
        }
    }
    let get = |k: &str| {
        opts.get(k)
            .map(String::as_str)
            .ok_or("missing required argument")
    };
    if pins.is_empty() {
        return Err("static peer pins required".into());
    }
    let bind = endpoint(get("--listen")?, !server)?;
    let forward = endpoint(get("--forward")?, server)?;
    let mut roots = RootCertStore::empty();
    for cert in certs(get("--ca")?)? {
        roots.add(cert)?;
    }
    let chain = certs(get("--cert")?)?;
    let key = key(get("--key")?)?;
    let mode = if server {
        if opts.contains_key("--server-name") {
            return Err("server-name is client-only".into());
        }
        let verifier = WebPkiClientVerifier::builder(Arc::new(roots)).build()?;
        let mut c = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)?;
        c.send_tls13_tickets = 0;
        c.max_early_data_size = 0;
        Mode::Server(Arc::new(c))
    } else {
        let name = ServerName::try_from(get("--server-name")?.to_owned())?;
        let mut c = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(roots)
            .with_client_auth_cert(chain, key)?;
        c.enable_early_data = false;
        c.resumption = rustls::client::Resumption::disabled();
        Mode::Client(Arc::new(c), name)
    };
    let cfg = Arc::new(Config {
        mode,
        forward,
        pins,
    });
    let active = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind(bind)?;
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if active
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_CLIENTS).then_some(n + 1)
            })
            .is_err()
        {
            continue;
        }
        let slot = Slot(active.clone());
        let cfg = cfg.clone();
        let end = Instant::now() + TIMEOUT;
        // If spawning fails the captured slot/socket are dropped as well.
        let _ = thread::Builder::new().spawn(move || {
            let _slot = slot;
            let _ = handle(stream, &cfg, end);
        });
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("relay configuration/listener error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_frame_limits() {
        assert_eq!(
            read_frame(&mut &b"\0\0\0\x03abc"[..]).unwrap().as_slice(),
            b"\0\0\0\x03abc"
        );
        for f in [
            &b"\0\0\0\0"[..],
            &b"\xff\xff\xff\xff"[..],
            &b"\0\0\0\x03ab"[..],
        ] {
            assert!(read_frame(&mut &f[..]).is_err());
        }
    }
    #[test]
    fn plaintext_loopback_only() {
        assert!(endpoint("127.0.0.1:1234", true).is_ok());
        assert!(endpoint("0.0.0.0:1234", true).is_err());
        assert!(endpoint("127.0.0.1:0", true).is_err());
    }
    #[test]
    fn mandatory_pin() {
        let cert = CertificateDer::from(vec![1, 2, 3]);
        let digest: [u8; 32] = Sha256::digest(cert.as_ref()).into();
        assert!(verify_peer(Some(&[cert.clone()]), &[digest]).is_ok());
        assert!(verify_peer(Some(&[cert]), &[[0; 32]]).is_err());
        assert!(verify_peer(None, &[digest]).is_err());
    }
}

#[cfg(all(test, unix))]
mod tls_contract_tests {
    use super::*;
    use std::{
        path::{Path, PathBuf},
        process::Command,
    };
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn openssl(path: &Path, args: &[&str]) {
        let output = Command::new("openssl")
            .current_dir(path)
            .args(args)
            .output()
            .expect("OpenSSL required for native TLS contract tests");
        assert!(
            output.status.success(),
            "disposable TLS fixture generation failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    fn leaf(path: &Path, name: &str) {
        let key = format!("{name}.key");
        let csr = format!("{name}.csr");
        let cert = format!("{name}.pem");
        let cn = format!("/CN={name}");
        openssl(
            path,
            &[
                "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", &cn, "-keyout", &key,
                "-out", &csr,
            ],
        );
        openssl(
            path,
            &[
                "x509",
                "-req",
                "-in",
                &csr,
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-days",
                "2",
                "-sha256",
                "-extfile",
                "leaf.ext",
                "-out",
                &cert,
            ],
        );
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path.join(key), fs::Permissions::from_mode(0o600)).unwrap();
    }
    fn material(
        path: &Path,
        name: &str,
    ) -> (
        Vec<CertificateDer<'static>>,
        PrivateKeyDer<'static>,
        [u8; 32],
    ) {
        let chain = certs(path.join(format!("{name}.pem")).to_str().unwrap()).unwrap();
        let k = key(path.join(format!("{name}.key")).to_str().unwrap()).unwrap();
        let pin = Sha256::digest(chain[0].as_ref()).into();
        (chain, k, pin)
    }
    fn socket_pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let server = l.accept().unwrap().0;
        (client, server)
    }
    #[test]
    fn real_tls13_forwards_only_complete_frames_to_local_backend() {
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!("spider-native-tls-{}", hex::encode(random)));
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let scratch = Scratch(path);
        let path = &scratch.0;
        openssl(
            path,
            &[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "2",
                "-subj",
                "/CN=Disposable relay CA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout",
                "ca.key",
                "-out",
                "ca.pem",
            ],
        );
        fs::write(path.join("leaf.ext"),"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:localhost\n").unwrap();
        leaf(path, "server");
        leaf(path, "client");
        let mut roots = RootCertStore::empty();
        for c in certs(path.join("ca.pem").to_str().unwrap()).unwrap() {
            roots.add(c).unwrap();
        }
        let (server_chain, server_key, server_pin) = material(path, "server");
        let (client_chain, client_key, client_pin) = material(path, "client");
        let verifier = WebPkiClientVerifier::builder(Arc::new(roots.clone()))
            .build()
            .unwrap();
        let mut server = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_client_cert_verifier(verifier)
            .with_single_cert(server_chain, server_key)
            .unwrap();
        server.send_tls13_tickets = 0;
        let mut client = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(roots)
            .with_client_auth_cert(client_chain, client_key)
            .unwrap();
        client.resumption = rustls::client::Resumption::disabled();
        let server = Arc::new(server);
        let client = Arc::new(client);
        for (allowed, server_allowed, name, valid) in [
            (client_pin, server_pin, "localhost", true),
            ([0; 32], server_pin, "localhost", false),
            (client_pin, [0; 32], "localhost", false),
            (client_pin, server_pin, "not-localhost.example", false),
        ] {
            let backend = TcpListener::bind("127.0.0.1:0").unwrap();
            let incoming = TcpListener::bind("127.0.0.1:0").unwrap();
            let server_cfg = Config {
                mode: Mode::Server(server.clone()),
                forward: backend.local_addr().unwrap(),
                pins: vec![allowed],
            };
            let client_cfg = Config {
                mode: Mode::Client(
                    client.clone(),
                    ServerName::try_from(name.to_owned()).unwrap(),
                ),
                forward: incoming.local_addr().unwrap(),
                pins: vec![server_allowed],
            };
            let mut source_pair = socket_pair();
            source_pair.0.write_all(b"\0\0\0\x03abc").unwrap();
            let server_worker = thread::spawn(move || {
                handle(
                    incoming.accept().unwrap().0,
                    &server_cfg,
                    Instant::now() + TIMEOUT,
                )
                .is_ok()
            });
            let client_ok = handle(source_pair.1, &client_cfg, Instant::now() + TIMEOUT).is_ok();
            let server_ok = server_worker.join().unwrap();
            backend.set_nonblocking(true).unwrap();
            if valid {
                assert!(client_ok && server_ok);
                let (mut received, _) = backend.accept().unwrap();
                received.set_nonblocking(false).unwrap();
                received.set_read_timeout(Some(TIMEOUT)).unwrap();
                assert_eq!(
                    read_frame(&mut received).unwrap().as_slice(),
                    b"\0\0\0\x03abc"
                );
            } else {
                assert!(!server_ok);
                assert!(backend.accept().is_err());
            }
        }
    }
}
