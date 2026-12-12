//! Identity-only experimental gateway. No payment routes, custody or TLS termination.
use super::{http, lower_hex, RateWindow, Token};
use std::{
    io,
    net::{Ipv4Addr, TcpListener, TcpStream},
    time::{Duration, Instant},
};

const MAX_BODY: usize = 4096;
const MAX_RESPONSE: usize = 24 * 1024 * 1024;
const SUBMIT: &str = "/v1/identity/operations";

pub fn allowed(method: &str, path: &str) -> bool {
    match method {
        "POST" => path == SUBMIT,
        "GET" => {
            if matches!(path, "/v1/status" | "/v1/identity/snapshot") {
                return true;
            }
            if let Some(raw) = path.strip_prefix("/v1/identity/evidence/") {
                return !raw.is_empty()
                    && raw.len() <= 19
                    && !raw.starts_with('0')
                    && raw.bytes().all(|b| b.is_ascii_digit());
            }
            path.strip_prefix("/v1/identity/records/")
                .is_some_and(|id| lower_hex(id, 64))
        }
        _ => false,
    }
}

pub struct Config {
    pub listen: u16,
    pub read_port: u16,
    pub submit_port: u16,
    pub token: Token,
}
impl Config {
    pub fn validate(&self) -> io::Result<()> {
        if [self.listen, self.read_port, self.submit_port]
            .iter()
            .any(|p| *p < 1024)
            || self.listen == self.read_port
            || self.listen == self.submit_port
            || self.read_port == self.submit_port
        {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid ports"));
        }
        Ok(())
    }
}

struct Gateway {
    config: Config,
    reads: RateWindow,
    posts: RateWindow,
}
impl Gateway {
    fn handle(&mut self, stream: &mut TcpStream) -> io::Result<()> {
        let mut input = http::DeadlineStream::new(stream);
        let result = self.process(&mut input);
        let (status, body) = match result {
            Ok(reply) => reply,
            Err(http::Error(status, message)) => (status, http::error_body(message)),
        };
        let mut output = http::DeadlineStream::new(stream);
        http::reply(&mut output, status, &body)
    }
    fn process(&mut self, input: &mut impl io::Read) -> Result<(u16, Vec<u8>), http::Error> {
        let req = http::request(input, MAX_BODY)?;
        if !self.config.token.matches(&req.authorization) {
            return Err(http::Error(401, "unauthorized"));
        }
        if !matches!(req.method.as_str(), "GET" | "POST") {
            return Err(http::Error(405, "unsupported method"));
        }
        if !allowed(&req.method, &req.path) {
            return Err(http::Error(404, "identity-only route"));
        }
        let post = req.method == "POST";
        let window = if post {
            &mut self.posts
        } else {
            &mut self.reads
        };
        if !window.admit(Instant::now()) {
            return Err(http::Error(429, "lab rate limit; retry later"));
        }
        let port = if post {
            self.config.submit_port
        } else {
            self.config.read_port
        };
        http::upstream(port, &req, MAX_RESPONSE)
    }
}

/// Single-connection service, matching the existing lab gateway. Five-second
/// absolute I/O deadlines bound slow clients; no request details are logged.
pub fn serve(config: Config) -> io::Result<()> {
    config.validate()?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, config.listen))?;
    let mut gateway = Gateway {
        config,
        reads: RateWindow::new(24, Duration::from_secs(1)),
        posts: RateWindow::new(2, Duration::from_secs(1)),
    };
    for next in listener.incoming() {
        match next {
            Ok(mut stream) => {
                let _ = gateway.handle(&mut stream);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn route_isolation() {
        assert!(allowed("GET", "/v1/status"));
        assert!(allowed("GET", "/v1/identity/snapshot"));
        assert!(allowed("GET", "/v1/identity/evidence/1"));
        assert!(allowed(
            "GET",
            &format!("/v1/identity/records/{}", "a".repeat(64))
        ));
        assert!(allowed("POST", SUBMIT));
        for path in [
            "/v1/status?x=1",
            "/v1/identity/evidence/0",
            "/v1/identity/evidence/01",
            "/v1/identity/evidence/1/",
            "/v1/accounts/a",
            "/v1/assets",
            "/v1/identity/records/ABC",
            "/v1/identity/operations",
        ] {
            assert!(!allowed("GET", path), "{path}");
        }
        assert!(!allowed("POST", "/v1/transactions"));
        assert!(!allowed("DELETE", SUBMIT));
    }
}

#[cfg(test)]
mod transport_tests {
    use super::*;
    use std::{
        io::{Cursor, Read, Write},
        thread,
    };

    fn gateway(read_port: u16, submit_port: u16) -> Gateway {
        Gateway {
            config: Config {
                listen: 29330,
                read_port,
                submit_port,
                token: Token(format!("Bearer {}", "a".repeat(64))),
            },
            reads: RateWindow::new(24, Duration::from_secs(60)),
            posts: RateWindow::new(2, Duration::from_secs(60)),
        }
    }
    fn request(method: &str, path: &str, auth: bool, body: &str) -> Cursor<Vec<u8>> {
        let auth = if auth {
            format!("Authorization: Bearer {}\r\n", "a".repeat(64))
        } else {
            String::new()
        };
        let content = if method == "POST" {
            format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            )
        } else {
            String::new()
        };
        Cursor::new(
            format!("{method} {path} HTTP/1.1\r\nHost: lab.example\r\n{auth}{content}\r\n{body}")
                .into_bytes(),
        )
    }
    fn mock(
        response: &'static str,
        status: u16,
        expected: &'static str,
    ) -> (u16, thread::JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let worker = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => panic!("mock accept: {e}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut input = Vec::new();
            let mut one = [0u8; 1];
            while !input.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut one).unwrap();
                input.push(one[0]);
                assert!(input.len() < 8192);
            }
            let headers = String::from_utf8(input).unwrap();
            assert!(headers.starts_with(expected), "{headers}");
            assert!(!headers.to_ascii_lowercase().contains("authorization:"));
            if expected.starts_with("POST") {
                let mut body = [0u8; 2];
                stream.read_exact(&mut body).unwrap();
                assert_eq!(&body, b"{}");
            }
            write!(stream, "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).unwrap();
        });
        (port, worker)
    }
    #[test]
    fn auth_and_route_rejected_without_upstream() {
        let mut gw = gateway(0, 0);
        assert_eq!(
            gw.process(&mut request("GET", "/v1/status", false, ""))
                .unwrap_err()
                .0,
            401
        );
        assert_eq!(
            gw.process(&mut request("GET", "/v1/accounts/a", true, ""))
                .unwrap_err()
                .0,
            404
        );
        assert_eq!(
            gw.process(&mut request("POST", "/v1/transactions", true, "{}"))
                .unwrap_err()
                .0,
            404
        );
        assert_eq!(
            gw.process(&mut request("POST", SUBMIT, true, &"x".repeat(4097)))
                .unwrap_err()
                .0,
            413
        );
    }
    #[test]
    fn forwards_to_distinct_upstreams_preserving_unfinalized_receipt() {
        let (read, r) = mock("{\"height\":1}", 200, "GET /v1/status HTTP/1.0\r\n");
        let receipt = "{\"fee_spd\":0,\"status\":\"queued_locally_not_finalized\"}";
        let (submit, s) = mock(receipt, 202, "POST /v1/identity/operations HTTP/1.0\r\n");
        let mut gw = gateway(read, submit);
        assert_eq!(
            gw.process(&mut request("GET", "/v1/status", true, ""))
                .unwrap(),
            (200, b"{\"height\":1}".to_vec())
        );
        assert_eq!(
            gw.process(&mut request("POST", SUBMIT, true, "{}"))
                .unwrap(),
            (202, receipt.as_bytes().to_vec())
        );
        r.join().unwrap();
        s.join().unwrap();
    }
    #[test]
    fn upstream_invalid_json_fails_closed() {
        let (port, worker) = mock("not JSON", 200, "GET /v1/status HTTP/1.0\r\n");
        let mut gw = gateway(port, 0);
        assert_eq!(
            gw.process(&mut request("GET", "/v1/status", true, ""))
                .unwrap_err()
                .0,
            502
        );
        worker.join().unwrap();
    }
    #[test]
    fn rate_limits_separate_read_and_write() {
        let mut gw = gateway(0, 0);
        // The first two POSTs consume the window even if the upstream fails.
        for _ in 0..2 {
            assert_eq!(
                gw.process(&mut request("POST", SUBMIT, true, "{}"))
                    .unwrap_err()
                    .0,
                502
            );
        }
        assert_eq!(
            gw.process(&mut request("POST", SUBMIT, true, "{}"))
                .unwrap_err()
                .0,
            429
        );
        assert_eq!(
            gw.process(&mut request("GET", "/v1/status", true, ""))
                .unwrap_err()
                .0,
            502
        );
    }
}
