//! Strict, bounded HTTP/1.x subset for a trusted reverse proxy and local RPC.
//! No chunking, upgrades, pipelining, forwarding of client headers, or redirects.
use serde_json::json;
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    time::{Duration, Instant},
};

const MAX_HEADER: usize = 8192;
const TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct DeadlineStream<'a> {
    stream: &'a mut TcpStream,
    end: Instant,
}
impl<'a> DeadlineStream<'a> {
    pub(super) fn new(stream: &'a mut TcpStream) -> Self {
        Self {
            stream,
            end: Instant::now() + TIMEOUT,
        }
    }
    fn remaining(&self) -> io::Result<Duration> {
        self.end
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "HTTP deadline exceeded"))
    }
}
impl Read for DeadlineStream<'_> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(b)
    }
}
impl Write for DeadlineStream<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[derive(Debug)]
pub(super) struct Error(pub u16, pub &'static str);
type Result<T> = std::result::Result<T, Error>;
fn bad() -> Error {
    Error(400, "invalid request framing")
}

#[derive(Debug)]
struct Head {
    first: String,
    fields: BTreeMap<String, String>,
    buffered: Vec<u8>,
}
impl Head {
    fn get(&self, key: &str) -> Option<&str> {
        self.fields.get(key).map(String::as_str)
    }
    fn length(&self) -> Result<Option<usize>> {
        self.get("content-length")
            .map(|s| {
                if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(bad());
                }
                s.parse::<usize>().map_err(|_| bad())
            })
            .transpose()
    }
}
fn read_head(input: &mut impl Read) -> Result<Head> {
    let mut buffer = Vec::new();
    let mut chunk = [0; 1024];
    let end = loop {
        let n = input.read(&mut chunk).map_err(|_| bad())?;
        if n == 0 {
            return Err(bad());
        }
        buffer.extend_from_slice(&chunk[..n]);
        if let Some(p) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            if p + 4 > MAX_HEADER {
                return Err(Error(431, "headers too large"));
            }
            break p;
        }
        if buffer.len() >= MAX_HEADER {
            return Err(Error(431, "headers too large"));
        }
    };
    let raw = std::str::from_utf8(&buffer[..end]).map_err(|_| bad())?;
    let mut lines = raw.split("\r\n");
    let first = lines.next().ok_or_else(bad)?.to_owned();
    if !first.bytes().all(|b| (32..=126).contains(&b)) {
        return Err(bad());
    }
    let mut fields = BTreeMap::new();
    for line in lines {
        let (key, val) = line.split_once(':').ok_or_else(bad)?;
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || !val.bytes().all(|b| b == b'\t' || (32..=126).contains(&b))
        {
            return Err(bad());
        }
        let key = key.to_ascii_lowercase();
        if matches!(
            key.as_str(),
            "transfer-encoding" | "expect" | "upgrade" | "trailer"
        ) {
            return Err(bad());
        }
        let val = val.trim().to_owned();
        if fields.contains_key(&key) {
            // Multiple untrusted extension headers (e.g. cookies) are never forwarded.
            if matches!(
                key.as_str(),
                "authorization" | "host" | "content-length" | "content-type" | "connection"
            ) {
                return Err(bad());
            }
        } else {
            fields.insert(key, val);
        }
    }
    Ok(Head {
        first,
        fields,
        buffered: buffer[end + 4..].to_vec(),
    })
}
fn read_body(input: &mut impl Read, head: Head, len: usize, max: usize) -> Result<Vec<u8>> {
    if len > max {
        return Err(Error(413, "operation too large"));
    }
    let mut body = head.buffered;
    if body.len() > len {
        return Err(bad());
    }
    let start = body.len();
    body.resize(len, 0);
    input.read_exact(&mut body[start..]).map_err(|_| bad())?;
    Ok(body)
}

#[derive(Debug)]
pub(super) struct Request {
    pub method: String,
    pub path: String,
    pub authorization: String,
    pub body: Vec<u8>,
}
pub(super) fn request(input: &mut impl Read, max_body: usize) -> Result<Request> {
    let head = read_head(input)?;
    let parts: Vec<_> = head.first.split(' ').collect();
    if parts.len() != 3
        || !matches!(parts[2], "HTTP/1.0" | "HTTP/1.1")
        || parts[0].is_empty()
        || !parts[0].bytes().all(|b| b.is_ascii_uppercase())
        || !parts[1].starts_with('/')
        || parts[1].starts_with("//")
        || parts[1].len() > 512
        || !parts[1].bytes().all(|b| (33..=126).contains(&b))
    {
        return Err(bad());
    }
    if parts[2] == "HTTP/1.1" && head.get("host").is_none_or(str::is_empty) {
        return Err(bad());
    }
    let method = parts[0].to_owned();
    let path = parts[1].to_owned();
    let authorization = head.get("authorization").unwrap_or("").to_owned();
    let length = head.length()?;
    let len = if method == "POST" {
        let media = head
            .get("content-type")
            .and_then(|s| s.split(';').next())
            .unwrap_or("")
            .trim();
        if !media.eq_ignore_ascii_case("application/json") {
            return Err(bad());
        }
        let n = length.ok_or_else(bad)?;
        if n == 0 {
            return Err(Error(413, "operation too large"));
        }
        n
    } else {
        if length.unwrap_or(0) != 0 {
            return Err(bad());
        }
        0
    };
    let body = read_body(input, head, len, max_body)?;
    Ok(Request {
        method,
        path,
        authorization,
        body,
    })
}

pub(super) fn upstream(port: u16, request: &Request, max: usize) -> Result<(u16, Vec<u8>)> {
    let fail = || Error(502, "local validator unavailable");
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, TIMEOUT).map_err(|_| fail())?;
    let mut stream = DeadlineStream::new(&mut stream);
    let headers = if request.method == "POST" {
        format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            request.body.len()
        )
    } else {
        String::new()
    };
    write!(
        stream,
        "{} {} HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n{}\r\n",
        request.method, request.path, headers
    )
    .map_err(|_| fail())?;
    stream.write_all(&request.body).map_err(|_| fail())?;
    let head = read_head(&mut stream).map_err(|_| fail())?;
    let mut words = head.first.splitn(3, ' ');
    if !matches!(words.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err(fail());
    }
    let status = words
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|s| (200..=599).contains(s))
        .ok_or_else(fail)?;
    // The certified RPC and ingress both always send explicit Content-Length.
    let length = head.length().map_err(|_| fail())?.ok_or_else(fail)?;
    if length > max {
        return Err(Error(502, "upstream response too large"));
    }
    let body = read_body(&mut stream, head, length, max).map_err(|_| fail())?;
    // Validate without changing the upstream JSON bytes or inventing finality.
    serde_json::from_slice::<serde_json::Value>(&body).map_err(|_| fail())?;
    Ok((status, body))
}

pub(super) fn reply(output: &mut impl Write, status: u16, body: &[u8]) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Response",
    };
    write!(output, "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len())?;
    output.write_all(body)
}
pub(super) fn error_body(message: &str) -> Vec<u8> {
    json!({"error":message}).to_string().into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    fn parse(s: &str) -> Result<Request> {
        request(&mut Cursor::new(s.as_bytes()), 4096)
    }
    #[test]
    fn exact_body_and_framing() {
        let valid = "POST /v1/identity/operations HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(parse(valid).unwrap().body.as_slice(), b"{}");
        assert!(parse(&valid.replace(
            "Content-Length: 2",
            "Content-Length: 2\r\ncontent-length: 2"
        ))
        .is_err());
        assert!(parse(&valid.replace(
            "Content-Length: 2",
            "Transfer-Encoding: chunked\r\nContent-Length: 2"
        ))
        .is_err());
        assert!(parse(&valid.replace("Content-Length: 2", "Content-Length: +2")).is_err());
        assert!(parse(&valid.replace("Content-Length: 2", "Content-Length: 4097")).is_err());
        assert!(parse(&valid[..valid.len() - 1]).is_err());
        assert!(parse(&format!("{valid}extra")).is_err());
    }
    #[test]
    fn reject_ambiguous_auth_and_host() {
        for h in [
            "Authorization: a\r\nAuthorization: b",
            "Host: second",
            "Host : other",
            "Expect: 100-continue",
        ] {
            assert!(parse(&format!(
                "GET /v1/status HTTP/1.1\r\nHost: localhost\r\n{h}\r\n\r\n"
            ))
            .is_err());
        }
    }
}
