//! Single-request HTTP/1.1 transport. No proxy discovery, cookies, credential
//! forwarding, connection reuse, or implicit redirects. The caller chooses the
//! byte limit and owns one absolute deadline including streaming reads.
use anyhow::{Result, ensure};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub struct Socket {
    pub stream: TcpStream,
    pub until: Instant,
}

fn left(until: Instant) -> io::Result<Duration> {
    until
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

impl Socket {
    pub fn connect(addr: SocketAddr, until: Instant) -> io::Result<Self> {
        let stream = TcpStream::connect_timeout(&addr, left(until)?)?;
        Ok(Self { stream, until })
    }

    pub fn resolve(host: &str, port: u16, until: Instant) -> Result<Self> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(Self::connect((ip, port).into(), until)?);
        }
        // getaddrinfo has no cancellation API. Never wait past the request deadline.
        let (send, recv) = mpsc::sync_channel(1);
        let host = host.to_string();
        std::thread::Builder::new().spawn(move || {
            let _ = send.send((host.as_str(), port).to_socket_addrs());
        })?;
        let mut addresses = recv
            .recv_timeout(left(until)?)?
            .map_err(|_| io::Error::from(io::ErrorKind::NotFound))?
            .peekable();
        while let Some(addr) = addresses.next() {
            let budget = left(until)?;
            let timeout = if addresses.peek().is_some() {
                (budget / 2).max(Duration::from_millis(300)).min(budget)
            } else {
                budget
            };
            if let Ok(stream) = TcpStream::connect_timeout(&addr, timeout) {
                return Ok(Self { stream, until });
            }
        }
        Err(io::Error::from(io::ErrorKind::NotConnected).into())
    }
}

impl Read for Socket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(left(self.until)?))?;
        self.stream.read(buf)
    }
}
impl Write for Socket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(left(self.until)?))?;
        self.stream.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

pub struct Response {
    pub status: u16,
    pub location: Option<String>,
    pub quota: String,
    pub body: Box<dyn Read>,
}

const HEADER_LIMIT: u64 = 1024 * 1024;
enum Framing {
    Closed,
    Length(u64),
    Chunked { left: u64, first: bool },
}

struct Body<R> {
    raw: BufReader<R>,
    framing: Framing,
}

fn line(reader: &mut impl BufRead, max: u64) -> io::Result<Vec<u8>> {
    let mut row = Vec::new();
    reader.take(max).read_until(b'\n', &mut row)?;
    if !row.ends_with(b"\r\n") {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(row)
}

impl<R: Read> Read for Body<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let remaining = match &mut self.framing {
            Framing::Closed => return self.raw.read(out),
            Framing::Length(0) => return Ok(0),
            Framing::Length(n) => n,
            Framing::Chunked { left, first } => {
                if *left == 0 {
                    if !*first && line(&mut self.raw, 2)? != b"\r\n" {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    *first = false;
                    let header = line(&mut self.raw, 8192)?;
                    let httparse::Status::Complete((n, len)) = httparse::parse_chunk_size(&header)
                        .map_err(|_| io::ErrorKind::InvalidData)?
                    else {
                        return Err(io::ErrorKind::InvalidData.into());
                    };
                    if n != header.len() {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    if len == 0 {
                        let mut budget = HEADER_LIMIT;
                        loop {
                            let row = line(&mut self.raw, budget)?;
                            budget -= row.len() as u64;
                            if row == b"\r\n" {
                                break;
                            }
                        }
                        self.framing = Framing::Length(0);
                        return Ok(0);
                    }
                    *left = len;
                }
                left
            }
        };
        let n = self.raw.by_ref().take(*remaining).read(out)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        *remaining -= n as u64;
        Ok(n)
    }
}

fn response<R: Read + 'static>(stream: R) -> Result<Response> {
    let mut raw = BufReader::new(stream);
    let mut budget = HEADER_LIMIT;
    loop {
        let mut bytes = Vec::new();
        loop {
            let row = line(&mut raw, budget)?;
            budget -= row.len() as u64;
            bytes.extend_from_slice(&row);
            if row == b"\r\n" {
                break;
            }
        }
        let mut fields = [httparse::EMPTY_HEADER; 128];
        let mut head = httparse::Response::new(&mut fields);
        ensure!(
            head.parse(&bytes)?.is_complete(),
            "HTTP response incomplete"
        );
        let status = head
            .code
            .ok_or(io::Error::from(io::ErrorKind::InvalidData))?;
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        let mut location = None;
        let mut quota = String::new();
        let mut gzip = None;
        let mut length = None;
        let mut chunked = false;
        for field in head.headers.iter() {
            let text = || std::str::from_utf8(field.value).map(str::trim);
            match field.name.to_ascii_lowercase().as_str() {
                "location" if location.is_none() => location = Some(text()?.into()),
                "subscription-userinfo" if quota.is_empty() => {
                    quota = text().unwrap_or_default().into()
                }
                // The legacy transport consults the first field only.
                "content-encoding" if gzip.is_none() => {
                    gzip = Some(field.value.trim_ascii().eq_ignore_ascii_case(b"gzip"));
                }
                "content-length" => {
                    let size = text()?.parse::<u64>()?;
                    ensure!(
                        length.is_none_or(|n| n == size),
                        "conflicting response lengths"
                    );
                    length = Some(size);
                }
                "transfer-encoding" => {
                    ensure!(
                        !chunked && field.value.trim_ascii().eq_ignore_ascii_case(b"chunked"),
                        "unsupported transfer"
                    );
                    chunked = true;
                }
                _ => (),
            }
        }
        let framing = if matches!(status, 204 | 304) {
            Framing::Length(0)
        } else if chunked {
            Framing::Chunked {
                left: 0,
                first: true,
            }
        } else if let Some(n) = length {
            Framing::Length(n)
        } else {
            Framing::Closed
        };
        let body = Body { raw, framing };
        let body: Box<dyn Read> = if gzip == Some(true) {
            Box::new(flate2::read::MultiGzDecoder::new(body))
        } else {
            Box::new(body)
        };
        return Ok(Response {
            status,
            location,
            quota,
            body,
        });
    }
}

pub fn exchange(
    mut io: impl Read + Write + 'static,
    method: &str,
    host: &str,
    path: &str,
    extra: &[(&str, &str)],
    data: &[u8],
) -> Result<Response> {
    let valid = |s: &str| !s.bytes().any(|b| b < 32 && b != b'\t' || b == 127);
    ensure!(
        valid(host) && valid(path) && path.starts_with('/'),
        "invalid HTTP target"
    );
    let mut request = Vec::new();
    write!(
        request,
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nAccept-Encoding: gzip\r\n"
    )?;
    for (name, value) in extra {
        ensure!(valid(value), "invalid header");
        write!(request, "{name}: {value}\r\n")?;
    }
    if !data.is_empty() || matches!(method, "PUT" | "PATCH" | "POST") {
        write!(request, "Content-Length: {}\r\n", data.len())?;
    }
    request.extend_from_slice(b"\r\n");
    io.write_all(&request)?;
    io.write_all(data)?;
    io.flush()?;
    response(io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trimmed_encodings_and_duplicate_fields() -> Result<()> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(b"profile")?;
        let payload = encoder.finish()?;
        for (first, second, want) in [
            ("GZip", "identity", b"profile".as_slice()),
            ("identity", "gzip", payload.as_slice()),
        ] {
            let mut bytes = format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding: {first}\t \r\nContent-Encoding: {second}\r\nTransfer-Encoding: Chunked \t\r\n\r\n{:x}\r\n",
                payload.len()
            )
            .into_bytes();
            bytes.extend_from_slice(&payload);
            bytes.extend_from_slice(b"\r\n0\r\n\r\n");
            let mut body = Vec::new();
            response(io::Cursor::new(bytes))?
                .body
                .read_to_end(&mut body)?;
            assert_eq!(body, want);
        }
        let duplicate = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert!(response(duplicate.as_slice()).is_err());
        Ok(())
    }

    #[test]
    fn frames_and_short_reads() -> Result<()> {
        let data=b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1;foo=bar\r\nc\r\n0\r\nX-Test: 1\r\n\r\n";
        let mut res = response(data.as_slice())?;
        assert_eq!(res.status, 200);
        let mut body = String::new();
        res.body.read_to_string(&mut body)?;
        assert_eq!(body, "abc");
        for data in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n",
        ] {
            assert!(response(data)?.body.read_to_string(&mut body).is_err());
        }
        Ok(())
    }
}
