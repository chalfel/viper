//! The HTTP that JSON-RPC rides on: one POST, one answer, on a connection
//! that is kept open for the next.

use coil::{Handle, TcpStream};

use crate::error::Error;

const CHUNK: usize = 16 * 1024;
const MAX_LINE: usize = 16 * 1024;
/// The largest body that is accepted.
const MAX_BODY: usize = 256 * 1024 * 1024;

/// Where a node listens: `http://127.0.0.1:8545`, with a path or without.
pub struct Endpoint {
    pub address: [u8; 4],
    pub port: u16,
    host: Vec<u8>,
    path: Vec<u8>,
}

impl Clone for Endpoint {
    fn clone(&self) -> Endpoint {
        Endpoint { address: self.address, port: self.port, host: self.host.clone(), path: self.path.clone() }
    }
}

impl Endpoint {
    /// `None` unless the URL is `http://`, then an IPv4 address or
    /// `localhost`, then a port and a path if it has them. Names aren't
    /// resolved yet, and there is no TLS.
    pub fn parse(url: &str) -> Option<Endpoint> {
        let rest = url.strip_prefix("http://")?;
        let (authority, path) = match rest.find('/') {
            Some(at) => (&rest[..at], &rest[at..]),
            None => (rest, "/"),
        };
        let (name, port) = match authority.find(':') {
            Some(at) => (&authority[..at], authority[at + 1..].parse::<u16>().ok()?),
            None => (authority, 80),
        };
        let mut address = [127u8, 0, 0, 1];
        if name != "localhost" {
            let mut count = 0;
            for part in name.split('.') {
                if count == 4 {
                    return None;
                }
                address[count] = part.parse::<u8>().ok()?;
                count += 1;
            }
            if count != 4 {
                return None;
            }
        }
        Some(Endpoint { address, port, host: authority.as_bytes().to_vec(), path: path.as_bytes().to_vec() })
    }
}

pub struct Connection {
    stream: TcpStream,
    /// What has been received of the answer in progress, of which `at` bytes are used.
    buffer: Vec<u8>,
    at: usize,
    chunk: Vec<u8>,
    /// Whether the server will take another request on this connection.
    pub is_reusable: bool,
    /// Whether any byte of the last answer arrived.
    pub has_answered: bool,
}

fn push_decimal(out: &mut Vec<u8>, mut value: usize) {
    let mut digits = [0u8; 20];
    let mut at = 20;
    loop {
        at -= 1;
        digits[at] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[at..20]);
}

fn is_name(line: &[u8], name: &[u8]) -> bool {
    if line.len() <= name.len() || line[name.len()] != b':' {
        return false;
    }
    let mut i = 0;
    while i < name.len() {
        if line[i].to_ascii_lowercase() != name[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// The value of a header line, without the spaces around it.
fn value_of(line: &[u8], name: &[u8]) -> Vec<u8> {
    let mut start = name.len() + 1;
    let mut end = line.len();
    while start < end && (line[start] == b' ' || line[start] == b'\t') {
        start += 1;
    }
    while end > start && (line[end - 1] == b' ' || line[end - 1] == b'\t') {
        end -= 1;
    }
    line[start..end].to_ascii_lowercase()
}

fn decimal(text: &[u8]) -> Option<usize> {
    if text.is_empty() {
        return None;
    }
    let mut value = 0usize;
    for byte in text {
        if *byte < b'0' || *byte > b'9' {
            return None;
        }
        value = value.checked_mul(10)?.checked_add((*byte - b'0') as usize)?;
    }
    Some(value)
}

impl Connection {
    pub async fn open(handle: &Handle, endpoint: &Endpoint) -> Result<Connection, Error> {
        let stream = match handle.connect(endpoint.address, endpoint.port).await {
            Ok(stream) => stream,
            Err(error) => return Err(Error::Io(error)),
        };
        let mut chunk = Vec::new();
        chunk.resize(CHUNK, 0);
        Ok(Connection { stream, buffer: Vec::new(), at: 0, chunk, is_reusable: true, has_answered: false })
    }

    /// Receives more of the answer. `Closed` if there is no more.
    async fn fill(&mut self) -> Result<(), Error> {
        let count = match self.stream.read(&mut self.chunk).await {
            Ok(count) => count,
            Err(error) => return Err(Error::Io(error)),
        };
        if count == 0 {
            return Err(Error::Closed);
        }
        self.has_answered = true;
        self.buffer.extend_from_slice(&self.chunk[..count]);
        Ok(())
    }

    /// The next line, without its end.
    async fn line(&mut self) -> Result<Vec<u8>, Error> {
        let mut searched = self.at;
        loop {
            while searched < self.buffer.len() {
                if self.buffer[searched] == b'\n' {
                    let end = if searched > self.at && self.buffer[searched - 1] == b'\r' { searched - 1 } else { searched };
                    let line = self.buffer[self.at..end].to_vec();
                    self.at = searched + 1;
                    return Ok(line);
                }
                searched += 1;
            }
            if self.buffer.len() - self.at > MAX_LINE {
                return Err(Error::Protocol("a line of the HTTP answer is too long"));
            }
            self.fill().await?;
        }
    }

    /// Moves the next `count` bytes of the answer to `out`.
    async fn take(&mut self, count: usize, out: &mut Vec<u8>) -> Result<(), Error> {
        if count > MAX_BODY || out.len() > MAX_BODY - count {
            return Err(Error::Protocol("the HTTP answer is too large"));
        }
        let mut left = count;
        while left > 0 {
            if self.at == self.buffer.len() {
                self.buffer.clear();
                self.at = 0;
                self.fill().await?;
            }
            let available = self.buffer.len() - self.at;
            let part = if available < left { available } else { left };
            out.extend_from_slice(&self.buffer[self.at..self.at + part]);
            self.at += part;
            left -= part;
        }
        Ok(())
    }

    /// Sends `body` as JSON, and gives the status and the body of the answer.
    pub async fn post(&mut self, endpoint: &Endpoint, body: &[u8]) -> Result<(u16, Vec<u8>), Error> {
        self.buffer.clear();
        self.at = 0;
        self.has_answered = false;
        self.is_reusable = false;

        let mut request = Vec::with_capacity(160 + endpoint.path.len() + endpoint.host.len() + body.len());
        request.extend_from_slice(b"POST ");
        request.extend_from_slice(&endpoint.path);
        request.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        request.extend_from_slice(&endpoint.host);
        request.extend_from_slice(b"\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: ");
        push_decimal(&mut request, body.len());
        request.extend_from_slice(b"\r\n\r\n");
        request.extend_from_slice(body);
        if let Err(error) = self.stream.write_all(&request).await {
            return Err(Error::Io(error));
        }

        loop {
            let status_line = self.line().await?;
            // `HTTP/1.1 200 OK`
            if status_line.len() < 12 || &status_line[..7] != b"HTTP/1." || status_line[8] != b' ' {
                return Err(Error::Protocol("the answer isn't HTTP/1.1"));
            }
            let status = match decimal(&status_line[9..12]) {
                Some(status) => status as u16,
                None => return Err(Error::Protocol("the HTTP status isn't a number")),
            };
            let mut length: Option<usize> = None;
            let mut is_chunked = false;
            let mut keeps_alive = status_line[7] == b'1';
            loop {
                let line = self.line().await?;
                if line.is_empty() {
                    break;
                }
                if is_name(&line, b"content-length") {
                    length = match decimal(&value_of(&line, b"content-length")) {
                        Some(length) => Some(length),
                        None => return Err(Error::Protocol("the Content-Length isn't a number")),
                    };
                } else if is_name(&line, b"transfer-encoding") {
                    is_chunked = value_of(&line, b"transfer-encoding").ends_with(b"chunked");
                } else if is_name(&line, b"connection") {
                    let value = value_of(&line, b"connection");
                    if value == b"close" {
                        keeps_alive = false;
                    } else if value == b"keep-alive" {
                        keeps_alive = true;
                    }
                }
            }
            if status >= 100 && status < 200 {
                // An interim answer, such as `100 Continue`: the real one follows.
                continue;
            }

            let mut out = Vec::new();
            if is_chunked {
                loop {
                    let line = self.line().await?;
                    let mut size = 0usize;
                    let mut digits = 0;
                    for byte in &line {
                        if *byte == b';' {
                            break;
                        }
                        let digit = match crate::hex::digit(*byte) {
                            Some(digit) => digit as usize,
                            None => return Err(Error::Protocol("a chunk size isn't hexadecimal")),
                        };
                        if size > MAX_BODY {
                            return Err(Error::Protocol("the HTTP answer is too large"));
                        }
                        size = size * 16 + digit;
                        digits += 1;
                    }
                    if digits == 0 {
                        return Err(Error::Protocol("a chunk has no size"));
                    }
                    if size == 0 {
                        // Trailers, up to an empty line.
                        while !self.line().await?.is_empty() {}
                        break;
                    }
                    self.take(size, &mut out).await?;
                    if !self.line().await?.is_empty() {
                        return Err(Error::Protocol("a chunk doesn't end where it says"));
                    }
                }
            } else if let Some(length) = length {
                self.take(length, &mut out).await?;
            } else {
                // With no length, the body ends when the connection does.
                out.extend_from_slice(&self.buffer[self.at..]);
                loop {
                    self.buffer.clear();
                    self.at = 0;
                    match self.fill().await {
                        Ok(()) => {
                            if out.len() > MAX_BODY - self.buffer.len() {
                                return Err(Error::Protocol("the HTTP answer is too large"));
                            }
                            out.extend_from_slice(&self.buffer);
                        }
                        Err(Error::Closed) => break,
                        Err(error) => return Err(error),
                    }
                }
                keeps_alive = false;
            }
            self.is_reusable = keeps_alive;
            return Ok((status, out));
        }
    }
}
