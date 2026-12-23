use std::io;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_HEAD: usize = 8 * 1024;
const MAX_DRAIN: usize = 16 * 1024;
const HEAD_TERMINATOR: usize = 4;
const STEP_TIMEOUT: Duration = Duration::from_secs(10);

struct ParsedHead {
    http10: bool,
    close: bool,
    keep_alive: bool,
    content_length: usize,
    chunked: bool,
}

pub async fn handle_connection<S>(io: &mut S) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut leftover: Vec<u8> = Vec::new();
    loop {
        let (head_end, buf) = match read_head(io, &leftover).await {
            Ok(p) => p,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                let _ = respond(io, false).await;
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let mut next_leftover = buf[head_end + HEAD_TERMINATOR..].to_vec();

        let head = match parse_head(&buf[..head_end]) {
            Some(h) => h,
            None => return Ok(()),
        };
        let keep = if head.http10 {
            head.keep_alive
        } else {
            !head.close
        };
        if head.chunked {
            respond(io, false).await?;
            return Ok(());
        }
        if head.content_length > MAX_DRAIN {
            respond(io, false).await?;
            return Ok(());
        }
        if head.content_length > 0 {
            if next_leftover.len() >= head.content_length {
                next_leftover.drain(..head.content_length);
            } else {
                let mut remaining = head.content_length - next_leftover.len();
                if !drain(io, &mut remaining).await? {
                    return Ok(());
                }
            }
        }
        respond(io, keep).await?;
        if !keep {
            return Ok(());
        }
        leftover = next_leftover;
    }
}

async fn read_head<S: AsyncReadExt + Unpin>(
    io: &mut S,
    seed: &[u8],
) -> io::Result<(usize, Vec<u8>)> {
    let mut buf = seed.to_vec();
    if let Some(pos) = find_head_end(&buf) {
        return Ok((pos, buf));
    }
    let mut chunk = [0u8; 512];
    loop {
        let n = match tokio::time::timeout(STEP_TIMEOUT, io.read(&mut chunk)).await {
            Ok(r) => r?,
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "read timeout waiting for request head",
                ))
            }
        };
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before the request head ended",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request head exceeds limit",
            ));
        }
        if let Some(pos) = find_head_end(&buf) {
            return Ok((pos, buf));
        }
    }
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    const TERM: &[u8] = b"\r\n\r\n";
    buf.windows(TERM.len()).position(|w| w == TERM)
}

fn parse_head(head: &[u8]) -> Option<ParsedHead> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_ascii_whitespace();
    let _method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if target.is_empty() || !version.starts_with("HTTP/") {
        return None;
    }
    let mut out = ParsedHead {
        http10: version.eq_ignore_ascii_case("HTTP/1.0"),
        close: false,
        keep_alive: false,
        content_length: 0,
        chunked: false,
    };
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            "connection" => {
                let lower = value.to_ascii_lowercase();
                if lower.split(',').any(|t| t.trim() == "close") {
                    out.close = true;
                }
                if lower.split(',').any(|t| t.trim() == "keep-alive") {
                    out.keep_alive = true;
                }
            }
            "content-length" => {
                out.content_length = value.parse().ok()?;
            }
            "transfer-encoding" => {
                if value.to_ascii_lowercase().contains("chunked") {
                    out.chunked = true;
                }
            }
            _ => {}
        }
    }
    Some(out)
}

async fn drain<S: AsyncReadExt + Unpin>(io: &mut S, remaining: &mut usize) -> io::Result<bool> {
    let mut scratch = [0u8; 1024];
    while *remaining > 0 {
        let n = match tokio::time::timeout(STEP_TIMEOUT, io.read(&mut scratch)).await {
            Ok(r) => r?,
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "read timeout draining request body",
                ))
            }
        };
        if n == 0 {
            return Ok(false);
        }
        *remaining -= n.min(*remaining);
    }
    Ok(true)
}

async fn respond<S: AsyncWriteExt + Unpin>(io: &mut S, keep: bool) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 204 No Content\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Methods: GET, HEAD, OPTIONS\r\n\
         Access-Control-Allow-Private-Network: true\r\n\
         Cache-Control: no-store\r\n\
         Server: boringfail-checker\r\n\
         Connection: {}\r\n\
         \r\n",
        if keep { "keep-alive" } else { "close" }
    );
    match tokio::time::timeout(STEP_TIMEOUT, io.write_all(resp.as_bytes())).await {
        Ok(r) => r,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "write timeout")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::{TcpListener, TcpStream};

    async fn spawn_server() -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            if let Ok((sock, _)) = listener.accept().await {
                let mut sock = sock;
                let _ = handle_connection(&mut sock).await;
            }
        });
        (port, handle)
    }

    async fn connect(port: u16) -> TcpStream {
        TcpStream::connect(("127.0.0.1", port)).await.unwrap()
    }

    /// Read until a full response head is available.
    async fn read_response(stream: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 256];
        loop {
            let n = stream.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn keep_alive_answers_twice() {
        let (port, srv) = spawn_server().await;
        let mut c = connect(port).await;
        c.write_all(b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let r1 = read_response(&mut c).await;
        assert!(r1.contains("HTTP/1.1 204 No Content"));
        assert!(r1.contains("Connection: keep-alive"));
        assert!(r1.contains("Access-Control-Allow-Origin: *"));
        assert!(r1.contains("Access-Control-Allow-Private-Network: true"));
        c.write_all(b"GET /b HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let r2 = read_response(&mut c).await;
        assert!(r2.contains("HTTP/1.1 204 No Content"));
        drop(c);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn head_request_gets_204() {
        let (port, srv) = spawn_server().await;
        let mut c = connect(port).await;
        c.write_all(b"HEAD / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let r = read_response(&mut c).await;
        assert!(r.contains("HTTP/1.1 204 No Content"));
        drop(c);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn connection_close_is_honored() {
        let (port, srv) = spawn_server().await;
        let mut c = connect(port).await;
        c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        c.read_to_end(&mut buf).await.unwrap();
        let r = String::from_utf8_lossy(&buf);
        assert!(r.contains("HTTP/1.1 204 No Content"));
        assert!(r.contains("Connection: close"));
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn http_10_defaults_to_close() {
        let (port, srv) = spawn_server().await;
        let mut c = connect(port).await;
        c.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
        let mut buf = Vec::new();
        c.read_to_end(&mut buf).await.unwrap();
        let r = String::from_utf8_lossy(&buf);
        assert!(r.contains("HTTP/1.1 204 No Content"));
        assert!(r.contains("Connection: close"));
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn body_is_drained_and_keep_alive_survives() {
        let (port, srv) = spawn_server().await;
        let mut c = connect(port).await;
        c.write_all(b"POST /x HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello")
            .await
            .unwrap();
        let r1 = read_response(&mut c).await;
        assert!(r1.contains("Connection: keep-alive"));
        c.write_all(b"GET /y HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let r2 = read_response(&mut c).await;
        assert!(r2.contains("HTTP/1.1 204 No Content"));
        drop(c);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn oversized_head_answered_then_closed() {
        let (port, srv) = spawn_server().await;
        let mut c = connect(port).await;
        let req = format!("GET /{}\r\n\r\n", "a".repeat(MAX_HEAD));
        c.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        c.read_to_end(&mut buf).await.unwrap();
        let r = String::from_utf8_lossy(&buf);
        assert!(r.contains("HTTP/1.1 204 No Content"));
        assert!(r.contains("Connection: close"));
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn chunked_body_closes_after_response() {
        let (port, srv) = spawn_server().await;
        let mut c = connect(port).await;
        c.write_all(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        c.read_to_end(&mut buf).await.unwrap();
        let r = String::from_utf8_lossy(&buf);
        assert!(r.contains("HTTP/1.1 204 No Content"));
        assert!(r.contains("Connection: close"));
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn garbage_request_line_closes_without_answer() {
        let (port, srv) = spawn_server().await;
        let mut c = connect(port).await;
        c.write_all(b"FROB\r\n\r\n").await.unwrap();
        let mut buf = Vec::new();
        c.read_to_end(&mut buf).await.unwrap();
        assert!(buf.is_empty(), "garbage gets no response");
        srv.await.unwrap();
    }
}
