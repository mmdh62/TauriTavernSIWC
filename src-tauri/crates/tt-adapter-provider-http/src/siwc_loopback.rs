use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tt_domain::errors::DomainError;
use tt_ports::siwc::{SIWC_CALLBACK_PATH, SecretString, SiwcCallbackParams, ZeroizingBytes};

const MAX_REQUEST_BYTES: usize = 16 * 1024;
const PER_CONN_IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_CONNS: usize = 8;

const SUCCESS_HTML: &str = "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>TauriTavern</title><style>body{font-family:-apple-system,system-ui,sans-serif;background:#141414;color:#f2f2f2;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px;text-align:center}.card{max-width:360px}h1{font-size:20px;margin:0 0 12px}p{font-size:14px;color:#b8b8b8;line-height:1.5}</style></head><body><div class=\"card\"><h1>Authorization Received</h1><p>Returning to TauriTavern. You may close this page if it does not close automatically.</p></div></body></html>";

const ERROR_HTML: &str = "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>TauriTavern</title><style>body{font-family:-apple-system,system-ui,sans-serif;background:#141414;color:#f2f2f2;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px;text-align:center}.card{max-width:360px}h1{font-size:20px;margin:0 0 12px}p{font-size:14px;color:#b8b8b8;line-height:1.5}</style></head><body><div class=\"card\"><h1>Authorization Not Completed</h1><p>Return to TauriTavern to see the details.</p></div></body></html>";

pub struct LoopbackCallbackServer {
    listener: TcpListener,
    redirect_uri: String,
}

impl LoopbackCallbackServer {
    pub async fn bind() -> Result<Self, DomainError> {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let listener = TcpListener::bind(addr).await.map_err(|error| {
            DomainError::InternalError(format!(
                "Failed to bind local 127.0.0.1 callback listener: {error}"
            ))
        })?;
        let port = listener
            .local_addr()
            .map_err(|error| {
                DomainError::InternalError(format!(
                    "Failed to inspect local callback listener address: {error}"
                ))
            })?
            .port();
        let redirect_uri = format!("http://127.0.0.1:{port}{SIWC_CALLBACK_PATH}");
        Ok(Self {
            listener,
            redirect_uri,
        })
    }

    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// Waits for a valid `GET /auth/callback` whose `state` matches `expected_state`.
    /// Stray paths, incomplete requests, slow connections, or mismatched `state`
    /// requests are rejected without terminating the listener, and every connection
    /// is bounded by the same overall deadline and cancellation token.
    pub async fn wait_for_callback(
        self,
        expected_state: SecretString,
        cancel: CancellationToken,
        timeout: Duration,
    ) -> Result<SiwcCallbackParams, DomainError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut inflight: JoinSet<Option<SiwcCallbackParams>> = JoinSet::new();

        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                inflight.abort_all();
                return Err(DomainError::InvalidData(
                    "Timed out waiting for Sign in with ChatGPT loopback callback".to_string(),
                ));
            }

            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    inflight.abort_all();
                    return Err(DomainError::InvalidData(
                        "Sign in with ChatGPT was cancelled".to_string(),
                    ));
                }
                () = tokio::time::sleep(remaining) => {
                    inflight.abort_all();
                    return Err(DomainError::InvalidData(
                        "Timed out waiting for Sign in with ChatGPT loopback callback".to_string(),
                    ));
                }
                Some(joined) = inflight.join_next(), if !inflight.is_empty() => {
                    if let Ok(Some(params)) = joined {
                        inflight.abort_all();
                        return Ok(params);
                    }
                }
                accepted = self.listener.accept(), if inflight.len() < MAX_CONCURRENT_CONNS => {
                    let (mut stream, peer) = accepted.map_err(|error| {
                        inflight.abort_all();
                        DomainError::InternalError(format!(
                            "Local SIWC callback listener accept failed: {error}"
                        ))
                    })?;

                    if !peer.ip().is_loopback() {
                        let _ = write_http_response_bounded(
                            &mut stream,
                            "403 Forbidden",
                            "Forbidden",
                            deadline,
                        ).await;
                        continue;
                    }

                    let state_copy = expected_state.clone();
                    let cancel_copy = cancel.clone();
                    inflight.spawn(async move {
                        handle_connection(&mut stream, &state_copy, cancel_copy, deadline).await
                    });
                }
            }
        }
    }
}

async fn handle_connection(
    stream: &mut TcpStream,
    expected_state: &SecretString,
    cancel: CancellationToken,
    deadline: tokio::time::Instant,
) -> Option<SiwcCallbackParams> {
    let raw_bytes = tokio::select! {
        biased;
        () = cancel.cancelled() => return None,
        res = read_http_head_bounded(stream, deadline) => match res {
            Ok(bytes) => bytes,
            Err(()) => {
                let _ = write_http_response_bounded(stream, "400 Bad Request", ERROR_HTML, deadline).await;
                return None;
            }
        },
    };

    let Ok(raw_str) = std::str::from_utf8(raw_bytes.as_slice()) else {
        let _ = write_http_response_bounded(stream, "400 Bad Request", ERROR_HTML, deadline).await;
        return None;
    };

    let Some((method, target)) = parse_request_line(raw_str) else {
        let _ = write_http_response_bounded(stream, "400 Bad Request", ERROR_HTML, deadline).await;
        return None;
    };

    if method != "GET" {
        let _ = write_http_response_bounded(stream, "405 Method Not Allowed", ERROR_HTML, deadline)
            .await;
        return None;
    }

    let target_no_frag = target.split_once('#').map_or(target, |(before, _)| before);
    let (path, query) = target_no_frag
        .split_once('?')
        .map_or((target_no_frag, ""), |(p, q)| (p, q));

    if path != SIWC_CALLBACK_PATH {
        let _ = write_http_response_bounded(stream, "404 Not Found", "Not Found", deadline).await;
        return None;
    }

    let Ok(params) = extract_callback_params(query) else {
        drop(raw_bytes);
        let _ = write_http_response_bounded(stream, "400 Bad Request", ERROR_HTML, deadline).await;
        return None;
    };
    drop(raw_bytes);

    let state_matches = params.state.as_ref().is_some_and(|st| {
        constant_time_eq(st.expose().as_bytes(), expected_state.expose().as_bytes())
    });
    if !state_matches {
        let _ = write_http_response_bounded(stream, "400 Bad Request", ERROR_HTML, deadline).await;
        return None;
    }

    let html = if params.error.is_some() {
        ERROR_HTML
    } else {
        SUCCESS_HTML
    };
    let _ = write_http_response_bounded(stream, "200 OK", html, deadline).await;
    Some(params)
}

async fn read_http_head_bounded(
    stream: &mut TcpStream,
    deadline: tokio::time::Instant,
) -> Result<ZeroizingBytes, ()> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Err(());
    }
    let io_limit = remaining.min(PER_CONN_IO_TIMEOUT);

    let read_fut = async {
        // Pre-allocate the full upper bound so Vec never reallocates and leaves
        // authorization code/state bytes in an abandoned heap allocation.
        let mut buf = ZeroizingBytes::with_capacity(MAX_REQUEST_BYTES);
        let mut chunk = ZeroizingBytes::new(vec![0u8; 1024]);
        let mut found_end = false;

        loop {
            let n = stream.read(chunk.as_mut_vec()).await.map_err(|_| ())?;
            if n == 0 {
                break;
            }
            if buf.as_slice().len().saturating_add(n) > MAX_REQUEST_BYTES {
                return Err(());
            }
            buf.as_mut_vec().extend_from_slice(&chunk.as_slice()[..n]);
            if buf.as_slice().windows(4).any(|w| w == b"\r\n\r\n")
                || buf.as_slice().windows(2).any(|w| w == b"\n\n")
            {
                found_end = true;
                break;
            }
        }

        if !found_end {
            return Err(());
        }
        Ok(buf)
    };

    tokio::time::timeout(io_limit, read_fut)
        .await
        .map_err(|_| ())?
}

fn parse_request_line(raw: &str) -> Option<(&str, &str)> {
    let first_line = raw.lines().next()?.trim_end_matches('\r');
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") || !target.starts_with('/') {
        return None;
    }
    Some((method, target))
}

fn extract_callback_params(query: &str) -> Result<SiwcCallbackParams, ()> {
    let mut code = None;
    let mut state = None;
    let mut client_id = None;
    let mut error = None;

    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "code" => {
                if code.is_some() {
                    return Err(());
                }
                code = Some(SecretString::new(value.into_owned()));
            }
            "state" => {
                if state.is_some() {
                    return Err(());
                }
                state = Some(SecretString::new(value.into_owned()));
            }
            "client_id" => {
                if client_id.is_some() {
                    return Err(());
                }
                client_id = Some(value.into_owned());
            }
            "error" => {
                if error.is_some() {
                    return Err(());
                }
                error = Some(value.into_owned());
            }
            _ => {}
        }
    }

    Ok(SiwcCallbackParams {
        code,
        state,
        client_id,
        error,
    })
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

async fn write_http_response_bounded(
    stream: &mut TcpStream,
    status: &str,
    body: &str,
    deadline: tokio::time::Instant,
) -> std::io::Result<()> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Ok(());
    }
    let io_limit = remaining.min(PER_CONN_IO_TIMEOUT);

    let response = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Pragma: no-cache\r\n\
         Referrer-Policy: no-referrer\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    );
    let _ = tokio::time::timeout(io_limit, async {
        stream.write_all(response.as_bytes()).await?;
        stream.flush().await?;
        let _ = stream.shutdown().await;
        Ok::<(), std::io::Error>(())
    })
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use url::Url;

    #[tokio::test]
    async fn loopback_server_rejects_bad_state_incomplete_headers_and_slow_peer_then_accepts_valid_callback()
     {
        let server = LoopbackCallbackServer::bind().await.expect("bind");
        let parsed = Url::parse(server.redirect_uri()).expect("redirect_uri");
        let port = parsed.port().expect("port");
        let cancel = CancellationToken::new();
        let expected_state = SecretString::new("expected_state_xyz".to_string());

        let server_task =
            tokio::spawn(server.wait_for_callback(expected_state, cancel, Duration::from_secs(5)));

        // 1. Open a slow/stalled connection that never finishes headers
        let mut slow_peer = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect slow");
        slow_peer
            .write_all(b"GET /auth/callback?state=slow")
            .await
            .expect("write partial");

        // 2. Hit /favicon.ico -> 404
        let mut fav = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect favicon");
        fav.write_all(b"GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .expect("write favicon");
        let mut fav_resp = String::new();
        fav.read_to_string(&mut fav_resp).await.expect("read fav");
        assert!(fav_resp.starts_with("HTTP/1.1 404 Not Found"));

        // 3. Hit /auth/callback with wrong state -> 400 and listener MUST stay alive
        let mut bad_state = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect bad state");
        bad_state
            .write_all(
                b"GET /auth/callback?code=evil&state=wrong HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            )
            .await
            .expect("write bad state");
        let mut bad_resp = String::new();
        bad_state
            .read_to_string(&mut bad_resp)
            .await
            .expect("read bad");
        assert!(bad_resp.starts_with("HTTP/1.1 400 Bad Request"));

        // 4. Hit /auth/callback with EOF before header terminator -> 400 and listener stays alive
        let mut eof_peer = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect eof");
        eof_peer
            .write_all(b"GET /auth/callback?code=x&state=expected_state_xyz HTTP/1.1\r\n")
            .await
            .expect("write eof");
        eof_peer.shutdown().await.expect("shutdown eof");
        let mut eof_resp = String::new();
        eof_peer
            .read_to_string(&mut eof_resp)
            .await
            .expect("read eof");
        assert!(eof_resp.starts_with("HTTP/1.1 400 Bad Request"));

        // 4b. Hit /auth/callback with duplicate client_id -> 400 and listener stays alive
        let mut dup_client = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect dup");
        dup_client
            .write_all(
                b"GET /auth/callback?code=abc123&state=expected_state_xyz&client_id=oaiapp_a&client_id=oaiapp_b HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            )
            .await
            .expect("write dup");
        let mut dup_resp = String::new();
        dup_client
            .read_to_string(&mut dup_resp)
            .await
            .expect("read dup");
        assert!(dup_resp.starts_with("HTTP/1.1 400 Bad Request"));

        // 5. Real valid callback still succeeds immediately despite the slow peer!
        let mut cb = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect cb");
        cb.write_all(
            b"GET /auth/callback?code=abc123&state=expected_state_xyz&client_id=oaiapp_test123 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await
        .expect("write cb");
        let mut cb_resp = String::new();
        cb.read_to_string(&mut cb_resp).await.expect("read cb");
        assert!(cb_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(!cb_resp.contains("abc123"));

        let params = server_task.await.expect("join").expect("callback params");
        assert_eq!(
            params.code.as_ref().map(SecretString::expose),
            Some("abc123")
        );
        assert_eq!(
            params.state.as_ref().map(SecretString::expose),
            Some("expected_state_xyz")
        );
        assert_eq!(params.client_id.as_deref(), Some("oaiapp_test123"));
        drop(slow_peer);
    }

    #[tokio::test]
    async fn loopback_server_exits_promptly_on_cancellation() {
        let server = LoopbackCallbackServer::bind().await.expect("bind");
        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();
        tokio::spawn(async move {
            cancel_clone.cancel();
        });
        let err = server
            .wait_for_callback(
                SecretString::new("s".to_string()),
                cancel,
                Duration::from_secs(5),
            )
            .await
            .expect_err("must cancel");
        assert!(err.to_string().contains("cancelled"));
    }
}
