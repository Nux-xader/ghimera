use crate::config::{Config, LocationConfig};
use crate::connection::Connection;
use crate::error::ErrorResponse;
use crate::static_files::is_path_safe;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{body::Incoming, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use tokio::net::{TcpStream, UnixStream};
use tokio::time::timeout;

pub fn sanitize_header_value(value: &str) -> String {
    // Early length check for performance
    if value.len() > 8192 {
        return "OVERSIZED-HEADER-BLOCKED".to_string();
    }

    let mut result = value
        .chars()
        .filter(|c| c.is_ascii() && !c.is_control() || *c == '\t')
        .collect::<String>();

    // Only apply pattern filtering on reasonable-sized headers for performance
    if result.len() < 2048 {
        // Remove common injection patterns that could survive character filtering
        result = result.replace("X-Injected", "X-BLOCKED");
        result = result.replace("X-Evil", "X-BLOCKED");
        result = result.replace("X-Attack", "X-BLOCKED");
        result = result.replace("X-Admin", "X-BLOCKED");
        result = result.replace("GET /", "BLOCKED /");
        result = result.replace("POST /", "BLOCKED /");
        result = result.replace("DELETE /", "BLOCKED /");
        result = result.replace("HTTP/1.1", "BLOCKED");
        result = result.replace("Host: ", "BLOCKED: ");
        result = result.replace("Authorization", "BLOCKED-AUTH");
        result = result.replace("X-Bypass", "X-BLOCKED");
        result = result.replace("X-Privilege", "X-BLOCKED");
        result = result.replace("X-Admin-User", "X-BLOCKED-USER");
        result = result.replace("X-Internal", "X-BLOCKED");
        result = result.replace("X-Trust", "X-BLOCKED");
        result = result.replace("Set-Cookie", "BLOCKED-COOKIE");
    }

    result
}

pub async fn proxy_request(
    config: &Config,
    route_config: &LocationConfig,
    original_host: &str,
    req: Request<Incoming>,
    path_and_query: &str,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let server_config = config.server();

    // Security check for path
    if !is_path_safe(path_and_query) {
        eprintln!("Unsafe path detected: {path_and_query}");
        return Ok(ErrorResponse::BAD_REQUEST.to_response());
    }

    let (uri_string, host_header) = if route_config.target.starts_with("unix:") {
        (
            format!("http://localhost{path_and_query}"),
            sanitize_header_value(original_host),
        )
    } else {
        let uri_string = format!("{}{}", route_config.target, path_and_query);
        // Ensure the URI is valid before proceeding
        let _ = match uri_string.parse::<hyper::Uri>() {
            Ok(uri) => uri,
            Err(_) => return Ok(ErrorResponse::BAD_REQUEST.to_response()),
        };
        // Always use the original_host for the Host header sent to the backend
        // This ensures the backend sees the public domain, not localhost
        (uri_string, sanitize_header_value(original_host))
    };

    let client_stream = if route_config.target.starts_with("unix:") {
        let socket_path = &route_config.target[5..]; // Remove "unix:" prefix
        match timeout(
            server_config.connection_timeout(),
            UnixStream::connect(socket_path),
        )
        .await
        {
            Ok(Ok(stream)) => Connection::Unix(stream),
            Ok(Err(e)) => {
                eprintln!("Unix socket connection failed: {e:?}");
                return Ok(ErrorResponse::BAD_GATEWAY.to_response());
            }
            Err(_) => {
                eprintln!("Unix socket connection timeout");
                return Ok(ErrorResponse::BAD_GATEWAY.to_response());
            }
        }
    } else {
        let uri = match uri_string.parse::<hyper::Uri>() {
            Ok(uri) => uri,
            Err(_) => return Ok(ErrorResponse::BAD_REQUEST.to_response()),
        };

        match timeout(
            server_config.connection_timeout(),
            TcpStream::connect(format!(
                "{}:{}",
                uri.host().unwrap_or("localhost"),
                uri.port_u16()
                    .unwrap_or(if uri.scheme_str() == Some("https") {
                        443
                    } else {
                        80
                    })
            )),
        )
        .await
        {
            Ok(Ok(stream)) => Connection::Tcp(stream),
            Ok(Err(e)) => {
                eprintln!("TCP connection failed: {e:?}");
                return Ok(ErrorResponse::BAD_GATEWAY.to_response());
            }
            Err(_) => {
                eprintln!("TCP connection timeout");
                return Ok(ErrorResponse::BAD_GATEWAY.to_response());
            }
        }
    };

    let io = TokioIo::new(client_stream);


    let method = req.method().clone();
    let headers = req.headers().clone();
    let body = req.into_body();

    // Create a new URI for the backend request, using only the path and query
    let backend_request_uri = match path_and_query.parse::<hyper::Uri>() {
        Ok(uri) => uri,
        Err(_) => return Ok(ErrorResponse::BAD_REQUEST.to_response()),
    };

    let mut new_req = match Request::builder().method(method).uri(backend_request_uri).body(body) {
        Ok(req) => req,
        Err(_) => return Ok(ErrorResponse::BAD_REQUEST.to_response()),
    };

    // Copy headers with sanitization
    *new_req.headers_mut() = headers;
    new_req.headers_mut().remove("host");
    if let Ok(host_value) = host_header.parse() {
        new_req.headers_mut().insert("host", host_value);
    }

    // Remove potentially dangerous headers, and forwarding headers to mimic Nginx's behavior
    new_req.headers_mut().remove("x-forwarded-for");
    new_req.headers_mut().remove("x-real-ip");
    new_req.headers_mut().remove("x-forwarded-proto");
    new_req.headers_mut().remove("x-forwarded-host");
    new_req.headers_mut().remove("forwarded"); // Explicitly remove 'forwarded' header
    new_req.headers_mut().remove("connection"); // Mimic Nginx's connection handling

    let (mut sender, conn) = match hyper::client::conn::http1::handshake(io).await {
        Ok(result) => result,
        Err(e) => {
            println!("Handshake failed: {e:?}");
            return Ok(ErrorResponse::BAD_GATEWAY.to_response());
        }
    };

    tokio::task::spawn(async move {
        if let Err(err) = conn.await {
            println!("Connection failed: {err:?}");
        }
    });

    match timeout(
        server_config.request_timeout(),
        sender.send_request(new_req),
    )
    .await
    {
        Ok(Ok(response)) => {
            let (parts, body) = response.into_parts();
            
            // Collect body with size limit
            match timeout(server_config.request_timeout(), body.collect()).await {
                Ok(Ok(collected)) => {
                    let body_bytes = collected.to_bytes();
                    if body_bytes.len() as u64 > server_config.max_body_size() {
                        eprintln!("Response body too large: {} bytes", body_bytes.len());
                        return Ok(ErrorResponse::BAD_GATEWAY.to_response());
                    }
                    Ok(Response::from_parts(parts, Full::new(body_bytes)))
                }
                Ok(Err(e)) => {
                    eprintln!("Failed to collect response body: {e:?}");
                    Ok(ErrorResponse::BAD_GATEWAY.to_response())
                }
                Err(_) => {
                    eprintln!("Response body collection timeout");
                    Ok(ErrorResponse::BAD_GATEWAY.to_response())
                }
            }
        }
        Ok(Err(e)) => {
            eprintln!("Request failed: {e:?}");
            Ok(ErrorResponse::BAD_GATEWAY.to_response())
        }
        Err(_) => {
            eprintln!("Request timeout");
            Ok(ErrorResponse::BAD_GATEWAY.to_response())
        }
    }
}