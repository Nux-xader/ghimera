mod config;
mod connection;
mod constants;
mod error;
mod proxy;
mod static_files;

use config::{load_config_with_reload, Config, SharedConfig};
use constants::CONFIG_FILE;
use error::ErrorResponse;
use http_body_util::{combinators::BoxBody, BodyExt};
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{body::Incoming, Request, Response};
use hyper_util::rt::TokioIo;
use proxy::proxy_request;
use static_files::serve_static_file;
use std::convert::Infallible;
use std::env;
use std::sync::Arc;
use tokio::net::TcpListener;

pub async fn handle_request(
    config: SharedConfig,
    req: Request<Incoming>,
) -> Result<Response<BoxBody<Bytes, hyper::Error>>, Infallible> {
    let original_host = match req.headers().get("host").and_then(|h| h.to_str().ok()) {
        Some(host) => host.to_string(),
        None => return Ok(ghimera::error::ErrorResponse::BAD_REQUEST.to_response().map(|b| b.map_err(|e| match e {}).boxed())),
    };

    let config_read = config.read().await;
    let route_config = match config_read.get_route(&original_host, req.uri().path()) {
        Some(config) => config,
        None => return Ok(ErrorResponse::DEFAULT.to_response().map(|b| b.map_err(|e| match e {}).boxed())),
    };

    let route_path = route_config
        .path
        .as_deref()
        .unwrap_or_default()
        .strip_suffix('/')
        .unwrap_or_default();
    if route_config.is_static() {
        let mut path = req.uri().path().to_string();
        if path.starts_with(route_path) && !route_path.is_empty() && route_path != "/" {
            path.replace_range(1..route_path.len(), "");
        }

        let static_response = serve_static_file(&config_read, route_config.target.clone(), &path).await;
        return static_response.map(|resp| resp.map(|b| b.map_err(|e| match e {}).boxed()));
    }

    let mut path_and_query = req
        .uri()
        .path_and_query()
        .map(|x| x.as_str())
        .unwrap_or_default()
        .to_string();

    let target_path_query = match route_config.target.parse::<hyper::Uri>().unwrap().path_and_query() {
        Some(urix) => urix.to_string(),
        _ => "/".to_string(),
    };
    
    // if path_and_query.is_empty() {
    //     path_and_query = "/".to_string();
    // }

    if !route_path.eq(target_path_query.as_str()) && !route_path.is_empty() && route_path != "/" {
        if path_and_query.strip_suffix("/").unwrap().eq(route_path) {
            path_and_query.replace_range(0..path_and_query.len(), "/");
        } else {
            path_and_query.replace_range(1..route_path.len(), "");
        }
    }



    println!("{}", path_and_query);

    let proxy_response = proxy_request(
        &config_read,
        route_config,
        &original_host,
        req,
        &path_and_query,
    )
    .await;

    proxy_response
}

/// High-performance async main with optimized connection handling
#[tokio::main]
async fn main() -> Result<(), String> {
    // Load and validate initial configuration
    let config = Config::load_from_file(CONFIG_FILE).map_err(|e| {
        eprintln!("Failed to load config from {CONFIG_FILE}: {e}");
        format!("Failed to load config: {e}")
    })?;

    println!("Configuration loaded successfully");
    let shared_config = Arc::new(tokio::sync::RwLock::new(config));

    let addr = format!(
        "0.0.0.0:{}",
        env::args().collect::<Vec<String>>()[1]
            .parse::<u16>()
            .unwrap()
    );
    let listener = TcpListener::bind(addr.clone()).await.unwrap();
    println!("Server listening on {addr}");

    // Start background config reloader with error handling
    let config_for_reload = Arc::clone(&shared_config);
    tokio::task::spawn(async move {
        load_config_with_reload(config_for_reload).await;
    });

    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let io = TokioIo::new(stream);
                let config_for_conn = Arc::clone(&shared_config);

                tokio::task::spawn(async move {
                    let service =
                        service_fn(move |req| handle_request(Arc::clone(&config_for_conn), req));

                    // Configure HTTP/1.1 builder for optimal performance
                    if let Err(err) = http1::Builder::new()
                        .keep_alive(true)
                        .serve_connection(io, service)
                        .await
                    {
                        eprintln!("Connection error: {err:?}");
                    }
                });
            }
            Err(e) => {
                eprintln!("Failed to accept connection: {e}");
            }
        }
    }
}