mod config;
mod error;
mod static_files;
mod connection;
mod proxy;
mod constants;

use hyper::service::service_fn;
use hyper::server::conn::http1;
use hyper::{body::Incoming, Request, Response};
use hyper_util::rt::TokioIo;
use http_body_util::Full;
use hyper::body::Bytes;
use std::convert::Infallible;
use tokio::net::TcpListener;
use std::env;
use std::sync::Arc;
use config::{Config, SharedConfig, load_config_with_reload};
use error::ErrorResponse;
use static_files::serve_static_file;
use proxy::proxy_request;
use constants::CONFIG_FILE;


pub async fn handle_request(config: SharedConfig, req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let host_str = match req.headers().get("host")
        .and_then(|h| h.to_str().ok()) {
        Some(host) => host.to_string(),
        None => return Ok(ghimera::error::ErrorResponse::BAD_REQUEST.to_response()),
    };
    
    // Acquire read lock and get route
    let config_read = config.read().await;
    let route_config = match config_read.get_route(&host_str) {
        Some(config) => config,
        None => return Ok(ErrorResponse::DEFAULT.to_response()),
    };
    
    if route_config.is_static() {
        return serve_static_file(&config_read, route_config.target.clone(), req.uri().path()).await;
        // if let Some(alias_path) = &route_config.target {
        //     return serve_static_file(&config_read, route_config.target, req.uri().path()).await;
        // }
        // // Static route without alias - return error 
        // return Ok(ghimera::error::ErrorResponse::BAD_GATEWAY.to_response());
    }
    
    // Default to proxy request for efficiency
    proxy_request(&config_read, route_config, &host_str, req).await
}


/// High-performance async main with optimized connection handling
#[tokio::main]
async fn main() -> Result<(), String> {
    // Load and validate initial configuration
    let config = Config::load_from_file(CONFIG_FILE)
        .map_err(|e| {
            eprintln!("Failed to load config from {}: {}", CONFIG_FILE, e);
            format!("Failed to load config: {}", e)
        })?;

    println!("Configuration loaded successfully with {} routes", config.route_count());
    let shared_config = Arc::new(tokio::sync::RwLock::new(config));
    
    let addr = format!("0.0.0.0:{}", env::args().collect::<Vec<String>>()[1].parse::<u16>().unwrap());
    let listener = TcpListener::bind(addr.clone()).await.unwrap();
    println!("Server listening on {}", addr);
    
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
                    let service = service_fn(move |req| {
                        handle_request(Arc::clone(&config_for_conn), req)
                    });
                    
                    // Configure HTTP/1.1 builder for optimal performance
                    if let Err(err) = http1::Builder::new()
                        .keep_alive(true)
                        .serve_connection(io, service)
                        .await
                    {
                        eprintln!("Connection error: {:?}", err);
                    }
                });
            }
            Err(e) => {
                eprintln!("Failed to accept connection: {}", e);
            }
        }
    }
}
