use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio::time::{sleep, Duration};
use crate::constants::{
    CONFIG_FILE, DEFAULT_MAX_FILE_SIZE, DEFAULT_MAX_BODY_SIZE,
    DEFAULT_CONNECTION_TIMEOUT, DEFAULT_REQUEST_TIMEOUT, DEFAULT_RELOAD_INTERVAL,
    DEFAULT_ALLOWED_EXTENSIONS
};

type HostName = String;
type TargetUrl = String;


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteConfig {
    pub target: TargetUrl,
    pub host_header: Option<Box<str>>,
    #[serde(rename = "type")]
    pub route_type: Option<Box<str>>,
}

impl RouteConfig {
    #[inline]
    pub fn is_static(&self) -> bool {
        self.route_type.as_deref() == Some("static")
    }
    
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub max_file_size: Option<u64>,
    pub max_body_size: Option<u64>,
    pub connection_timeout: Option<u64>,
    pub request_timeout: Option<u64>,
    pub reload_interval: Option<u64>,
    pub allowed_extensions: Option<Box<[String]>>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            max_file_size: Some(DEFAULT_MAX_FILE_SIZE),
            max_body_size: Some(DEFAULT_MAX_BODY_SIZE),
            connection_timeout: Some(DEFAULT_CONNECTION_TIMEOUT),
            request_timeout: Some(DEFAULT_REQUEST_TIMEOUT),
            reload_interval: Some(DEFAULT_RELOAD_INTERVAL),
            allowed_extensions: Some(
                DEFAULT_ALLOWED_EXTENSIONS
                    .iter()
                    .map(|&s| s.to_owned())
                    .collect::<Vec<_>>()
                    .into_boxed_slice()
            ),
        }
    }
}

impl ServerConfig {
    #[inline]
    pub fn max_file_size(&self) -> u64 {
        self.max_file_size.unwrap_or(DEFAULT_MAX_FILE_SIZE)
    }

    #[inline]
    pub fn max_body_size(&self) -> u64 {
        self.max_body_size.unwrap_or(DEFAULT_MAX_BODY_SIZE)
    }

    #[inline]
    pub fn connection_timeout(&self) -> Duration {
        Duration::from_secs(self.connection_timeout.unwrap_or(DEFAULT_CONNECTION_TIMEOUT))
    }

    #[inline]
    pub fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.request_timeout.unwrap_or(DEFAULT_REQUEST_TIMEOUT))
    }

    #[inline]
    pub fn reload_interval(&self) -> Duration {
        Duration::from_secs(self.reload_interval.unwrap_or(DEFAULT_RELOAD_INTERVAL))
    }

    pub fn allowed_extensions(&self) -> Vec<String> {
        match &self.allowed_extensions {
            Some(extensions) => extensions.to_vec(),
            None => {
                DEFAULT_ALLOWED_EXTENSIONS.iter().map(|&s| s.to_owned()).collect()
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub server: Option<ServerConfig>,
    pub routes: HashMap<HostName, RouteConfig>,
}

impl Config {
    #[inline]
    pub fn server(&self) -> ServerConfig {
        self.server.clone().unwrap_or_default()
    }
    
    // Load configuration from file
    pub fn load_from_file(path: &str) -> Result<Config, Box<dyn std::error::Error + Send + Sync>> {
        let content = fs::read_to_string(path)?;
        let config: Config = toml::from_str(&content)?;
        Ok(config)
    }
    
    // Get route by host
    #[inline]
    pub fn get_route(&self, host: &str) -> Option<&RouteConfig> {
        self.routes.get(host)
    }
    
    
    // Get number of routes for metrics
    #[inline]
    pub fn route_count(&self) -> usize {
        self.routes.len()
    }
}

pub type SharedConfig = Arc<RwLock<Config>>;

// Asynchronous configuration reloader
pub async fn load_config_with_reload(config: SharedConfig) {
    loop {
        let reload_interval = {
            let config_read = config.read().await;
            config_read.server().reload_interval()
        };
        sleep(reload_interval).await;
        
        match Config::load_from_file(CONFIG_FILE) {
            Ok(new_config) => {
                let mut config_write = config.write().await;
                *config_write = new_config;
            }
            Err(e) => {
                eprintln!("Failed to reload config: {}", e);
            }
        }
    }
}