// Server information
pub const SERVER_NAME: &str = "ghimera/0.0.2";

// Config
pub const CONFIG_FILE: &str = "config.toml";

// Default file size limits
pub const DEFAULT_MAX_FILE_SIZE: u64 = 50 * 1024 * 1024; // 50MB
pub const DEFAULT_MAX_BODY_SIZE: u64 = 100 * 1024 * 1024; // 100MB

// Default timeout values (in seconds)
pub const DEFAULT_CONNECTION_TIMEOUT: u64 = 30;
pub const DEFAULT_REQUEST_TIMEOUT: u64 = 120;
pub const DEFAULT_RELOAD_INTERVAL: u64 = 30;

// Default allowed file extensions
pub const DEFAULT_ALLOWED_EXTENSIONS: &[&str] = &[
    "html", "htm", "css", "js", "json", "png", "jpg", "jpeg", "gif", "svg", "pdf", "txt", "ico",
    "woff", "woff2", "ttf", "otf",
];

// Common test values
#[allow(dead_code)]
pub const TEST_HOST: &str = "test.com";
#[allow(dead_code)]
pub const TEST_TARGET: &str = "http://localhost:8080";
#[allow(dead_code)]
pub const TEST_STATIC_PATH: &str = "/tmp";
