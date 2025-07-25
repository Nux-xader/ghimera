use ghimera::config::Config;
use std::io::Write;
use tempfile::NamedTempFile;
use tokio::time::Duration;

#[test]
fn test_config_with_full_server_section() {
    let toml_content = r#"
[server]
max_file_size = 1024
max_body_size = 2048
connection_timeout = 60
request_timeout = 120
reload_interval = 300
allowed_extensions = ["html", "css", "js"]

[routes]
[routes."example.com"]
target = "http://localhost:3000"
type = "proxy"

[[routes."example.com".locations]]
path = "/api"
target = "http://api.example.com"
"#;

    let mut temp_file = NamedTempFile::new().unwrap();
    temp_file.write_all(toml_content.as_bytes()).unwrap();
    temp_file.flush().unwrap();

    let config = Config::load_from_file(temp_file.path().to_str().unwrap()).unwrap();
    let server_config = config.server();

    assert_eq!(server_config.max_file_size(), 1024);
    assert_eq!(server_config.max_body_size(), 2048);
    assert_eq!(server_config.connection_timeout(), Duration::from_secs(60));
    assert_eq!(server_config.request_timeout(), Duration::from_secs(120));
    assert_eq!(server_config.reload_interval(), Duration::from_secs(300));
    assert_eq!(
        server_config.allowed_extensions(),
        vec!["html", "css", "js"]
    );

    let route = config.get_route("example.com", "/api/test").unwrap();
    assert_eq!(route.target, "http://api.example.com");
}

#[test]
fn test_config_without_server_section() {
    let toml_content = r#"
[routes]
[routes."example.com"]
target = "http://localhost:3000"
"#;

    let mut temp_file = NamedTempFile::new().unwrap();
    temp_file.write_all(toml_content.as_bytes()).unwrap();
    temp_file.flush().unwrap();

    let config = Config::load_from_file(temp_file.path().to_str().unwrap()).unwrap();
    let server_config = config.server();

    // Test that defaults are properly applied when no server section is present
    assert_eq!(server_config.max_file_size(), 50 * 1024 * 1024);
    assert_eq!(server_config.max_body_size(), 100 * 1024 * 1024);
    assert_eq!(server_config.connection_timeout(), Duration::from_secs(30));
    assert_eq!(server_config.request_timeout(), Duration::from_secs(120));
    assert_eq!(server_config.reload_interval(), Duration::from_secs(30));
}

#[test]
fn test_proxy_config_merging() {
    let toml_content = r#"
[routes]
[routes."example.com"]
target = "http://localhost:3000"

[[routes."example.com".locations]]
path = "/api"
target = "http://api.example.com"
"#;

    let mut temp_file = NamedTempFile::new().unwrap();
    temp_file.write_all(toml_content.as_bytes()).unwrap();
    temp_file.flush().unwrap();

    let config = Config::load_from_file(temp_file.path().to_str().unwrap()).unwrap();

    // Test default route
    let default_route = config.get_route("example.com", "/").unwrap();
    assert_eq!(default_route.target, "http://localhost:3000");

    // Test location-specific route
    let api_route = config.get_route("example.com", "/api/v1").unwrap();
    assert_eq!(api_route.target, "http://api.example.com");
}

#[test]
fn test_config_with_partial_server_section() {
    let toml_content = r#"
[server]
max_file_size = 2048

[routes]
[routes."example.com"]
target = "http://localhost:3000"
"#;

    let mut temp_file = NamedTempFile::new().unwrap();
    temp_file.write_all(toml_content.as_bytes()).unwrap();
    temp_file.flush().unwrap();

    let config = Config::load_from_file(temp_file.path().to_str().unwrap()).unwrap();
    let server_config = config.server();

    // Test that partial config merges correctly with defaults
    assert_eq!(server_config.max_file_size(), 2048);
    assert_eq!(server_config.max_body_size(), 100 * 1024 * 1024);
    assert_eq!(server_config.connection_timeout(), Duration::from_secs(30));
    assert_eq!(server_config.request_timeout(), Duration::from_secs(120));
    assert_eq!(server_config.reload_interval(), Duration::from_secs(30));
}

#[test]
fn test_config_invalid_file() {
    // Test error handling for non-existent files
    let result = Config::load_from_file("nonexistent.toml");
    assert!(result.is_err());
}

#[test]
fn test_config_invalid_toml() {
    let toml_content = r#"
[server
max_file_size = invalid
"#;

    let mut temp_file = NamedTempFile::new().unwrap();
    temp_file.write_all(toml_content.as_bytes()).unwrap();
    temp_file.flush().unwrap();

    // Test error handling for malformed TOML
    let result = Config::load_from_file(temp_file.path().to_str().unwrap());
    assert!(result.is_err());
}
