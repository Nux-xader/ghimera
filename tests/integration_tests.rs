/// Integration tests for main data entry points
/// Tests critical functions that handle incoming data and requests
mod common;

use common::*;
use ghimera::config::Config;
use ghimera::proxy::sanitize_header_value;
use ghimera::static_files::{is_path_safe, serve_static_file};
use http_body_util::BodyExt;
use hyper::StatusCode;
use std::fs;
use tempfile::TempDir;

/// Test main data entry point: Path validation function
/// This is critical as it's the gatekeeper for all file system access
#[test]
fn test_path_validation_entry_point() {
    // Test critical security patterns that must be blocked
    let critical_attacks = vec![
        // Directory traversal - most common attack
        "../../../etc/passwd",
        "..\\..\\..\\windows\\system32\\config\\sam",
        // Encoded traversal - evasion attempts
        "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
        "%c0%ae%c0%ae/%c0%ae%c0%ae/%c0%ae%c0%ae/etc/passwd",
        // Null byte injection - path truncation
        "/var/log/app.log\0../../etc/passwd",
        "/uploads/file.txt%00../../../etc/passwd",
        // Mixed attacks
        "\\..\\..\\..\\etc\\passwd",
        "/legitimate/path/../../../secret/config",
    ];

    for attack_path in critical_attacks {
        assert!(
            !is_path_safe(attack_path),
            "CRITICAL: Path validation failed to block: {}",
            attack_path
        );
    }

    // Test legitimate paths are allowed
    let safe_paths = vec![
        "/var/www/index.html",
        "/uploads/document.pdf",
        "/static/css/style.css",
        "/api/v1/users",
        "simple-file.txt",
    ];

    for safe_path in safe_paths {
        assert!(
            is_path_safe(safe_path),
            "Path validation incorrectly blocked safe path: {}",
            safe_path
        );
    }
}

/// Test main data entry point: Header sanitization function  
/// This protects against header injection attacks
#[test]
fn test_header_sanitization_entry_point() {
    // Test critical header injection patterns
    let injection_attacks = vec![
        // CRLF injection - most dangerous
        "value\r\nX-Admin: true",
        "normal\r\nAuthorization: Bearer token",
        "content\nSet-Cookie: admin=1",
        // Control character injection
        "value\x00\x01\x02dangerous",
        "content\x0D\x0Ainjected-header",
        // HTTP request smuggling attempts in headers
        "GET / HTTP/1.1\r\nHost: evil.com\r\n\r\n",
        "POST /admin HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
    ];

    for attack_header in injection_attacks {
        let sanitized = sanitize_header_value(attack_header);

        // Critical security checks
        assert!(
            !sanitized.contains('\r'),
            "CRITICAL: CRLF not removed from: {}",
            attack_header
        );
        assert!(
            !sanitized.contains('\n'),
            "CRITICAL: LF not removed from: {}",
            attack_header
        );
        assert!(
            !sanitized.contains('\x00'),
            "CRITICAL: Null byte not removed from: {}",
            attack_header
        );

        // Verify dangerous patterns are neutralized
        assert!(
            !sanitized.contains("X-Admin"),
            "Admin injection not blocked: {}",
            attack_header
        );
        assert!(
            !sanitized.contains("Authorization"),
            "Auth injection not blocked: {}",
            attack_header
        );
        assert!(
            !sanitized.contains("Set-Cookie"),
            "Cookie injection not blocked: {}",
            attack_header
        );
    }

    // Test legitimate headers pass through correctly
    let safe_headers = vec![
        "application/json",
        "text/html; charset=utf-8",
        "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "value with spaces",
        "value\twith\ttabs", // Tabs should be preserved
    ];

    for safe_header in safe_headers {
        let sanitized = sanitize_header_value(safe_header);
        assert!(
            !sanitized.is_empty(),
            "Safe header was completely removed: {}",
            safe_header
        );

        // Tabs should be preserved
        if safe_header.contains('\t') {
            assert!(
                sanitized.contains('\t'),
                "Tabs should be preserved in: {}",
                safe_header
            );
        }
    }
}

/// Test static file serving entry point with real file system
#[tokio::test]
async fn test_static_file_serving_entry_point() {
    // Create temporary directory with test files
    let temp_dir = TempDir::new().unwrap();
    let temp_path = temp_dir.path();

    // Create test files
    let test_file = temp_path.join("test.html");
    fs::write(&test_file, "<html><body>Test content</body></html>").unwrap();

    let css_file = temp_path.join("style.css");
    fs::write(&css_file, "body { color: red; }").unwrap();

    // Create subdirectory
    let sub_dir = temp_path.join("assets");
    fs::create_dir(&sub_dir).unwrap();
    let asset_file = sub_dir.join("image.png");
    fs::write(&asset_file, "fake-png-data").unwrap();

    let config = create_integration_test_config();

    // Test legitimate file access
    let response = serve_static_file(
        &config,
        temp_path.to_string_lossy().to_string(),
        "/test.html",
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body = response.into_body();
    let body_bytes = body.collect().await.unwrap().to_bytes();
    let content = std::str::from_utf8(&body_bytes).unwrap();
    assert!(content.contains("Test content"));

    // Test subdirectory access
    let response = serve_static_file(
        &config,
        temp_path.to_string_lossy().to_string(),
        "/assets/image.png",
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Test path traversal protection in file serving
    let response = serve_static_file(
        &config,
        temp_path.to_string_lossy().to_string(),
        "/../../../etc/passwd",
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // Test non-existent file
    let response = serve_static_file(
        &config,
        temp_path.to_string_lossy().to_string(),
        "/nonexistent.txt",
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// Test configuration loading entry point
#[test]
fn test_config_loading_entry_point() {
    use std::io::Write;
    use tempfile::NamedTempFile;

    // Test valid configuration
    let valid_config = r#"
[server]
max_file_size = 1024
allowed_extensions = ["html", "css", "js"]

[routes]
[routes."example.com"]
target = "http://localhost:3000"
type = "proxy"

[routes."static.example.com"]
target = "/var/www"
type = "static"
alias = "/var/www"
"#;

    let mut temp_file = NamedTempFile::new().unwrap();
    temp_file.write_all(valid_config.as_bytes()).unwrap();
    temp_file.flush().unwrap();

    let config = Config::load_from_file(temp_file.path().to_str().unwrap()).unwrap();

    // Verify configuration is loaded correctly
    assert!(config.get_route("example.com", "/").is_some());
    assert!(config.get_route("static.example.com", "/").is_some());
    assert!(config.get_route("nonexistent.com", "/").is_none());

    let server_config = config.server();
    assert_eq!(server_config.max_file_size(), 1024);
    assert_eq!(
        server_config.allowed_extensions(),
        vec!["html", "css", "js"]
    );

    // Test invalid configuration handling
    let invalid_config = r#"
[server
max_file_size = invalid_value
broken syntax
"#;

    let mut invalid_temp = NamedTempFile::new().unwrap();
    invalid_temp.write_all(invalid_config.as_bytes()).unwrap();
    invalid_temp.flush().unwrap();

    let result = Config::load_from_file(invalid_temp.path().to_str().unwrap());
    assert!(result.is_err(), "Invalid config should fail to load");
}

/// Test route resolution entry point
#[test]
fn test_route_resolution_entry_point() {
    let config = create_integration_test_config();

    // Test proxy route resolution
    let proxy_route = config.get_route("proxy.test.com", "/");
    assert!(proxy_route.is_some());
    let route = proxy_route.unwrap();
    assert_eq!(route.target, "http://localhost:8080");
    assert!(!route.is_static());

    // Test static route resolution
    let static_route = config.get_route("static.test.com", "/");
    assert!(static_route.is_some());
    let route = static_route.unwrap();
    assert!(route.is_static());
    assert_eq!(route.target, "/var/www");

    // Test unknown host
    assert!(config.get_route("unknown.test.com", "/").is_none());

    // Test case sensitivity
    assert!(config.get_route("PROXY.TEST.COM", "/").is_none());

    // Test empty/malformed hosts
    assert!(config.get_route("", "/").is_none());
    assert!(config.get_route(" ", "/").is_none());
}
