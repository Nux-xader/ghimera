use ghimera::config::{Config, LocationConfig, RouteConfig, ServerConfig};
use ghimera::constants::{TEST_HOST, TEST_STATIC_PATH, TEST_TARGET};
/// Shared test constants and utilities to eliminate duplicate code
/// This module centralizes all test patterns and data to ensure DRY principles
use std::collections::HashMap;

// Path traversal attack patterns - used across multiple test files
#[allow(dead_code)]
pub const PATH_TRAVERSAL_ATTACKS: &[&str] = &[
    // Basic directory traversal
    "../../../etc/passwd",
    "..\\\\..\\\\..\\\\windows\\\\system32\\\\config\\\\sam",
    // URL encoded traversal
    "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    "....//....//....//etc/passwd",
    "%252f..%252f..%252f..%252fetc%252fpasswd",
    "/var/www/../../../etc/passwd",
    "file.txt/../../../etc/passwd",
    "\\\\..\\\\..\\\\..\\\\etc\\\\passwd",
    // Advanced encoding patterns
    "%c0%ae%c0%ae/%c0%ae%c0%ae/%c0%ae%c0%ae/etc/passwd",
    "%c1%1c..%c1%1c..%c1%1cetc%c1%1cpasswd",
];

// Header injection attack patterns
#[allow(dead_code)]
pub const HEADER_INJECTION_ATTACKS: &[&str] = &[
    // CRLF injection
    "value\r\nX-Admin: true",
    "normal\r\nAuthorization: Bearer token",
    "content\nSet-Cookie: admin=1",
    // Control character injection
    "value\x00\x01\x02dangerous",
    "content\x0D\x0Ainjected-header",
    // HTTP request smuggling
    "GET / HTTP/1.1\r\nHost: evil.com\r\n\r\n",
    "POST /admin HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
];

// Null byte injection patterns
#[allow(dead_code)]
pub const NULL_BYTE_PATTERNS: &[&str] = &[
    "/etc/passwd\0.txt",
    "/etc/passwd%00.txt",
    "/etc/passwd\x00.txt",
    "normal_file.txt\0/../../../etc/passwd",
    "/var/log/app.log\0../../etc/passwd",
    "/uploads/file.txt%00../../../etc/passwd",
];

// Safe paths that should be allowed
#[allow(dead_code)]
pub const SAFE_PATHS: &[&str] = &[
    "/normal/file.txt",
    "/path/to/document.html",
    "/assets/style.css",
    "simple.txt",
    "/folder/subfolder/image.png",
    "/var/www/index.html",
    "/uploads/document.pdf",
    "/static/css/style.css",
    "/api/v1/users",
    "simple-file.txt",
];

// Safe header values that should pass through
#[allow(dead_code)]
pub const SAFE_HEADERS: &[&str] = &[
    "application/json",
    "text/html; charset=utf-8",
    "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
    "value with spaces",
    "value\twith\ttabs", // Tabs should be preserved
];

// Malicious header patterns that should be blocked
#[allow(dead_code)]
pub const MALICIOUS_HEADER_PATTERNS: &[&str] = &[
    "X-Admin",
    "X-Evil",
    "X-Attack",
    "X-Injected",
    "Set-Cookie",
    "Authorization",
    "X-Bypass",
    "X-Privilege",
    "X-Admin-User",
    "X-Internal",
    "X-Trust",
];

/// Helper to test path validation with all attack patterns
#[allow(dead_code)]
pub fn test_all_path_attacks(test_fn: impl Fn(&str) -> bool) {
    for attack_path in PATH_TRAVERSAL_ATTACKS {
        assert!(
            !test_fn(attack_path),
            "Path validation failed to block: {}",
            attack_path
        );
    }
}

/// Helper to test safe paths are allowed
#[allow(dead_code)]
pub fn test_all_safe_paths(test_fn: impl Fn(&str) -> bool) {
    for &safe_path in SAFE_PATHS {
        assert!(
            test_fn(safe_path),
            "Path validation incorrectly blocked safe path: {}",
            safe_path
        );
    }
}

/// Helper to test header sanitization with all attack patterns  
#[allow(dead_code)]
pub fn test_all_header_attacks(sanitize_fn: impl Fn(&str) -> String) {
    for &attack_header in HEADER_INJECTION_ATTACKS {
        let sanitized = sanitize_fn(attack_header);

        // Critical security checks
        assert!(
            !sanitized.contains('\r'),
            "CRLF not removed from: {}",
            attack_header
        );
        assert!(
            !sanitized.contains('\n'),
            "LF not removed from: {}",
            attack_header
        );
        assert!(
            !sanitized.contains('\x00'),
            "Null byte not removed from: {}",
            attack_header
        );

        // Verify dangerous patterns are neutralized
        for &pattern in MALICIOUS_HEADER_PATTERNS {
            if attack_header.contains(pattern) {
                assert!(
                    !sanitized.contains(pattern),
                    "{} injection not blocked: {}",
                    pattern,
                    attack_header
                );
            }
        }
    }
}

/// Helper to test safe headers pass through
#[allow(dead_code)]
pub fn test_all_safe_headers(sanitize_fn: impl Fn(&str) -> String) {
    for &safe_header in SAFE_HEADERS {
        let sanitized = sanitize_fn(safe_header);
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

#[allow(dead_code)]
pub fn create_test_config() -> Config {
    let mut routes = HashMap::new();
    routes.insert(
        TEST_HOST.to_string(),
        RouteConfig {
            default_target: Some(LocationConfig {
                path: None,
                target: TEST_TARGET.to_string(),
                route_type: None,
            }),
            locations: vec![],
        },
    );
    routes.insert(
        "static.com".to_string(),
        RouteConfig {
            default_target: Some(LocationConfig {
                path: None,
                target: TEST_STATIC_PATH.to_string(),
                route_type: Some("static".into()),
            }),
            locations: vec![],
        },
    );

    Config {
        routes,
        server: Some(ServerConfig {
            allowed_extensions: Some(
                vec!["html".to_string(), "css".to_string()].into_boxed_slice(),
            ),
            max_file_size: Some(1024),
            max_body_size: Some(2048),
            connection_timeout: Some(30),
            request_timeout: Some(30),
            reload_interval: Some(30),
        }),
    }
}

#[allow(dead_code)]
pub fn create_security_test_config() -> Config {
    let mut routes = HashMap::new();

    // Static file serving route for path traversal tests
    routes.insert(
        "static.test.com".to_string(),
        RouteConfig {
            default_target: Some(LocationConfig {
                path: None,
                target: "/tmp/test_static".to_string(),
                route_type: Some("static".into()),
            }),
            locations: vec![],
        },
    );

    // Proxy route for request smuggling tests
    routes.insert(
        "proxy.test.com".to_string(),
        RouteConfig {
            default_target: Some(LocationConfig {
                path: None,
                target: "http://localhost:8080".to_string(),
                route_type: Some("proxy".into()),
            }),
            locations: vec![],
        },
    );

    // Unix socket route for additional testing
    routes.insert(
        "unix.test.com".to_string(),
        RouteConfig {
            default_target: Some(LocationConfig {
                path: None,
                target: "unix:/tmp/test.sock".to_string(),
                route_type: Some("proxy".into()),
            }),
            locations: vec![],
        },
    );

    Config {
        routes,
        server: Some(ServerConfig {
            max_file_size: Some(1024 * 1024),      // 1MB for security testing
            max_body_size: Some(10 * 1024 * 1024), // 10MB
            connection_timeout: Some(30),
            request_timeout: Some(60),
            reload_interval: Some(30),
            allowed_extensions: Some(
                vec![
                    "html".to_string(),
                    "css".to_string(),
                    "js".to_string(),
                    "txt".to_string(),
                ]
                .into_boxed_slice(),
            ),
        }),
    }
}

#[allow(dead_code)]
pub fn create_integration_test_config() -> Config {
    let mut routes = HashMap::new();

    // Proxy route for testing
    routes.insert(
        "proxy.test.com".to_string(),
        RouteConfig {
            default_target: Some(LocationConfig {
                path: None,
                target: "http://localhost:8080".to_string(),
                route_type: None,
            }),
            locations: vec![],
        },
    );

    // Static route for testing
    routes.insert(
        "static.test.com".to_string(),
        RouteConfig {
            default_target: Some(LocationConfig {
                path: None,
                target: "/var/www".to_string(),
                route_type: Some("static".into()),
            }),
            locations: vec![],
        },
    );

    Config {
        routes,
        server: Some(ServerConfig::default()),
    }
}

#[allow(dead_code)]
pub fn create_minimal_config() -> Config {
    Config {
        routes: HashMap::new(),
        server: None,
    }
}
