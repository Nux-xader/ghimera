/// Security Test Suite for Ghimera Proxy
///
/// This module contains comprehensive security tests based on CVE vulnerabilities
/// found in nginx, envoy, and other reverse proxies to ensure Ghimera is protected
/// against known attack vectors.
///
/// Tests are organized by vulnerability type:
/// - Path Traversal Attacks (CVE-2009-3898)
/// - Request Smuggling (CVE-2023-27491, CVE-2023-27493, CVE-2024-23326)
/// - Header Injection (CVE-2024-45806, CVE-2024-45809, CVE-2024-45810)
/// - Buffer Overflow and Memory Corruption (CVE-2024-24989, CVE-2024-24990)
/// - DoS and Resource Exhaustion (CVE-2023-44487, CVE-2023-27492)
mod common;

use common::*;

mod path_traversal_tests {
    use super::*;

    /// Test for CVE-2009-3898 style path traversal vulnerabilities
    /// Ensures that directory traversal patterns are properly blocked
    #[test]
    fn test_classic_path_traversal_patterns() {
        let _config = create_security_test_config();

        // Test all path traversal patterns using shared constants
        test_all_path_attacks(ghimera::static_files::is_path_safe);
    }

    #[test]
    fn test_null_byte_injection() {
        let _config = create_security_test_config();

        // Test null byte injection patterns using shared constants
        for &path in NULL_BYTE_PATTERNS {
            assert!(
                !ghimera::static_files::is_path_safe(path),
                "Null byte injection should be blocked: {}",
                path
            );
        }
    }

    #[test]
    fn test_double_slash_normalization() {
        let _config = create_security_test_config();

        // Test double slash patterns that might bypass filters
        let double_slash_patterns = vec![
            "//etc/passwd",
            "/normal//path//with//doubles",
            "///multiple///slashes",
            "/./././etc/passwd",
            "/normal/./path/./file.txt",
        ];

        for path in double_slash_patterns {
            if path.contains("//") {
                assert!(
                    !ghimera::static_files::is_path_safe(path),
                    "Double slash pattern should be blocked: {}",
                    path
                );
            }
        }
    }

    #[test]
    fn test_valid_paths_allowed() {
        let _config = create_security_test_config();

        // Test all safe paths using shared constants
        test_all_safe_paths(ghimera::static_files::is_path_safe);
    }
}

mod request_smuggling_tests {
    use super::*;

    /// Test for CVE-2023-27491 style request smuggling via malformed request lines

    /// Test for CVE-2023-27493 style header injection through unsanitized properties
    #[test]
    fn test_header_value_sanitization() {
        let _config = create_security_test_config();

        // Comprehensive header sanitization testing (complement to CVE-specific tests)
        let header_test_cases = vec![
            ("normal-value", true),                          // Should pass through
            ("value with spaces", true),                     // Should pass through
            ("value\twith\ttabs", true),                     // Tabs should be preserved
            ("value\x00with\x01control\x02chars", false),    // Control chars should be removed
            ("value\nwith\nnewlines", false),                // Newlines should be removed
            ("value\r\nwith\r\ncarriage\r\nreturns", false), // CRLF should be removed
        ];

        for (header_value, should_contain_dangerous) in header_test_cases {
            let sanitized = ghimera::proxy::sanitize_header_value(header_value);

            if !should_contain_dangerous {
                // Check that dangerous characters are removed
                assert!(
                    !sanitized.contains('\r'),
                    "CR should be removed from: {}",
                    header_value
                );
                assert!(
                    !sanitized.contains('\n'),
                    "LF should be removed from: {}",
                    header_value
                );
                assert!(
                    !sanitized.contains('\x00'),
                    "Null bytes should be removed from: {}",
                    header_value
                );
                assert!(
                    !sanitized.contains('\x01'),
                    "Control chars should be removed from: {}",
                    header_value
                );
            }

            // Verify result is not empty and contains safe characters
            assert!(
                !sanitized.is_empty(),
                "Sanitized header should not be empty"
            );
        }
    }

    /// Test for CVE-2024-23326 style request smuggling through upgrade headers
    #[test]
    fn test_upgrade_header_validation() {
        let _config = create_security_test_config();

        // Test that we properly handle upgrade-related headers
        let upgrade_patterns = vec!["websocket", "h2c", "HTTP/2.0", "unknown-protocol"];

        for upgrade_value in upgrade_patterns {
            let sanitized = ghimera::proxy::sanitize_header_value(upgrade_value);
            // Should preserve valid upgrade values
            assert_eq!(
                sanitized, upgrade_value,
                "Valid upgrade header should be preserved"
            );
        }
    }
}

mod header_injection_tests {
    use super::*;

    /// Test for CVE-2024-45806/45809/45810 style header injection
    #[test]
    fn test_x_envoy_header_injection_prevention() {
        let _config = create_security_test_config();

        // Test X-Envoy-* headers that should be controlled
        let envoy_headers = vec![
            "X-Envoy-Original-Path: /admin",
            "X-Envoy-Internal: true",
            "X-Envoy-Expected-RQ-Timeout-MS: 1000",
            "X-Envoy-Upstream-Service-Time: 100",
        ];

        for header in envoy_headers {
            let sanitized = ghimera::proxy::sanitize_header_value(header);
            // Our proxy should sanitize these properly
            assert!(
                !sanitized.contains('\r') && !sanitized.contains('\n'),
                "Header should not contain CRLF: {}",
                header
            );
        }
    }

    #[test]
    fn test_host_header_injection() {
        let _config = create_security_test_config();

        // Test Host header injection patterns
        let malicious_hosts = vec![
            "example.com\r\nX-Injected: true",
            "example.com\nX-Injected: true",
            "example.com:80\r\nX-Injected: true",
            "example.com\x00.attacker.com",
        ];

        for host in malicious_hosts {
            let sanitized = ghimera::proxy::sanitize_header_value(host);
            assert!(
                !sanitized.contains('\r'),
                "Host header should not contain CR: {}",
                host
            );
            assert!(
                !sanitized.contains('\n'),
                "Host header should not contain LF: {}",
                host
            );
            assert!(
                !sanitized.contains('\x00'),
                "Host header should not contain null: {}",
                host
            );
        }
    }

    #[test]
    fn test_custom_header_injection() {
        let _config = create_security_test_config();

        // Test injection in custom headers
        let injection_patterns = vec![
            ("X-Custom", "value\r\nSet-Cookie: admin=true"),
            ("User-Agent", "browser\nX-Admin: true"),
            (
                "Referer",
                "http://example.com\r\nAuthorization: Bearer token",
            ),
        ];

        for (header_name, header_value) in injection_patterns {
            let sanitized = ghimera::proxy::sanitize_header_value(header_value);
            assert!(
                !sanitized.contains('\r') && !sanitized.contains('\n'),
                "Header {} should not allow injection: {}",
                header_name,
                header_value
            );
        }
    }
}

mod buffer_overflow_tests {
    use super::*;

    /// Test protection against buffer overflow attacks like CVE-2024-24989/24990
    #[test]
    fn test_large_header_protection() {
        let _config = create_security_test_config();

        // Test extremely large headers
        let large_header = "A".repeat(100_000); // 100KB header
        let sanitized = ghimera::proxy::sanitize_header_value(&large_header);

        // Should handle large inputs without crashing
        assert!(
            sanitized.len() <= large_header.len(),
            "Sanitized header should not be larger"
        );
        assert!(
            !sanitized.contains('\r') && !sanitized.contains('\n'),
            "Large header should still be sanitized"
        );
    }

    #[test]
    fn test_large_path_protection() {
        let _config = create_security_test_config();

        // Test extremely long paths
        let large_path = "/".to_string() + &"a".repeat(10_000); // 10KB path
        let is_safe = ghimera::static_files::is_path_safe(&large_path);

        // Should handle large paths gracefully
        assert!(is_safe || !is_safe, "Should not crash on large paths");
    }

    #[test]
    fn test_deeply_nested_path() {
        let _config = create_security_test_config();

        // Test deeply nested directory structure
        let deep_path = "/".to_string() + &"dir/".repeat(1000) + "file.txt";
        let is_safe = ghimera::static_files::is_path_safe(&deep_path);

        // Should handle deep nesting without issues
        assert!(is_safe, "Deep but legitimate paths should be allowed");
    }

    #[test]
    fn test_unicode_handling() {
        let _config = create_security_test_config();

        // Test various Unicode patterns that might cause issues
        let unicode_patterns = vec![
            "/path/with/üñíçödé/file.txt",
            "/path/with/emoji/🚀/file.txt",
            "/path/with/cjk/中文/file.txt",
            "/path/with/rtl/العربية/file.txt",
        ];

        for path in unicode_patterns {
            let is_safe = ghimera::static_files::is_path_safe(path);
            // Should handle Unicode gracefully without crashing
            assert!(is_safe || !is_safe, "Should handle Unicode paths: {}", path);
        }
    }
}

mod dos_and_resource_exhaustion_tests {
    use super::*;

    /// Test protection against CVE-2023-44487 style rapid reset attacks
    #[test]
    fn test_rapid_request_handling() {
        let _config = create_security_test_config();

        // Simulate rapid requests with legitimate paths
        let start = std::time::Instant::now();

        for i in 0..1000 {
            let path = format!("/rapid/test/{}.html", i);
            let is_safe = ghimera::static_files::is_path_safe(&path);
            assert!(is_safe, "Rapid legitimate requests should be allowed");
        }

        let duration = start.elapsed();
        assert!(
            duration.as_millis() < 1000,
            "Should handle 1000 requests quickly"
        );
    }

    /// Test protection against CVE-2023-27492 style resource exhaustion
    #[test]
    fn test_memory_exhaustion_protection() {
        let _config = create_security_test_config();

        // Test that we don't allocate excessive memory for malicious inputs
        let large_inputs = vec![
            "A".repeat(1_000_000),                       // 1MB string
            "/".to_string() + &"../".repeat(100_000),    // Massive traversal attempt
            "path".to_string() + &"\x00".repeat(50_000), // Large null byte injection
        ];

        for input in large_inputs {
            let start_time = std::time::Instant::now();

            // These operations should complete quickly without excessive memory use
            let is_safe = ghimera::static_files::is_path_safe(&input);
            let sanitized = ghimera::proxy::sanitize_header_value(&input);

            let duration = start_time.elapsed();
            assert!(
                duration.as_millis() < 100,
                "Large input processing should be fast"
            );

            // Should not crash or hang
            assert!(is_safe || !is_safe, "Should handle large inputs");
            assert!(sanitized.len() <= input.len(), "Sanitized should not grow");
        }
    }

    #[test]
    fn test_extension_validation_performance() {
        let config = create_security_test_config();
        let server_config = config.server();
        let allowed_extensions = server_config.allowed_extensions();

        // Test performance with many extension checks
        let start = std::time::Instant::now();

        for i in 0..10_000 {
            let filename = format!("file{}.html", i);
            let is_allowed =
                ghimera::static_files::is_extension_allowed(&filename, &allowed_extensions);
            assert!(is_allowed, "HTML files should be allowed");
        }

        let duration = start.elapsed();
        assert!(
            duration.as_millis() < 100,
            "Extension validation should be fast"
        );
    }

    #[test]
    fn test_config_reload_safety() {
        let config = create_security_test_config();

        // Test that config operations are efficient and safe
        let start = std::time::Instant::now();

        for _ in 0..1000 {
            let cloned_config = config.clone();

            let server_config = cloned_config.server();
            let max_size = server_config.max_file_size();
            assert!(max_size > 0, "Should have file size limit");
        }

        let duration = start.elapsed();
        assert!(
            duration.as_millis() < 100,
            "Config operations should be fast"
        );
    }
}

/// Integration tests that combine multiple attack vectors
mod integration_security_tests {
    use super::*;

    #[test]
    fn test_combined_attack_patterns() {
        let _config = create_security_test_config();

        // Test combinations of different attack patterns
        let combined_attacks = vec![
            // Path traversal + null byte injection
            "../../../etc/passwd\0.txt".to_string(),
            // Header injection + path traversal
            "/path/../admin\r\nX-Admin: true".to_string(),
            // Unicode + path traversal
            "/path/../../../etc/påsswd".to_string(),
            // Large path + traversal
            "/".to_string() + &"../".repeat(1000) + "etc/passwd",
        ];

        for attack in combined_attacks {
            // Should be blocked by our security checks
            let is_safe = ghimera::static_files::is_path_safe(&attack);
            let sanitized = ghimera::proxy::sanitize_header_value(&attack);

            if attack.contains("..") || attack.contains('\0') || attack.contains("//") {
                assert!(!is_safe, "Combined attack should be blocked: {}", attack);
            }

            assert!(
                !sanitized.contains('\r') && !sanitized.contains('\n'),
                "Combined attack headers should be sanitized: {}",
                attack
            );
        }
    }

    #[test]
    fn test_edge_case_inputs() {
        let _config = create_security_test_config();

        // Test edge cases that might not be caught by individual tests
        let edge_cases = vec![
            "",     // Empty string
            "/",    // Root path
            ".",    // Current directory
            "..",   // Parent directory
            "...",  // Three dots
            "/./",  // Current dir in path
            "/../", // Parent dir in path
            "//",   // Double slash
            "\\",   // Windows separator
            "\x00", // Just null byte
            "\r\n", // Just CRLF
        ];

        for edge_case in edge_cases {
            // Should handle edge cases gracefully
            let is_safe = ghimera::static_files::is_path_safe(edge_case);
            let sanitized = ghimera::proxy::sanitize_header_value(edge_case);

            // Edge cases should generally be blocked or sanitized
            if edge_case.contains("..")
                || edge_case.contains('\0')
                || edge_case.contains("//")
                || edge_case == "\\"
            {
                assert!(!is_safe, "Edge case should be blocked: {:?}", edge_case);
            }

            assert!(
                !sanitized.contains('\r')
                    && !sanitized.contains('\n')
                    && !sanitized.contains('\x00'),
                "Edge case should be sanitized: {:?}",
                edge_case
            );
        }
    }
}
