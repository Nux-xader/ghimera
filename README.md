# 🚀 Ghimera - High-Performance Reverse Proxy Server

<div align="center">

![Ghimera Logo](assets/logo-v2.png)

[![Rust](https://img.shields.io/badge/rust-1.70+-orange.svg)](https://www.rust-lang.org)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Security](https://img.shields.io/badge/security-hardened-green.svg)](#security-features)

*A lightweight, security-focused reverse proxy server built with Rust and Hyper*

![Architecture Diagram](assets/arch.png)

</div>

## 📋 Table of Contents

- [Overview](#overview)
- [🌟 Features](#features)
- [🔧 Installation](#installation)
- [⚡ Quick Start](#quick-start)
- [📖 Configuration Guide](#configuration-guide)
- [🛡️ Security Features](#security-features)
- [🚀 Deployment](#deployment)
- [🔍 Testing](#testing)
- [🤝 Contributing](#contributing)
- [📄 License](#license)

## Overview

Ghimera is a modern reverse proxy server designed for simplicity, security, and performance. Built with Rust and powered by Hyper, it provides essential reverse proxy functionality with robust security protections and hot configuration reloading.

### Why Ghimera?

- **🛡️ Security First**: Built-in protection against path traversal, header injection, and other common attacks
- **🚀 High Performance**: Asynchronous architecture with minimal overhead using Tokio and Hyper
- **🔄 Hot Reload**: Update configuration without service interruption
- **🔧 Simple Configuration**: Easy-to-understand TOML configuration format
- **📊 Lightweight**: Minimal memory footprint and resource usage

## 🌟 Features

### Core Functionality
- **Reverse Proxy**: Route HTTP requests to backend services
- **Static File Serving**: Serve static content with proper MIME types and security headers
- **Unix Socket Support**: Connect to services via Unix domain sockets
- **Host-based Routing**: Route traffic based on HTTP Host header
- **Path-based Routing**: Granular routing control with path prefix matching

### Security Features
- **Path Traversal Protection**: Comprehensive validation against directory traversal attacks
- **Header Sanitization**: Automatic sanitization of HTTP headers to prevent injection
- **File Extension Filtering**: Configurable allowlist for static file serving
- **Content Security**: Automatic security headers (CSP, X-Frame-Options, etc.)
- **Request Size Limits**: Configurable limits for file and body sizes

### Operational Features
- **Hot Configuration Reload**: Automatic configuration reloading without restart
- **Comprehensive Testing**: Extensive test suite including security and integration tests
- **Error Handling**: Graceful error handling with proper HTTP status codes
- **Connection Management**: Configurable timeouts and connection handling

## 🔧 Installation

### Prerequisites

- **Rust**: 1.70.0 or later
- **Operating System**: Linux, macOS, or Windows

### From Source

```bash
# Clone the repository
git clone https://github.com/Nux-xader/ghimera.git
cd ghimera

# Build the project
cargo build --release

# The binary will be available at target/release/ghimera
```

### Using Cargo

```bash
cargo install --git https://github.com/Nux-xader/ghimera.git
```

## ⚡ Quick Start

### 1. Create Configuration File

Create a `config.toml` file:

```toml
[server]
max_file_size = 52428800      # 50MB
max_body_size = 104857600     # 100MB
connection_timeout = 30       # seconds
request_timeout = 120         # seconds
allowed_extensions = ["html", "css", "js", "png", "jpg", "jpeg", "gif", "svg"]

[routes."example.com"]
target = "http://localhost:3000"

[[routes."example.com".locations]]
type = "static"
path = "/assets"
target = "/var/www/static"
```

### 2. Start the Server

```bash
# Start on port 8080
./target/release/ghimera 8080

# The server will look for config.toml in the current directory
```

### 3. Test the Setup

```bash
# Test proxy functionality
curl -H "Host: example.com" http://localhost:8080/

# Test static file serving
curl -H "Host: example.com" http://localhost:8080/assets/style.css
```

## 📖 Configuration Guide

### Server Configuration

The `[server]` section contains global settings that apply to all routes:

```toml
[server]
# File size limits (in bytes)
max_file_size = 52428800      # Maximum single file size (50MB)
max_body_size = 104857600     # Maximum request body size (100MB)

# Timeout settings (in seconds)
connection_timeout = 30       # Backend connection timeout
request_timeout = 120         # Complete request timeout

# Configuration reload interval (in seconds)
reload_interval = 30          # How often to check for config changes

# Allowed file extensions for static serving
allowed_extensions = [
    "html", "htm", "css", "js", "json",
    "png", "jpg", "jpeg", "gif", "svg",
    "pdf", "txt", "ico", "woff", "woff2", "ttf", "otf"
]
```

All server settings are optional and will use sensible defaults if not specified.

### Route Configuration

#### Simple Proxy

Route all traffic for a domain to a single backend:

```toml
[routes."api.example.com"]
target = "http://localhost:3000"
```

#### Multiple Locations

Route different paths to different services. Ghimera automatically sorts locations by path length (longest first) for proper matching:

```toml
[routes."app.example.com"]
target = "http://localhost:8080"  # Default fallback

[[routes."app.example.com".locations]]
path = "/api/v2/users"
target = "http://localhost:5001"  # User service

[[routes."app.example.com".locations]]
path = "/api/v2"
target = "http://localhost:5000"  # API gateway

[[routes."app.example.com".locations]]
type = "static"
path = "/assets"
target = "/var/www/assets"       # Static files
```

#### Static File Serving

Serve static content from the filesystem:

```toml
[[routes."cdn.example.com".locations]]
type = "static"
path = "/public"
target = "/var/www/public"
```

#### Unix Socket Support

Connect to services via Unix domain sockets:

```toml
[routes."internal.example.com"]
target = "unix:/var/run/app.sock"
```

### Configuration Examples

#### Microservices Setup

```toml
[routes."api.company.com"]
target = "http://localhost:8080"  # Main API gateway

[[routes."api.company.com".locations]]
path = "/auth"
target = "http://localhost:3001"

[[routes."api.company.com".locations]]
path = "/users"
target = "http://localhost:3002"

[[routes."api.company.com".locations]]
path = "/billing"
target = "unix:/var/run/billing.sock"
```

#### Static Site with API

```toml
[routes."webapp.com"]
target = "http://localhost:3000"  # Backend API

[[routes."webapp.com".locations]]
type = "static"
path = "/assets"
target = "/var/www/assets"

[[routes."webapp.com".locations]]
type = "static"
path = "/"
target = "/var/www/html"
```

## 🛡️ Security Features

### Built-in Security Protections

#### Path Traversal Prevention
Ghimera implements comprehensive path validation to prevent directory traversal attacks:

- Blocks `../` and `..\\` patterns
- Detects URL-encoded traversal attempts (`%2e%2e%2f`)
- Prevents Unicode/UTF-8 encoded attacks (`%c0%ae`)
- Rejects paths with null bytes (`\0`, `%00`)
- Validates against control characters

#### Header Sanitization
All HTTP headers are automatically sanitized to prevent injection attacks:

- Removes CRLF characters to prevent header injection
- Filters out dangerous patterns (`X-Admin`, `X-Evil`, etc.)
- Blocks control characters (except tabs)
- Prevents HTTP request smuggling attempts

#### Static File Security
- File extension allowlisting based on configuration
- Permission validation (readable files only)
- Automatic security headers:
  - `Content-Security-Policy` for HTML files
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - Appropriate cache control headers

#### Request Validation
- Configurable file size limits to prevent DoS
- Request body size limits
- Connection and request timeouts
- Path length validation

### Security Best Practices

1. **Restrict File Extensions**: Only allow necessary file types in `allowed_extensions`
2. **Set Appropriate Limits**: Configure `max_file_size` and `max_body_size` based on your needs
3. **Use Short Timeouts**: Set conservative timeout values to prevent resource exhaustion
4. **Regular Updates**: Keep Ghimera and its dependencies updated

## 🚀 Deployment

### Systemd Service

Create `/etc/systemd/system/ghimera.service`:

```ini
[Unit]
Description=Ghimera Reverse Proxy
After=network.target

[Service]
Type=simple
User=ghimera
Group=ghimera
ExecStart=/usr/local/bin/ghimera 80
WorkingDirectory=/etc/ghimera
Environment=CONFIG_FILE=/etc/ghimera/config.toml
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

Enable and start:

```bash
sudo systemctl enable ghimera
sudo systemctl start ghimera
```

### Docker Deployment

Create `Dockerfile`:

```dockerfile
FROM rust:1.70 as builder
WORKDIR /app
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/ghimera /usr/local/bin/
COPY config.toml /etc/ghimera/config.toml
EXPOSE 8080
CMD ["ghimera", "8080"]
```

Build and run:

```bash
docker build -t ghimera:latest .
docker run -d -p 80:8080 -v ./config.toml:/etc/ghimera/config.toml ghimera:latest
```

### Load Balancing

For high availability, run multiple instances behind a load balancer:

#### Nginx Load Balancer

```nginx
upstream ghimera_cluster {
    server 127.0.0.1:8081;
    server 127.0.0.1:8082;
    server 127.0.0.1:8083;
}

server {
    listen 80;
    location / {
        proxy_pass http://ghimera_cluster;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

## 🔍 Testing

### Running Tests

```bash
# Run all tests
cargo test

# Run specific test suites
cargo test config_tests
cargo test security_tests
cargo test integration_tests

# Run with output
cargo test -- --nocapture
```

### Test Coverage

The project includes comprehensive tests covering:

- **Configuration Tests**: TOML parsing, defaults, validation
- **Security Tests**: Path traversal, header injection, CVE-specific tests
- **Integration Tests**: Real file system operations, end-to-end functionality
- **Error Tests**: Error handling and edge cases

### Load Testing

Basic performance test with `wrk`:

```bash
# Install wrk
sudo apt install wrk

# Test proxy performance
wrk -t4 -c100 -d30s -H "Host: example.com" http://localhost:8080/

# Test static file serving
wrk -t4 -c100 -d30s http://localhost:8080/assets/test.html
```

## 🤝 Contributing

Contributions are welcome! Please follow these guidelines:

### Development Setup

```bash
git clone https://github.com/Nux-xader/ghimera.git
cd ghimera
cargo build
cargo test
```

### Code Standards

- Use `cargo fmt` for formatting
- Use `cargo clippy` for linting
- Add tests for new features
- Update documentation as needed

### Pull Request Process

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/amazing-feature`
3. Make your changes with tests
4. Commit: `git commit -m 'Add amazing feature'`
5. Push: `git push origin feature/amazing-feature`
6. Open a Pull Request

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

<div align="center">

**Created by [Satria Rahmat](https://github.com/Nux-xader)**

Built with ❤️ using [Rust](https://www.rust-lang.org/) and [Hyper](https://hyper.rs/)

</div>