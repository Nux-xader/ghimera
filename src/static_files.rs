use hyper::{Response, StatusCode};
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::header::{CONTENT_TYPE, CONTENT_LENGTH, CACHE_CONTROL, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS};
use std::path::{Path, PathBuf};
use tokio::fs as async_fs;
use std::convert::Infallible;
use crate::error::ErrorResponse;
use std::os::unix::fs::PermissionsExt;
use crate::constants::SERVER_NAME;
use crate::config::Config;

fn get_mime_type(path: &str) -> &'static str {
    let extension = Path::new(path).extension().and_then(|e| e.to_str()).unwrap_or("");
    match extension {
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" => "application/javascript",
        "json" => "application/json",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "svg" => "image/svg+xml",
        "pdf" => "application/pdf",
        "txt" => "text/plain",
        _ => "application/octet-stream",
    }
}

pub fn is_path_safe(request_path: &str) -> bool {
    // Early length check to prevent DoS with extremely long paths
    if request_path.len() > 8192 {
        return false;
    }
    
    // Check for path traversal attempts (both Unix and Windows style)
    if request_path.contains("..") || request_path.contains("//") || request_path.contains('\\') {
        return false;
    }
    
    // Check for null bytes (including URL encoded)
    if request_path.contains('\0') || request_path.contains("%00") {
        return false;
    }
    
    // For performance, only check advanced patterns on shorter paths
    if request_path.len() < 1024 {
        // Check for URL-encoded path traversal patterns (standard encoding)
        if request_path.contains("%2e%2e%2f") || request_path.contains("%2e%2e/") || 
           request_path.contains("..%2f") || request_path.contains("%2e%2e%5c") ||
           request_path.contains("%2e%2e\\") || request_path.contains("..%5c") {
            return false;
        }
        
        // Check for Unicode/UTF-8 encoded path traversal patterns
        // %c0%ae = overlong UTF-8 encoding for '.' (0x2E)
        // %c0%af = overlong UTF-8 encoding for '/' (0x2F)
        if request_path.contains("%c0%ae") || request_path.contains("%c0%af") ||
           request_path.contains("%c1%1c") || request_path.contains("%c1%9c") {
            return false;
        }
    }
    
    // Check for dangerous characters (optimized for large inputs)
    // Note: We now consider \n and \r as dangerous in paths too
    if request_path.len() < 4096 {
        if request_path.chars().any(|c| c.is_control() && c != '\t') {
            return false;
        }
    } else {
        // For large paths, at least check for the most dangerous control chars
        if request_path.contains('\n') || request_path.contains('\r') {
            return false;
        }
    }
    
    true
}

pub fn is_extension_allowed(path: &str, allowed_extensions: &[String]) -> bool {
    let extension = Path::new(path).extension().and_then(|e| e.to_str()).unwrap_or("");
    path == "/" || allowed_extensions.iter().any(|ext| ext == &extension.to_lowercase())
}

fn normalize_path(alias_path: String, request_path: &str) -> Result<PathBuf, String> {
    let alias_path = PathBuf::from(alias_path);
    let request_path = if request_path.ends_with("/") {
        format!("{}index.html", request_path.trim_start_matches('/'))
    } else {
        request_path.trim_start_matches('/').to_string()
    };

    
    let full_path = alias_path.join(&request_path);
    // If the file exists, we can canonicalize and check containment
    if full_path.exists() {
        let canonical_path = full_path.canonicalize().map_err(|_| "path_invalid".to_string())?;
        
        // Ensure the resolved path is still within the alias directory
        if !canonical_path.starts_with(alias_path.canonicalize().map_err(|_| "alias_invalid".to_string())?) {
            return Err("path_traversal".to_string());
        }
        
        if canonical_path.ends_with("/") {
            return Ok(canonical_path.with_file_name("index.html"));
        }
        Ok(canonical_path)
    } else {
        // File doesn't exist, but we still need to check for path traversal
        // by manually checking if the path would escape the alias directory
        let normalized_request = Path::new(&request_path);
        
        // Check for any parent directory references
        for component in normalized_request.components() {
            if let std::path::Component::ParentDir = component {
                return Err("path_traversal".to_string());
            }
        }
        
        // Return the non-canonical path (file doesn't exist anyway)
        Ok(full_path)
    }
}

pub async fn serve_static_file(config: &Config, alias_path: String, request_path: &str) -> Result<Response<Full<Bytes>>, Infallible> {
    let server_config = config.server();
    
    // Security checks
    if !is_path_safe(request_path) {
        eprintln!("Path traversal attempt detected: {}", request_path);
        return Ok(ErrorResponse::FORBIDDEN.to_response());
    }
    
    if !is_extension_allowed(request_path, &server_config.allowed_extensions()) {
        eprintln!("Forbidden file extension: {}", request_path);
        return Ok(ErrorResponse::FORBIDDEN.to_response());
    }
    
    // Normalize and validate path
    let file_path = match normalize_path(alias_path, request_path) {
        Ok(path) => path,
        Err(error_type) => {
            eprintln!("Invalid path: {} ({})", request_path, error_type);
            return Ok(ErrorResponse::FORBIDDEN.to_response());
        }
    };
    
    // Check file metadata first (more efficient than reading entire file)
    let metadata = match async_fs::metadata(&file_path).await {
        Ok(metadata) => metadata,
        Err(_) => return Ok(ErrorResponse::NOT_FOUND.to_response()),
    };
    
    // Check if it's a file (not directory or symlink)
    if !metadata.is_file() {
        return Ok(ErrorResponse::FORBIDDEN.to_response());
    }
    
    // Check file size limit
    if metadata.len() > server_config.max_file_size() {
        eprintln!("File too large: {} bytes", metadata.len());
        return Ok(ErrorResponse::FORBIDDEN.to_response());
    }
    
    // Check file permissions (readable by owner/group/others)
    let permissions = metadata.permissions();
    if permissions.mode() & 0o044 == 0 {
        return Ok(ErrorResponse::FORBIDDEN.to_response());
    }
    
    // Read file content
    match async_fs::read(&file_path).await {
        Ok(content) => {
            let mime_type = get_mime_type(file_path.to_str().unwrap_or(""));
            let mut response = Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, mime_type)
                .header(CONTENT_LENGTH, content.len())
                .header("Server", SERVER_NAME)
                .header(X_CONTENT_TYPE_OPTIONS, "nosniff")
                .header(X_FRAME_OPTIONS, "DENY")
                .header(CACHE_CONTROL, "public, max-age=3600"); // Cache for 1 hour
            
            // Add CSP for HTML files
            if mime_type == "text/html" {
                response = response.header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;");
            }
            
            Ok(response.body(Full::new(Bytes::from(content))).unwrap())
        }
        Err(_) => {
            Ok(ErrorResponse::NOT_FOUND.to_response())
        }
    }
}
