use hyper::{Response, StatusCode};
use http_body_util::Full;
use hyper::body::Bytes;
use crate::constants::SERVER_NAME;

pub struct ErrorResponse {
    pub status: StatusCode,
    pub title: &'static str,
    pub message: &'static str,
}

impl ErrorResponse {
    pub const DEFAULT: ErrorResponse = ErrorResponse {
        status: StatusCode::OK,
        title: "Welcome to Ghimera",
        message: "If you see this page, the ghimera server is successfully installed and working. <br>Further configuration is required.",
    };

    pub const BAD_GATEWAY: ErrorResponse = ErrorResponse {
        status: StatusCode::BAD_GATEWAY,
        title: "502 Bad Gateway",
        message: "",
    };
    
    pub const BAD_REQUEST: ErrorResponse = ErrorResponse {
        status: StatusCode::BAD_REQUEST,
        title: "400 Bad Request",
        message: "",
    };
    
    pub const NOT_FOUND: ErrorResponse = ErrorResponse {
        status: StatusCode::NOT_FOUND,
        title: "404 Not Found",
        message: "",
    };

    pub const FORBIDDEN: ErrorResponse = ErrorResponse {
        status: StatusCode::FORBIDDEN,
        title: "403 Forbidden",
        message: "",
    };
    
    pub fn to_response(&self) -> Response<Full<Bytes>> {
        let html = format!(
            "<html>\r\n<head><title>{}</title></head>\r\n<body>\r\n<center><h1>{}</h1>\n<p>{}</p></center>\r\n<hr><center>{}</center>\r\n</body>\r\n</html>\r\n",
            self.title, self.title, self.message, SERVER_NAME
        );
        
        Response::builder()
            .status(self.status)
            .header("Server", SERVER_NAME)
            .body(Full::new(Bytes::from(html)))
            .unwrap()
    }
}

