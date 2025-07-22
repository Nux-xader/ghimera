use ghimera::error::ErrorResponse;
use hyper::StatusCode;
use http_body_util::BodyExt;

#[tokio::test]
async fn test_custom_error_response() {
    // Test that error responses can be created with custom status and content
    let response = ErrorResponse::FORBIDDEN.to_response();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    
    let body = response.into_body();
    let body_bytes = body.collect().await.unwrap().to_bytes();
    let body_str = std::str::from_utf8(&body_bytes).unwrap();
    
    // Verify response contains meaningful content
    assert!(body_str.contains("403") || body_str.contains("Forbidden"));
    assert!(body_str.len() > 0, "Response should have content");
}