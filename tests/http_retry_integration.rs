//! HTTP 客户端重试集成测试。
//!
//! 使用 `wiremock` 启动真实 HTTP mock 服务，配合 SDK 内置的 `ReqwestHttpClient`
//! 验证：对 5xx/429 的指数退避重试、网络错误的处理，以及成功路径。
//! 这一层不涉及微信签名，仅测试底层 reqwest 封装的重试逻辑。

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};
use wxpay_rs::http::{HttpClient, ReqwestHttpClient};

/// 构造一个关闭重试的客户端，避免测试时被退避延迟拖慢。
fn client_no_retry() -> ReqwestHttpClient {
    ReqwestHttpClient::builder()
        .timeout(5)
        .max_retries(0)
        .build()
        .expect("HTTP 客户端应构建成功")
}

#[tokio::test]
async fn get_success_returns_body_and_status() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v3/ping"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"ok":true}"#))
        .mount(&server)
        .await;

    let client = client_no_retry();
    let resp = client
        .get(&format!("{}/v3/ping", server.uri()), vec![])
        .await
        .expect("GET 应成功");

    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, r#"{"ok":true}"#);
    assert!(resp.is_success());
}

#[tokio::test]
async fn post_sends_body_and_headers() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v3/echo"))
        .and(header("x-custom", "abc"))
        .respond_with(ResponseTemplate::new(200).set_body_string("created"))
        .mount(&server)
        .await;

    let client = client_no_retry();
    let resp = client
        .post(
            &format!("{}/v3/echo", server.uri()),
            vec![("x-custom".to_string(), "abc".to_string())],
            r#"{"k":"v"}"#,
        )
        .await
        .expect("POST 应成功");

    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, "created");
}

#[tokio::test]
async fn get_retries_on_5xx_then_fails() {
    let server = MockServer::start().await;

    // 持续返回 500：max_retries=2 时应发起 1（初始）+ 2（重试）= 3 次后失败。
    Mock::given(method("GET"))
        .and(path("/v3/flaky"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let client = ReqwestHttpClient::builder()
        .timeout(5)
        .max_retries(2)
        .build()
        .unwrap();

    let resp = client
        .get(&format!("{}/v3/flaky", server.uri()), vec![])
        .await
        .expect("GET 框架内最终仍返回响应（非网络错误）");

    // 重试耗尽后返回最后一次的 500 响应（重试逻辑在 transport 层不抛错，而是透传最终响应）。
    assert_eq!(resp.status, 500);

    // wiremock 记录的命中次数应为 3（初始 + 2 次重试）。
    let hits = server.received_requests().await.unwrap().len();
    assert_eq!(hits, 3, "应发起初始 + 2 次重试 = 3 次请求");
}

#[tokio::test]
async fn get_retries_then_succeeds() {
    let server = MockServer::start().await;

    // 计数器：前两次返回 503，第三次返回 200。
    let counter = Arc::new(AtomicU32::new(0));
    let counter_for_handler = counter.clone();

    Mock::given(method("GET"))
        .and(path("/v3/recover"))
        .respond_with(move |_req: &wiremock::Request| {
            let n = counter_for_handler.fetch_add(1, Ordering::SeqCst);
            if n < 2 {
                ResponseTemplate::new(503)
            } else {
                ResponseTemplate::new(200).set_body_string(r#"{"recovered":true}"#)
            }
        })
        .mount(&server)
        .await;

    let client = ReqwestHttpClient::builder()
        .timeout(5)
        .max_retries(5)
        .build()
        .unwrap();

    let resp = client
        .get(&format!("{}/v3/recover", server.uri()), vec![])
        .await
        .expect("重试后应成功");

    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, r#"{"recovered":true}"#);
    // 第 3 次成功：共 3 次请求。
    assert_eq!(counter.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn get_does_not_retry_on_4xx() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v3/bad"))
        .respond_with(ResponseTemplate::new(400).set_body_string(r#"{"code":"PARAM_ERROR"}"#))
        .mount(&server)
        .await;

    let client = ReqwestHttpClient::builder()
        .timeout(5)
        .max_retries(3)
        .build()
        .unwrap();

    let resp = client
        .get(&format!("{}/v3/bad", server.uri()), vec![])
        .await
        .unwrap();

    assert_eq!(resp.status, 400);
    // 4xx（非 429）不应触发重试：仅 1 次请求。
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn preserves_utf8_bytes_despite_misleading_charset() {
    let server = MockServer::start().await;
    let original = "{\"message\":\"支付成功\"}";
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(original, "application/json; charset=windows-1252"),
        )
        .mount(&server)
        .await;
    let response = client_no_retry().get(&server.uri(), vec![]).await.unwrap();
    assert_eq!(response.body.as_bytes(), original.as_bytes());
}

#[tokio::test]
async fn rejects_invalid_utf8_instead_of_replacing_bytes() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(vec![0xff, 0xfe], "application/json"))
        .mount(&server)
        .await;
    let result = client_no_retry().get(&server.uri(), vec![]).await;
    assert!(matches!(
        result,
        Err(wxpay_rs::WxPayError::ResponseParseError(_))
    ));
}

#[tokio::test]
async fn rejects_responses_above_configured_limit() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string("123456789"))
        .mount(&server)
        .await;
    let client = ReqwestHttpClient::builder()
        .max_response_bytes(8)
        .build()
        .unwrap();
    assert!(matches!(
        client.get(&server.uri(), vec![]).await,
        Err(wxpay_rs::WxPayError::ResponseParseError(_))
    ));
}

#[tokio::test]
async fn does_not_follow_redirects_with_signed_credentials() {
    let server = MockServer::start().await;
    let destination = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", destination.uri()))
        .mount(&server)
        .await;
    let response = client_no_retry()
        .get(
            &server.uri(),
            vec![("Authorization".into(), "signature".into())],
        )
        .await
        .unwrap();
    assert_eq!(response.status, 302);
    assert!(destination.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn post_is_not_retried_after_server_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    let client = ReqwestHttpClient::builder().max_retries(3).build().unwrap();
    assert_eq!(
        client
            .post(&server.uri(), vec![], "{}")
            .await
            .unwrap()
            .status,
        503
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn retry_after_is_honored_within_the_total_deadline() {
    use jiff::{Timestamp, fmt::rfc2822::DateTimePrinter};

    let retry_at = Timestamp::from_second(Timestamp::now().as_second() + 60).unwrap();
    let http_date = DateTimePrinter::new()
        .timestamp_to_rfc9110_string(&retry_at)
        .unwrap();
    let client = ReqwestHttpClient::builder()
        .timeout(1)
        .max_retries(3)
        .build()
        .unwrap();
    for retry_after in ["60", &http_date] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", retry_after))
            .mount(&server)
            .await;
        assert!(matches!(
            client.get(&server.uri(), vec![]).await,
            Err(wxpay_rs::WxPayError::Timeout)
        ));
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}
