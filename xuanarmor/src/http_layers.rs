//! HTTP 中间件与错误响应助手。
//!
//! 从 `web.rs` 拆出（审阅问题 P2-16：web.rs 曾达 2261 行）。
//! 这里只放与业务 handler 无关的通用层：请求日志、请求体上限、响应 gzip、
//! 安全响应头、以及统一的 JSON 错误响应类型。

use axum::{
    body::Body,
    extract::{ConnectInfo, Request},
    http::{header, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use std::net::SocketAddr;
use std::time::Instant;

/// 统一 API 错误响应体：`{ "error": "..." }`。
pub(crate) type ApiError = (StatusCode, Json<serde_json::Value>);

pub(crate) fn api_err(status: StatusCode, msg: impl Into<String>) -> ApiError {
    (status, Json(serde_json::json!({ "error": msg.into() })))
}

pub(crate) fn api_err_response(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(serde_json::json!({ "error": msg.into() }))).into_response()
}

/// HTTP request logging middleware: logs method, path, status, and duration.
pub(crate) async fn request_logger(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    request: Request,
    next: Next,
) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let start = Instant::now();
    let response = next.run(request).await;
    let elapsed_ms = start.elapsed().as_millis() as u64;
    let status = response.status().as_u16();
    tracing::info!(
        event_type = "http",
        client_ip = %addr.ip(),
        method = %method,
        path = %path,
        status = status,
        elapsed_ms = elapsed_ms,
        "http request"
    );
    response
}

/// Body size limiting middleware: rejects requests with body > 1 MiB.
/// 请求体硬上限（1 MiB）。中间件只能拦截带 Content-Length 的请求，
/// chunked 请求由 Router 上的 [`DefaultBodyLimit`] 兜底。
pub const MAX_REQUEST_BODY: usize = 1_048_576;

pub(crate) async fn body_size_limit(request: Request, next: Next) -> Response {
    const MAX_BODY: u64 = MAX_REQUEST_BODY as u64;
    if let Some(len) = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
    {
        if len > MAX_BODY {
            return api_err_response(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
        }
    }
    next.run(request).await
}

/// 单次可压缩响应的体积上限：超过则跳过压缩，直接透传。
const MAX_COMPRESS_BODY: usize = 32 * 1024 * 1024;
/// 小于该体积的响应不值得压缩（TCP 头与 CPU 成本高于收益）。
const MIN_COMPRESS_BODY: usize = 512;

/// 响应压缩中间件：对 JSON / 纯文本响应做 gzip 协商压缩（v0.5.4）。
///
/// 控制台 24h 趋势图一次约 2.5 MB JSON，历史实现只对控制台 HTML 做 gzip，
/// 所有 API 明文传输。这里对 >= 512B 的 `application/json`、`text/plain`
/// 响应统一压缩（Prometheus `/metrics` 也受益）；SSE / HTML 走各自既有路径。
/// 必须注册在最内层（最靠近 handler），先压缩再经过日志与认证中间件。
pub(crate) async fn gzip_response(request: Request, next: Next) -> Response {
    let wants_gzip = accepts_gzip(request.headers());
    let response = next.run(request).await;
    if !wants_gzip
        || response.status() != StatusCode::OK
        || response.headers().contains_key(header::CONTENT_ENCODING)
    {
        return response;
    }
    let compressible = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.starts_with("application/json") || v.starts_with("text/plain"))
        .unwrap_or(false);
    if !compressible {
        return response;
    }

    let (mut parts, body) = response.into_parts();
    // 审计 SSE/流式响应不会走到这里；其余 API 响应体积可控。
    let bytes = match axum::body::to_bytes(body, MAX_COMPRESS_BODY).await {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::warn!("failed to buffer response for gzip: {}", e);
            return api_err_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to buffer response",
            );
        }
    };
    if bytes.len() < MIN_COMPRESS_BODY {
        return Response::from_parts(parts, Body::from(bytes));
    }

    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(
        Vec::with_capacity(bytes.len() / 4),
        flate2::Compression::default(),
    );
    if let Err(e) = encoder.write_all(&bytes) {
        tracing::warn!("failed to gzip response: {}", e);
        return Response::from_parts(parts, Body::from(bytes));
    }
    let compressed = match encoder.finish() {
        Ok(compressed) => compressed,
        Err(e) => {
            tracing::warn!("failed to gzip response: {}", e);
            return Response::from_parts(parts, Body::from(bytes));
        }
    };

    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.insert(
        header::CONTENT_ENCODING,
        axum::http::HeaderValue::from_static("gzip"),
    );
    parts.headers.append(
        header::VARY,
        axum::http::HeaderValue::from_static("accept-encoding"),
    );
    Response::from_parts(parts, Body::from(compressed))
}

/// 安全响应头：控制台是内部管理面，禁止被第三方站点内嵌/嗅探。
pub(crate) async fn security_headers(request: Request, next: Next) -> Response {
    let secure = request_is_https(request.headers());
    let is_api = request.uri().path().starts_with("/api/");
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        "x-content-type-options",
        header::HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", header::HeaderValue::from_static("DENY"));
    headers.insert(
        "referrer-policy",
        header::HeaderValue::from_static("no-referrer"),
    );
    // CSP：控制台是单文件内联脚本/样式，只能放开 inline；其余收紧到同源。
    headers.insert(
        "content-security-policy",
        header::HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    // API 响应（含统计/审计/规则）禁止浏览器/中间层缓存。
    if is_api {
        headers.insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
    }
    if secure {
        headers.insert(
            "strict-transport-security",
            header::HeaderValue::from_static("max-age=31536000"),
        );
    }
    response
}

/// 判断当前请求是否经由 TLS（直连时 aya/axum 没有 TLS，通常由同机或上游反代终结）。
pub(crate) fn request_is_https(headers: &axum::http::HeaderMap) -> bool {
    if let Some(proto) = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
    {
        return proto.eq_ignore_ascii_case("https");
    }
    headers
        .get("forwarded")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase().contains("proto=https"))
        .unwrap_or(false)
}

pub(crate) fn accepts_gzip(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            v.split(',').map(|part| part.trim()).any(|part| {
                part.split(';')
                    .next()
                    .unwrap_or("")
                    .eq_ignore_ascii_case("gzip")
            })
        })
        .unwrap_or(false)
}
