//! Production HTTP security middlewares:
//! 1. Sliding-window per-IP rate limiter (separate stricter quota for `/api/v1/admin/*`).
//! 2. Hardened HTTP security headers (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Cache-Control`).

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderValue, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug)]
pub struct RateLimitConfig {
    pub window: Duration,
    pub admin_max_requests: usize,
    pub client_max_requests: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(60),
            admin_max_requests: 60,
            client_max_requests: 180,
        }
    }
}

#[derive(Clone)]
pub struct RateLimiter {
    config: RateLimitConfig,
    buckets: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
}

impl RateLimiter {
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            config,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Returns `Ok(())` if the request is allowed, or `Err(retry_after_secs)` if rate-limited.
    pub fn check_and_record(&self, key: &str, max_requests: usize) -> Result<(), u64> {
        let now = Instant::now();
        let window = self.config.window;
        let mut map = self.buckets.lock().unwrap();
        let q = map.entry(key.to_owned()).or_default();

        while let Some(&front) = q.front() {
            if now.duration_since(front) >= window {
                q.pop_front();
            } else {
                break;
            }
        }

        if q.len() >= max_requests {
            let retry = q
                .front()
                .map(|&f| window.saturating_sub(now.duration_since(f)).as_secs().max(1))
                .unwrap_or(60);
            return Err(retry);
        }

        q.push_back(now);
        Ok(())
    }
}

fn extract_client_ip(req: &Request<Body>) -> String {
    if let Some(xff) = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
    {
        if let Some(first) = xff.split(',').next() {
            let trimmed = first.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    if let Some(real_ip) = req.headers().get("x-real-ip").and_then(|v| v.to_str().ok()) {
        let trimmed = real_ip.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    "local".to_owned()
}

pub async fn rate_limit_middleware(
    State(limiter): State<RateLimiter>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let (tier, limit) = if path.starts_with("/api/v1/admin/") {
        ("admin", limiter.config.admin_max_requests)
    } else if path.starts_with("/api/v1/client/") {
        ("client", limiter.config.client_max_requests)
    } else {
        return next.run(req).await;
    };

    let ip = extract_client_ip(&req);
    let bucket_key = format!("{}:{}", tier, ip);

    if let Err(retry_after) = limiter.check_and_record(&bucket_key, limit) {
        let body = serde_json::json!({
            "error": "RATE_LIMITED",
            "message": format!("too many requests on {} endpoint; retry in {}s", tier, retry_after),
        });
        let mut resp = (StatusCode::TOO_MANY_REQUESTS, Json(body)).into_response();
        if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, val);
        }
        return resp;
    }

    next.run(req).await
}

pub async fn security_headers_middleware(req: Request<Body>, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/api/");
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();

    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; script-src 'self'; connect-src 'self'; frame-ancestors 'none'",
        ),
    );
    if is_api {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }

    resp
}
