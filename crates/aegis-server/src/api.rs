//! Axum HTTP REST API for online license issuance, seat activation, heartbeat, revocation, and Signed CRL distribution.

use crate::db::{
    ActivationRecord, AuditLogRecord, AuthStore, LicenseRecord, ProductKeyRecord, StoreError,
};
use crate::security::{
    rate_limit_middleware, security_headers_middleware, RateLimitConfig, RateLimiter,
};
use aegis_license::{
    current_unix_timestamp, decode_key_32, parse_nonce_16, Hwid, LicenseError, LicensePayload,
    LicenseVerifier, VendorKeyPair, LICENSE_VERSION,
};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const WEB_INDEX_HTML: &str = include_str!("../web/index.html");
const WEB_STYLES_CSS: &str = include_str!("../web/styles.css");
const WEB_APP_JS: &str = include_str!("../web/app.js");
const DEFAULT_LEASE_SECONDS: u64 = 3_600; // 1-hour signed online lease

#[derive(Clone)]
pub struct AppState {
    pub store: AuthStore,
    pub keypair: Arc<VendorKeyPair>,
    pub admin_token: Arc<String>,
}

pub fn build_router(state: AppState) -> Router {
    build_router_with_rate_limit(state, RateLimitConfig::default())
}

pub fn build_router_with_rate_limit(state: AppState, rate_limit: RateLimitConfig) -> Router {
    let limiter = RateLimiter::new(rate_limit);

    Router::new()
        // Embedded Web Admin Console
        .route("/", get(serve_index))
        .route("/assets/styles.css", get(serve_styles))
        .route("/assets/app.js", get(serve_app_js))
        .route("/health", get(health))
        .route("/api/v1/crl", get(get_signed_crl))
        // Client runtime endpoints
        .route("/api/v1/client/activate", post(client_activate))
        .route("/api/v1/client/heartbeat", post(client_heartbeat))
        .route("/api/v1/client/deactivate", post(client_deactivate))
        // Admin endpoints (Bearer token protected)
        .route(
            "/api/v1/admin/licenses",
            post(admin_issue_license).get(admin_list_licenses),
        )
        .route("/api/v1/admin/licenses/:id", get(admin_get_license))
        .route("/api/v1/admin/licenses/:id/revoke", post(admin_revoke_license))
        .route(
            "/api/v1/admin/licenses/:id/activations/:hwid",
            delete(admin_deactivate_seat),
        )
        .route("/api/v1/admin/products", get(admin_list_products))
        .route(
            "/api/v1/admin/products/:product_id/vm-key",
            put(admin_set_product_vm_key),
        )
        .with_state(state)
        .layer(middleware::from_fn_with_state(limiter, rate_limit_middleware))
        .layer(middleware::from_fn(security_headers_middleware))
}

async fn serve_index() -> Html<&'static str> {
    Html(WEB_INDEX_HTML)
}

async fn serve_styles() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], WEB_STYLES_CSS)
}

async fn serve_app_js() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
        WEB_APP_JS,
    )
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = serde_json::json!({
            "error": self.code,
            "message": self.message,
        });
        (self.status, Json(body)).into_response()
    }
}

impl From<StoreError> for ApiError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "NOT_FOUND", err.to_string()),
            StoreError::AlreadyRevoked => {
                ApiError::new(StatusCode::CONFLICT, "ALREADY_REVOKED", err.to_string())
            }
            StoreError::SeatLimitExceeded { .. } => {
                ApiError::new(StatusCode::CONFLICT, "SEAT_LIMIT_EXCEEDED", err.to_string())
            }
            StoreError::SeatNotActivated => {
                ApiError::new(StatusCode::FORBIDDEN, "SEAT_NOT_ACTIVATED", err.to_string())
            }
            StoreError::Sql(e) => ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "DB_ERROR",
                e.to_string(),
            ),
        }
    }
}

impl From<LicenseError> for ApiError {
    fn from(err: LicenseError) -> Self {
        let code = match err {
            LicenseError::InvalidSignature => "INVALID_SIGNATURE",
            LicenseError::Expired { .. } => "LICENSE_EXPIRED",
            LicenseError::NotYetValid { .. } => "LICENSE_NOT_YET_VALID",
            LicenseError::Revoked { .. } => "LICENSE_REVOKED",
            LicenseError::HwidMismatch => "HWID_MISMATCH",
            LicenseError::ProductMismatch { .. } => "PRODUCT_MISMATCH",
            LicenseError::MissingFeatures { .. } => "MISSING_FEATURES",
            LicenseError::ClockRollback { .. } => "CLOCK_ROLLBACK",
            _ => "INVALID_LICENSE",
        };
        ApiError::new(StatusCode::FORBIDDEN, code, err.to_string())
    }
}

/// Constant-time string comparison for admin Bearer tokens.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn require_admin(headers: &HeaderMap, expected_token: &str) -> Result<(), ApiError> {
    let auth = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let Some(token) = auth.strip_prefix("Bearer ") else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "missing Bearer authorization token",
        ));
    };
    if !ct_eq(token.as_bytes(), expected_token.as_bytes()) {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "invalid admin token",
        ));
    }
    Ok(())
}

// ---------- Public Health & CRL ----------

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    server_time: u64,
    public_key_base64: String,
    crl_sequence: u64,
}

async fn health(State(state): State<AppState>) -> Result<Json<HealthResponse>, ApiError> {
    let (seq, _) = state.store.get_crl_state()?;
    Ok(Json(HealthResponse {
        status: "ok",
        server_time: current_unix_timestamp(),
        public_key_base64: state.keypair.public_key_base64(),
        crl_sequence: seq,
    }))
}

#[derive(Serialize)]
struct CrlResponse {
    sequence: u64,
    issued_at: u64,
    next_update: u64,
    revoked_count: usize,
    armored_crl: String,
}

async fn get_signed_crl(State(state): State<AppState>) -> Result<Json<CrlResponse>, ApiError> {
    let (seq, revoked_ids) = state.store.get_crl_state()?;
    let now = current_unix_timestamp();
    let next_update = now + 86_400; // 24h refresh hint
    let crl = state
        .keypair
        .issue_crl(seq, now, next_update, revoked_ids);
    Ok(Json(CrlResponse {
        sequence: crl.payload.sequence,
        issued_at: crl.payload.issued_at,
        next_update: crl.payload.next_update,
        revoked_count: crl.payload.revoked_ids.len(),
        armored_crl: crl.to_armored(),
    }))
}

// ---------- Admin Endpoints ----------

#[derive(Deserialize)]
struct IssueLicenseRequest {
    product_id: String,
    licensee: String,
    #[serde(default = "default_days")]
    days: u64,
    #[serde(default)]
    perpetual: bool,
    #[serde(default = "default_seats")]
    max_seats: u32,
    #[serde(default = "default_features")]
    features: u64,
    #[serde(default)]
    hwid: Option<String>,
    #[serde(default)]
    metadata: Vec<(String, String)>,
}

fn default_days() -> u64 {
    365
}
fn default_seats() -> u32 {
    1
}
fn default_features() -> u64 {
    1
}

#[derive(Serialize)]
struct IssueLicenseResponse {
    license_id: u64,
    product_id: String,
    licensee: String,
    issued_at: u64,
    expires_at: u64,
    max_seats: u32,
    features: u64,
    armored_license: String,
}

async fn admin_issue_license(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<IssueLicenseRequest>,
) -> Result<(StatusCode, Json<IssueLicenseResponse>), ApiError> {
    require_admin(&headers, &state.admin_token)?;

    if req.product_id.trim().is_empty() || req.licensee.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "product_id and licensee must be non-empty",
        ));
    }
    if req.max_seats == 0 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "max_seats must be >= 1",
        ));
    }

    let bound_hwid = match &req.hwid {
        Some(h) if !h.trim().is_empty() => {
            let parsed = Hwid::parse_hex(h)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "INVALID_HWID", e))?;
            Some(parsed)
        }
        _ => None,
    };

    let now = current_unix_timestamp();
    let expires_at = if req.perpetual {
        0
    } else {
        now.saturating_add(req.days.saturating_mul(86_400))
    };
    let license_id = state.store.allocate_license_id()?;

    let payload = LicensePayload {
        version: LICENSE_VERSION,
        license_id,
        product_id: req.product_id.clone(),
        licensee: req.licensee.clone(),
        issued_at: now,
        not_before: now,
        expires_at,
        max_seats: req.max_seats,
        features: req.features,
        hwid: bound_hwid.map(|h| h.0),
        metadata: req.metadata,
    };

    let signed = state.keypair.issue(payload).map_err(|e| {
        ApiError::new(StatusCode::BAD_REQUEST, "ENCODE_ERROR", e.to_string())
    })?;
    let armored = signed.to_armored();
    let hwid_str = bound_hwid.map(|h| h.to_display_string());

    state.store.insert_license(
        license_id,
        &req.product_id,
        &req.licensee,
        now,
        expires_at,
        req.max_seats,
        req.features,
        hwid_str.as_deref(),
        &armored,
        now,
    )?;

    Ok((
        StatusCode::CREATED,
        Json(IssueLicenseResponse {
            license_id,
            product_id: req.product_id,
            licensee: req.licensee,
            issued_at: now,
            expires_at,
            max_seats: req.max_seats,
            features: req.features,
            armored_license: armored,
        }),
    ))
}

async fn admin_list_licenses(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<LicenseRecord>>, ApiError> {
    require_admin(&headers, &state.admin_token)?;
    Ok(Json(state.store.list_licenses()?))
}

#[derive(Serialize)]
struct LicenseDetailResponse {
    license: LicenseRecord,
    activations: Vec<ActivationRecord>,
    audit_logs: Vec<AuditLogRecord>,
}

async fn admin_get_license(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u64>,
) -> Result<Json<LicenseDetailResponse>, ApiError> {
    require_admin(&headers, &state.admin_token)?;
    let Some(license) = state.store.get_license(id)? else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("license #{} not found", id),
        ));
    };
    let activations = state.store.list_activations(id)?;
    let audit_logs = state.store.list_audit_logs(id, 50)?;
    Ok(Json(LicenseDetailResponse {
        license,
        activations,
        audit_logs,
    }))
}

#[derive(Deserialize)]
struct RevokeRequest {
    #[serde(default = "default_revoke_reason")]
    reason: String,
}

fn default_revoke_reason() -> String {
    "revoked by administrator".to_owned()
}

#[derive(Serialize)]
struct RevokeResponse {
    license_id: u64,
    revoked: bool,
    crl_sequence: u64,
}

async fn admin_revoke_license(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u64>,
    Json(req): Json<RevokeRequest>,
) -> Result<Json<RevokeResponse>, ApiError> {
    require_admin(&headers, &state.admin_token)?;
    let now = current_unix_timestamp();
    let seq = state.store.revoke_license(id, &req.reason, now)?;
    Ok(Json(RevokeResponse {
        license_id: id,
        revoked: true,
        crl_sequence: seq,
    }))
}

async fn admin_deactivate_seat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, hwid)): Path<(u64, String)>,
) -> Result<StatusCode, ApiError> {
    require_admin(&headers, &state.admin_token)?;
    let normalized = Hwid::parse_hex(&hwid)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "INVALID_HWID", e))?
        .to_display_string();
    state
        .store
        .deactivate_seat(id, &normalized, "admin", current_unix_timestamp())?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct SetVmKeyRequest {
    /// 32-byte ChaCha20 `.avm` key in 64-char hex or Base64
    vm_key: String,
}

#[derive(Serialize)]
struct SetVmKeyResponse {
    product_id: String,
    configured: bool,
    updated_at: u64,
}

async fn admin_set_product_vm_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(product_id): Path<String>,
    Json(req): Json<SetVmKeyRequest>,
) -> Result<Json<SetVmKeyResponse>, ApiError> {
    require_admin(&headers, &state.admin_token)?;
    let key_bytes = decode_key_32(&req.vm_key)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "INVALID_VM_KEY", e))?;
    let hex: String = key_bytes.iter().map(|b| format!("{:02x}", b)).collect();
    let now = current_unix_timestamp();
    state.store.upsert_product_vm_key(&product_id, &hex, now)?;
    Ok(Json(SetVmKeyResponse {
        product_id,
        configured: true,
        updated_at: now,
    }))
}

async fn admin_list_products(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ProductKeyRecord>>, ApiError> {
    require_admin(&headers, &state.admin_token)?;
    Ok(Json(state.store.list_product_keys()?))
}

// ---------- Client Runtime Endpoints ----------

#[derive(Deserialize)]
struct ClientActivateRequest {
    product_id: String,
    armored_license: String,
    hwid: String,
    #[serde(default)]
    machine_name: String,
    /// Fresh 16-byte random hex nonce for Challenge-Response SignedReceipt verification
    #[serde(default)]
    client_nonce: Option<String>,
}

#[derive(Serialize)]
struct ClientLicenseStatusResponse {
    valid: bool,
    license_id: u64,
    product_id: String,
    features: u64,
    seats_used: u32,
    max_seats: u32,
    expires_at: u64,
    server_time: u64,
    lease_expires_at: u64,
    has_vm_key: bool,
    /// Ed25519-signed Challenge-Response receipt (`ARC1` Base64)
    signed_receipt: String,
}

fn parse_optional_nonce(nonce_opt: &Option<String>) -> Result<[u8; 16], ApiError> {
    match nonce_opt {
        Some(s) if !s.trim().is_empty() => parse_nonce_16(s)
            .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "INVALID_NONCE", e)),
        _ => Ok([0u8; 16]),
    }
}

fn load_product_vm_key(store: &AuthStore, product_id: &str) -> Result<Option<[u8; 32]>, ApiError> {
    match store.get_product_vm_key(product_id)? {
        Some(hex) => Ok(decode_key_32(&hex).ok()),
        None => Ok(None),
    }
}

async fn client_activate(
    State(state): State<AppState>,
    Json(req): Json<ClientActivateRequest>,
) -> Result<Json<ClientLicenseStatusResponse>, ApiError> {
    let hwid = Hwid::parse_hex(&req.hwid)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "INVALID_HWID", e))?;
    let client_nonce = parse_optional_nonce(&req.client_nonce)?;
    let now = current_unix_timestamp();
    let (_, revoked_ids) = state.store.get_crl_state()?;

    let payload = LicenseVerifier::new(state.keypair.public_key_bytes(), &req.product_id)
        .with_expected_hwid(hwid)
        .with_current_time(now)
        .with_revoked_ids(revoked_ids)
        .verify_armored(&req.armored_license)?;

    let Some(record) = state.store.get_license(payload.license_id)? else {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "UNKNOWN_LICENSE",
            "license ID is not registered on this activation server",
        ));
    };
    if record.revoked {
        return Err(LicenseError::Revoked {
            license_id: payload.license_id,
        }
        .into());
    }

    let hwid_norm = hwid.to_display_string();
    let seats_used = state.store.activate_seat(
        payload.license_id,
        payload.max_seats,
        &hwid_norm,
        &req.machine_name,
        now,
    )?;

    let lease_expires_at = compute_lease_expiry(now, payload.expires_at);
    let vm_key = load_product_vm_key(&state.store, &payload.product_id)?;
    let receipt = state.keypair.issue_receipt(
        payload.license_id,
        payload.product_id.clone(),
        hwid.0,
        payload.features,
        now,
        lease_expires_at,
        client_nonce,
        vm_key,
    );

    Ok(Json(ClientLicenseStatusResponse {
        valid: true,
        license_id: payload.license_id,
        product_id: payload.product_id,
        features: payload.features,
        seats_used,
        max_seats: payload.max_seats,
        expires_at: payload.expires_at,
        server_time: now,
        lease_expires_at,
        has_vm_key: vm_key.is_some(),
        signed_receipt: receipt.to_base64(),
    }))
}

#[derive(Deserialize)]
struct ClientHeartbeatRequest {
    product_id: String,
    armored_license: String,
    hwid: String,
    #[serde(default)]
    client_nonce: Option<String>,
}

async fn client_heartbeat(
    State(state): State<AppState>,
    Json(req): Json<ClientHeartbeatRequest>,
) -> Result<Json<ClientLicenseStatusResponse>, ApiError> {
    let hwid = Hwid::parse_hex(&req.hwid)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "INVALID_HWID", e))?;
    let client_nonce = parse_optional_nonce(&req.client_nonce)?;
    let now = current_unix_timestamp();
    let (_, revoked_ids) = state.store.get_crl_state()?;

    let payload = LicenseVerifier::new(state.keypair.public_key_bytes(), &req.product_id)
        .with_expected_hwid(hwid)
        .with_current_time(now)
        .with_revoked_ids(revoked_ids)
        .verify_armored(&req.armored_license)?;

    let hwid_norm = hwid.to_display_string();
    let seats_used = state
        .store
        .heartbeat_seat(payload.license_id, &hwid_norm, now)?;

    let lease_expires_at = compute_lease_expiry(now, payload.expires_at);
    let vm_key = load_product_vm_key(&state.store, &payload.product_id)?;
    let receipt = state.keypair.issue_receipt(
        payload.license_id,
        payload.product_id.clone(),
        hwid.0,
        payload.features,
        now,
        lease_expires_at,
        client_nonce,
        vm_key,
    );

    Ok(Json(ClientLicenseStatusResponse {
        valid: true,
        license_id: payload.license_id,
        product_id: payload.product_id,
        features: payload.features,
        seats_used,
        max_seats: payload.max_seats,
        expires_at: payload.expires_at,
        server_time: now,
        lease_expires_at,
        has_vm_key: vm_key.is_some(),
        signed_receipt: receipt.to_base64(),
    }))
}

fn compute_lease_expiry(now: u64, license_expires_at: u64) -> u64 {
    let candidate = now.saturating_add(DEFAULT_LEASE_SECONDS);
    if license_expires_at != 0 && license_expires_at < candidate {
        license_expires_at
    } else {
        candidate
    }
}

async fn client_deactivate(
    State(state): State<AppState>,
    Json(req): Json<ClientHeartbeatRequest>,
) -> Result<StatusCode, ApiError> {
    let hwid = Hwid::parse_hex(&req.hwid)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "INVALID_HWID", e))?;
    let now = current_unix_timestamp();

    let payload = LicenseVerifier::new(state.keypair.public_key_bytes(), &req.product_id)
        .with_expected_hwid(hwid)
        .with_current_time(now)
        .verify_armored(&req.armored_license)?;

    let hwid_norm = hwid.to_display_string();
    state
        .store
        .deactivate_seat(payload.license_id, &hwid_norm, "client", now)?;
    Ok(StatusCode::NO_CONTENT)
}
