pub mod api;
pub mod db;
pub mod security;

#[cfg(test)]
mod tests {
    use super::api::{build_router, build_router_with_rate_limit, AppState};
    use super::db::AuthStore;
    use super::security::RateLimitConfig;
    use aegis_license::{
        parse_nonce_16, HardwareSignals, Hwid, LicenseError, LicenseVerifier, SignedCrl,
        SignedReceipt, VendorKeyPair,
    };
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use serde_json::{json, Value};
    use std::sync::Arc;
    use tower::ServiceExt;

    async fn send_json(
        app: &axum::Router,
        method: &str,
        uri: &str,
        bearer: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(tok) = bearer {
            builder = builder.header("Authorization", format!("Bearer {}", tok));
        }
        let req = if let Some(b) = body {
            builder
                .header("Content-Type", "application/json")
                .body(Body::from(b.to_string()))
                .unwrap()
        } else {
            builder.body(Body::empty()).unwrap()
        };

        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let val = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::String(
                String::from_utf8_lossy(&bytes).into_owned(),
            ))
        };
        (status, val)
    }

    fn fake_hwid(tag: &str) -> String {
        Hwid::from_signals(&HardwareSignals {
            cpu_vendor: "GenuineIntel".into(),
            cpu_brand: "Xeon".into(),
            machine_id: tag.into(),
            board_uuid: format!("board-{}", tag),
            disk_serial: format!("disk-{}", tag),
            hostname: tag.into(),
        })
        .to_display_string()
    }

    #[tokio::test]
    async fn test_full_online_licensing_seat_and_crl_lifecycle() {
        let store = AuthStore::open_in_memory().unwrap();
        let kp = Arc::new(VendorKeyPair::generate());
        let pub_bytes = kp.public_key_bytes();
        let admin_tok = "super-secret-admin-token";

        let app = build_router(AppState {
            store,
            keypair: kp,
            admin_token: Arc::new(admin_tok.into()),
        });

        // 1. Health endpoint works without auth
        let (st, health) = send_json(&app, "GET", "/health", None, None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(health["status"], "ok");

        // 2. Admin endpoint rejects missing/bad Bearer token
        let (st, _) = send_json(&app, "GET", "/api/v1/admin/licenses", None, None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        // 3. Admin issues a 2-seat floating license
        let (st, issued) = send_json(
            &app,
            "POST",
            "/api/v1/admin/licenses",
            Some(admin_tok),
            Some(json!({
                "product_id": "com.acme.pro.x64",
                "licensee": "Acme Corp",
                "days": 30,
                "max_seats": 2,
                "features": 7
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let lic_id = issued["license_id"].as_u64().unwrap();
        let armored = issued["armored_license"].as_str().unwrap().to_owned();

        let hw1 = fake_hwid("pc-1");
        let hw2 = fake_hwid("pc-2");
        let hw3 = fake_hwid("pc-3");

        // 4. Activate seat 1 & seat 2 -> OK; seat 3 -> 409 SEAT_LIMIT_EXCEEDED
        let (st, r1) = send_json(
            &app,
            "POST",
            "/api/v1/client/activate",
            None,
            Some(json!({
                "product_id": "com.acme.pro.x64",
                "armored_license": armored,
                "hwid": hw1,
                "machine_name": "DEV-WIN11-A"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(r1["seats_used"], 1);

        let (st, r2) = send_json(
            &app,
            "POST",
            "/api/v1/client/activate",
            None,
            Some(json!({
                "product_id": "com.acme.pro.x64",
                "armored_license": armored,
                "hwid": hw2,
                "machine_name": "DEV-WIN11-B"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(r2["seats_used"], 2);

        let (st, r3) = send_json(
            &app,
            "POST",
            "/api/v1/client/activate",
            None,
            Some(json!({
                "product_id": "com.acme.pro.x64",
                "armored_license": armored,
                "hwid": hw3,
                "machine_name": "DEV-WIN11-C"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);
        assert_eq!(r3["error"], "SEAT_LIMIT_EXCEEDED");

        // 5. Heartbeat on seat 1 succeeds; heartbeat on unactivated seat 3 fails
        let (st, _) = send_json(
            &app,
            "POST",
            "/api/v1/client/heartbeat",
            None,
            Some(json!({
                "product_id": "com.acme.pro.x64",
                "armored_license": armored,
                "hwid": hw1
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _) = send_json(
            &app,
            "POST",
            "/api/v1/client/heartbeat",
            None,
            Some(json!({
                "product_id": "com.acme.pro.x64",
                "armored_license": armored,
                "hwid": hw3
            })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // 6. Client deactivates seat 1 -> seat 3 can now activate!
        let (st, _) = send_json(
            &app,
            "POST",
            "/api/v1/client/deactivate",
            None,
            Some(json!({
                "product_id": "com.acme.pro.x64",
                "armored_license": armored,
                "hwid": hw1
            })),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        let (st, r3_ok) = send_json(
            &app,
            "POST",
            "/api/v1/client/activate",
            None,
            Some(json!({
                "product_id": "com.acme.pro.x64",
                "armored_license": armored,
                "hwid": hw3,
                "machine_name": "DEV-WIN11-C"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(r3_ok["seats_used"], 2);

        // 7. Admin revokes license -> heartbeat immediately fails & Signed CRL includes lic_id
        let (st, rev) = send_json(
            &app,
            "POST",
            &format!("/api/v1/admin/licenses/{}/revoke", lic_id),
            Some(admin_tok),
            Some(json!({ "reason": "chargeback" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(rev["crl_sequence"], 2);

        let (st, hb_rev) = send_json(
            &app,
            "POST",
            "/api/v1/client/heartbeat",
            None,
            Some(json!({
                "product_id": "com.acme.pro.x64",
                "armored_license": armored,
                "hwid": hw3
            })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(hb_rev["error"], "LICENSE_REVOKED");

        // 8. Fetch Signed CRL and verify it works offline in LicenseVerifier
        let (st, crl_json) = send_json(&app, "GET", "/api/v1/crl", None, None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(crl_json["sequence"], 2);
        assert_eq!(crl_json["revoked_count"], 1);

        let signed_crl = SignedCrl::from_armored(crl_json["armored_crl"].as_str().unwrap()).unwrap();
        let offline_verifier = LicenseVerifier::new(pub_bytes, "com.acme.pro.x64")
            .with_signed_crl(&signed_crl, Some(2))
            .expect("Signed CRL signature must verify");
        assert_eq!(
            offline_verifier.verify_armored(&armored),
            Err(LicenseError::Revoked { license_id: lic_id })
        );
    }

    #[tokio::test]
    async fn test_web_console_assets_served() {
        let store = AuthStore::open_in_memory().unwrap();
        let app = build_router(AppState {
            store,
            keypair: Arc::new(VendorKeyPair::generate()),
            admin_token: Arc::new("tok".into()),
        });

        for (uri, expected_ct, needle) in [
            ("/", "text/html", "Aegis Authorization Console"),
            ("/assets/styles.css", "text/css", "--bg-canvas"),
            ("/assets/app.js", "application/javascript", "/api/v1/admin/licenses"),
        ] {
            let resp = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "route {} failed", uri);
            let ct = resp
                .headers()
                .get("content-type")
                .unwrap()
                .to_str()
                .unwrap();
            assert!(ct.contains(expected_ct), "unexpected content-type {}", ct);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            let text = String::from_utf8(body.to_vec()).unwrap();
            assert!(text.contains(needle), "missing {} in {}", needle, uri);
        }
    }

    #[tokio::test]
    async fn test_signed_receipt_and_online_vm_key_delivery() {
        let store = AuthStore::open_in_memory().unwrap();
        let kp = Arc::new(VendorKeyPair::generate());
        let pub_bytes = kp.public_key_bytes();
        let admin_tok = "admin-secret";
        let app = build_router(AppState {
            store,
            keypair: kp,
            admin_token: Arc::new(admin_tok.into()),
        });

        let vm_key_hex = "00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f";
        let (st, _) = send_json(
            &app,
            "PUT",
            "/api/v1/admin/products/com.acme.vm.x64/vm-key",
            Some(admin_tok),
            Some(json!({ "vm_key": vm_key_hex })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, issued) = send_json(
            &app,
            "POST",
            "/api/v1/admin/licenses",
            Some(admin_tok),
            Some(json!({
                "product_id": "com.acme.vm.x64",
                "licensee": "VM Customer",
                "days": 30,
                "max_seats": 1,
                "features": 15
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let armored = issued["armored_license"].as_str().unwrap().to_owned();

        let hw_str = fake_hwid("vm-pc-1");
        let hw_bytes = Hwid::parse_hex(&hw_str).unwrap().0;
        let nonce_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let nonce_bytes = parse_nonce_16(nonce_hex).unwrap();

        let (st, act) = send_json(
            &app,
            "POST",
            "/api/v1/client/activate",
            None,
            Some(json!({
                "product_id": "com.acme.vm.x64",
                "armored_license": armored,
                "hwid": hw_str,
                "machine_name": "WIN11-VM-HOST",
                "client_nonce": nonce_hex
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(act["has_vm_key"], true);

        let receipt_b64 = act["signed_receipt"].as_str().unwrap();
        let receipt = SignedReceipt::from_base64(receipt_b64).expect("decode receipt failed");
        let verified = receipt
            .verify(&pub_bytes, "com.acme.vm.x64", &hw_bytes, &nonce_bytes, None)
            .expect("Ed25519 receipt verification failed");
        let recovered = verified.unmask_vm_key().expect("missing VM key in receipt");
        let recovered_hex: String = recovered.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(recovered_hex, vm_key_hex);
    }

    #[tokio::test]
    async fn test_rate_limiting_and_security_headers() {
        let store = AuthStore::open_in_memory().unwrap();
        let app = build_router_with_rate_limit(
            AppState {
                store,
                keypair: Arc::new(VendorKeyPair::generate()),
                admin_token: Arc::new("tok".into()),
            },
            RateLimitConfig {
                window: std::time::Duration::from_secs(60),
                admin_max_requests: 2,
                client_max_requests: 10,
            },
        );

        // First 2 admin requests hit handler (401 unauthorized), 3rd is rate-limited (429)
        for expected in [
            StatusCode::UNAUTHORIZED,
            StatusCode::UNAUTHORIZED,
            StatusCode::TOO_MANY_REQUESTS,
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/v1/admin/licenses")
                        .header("x-forwarded-for", "203.0.113.10")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), expected);
            assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
            assert_eq!(resp.headers().get("x-content-type-options").unwrap(), "nosniff");
            assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
            if expected == StatusCode::TOO_MANY_REQUESTS {
                assert!(resp.headers().get("retry-after").is_some());
            }
        }
    }
}
