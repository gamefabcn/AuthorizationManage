pub mod api;
pub mod db;

#[cfg(test)]
mod tests {
    use super::api::{build_router, AppState};
    use super::db::AuthStore;
    use aegis_license::{HardwareSignals, Hwid, LicenseError, LicenseVerifier, SignedCrl, VendorKeyPair};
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
}
