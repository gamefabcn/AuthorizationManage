//! SQLite storage layer for licenses, device seat activations, CRL sequence, and audit logs.

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::path::Path;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct AuthStore {
    conn: Arc<Mutex<Connection>>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LicenseRecord {
    pub license_id: u64,
    pub product_id: String,
    pub licensee: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub max_seats: u32,
    pub features: u64,
    pub hwid_bound: Option<String>,
    pub revoked: bool,
    pub revoked_reason: Option<String>,
    pub active_seats: u32,
    pub armored_license: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ActivationRecord {
    pub license_id: u64,
    pub hwid: String,
    pub machine_name: String,
    pub activated_at: u64,
    pub last_heartbeat: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuditLogRecord {
    pub id: i64,
    pub timestamp: u64,
    pub action: String,
    pub license_id: Option<u64>,
    pub hwid: Option<String>,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProductKeyRecord {
    pub product_id: String,
    pub updated_at: u64,
}

#[derive(Debug)]
pub enum StoreError {
    Sql(rusqlite::Error),
    NotFound,
    AlreadyRevoked,
    SeatLimitExceeded { used: u32, max_seats: u32 },
    SeatNotActivated,
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Sql(e) => write!(f, "database error: {}", e),
            StoreError::NotFound => write!(f, "record not found"),
            StoreError::AlreadyRevoked => write!(f, "license is already revoked"),
            StoreError::SeatLimitExceeded { used, max_seats } => write!(
                f,
                "seat quota exceeded ({} / {} seats already active)",
                used, max_seats
            ),
            StoreError::SeatNotActivated => write!(f, "device HWID is not activated for this license"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        StoreError::Sql(e)
    }
}

impl AuthStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            "
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                val INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO meta (key, val) VALUES ('crl_sequence', 1);
            INSERT OR IGNORE INTO meta (key, val) VALUES ('next_license_id', 10000);

            CREATE TABLE IF NOT EXISTS licenses (
                license_id INTEGER PRIMARY KEY,
                product_id TEXT NOT NULL,
                licensee TEXT NOT NULL,
                issued_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                max_seats INTEGER NOT NULL,
                features INTEGER NOT NULL,
                hwid_bound TEXT,
                revoked INTEGER NOT NULL DEFAULT 0,
                revoked_reason TEXT,
                armored_license TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS activations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                license_id INTEGER NOT NULL,
                hwid TEXT NOT NULL,
                machine_name TEXT NOT NULL DEFAULT '',
                activated_at INTEGER NOT NULL,
                last_heartbeat INTEGER NOT NULL,
                UNIQUE(license_id, hwid),
                FOREIGN KEY(license_id) REFERENCES licenses(license_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS product_keys (
                product_id TEXT PRIMARY KEY,
                vm_key_hex TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                action TEXT NOT NULL,
                license_id INTEGER,
                hwid TEXT,
                detail TEXT NOT NULL
            );
            ",
        )?;
        Ok(())
    }

    pub fn allocate_license_id(&self) -> Result<u64, StoreError> {
        let conn = self.conn.lock().unwrap();
        let next: i64 = conn.query_row(
            "SELECT val FROM meta WHERE key = 'next_license_id'",
            [],
            |r| r.get(0),
        )?;
        conn.execute(
            "UPDATE meta SET val = ?1 WHERE key = 'next_license_id'",
            params![next + 1],
        )?;
        Ok(next as u64)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert_license(
        &self,
        license_id: u64,
        product_id: &str,
        licensee: &str,
        issued_at: u64,
        expires_at: u64,
        max_seats: u32,
        features: u64,
        hwid_bound: Option<&str>,
        armored_license: &str,
        now: u64,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO licenses (license_id, product_id, licensee, issued_at, expires_at, max_seats, features, hwid_bound, revoked, armored_license)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9)",
            params![
                license_id as i64,
                product_id,
                licensee,
                issued_at as i64,
                expires_at as i64,
                max_seats as i64,
                features as i64,
                hwid_bound,
                armored_license
            ],
        )?;
        write_audit(
            &conn,
            now,
            "ISSUE",
            Some(license_id),
            hwid_bound,
            &format!("product={} licensee={} seats={}", product_id, licensee, max_seats),
        )?;
        Ok(())
    }

    pub fn list_licenses(&self) -> Result<Vec<LicenseRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT l.license_id, l.product_id, l.licensee, l.issued_at, l.expires_at,
                    l.max_seats, l.features, l.hwid_bound, l.revoked, l.revoked_reason,
                    l.armored_license,
                    (SELECT COUNT(*) FROM activations a WHERE a.license_id = l.license_id) AS active_seats
             FROM licenses l
             ORDER BY l.license_id DESC",
        )?;
        let rows = stmt.query_map([], map_license_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_license(&self, license_id: u64) -> Result<Option<LicenseRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT l.license_id, l.product_id, l.licensee, l.issued_at, l.expires_at,
                    l.max_seats, l.features, l.hwid_bound, l.revoked, l.revoked_reason,
                    l.armored_license,
                    (SELECT COUNT(*) FROM activations a WHERE a.license_id = l.license_id) AS active_seats
             FROM licenses l
             WHERE l.license_id = ?1",
        )?;
        Ok(stmt
            .query_row(params![license_id as i64], map_license_row)
            .optional()?)
    }

    pub fn revoke_license(
        &self,
        license_id: u64,
        reason: &str,
        now: u64,
    ) -> Result<u64, StoreError> {
        let conn = self.conn.lock().unwrap();
        let current: Option<i64> = conn
            .query_row(
                "SELECT revoked FROM licenses WHERE license_id = ?1",
                params![license_id as i64],
                |r| r.get(0),
            )
            .optional()?;
        match current {
            None => return Err(StoreError::NotFound),
            Some(1) => return Err(StoreError::AlreadyRevoked),
            _ => {}
        }

        conn.execute(
            "UPDATE licenses SET revoked = 1, revoked_reason = ?2 WHERE license_id = ?1",
            params![license_id as i64, reason],
        )?;
        conn.execute(
            "UPDATE meta SET val = val + 1 WHERE key = 'crl_sequence'",
            [],
        )?;
        let new_seq: i64 = conn.query_row(
            "SELECT val FROM meta WHERE key = 'crl_sequence'",
            [],
            |r| r.get(0),
        )?;
        write_audit(&conn, now, "REVOKE", Some(license_id), None, reason)?;
        Ok(new_seq as u64)
    }

    pub fn get_crl_state(&self) -> Result<(u64, Vec<u64>), StoreError> {
        let conn = self.conn.lock().unwrap();
        let seq: i64 = conn.query_row(
            "SELECT val FROM meta WHERE key = 'crl_sequence'",
            [],
            |r| r.get(0),
        )?;
        let mut stmt =
            conn.prepare("SELECT license_id FROM licenses WHERE revoked = 1 ORDER BY license_id ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, i64>(0))?;
        let mut ids = Vec::new();
        for id in rows {
            ids.push(id? as u64);
        }
        Ok((seq as u64, ids))
    }

    /// Activates or refreshes a seat for `(license_id, hwid)` enforcing `max_seats`.
    pub fn activate_seat(
        &self,
        license_id: u64,
        max_seats: u32,
        hwid: &str,
        machine_name: &str,
        now: u64,
    ) -> Result<u32, StoreError> {
        let conn = self.conn.lock().unwrap();

        let exists: Option<i64> = conn
            .query_row(
                "SELECT id FROM activations WHERE license_id = ?1 AND hwid = ?2",
                params![license_id as i64, hwid],
                |r| r.get(0),
            )
            .optional()?;

        if exists.is_some() {
            conn.execute(
                "UPDATE activations SET last_heartbeat = ?3, machine_name = ?4 WHERE license_id = ?1 AND hwid = ?2",
                params![license_id as i64, hwid, now as i64, machine_name],
            )?;
        } else {
            let used: i64 = conn.query_row(
                "SELECT COUNT(*) FROM activations WHERE license_id = ?1",
                params![license_id as i64],
                |r| r.get(0),
            )?;
            if used as u32 >= max_seats {
                return Err(StoreError::SeatLimitExceeded {
                    used: used as u32,
                    max_seats,
                });
            }
            conn.execute(
                "INSERT INTO activations (license_id, hwid, machine_name, activated_at, last_heartbeat)
                 VALUES (?1, ?2, ?3, ?4, ?4)",
                params![license_id as i64, hwid, machine_name, now as i64],
            )?;
            write_audit(
                &conn,
                now,
                "ACTIVATE",
                Some(license_id),
                Some(hwid),
                &format!("machine={}", machine_name),
            )?;
        }

        let used_after: i64 = conn.query_row(
            "SELECT COUNT(*) FROM activations WHERE license_id = ?1",
            params![license_id as i64],
            |r| r.get(0),
        )?;
        Ok(used_after as u32)
    }

    pub fn heartbeat_seat(
        &self,
        license_id: u64,
        hwid: &str,
        now: u64,
    ) -> Result<u32, StoreError> {
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "UPDATE activations SET last_heartbeat = ?3 WHERE license_id = ?1 AND hwid = ?2",
            params![license_id as i64, hwid, now as i64],
        )?;
        if updated == 0 {
            return Err(StoreError::SeatNotActivated);
        }
        let used: i64 = conn.query_row(
            "SELECT COUNT(*) FROM activations WHERE license_id = ?1",
            params![license_id as i64],
            |r| r.get(0),
        )?;
        Ok(used as u32)
    }

    pub fn deactivate_seat(
        &self,
        license_id: u64,
        hwid: &str,
        actor: &str,
        now: u64,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        let deleted = conn.execute(
            "DELETE FROM activations WHERE license_id = ?1 AND hwid = ?2",
            params![license_id as i64, hwid],
        )?;
        if deleted == 0 {
            return Err(StoreError::SeatNotActivated);
        }
        write_audit(
            &conn,
            now,
            "DEACTIVATE",
            Some(license_id),
            Some(hwid),
            &format!("actor={}", actor),
        )?;
        Ok(())
    }

    pub fn list_activations(&self, license_id: u64) -> Result<Vec<ActivationRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT license_id, hwid, machine_name, activated_at, last_heartbeat
             FROM activations WHERE license_id = ?1 ORDER BY activated_at ASC",
        )?;
        let rows = stmt.query_map(params![license_id as i64], |r| {
            Ok(ActivationRecord {
                license_id: r.get::<_, i64>(0)? as u64,
                hwid: r.get(1)?,
                machine_name: r.get(2)?,
                activated_at: r.get::<_, i64>(3)? as u64,
                last_heartbeat: r.get::<_, i64>(4)? as u64,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_audit_logs(&self, license_id: u64, limit: u32) -> Result<Vec<AuditLogRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, timestamp, action, license_id, hwid, detail
             FROM audit_logs WHERE license_id = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![license_id as i64, limit as i64], |r| {
            Ok(AuditLogRecord {
                id: r.get(0)?,
                timestamp: r.get::<_, i64>(1)? as u64,
                action: r.get(2)?,
                license_id: r.get::<_, Option<i64>>(3)?.map(|v| v as u64),
                hwid: r.get(4)?,
                detail: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn upsert_product_vm_key(
        &self,
        product_id: &str,
        vm_key_hex: &str,
        now: u64,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO product_keys (product_id, vm_key_hex, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(product_id) DO UPDATE SET vm_key_hex = excluded.vm_key_hex, updated_at = excluded.updated_at",
            params![product_id, vm_key_hex, now as i64],
        )?;
        write_audit(
            &conn,
            now,
            "SET_VM_KEY",
            None,
            None,
            &format!("product={}", product_id),
        )?;
        Ok(())
    }

    pub fn get_product_vm_key(&self, product_id: &str) -> Result<Option<String>, StoreError> {
        let conn = self.conn.lock().unwrap();
        Ok(conn
            .query_row(
                "SELECT vm_key_hex FROM product_keys WHERE product_id = ?1",
                params![product_id],
                |r| r.get::<_, String>(0),
            )
            .optional()?)
    }

    pub fn list_product_keys(&self) -> Result<Vec<ProductKeyRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT product_id, updated_at FROM product_keys ORDER BY product_id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ProductKeyRecord {
                product_id: r.get(0)?,
                updated_at: r.get::<_, i64>(1)? as u64,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

fn map_license_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<LicenseRecord> {
    Ok(LicenseRecord {
        license_id: r.get::<_, i64>(0)? as u64,
        product_id: r.get(1)?,
        licensee: r.get(2)?,
        issued_at: r.get::<_, i64>(3)? as u64,
        expires_at: r.get::<_, i64>(4)? as u64,
        max_seats: r.get::<_, i64>(5)? as u32,
        features: r.get::<_, i64>(6)? as u64,
        hwid_bound: r.get(7)?,
        revoked: r.get::<_, i64>(8)? != 0,
        revoked_reason: r.get(9)?,
        armored_license: r.get(10)?,
        active_seats: r.get::<_, i64>(11)? as u32,
    })
}

fn write_audit(
    conn: &Connection,
    timestamp: u64,
    action: &str,
    license_id: Option<u64>,
    hwid: Option<&str>,
    detail: &str,
) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO audit_logs (timestamp, action, license_id, hwid, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![timestamp as i64, action, license_id.map(|v| v as i64), hwid, detail],
    )?;
    Ok(())
}
