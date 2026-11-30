//! Deterministic SHA-256 Hardware Fingerprint (HWID) collection and parsing.

use sha2::{Digest, Sha256};

const HWID_DOMAIN: &[u8] = b"AEGIS-HWID-V1";

/// Structured machine hardware signals hashed into a 32-byte HWID.
#[derive(Clone, Debug, Default)]
pub struct HardwareSignals {
    pub cpu_vendor: String,
    pub cpu_brand: String,
    pub machine_id: String,
    pub hostname: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Hwid(pub [u8; 32]);

impl Hwid {
    /// Computes a domain-separated SHA-256 HWID from normalized hardware signals.
    pub fn from_signals(signals: &HardwareSignals) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(HWID_DOMAIN);
        for field in [
            signals.cpu_vendor.trim(),
            signals.cpu_brand.trim(),
            signals.machine_id.trim(),
            signals.hostname.trim(),
        ] {
            hasher.update(&(field.len() as u32).to_le_bytes());
            hasher.update(field.as_bytes());
        }
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Hwid(out)
    }

    /// Formats as lowercase hex grouped by 8 characters (`xxxxxxxx-xxxxxxxx-...`).
    pub fn to_display_string(&self) -> String {
        let mut s = String::with_capacity(64 + 7);
        for (i, b) in self.0.iter().enumerate() {
            if i > 0 && i % 4 == 0 {
                s.push('-');
            }
            s.push_str(&format!("{:02x}", b));
        }
        s
    }

    /// Parses either plain 64-char hex or hyphen-grouped hex into an `Hwid`.
    pub fn parse_hex(input: &str) -> Result<Self, String> {
        let clean: String = input
            .chars()
            .filter(|c| !c.is_ascii_whitespace() && *c != '-')
            .collect();
        if clean.len() != 64 {
            return Err(format!(
                "expected 64 hex characters for HWID, got {}",
                clean.len()
            ));
        }
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
                .map_err(|_| format!("invalid hex byte at offset {}", i * 2))?;
        }
        Ok(Hwid(out))
    }
}

impl std::fmt::Display for Hwid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_display_string())
    }
}

impl std::fmt::Debug for Hwid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Hwid({})", self.to_display_string())
    }
}

/// Collects local machine hardware signals (x86-64 CPUID + OS machine identifier) and returns `Hwid`.
pub fn collect_local_hwid() -> Hwid {
    let signals = collect_local_signals();
    Hwid::from_signals(&signals)
}

pub fn collect_local_signals() -> HardwareSignals {
    let (cpu_vendor, cpu_brand) = read_x86_cpuid();
    let machine_id = read_os_machine_id();
    let hostname = read_hostname();
    HardwareSignals {
        cpu_vendor,
        cpu_brand,
        machine_id,
        hostname,
    }
}

#[cfg(target_arch = "x86_64")]
fn read_x86_cpuid() -> (String, String) {
    use core::arch::x86_64::__cpuid;
    let res0 = __cpuid(0);
    let mut vendor = [0u8; 12];
    vendor[0..4].copy_from_slice(&res0.ebx.to_le_bytes());
    vendor[4..8].copy_from_slice(&res0.edx.to_le_bytes());
    vendor[8..12].copy_from_slice(&res0.ecx.to_le_bytes());
    let vendor_str = String::from_utf8_lossy(&vendor).trim().to_owned();

    let ext_max = __cpuid(0x8000_0000).eax;
    let brand_str = if ext_max >= 0x8000_0004 {
        let mut brand = [0u8; 48];
        for (i, leaf) in [0x8000_0002u32, 0x8000_0003, 0x8000_0004].iter().enumerate() {
            let r = __cpuid(*leaf);
            let off = i * 16;
            brand[off..off + 4].copy_from_slice(&r.eax.to_le_bytes());
            brand[off + 4..off + 8].copy_from_slice(&r.ebx.to_le_bytes());
            brand[off + 8..off + 12].copy_from_slice(&r.ecx.to_le_bytes());
            brand[off + 12..off + 16].copy_from_slice(&r.edx.to_le_bytes());
        }
        let nul = brand.iter().position(|&b| b == 0).unwrap_or(brand.len());
        String::from_utf8_lossy(&brand[..nul]).trim().to_owned()
    } else {
        String::new()
    };

    (vendor_str, brand_str)
}

#[cfg(not(target_arch = "x86_64"))]
fn read_x86_cpuid() -> (String, String) {
    ("non-x86_64".to_owned(), String::new())
}

#[cfg(target_os = "linux")]
fn read_os_machine_id() -> String {
    for path in ["/etc/machine-id", "/var/lib/dbus/machine-id", "/sys/class/dmi/id/product_uuid"] {
        if let Ok(content) = std::fs::read_to_string(path) {
            let t = content.trim();
            if !t.is_empty() {
                return t.to_owned();
            }
        }
    }
    String::new()
}

#[cfg(target_os = "windows")]
fn read_os_machine_id() -> String {
    // Query HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid via reg.exe without extra crate bloat
    if let Ok(out) = std::process::Command::new("reg")
        .args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Cryptography",
            "/v",
            "MachineGuid",
        ])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if line.contains("MachineGuid") {
                    if let Some(val) = line.split_whitespace().last() {
                        return val.trim().to_owned();
                    }
                }
            }
        }
    }
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn read_os_machine_id() -> String {
    String::new()
}

fn read_hostname() -> String {
    #[cfg(target_os = "linux")]
    if let Ok(s) = std::fs::read_to_string("/etc/hostname") {
        let t = s.trim();
        if !t.is_empty() {
            return t.to_owned();
        }
    }
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_default()
}
