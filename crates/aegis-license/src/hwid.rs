//! Multi-dimensional 32-byte Hardware Fingerprint (HWID) with component-level tolerance matching.
//!
//! Layout of the 32-byte `Hwid` (4 independent 64-bit domain-separated SHA-256 slots):
//! - `bytes[0..8]`   : CPU component (`cpu_vendor` + `cpu_brand` via x86-64 CPUID)
//! - `bytes[8..16]`  : OS Machine GUID (Windows Registry `MachineGuid` / Linux `/etc/machine-id`)
//! - `bytes[16..24]` : Motherboard / SMBIOS UUID (Windows `Win32_ComputerSystemProduct` / Linux DMI)
//! - `bytes[24..32]` : System Disk / Volume Serial (Windows `vol C:` / Linux hostname + root FS)
//!
//! This preserves the exact 32-byte binary ABI while enabling both strict (`4/4`) and
//! hardware-upgrade-tolerant (`3/4` or `2/4`) matching.

use sha2::{Digest, Sha256};

const DOMAIN_CPU: &[u8] = b"AEGIS-HWID-CPU-V2";
const DOMAIN_OS: &[u8] = b"AEGIS-HWID-OS-V2";
const DOMAIN_BOARD: &[u8] = b"AEGIS-HWID-BOARD-V2";
const DOMAIN_DISK: &[u8] = b"AEGIS-HWID-DISK-V2";

pub const HWID_COMPONENT_COUNT: u8 = 4;

/// Four independent machine hardware dimensions hashed into 4 × 8-byte slots of `Hwid`.
#[derive(Clone, Debug, Default)]
pub struct HardwareSignals {
    pub cpu_vendor: String,
    pub cpu_brand: String,
    pub machine_id: String,
    pub board_uuid: String,
    pub disk_serial: String,
    /// Legacy/fallback field retained for ergonomics if `disk_serial` is empty.
    pub hostname: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Hwid(pub [u8; 32]);

fn hash_slot_8(domain: &[u8], parts: &[&str]) -> [u8; 8] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    for p in parts {
        let t = p.trim();
        hasher.update(&(t.len() as u32).to_le_bytes());
        hasher.update(t.as_bytes());
    }
    let digest = hasher.finalize();
    let mut slot = [0u8; 8];
    slot.copy_from_slice(&digest[0..8]);
    slot
}

impl Hwid {
    /// Computes a 4-component 32-byte HWID from normalized hardware signals.
    pub fn from_signals(signals: &HardwareSignals) -> Self {
        let cpu_slot = hash_slot_8(DOMAIN_CPU, &[&signals.cpu_vendor, &signals.cpu_brand]);
        let os_slot = hash_slot_8(DOMAIN_OS, &[&signals.machine_id]);
        let board_slot = hash_slot_8(DOMAIN_BOARD, &[&signals.board_uuid]);
        let disk_sig = if !signals.disk_serial.trim().is_empty() {
            signals.disk_serial.as_str()
        } else {
            signals.hostname.as_str()
        };
        let disk_slot = hash_slot_8(DOMAIN_DISK, &[disk_sig]);

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&cpu_slot);
        out[8..16].copy_from_slice(&os_slot);
        out[16..24].copy_from_slice(&board_slot);
        out[24..32].copy_from_slice(&disk_slot);
        Hwid(out)
    }

    /// Returns how many of the 4 independent 64-bit hardware slots match (`0..=4`) in constant time.
    pub fn matching_components(&self, other: &Hwid) -> u8 {
        let mut matched = 0u8;
        for slot in 0..4 {
            let start = slot * 8;
            let mut diff = 0u8;
            for i in 0..8 {
                diff |= self.0[start + i] ^ other.0[start + i];
            }
            if diff == 0 {
                matched += 1;
            }
        }
        matched
    }

    /// Returns true if at least `min_matches` (`1..=4`) hardware components match.
    pub fn matches_with_tolerance(&self, other: &Hwid, min_matches: u8) -> bool {
        let required = min_matches.clamp(1, HWID_COMPONENT_COUNT);
        self.matching_components(other) >= required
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

/// Collects local machine hardware signals across all 4 dimensions and returns `Hwid`.
pub fn collect_local_hwid() -> Hwid {
    let signals = collect_local_signals();
    Hwid::from_signals(&signals)
}

pub fn collect_local_signals() -> HardwareSignals {
    let (cpu_vendor, cpu_brand) = read_x86_cpuid();
    let machine_id = read_os_machine_id();
    let board_uuid = read_board_uuid();
    let disk_serial = read_disk_serial();
    let hostname = read_hostname();
    HardwareSignals {
        cpu_vendor,
        cpu_brand,
        machine_id,
        board_uuid,
        disk_serial,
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
    for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Ok(content) = std::fs::read_to_string(path) {
            let t = content.trim();
            if !t.is_empty() {
                return t.to_owned();
            }
        }
    }
    String::new()
}

#[cfg(target_os = "linux")]
fn read_board_uuid() -> String {
    for path in [
        "/sys/class/dmi/id/product_uuid",
        "/sys/class/dmi/id/board_serial",
        "/sys/class/dmi/id/product_name",
    ] {
        if let Ok(content) = std::fs::read_to_string(path) {
            let t = content.trim();
            if !t.is_empty() {
                return t.to_owned();
            }
        }
    }
    String::new()
}

#[cfg(target_os = "linux")]
fn read_disk_serial() -> String {
    // Try stable block device UUIDs or fallback to hostname
    if let Ok(entries) = std::fs::read_dir("/dev/disk/by-uuid") {
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        names.sort();
        if let Some(first) = names.first() {
            return first.clone();
        }
    }
    read_hostname()
}

#[cfg(target_os = "windows")]
fn read_os_machine_id() -> String {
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

#[cfg(target_os = "windows")]
fn read_board_uuid() -> String {
    // Query SMBIOS UUID via PowerShell CIM (works on modern Windows 10/11 where wmic may be absent)
    if let Ok(out) = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-CimInstance Win32_ComputerSystemProduct).UUID",
        ])
        .output()
    {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if !s.is_empty() {
                return s;
            }
        }
    }
    // Fallback to wmic on older Windows installations
    if let Ok(out) = std::process::Command::new("wmic")
        .args(["csproduct", "get", "uuid"])
        .output()
    {
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines().skip(1) {
                let t = line.trim();
                if !t.is_empty() {
                    return t.to_owned();
                }
            }
        }
    }
    String::new()
}

#[cfg(target_os = "windows")]
fn read_disk_serial() -> String {
    // Query system volume C: serial number via cmd /C vol C:
    if let Ok(out) = std::process::Command::new("cmd")
        .args(["/C", "vol", "C:"])
        .output()
    {
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if let Some(serial) = line.split_whitespace().last() {
                    if serial.len() == 9 && serial.as_bytes()[4] == b'-' {
                        return serial.to_owned();
                    }
                }
            }
        }
    }
    read_hostname()
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn read_os_machine_id() -> String {
    String::new()
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn read_board_uuid() -> String {
    String::new()
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn read_disk_serial() -> String {
    read_hostname()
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
