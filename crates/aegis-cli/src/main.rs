use aegis_common::crypto::chacha20_apply;
use aegis_license::{
    collect_local_hwid, collect_local_signals, current_unix_timestamp, decode_key_32, Hwid,
    LicensePayload, LicenseVerifier, SignedCrl, SignedLicense, VendorKeyPair, LICENSE_VERSION,
};
use aegis_pe::{analyze_pe64_deep, parse_pe64, DeepPeReport, FindingSeverity};
use aegis_vm::{compiler, lifter, obfuscate, scanner};
use aegis_vm_runtime::{execute_win64_call, AvmPackage};
use clap::{Parser, Subcommand};
use rand::Rng;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

#[derive(Parser)]
#[command(
    name = "aegis-pack",
    version,
    about = "Rust x64 PE32+ analyzer, L3 VM bytecode compiler/runtime, and Ed25519 Authorization Manager"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect a Windows x64 EXE/DLL (deep directories, entropy, compatibility findings, VM markers)
    Inspect {
        /// Path to the PE32+ EXE or DLL
        input: PathBuf,
        /// Show detailed imported functions, exported symbols, TLS callbacks, and LoadConfig fields
        #[arg(long)]
        deep: bool,
        /// Output full machine-readable JSON diagnostic report
        #[arg(long)]
        json: bool,
        /// Optional file path to write JSON diagnostic report
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Scan AEGIS_VM_START/END markers, lift x64 code to VM IR, optionally obfuscate, and emit .avm packages
    VmCompile {
        /// Path to the PE32+ EXE or DLL compiled with aegis-sdk markers
        input: PathBuf,
        /// Apply constant splitting and basic-block shuffling obfuscation passes
        #[arg(long)]
        obfuscate: bool,
        /// Optional output path to write the first compiled .avm package
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Optional output path to write the 32-byte ChaCha20 key (hex)
        #[arg(long)]
        key_out: Option<PathBuf>,
    },
    /// Execute a compiled .avm bytecode package in aegis-vm-runtime (Windows x64 calling convention)
    VmRun {
        /// Path to .avm package file
        package: PathBuf,
        /// Path to 32-byte key file (hex/base64) or raw key string
        #[arg(long)]
        key: String,
        /// Argument 0 (RCX) in decimal or 0x hex
        #[arg(long, default_value = "0")]
        arg0: String,
        /// Argument 1 (RDX) in decimal or 0x hex
        #[arg(long, default_value = "0")]
        arg1: String,
        /// Argument 2 (R8) in decimal or 0x hex
        #[arg(long, default_value = "0")]
        arg2: String,
        /// Argument 3 (R9) in decimal or 0x hex
        #[arg(long, default_value = "0")]
        arg3: String,
    },
    /// Manage Ed25519 vendor keys, machine HWIDs, and software licenses
    License {
        #[command(subcommand)]
        action: LicenseAction,
    },
}

#[derive(Subcommand)]
enum LicenseAction {
    /// Generate a new Ed25519 vendor keypair (private + public keys)
    Keygen {
        /// Directory where vendor_private.key and vendor_public.key will be saved
        #[arg(short, long, default_value = ".")]
        out_dir: PathBuf,
    },
    /// Compute and display the local machine's SHA-256 hardware fingerprint (HWID)
    Hwid {
        /// Also print raw collected hardware signal fields
        #[arg(long)]
        verbose: bool,
    },
    /// Issue a signed armored license file
    Issue {
        /// Path to vendor private key file (or raw base64/hex key string)
        #[arg(long)]
        private_key: String,
        /// Unique numeric license ID (used for tracking and revocation)
        #[arg(long, default_value_t = 1)]
        id: u64,
        /// Product identifier string (e.g. com.acme.app.x64)
        #[arg(long)]
        product: String,
        /// Customer / licensee name or email
        #[arg(long)]
        licensee: String,
        /// Validity period in days (ignored when --perpetual is set)
        #[arg(long, default_value_t = 365)]
        days: u64,
        /// Issue a perpetual (non-expiring) license
        #[arg(long)]
        perpetual: bool,
        /// Maximum seat quota
        #[arg(long, default_value_t = 1)]
        seats: u32,
        /// Feature bitmask in decimal or 0x hex (e.g. 0x0F)
        #[arg(long, default_value = "0x1")]
        features: String,
        /// Optional HWID hex string to lock this license to a specific machine
        #[arg(long)]
        hwid: Option<String>,
        /// Optional metadata pairs in key=value format (repeatable)
        #[arg(long = "meta")]
        metadata: Vec<String>,
        /// Output license file path
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Verify a signed license file against public key, product ID, HWID, and feature flags
    Verify {
        /// Path to vendor public key file (or raw base64/hex key string)
        #[arg(long)]
        public_key: String,
        /// Expected product identifier string
        #[arg(long)]
        product: String,
        /// Path to armored license file
        #[arg(short, long)]
        license: PathBuf,
        /// Optional override HWID hex (defaults to local machine HWID if license is HWID-bound)
        #[arg(long)]
        hwid: Option<String>,
        /// Minimum matching HWID hardware components out of 4 (4=exact, 3=tolerate 1 part change)
        #[arg(long, default_value_t = 4)]
        hwid_min_matches: u8,
        /// Required feature bitmask in decimal or 0x hex (e.g. 0x03)
        #[arg(long, default_value = "0")]
        require_features: String,
        /// Comma-separated revoked license IDs (e.g. 1001,1002)
        #[arg(long, default_value = "")]
        revoked: String,
        /// Optional path to an Ed25519-signed armored CRL file
        #[arg(long)]
        crl: Option<PathBuf>,
        /// Minimum acceptable CRL sequence number (prevents CRL rollback)
        #[arg(long)]
        min_crl_seq: Option<u64>,
        /// Persisted high-water Unix timestamp to detect system clock rollback
        #[arg(long)]
        last_seen: Option<u64>,
    },
    /// Issue an Ed25519-signed armored revocation list (Signed CRL) for offline clients
    IssueCrl {
        /// Path to vendor private key file (or raw base64/hex key string)
        #[arg(long)]
        private_key: String,
        /// Monotonic CRL sequence number
        #[arg(long, default_value_t = 1)]
        sequence: u64,
        /// Comma-separated license IDs to revoke (e.g. 1001,1002)
        #[arg(long, default_value = "")]
        revoked: String,
        /// Output CRL file path
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Decode and display fields of an armored license file (signature unverified unless verified)
    Inspect {
        /// Path to armored license file
        license: PathBuf,
    },
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Inspect {
            input,
            deep,
            json,
            output,
        } => cmd_inspect(&input, deep, json, output.as_deref()),
        Commands::VmCompile {
            input,
            obfuscate,
            output,
            key_out,
        } => cmd_vm_compile(&input, obfuscate, output.as_deref(), key_out.as_deref()),
        Commands::VmRun {
            package,
            key,
            arg0,
            arg1,
            arg2,
            arg3,
        } => cmd_vm_run(&package, &key, &arg0, &arg1, &arg2, &arg3),
        Commands::License { action } => cmd_license(action),
    };

    if let Err(err) = res {
        eprintln!("error: {}", err);
        process::exit(1);
    }
}

fn cmd_license(action: LicenseAction) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        LicenseAction::Keygen { out_dir } => {
            fs::create_dir_all(&out_dir)?;
            let kp = VendorKeyPair::generate();
            let priv_path = out_dir.join("vendor_private.key");
            let pub_path = out_dir.join("vendor_public.key");

            fs::write(&priv_path, format!("{}\n", kp.private_key_base64()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o600))?;
            }
            fs::write(&pub_path, format!("{}\n", kp.public_key_base64()))?;

            println!("Generated Ed25519 vendor keypair:");
            println!("  Private key (KEEP SECRET): {}", priv_path.display());
            println!("  Public key  (embed in app): {}", pub_path.display());
            println!("  Public key (Base64): {}", kp.public_key_base64());
            print!("  C/Rust bytes: [");
            for (i, b) in kp.public_key_bytes().iter().enumerate() {
                if i > 0 {
                    print!(", ");
                }
                print!("0x{:02x}", b);
            }
            println!("]");
        }
        LicenseAction::Hwid { verbose } => {
            if verbose {
                let sig = collect_local_signals();
                println!("CPU Vendor:  {}", sig.cpu_vendor);
                println!("CPU Brand:   {}", sig.cpu_brand);
                println!("Machine ID:  {}", sig.machine_id);
                println!("Board UUID:  {}", sig.board_uuid);
                println!("Disk Serial: {}", sig.disk_serial);
                println!("Hostname:    {}", sig.hostname);
            }
            let hwid = collect_local_hwid();
            println!("HWID: {}", hwid);
        }
        LicenseAction::Issue {
            private_key,
            id,
            product,
            licensee,
            days,
            perpetual,
            seats,
            features,
            hwid,
            metadata,
            output,
        } => {
            let key_bytes = load_key_32(&private_key)?;
            let kp = VendorKeyPair::from_private_bytes(&key_bytes);
            let now = current_unix_timestamp();
            let expires_at = if perpetual {
                0
            } else {
                now.saturating_add(days.saturating_mul(86_400))
            };
            let feat_mask = parse_u64_mask(&features)?;
            let bound_hwid = match hwid {
                Some(h) => Some(Hwid::parse_hex(&h)?.0),
                None => None,
            };
            let mut meta_pairs = Vec::new();
            for item in metadata {
                let Some((k, v)) = item.split_once('=') else {
                    return Err(format!("invalid --meta '{}' (expected key=value)", item).into());
                };
                meta_pairs.push((k.to_owned(), v.to_owned()));
            }

            let payload = LicensePayload {
                version: LICENSE_VERSION,
                license_id: id,
                product_id: product,
                licensee,
                issued_at: now,
                not_before: now,
                expires_at,
                max_seats: seats,
                features: feat_mask,
                hwid: bound_hwid,
                metadata: meta_pairs,
            };

            let signed = kp.issue(payload)?;
            let armored = signed.to_armored();
            fs::write(&output, armored)?;
            println!(
                "Issued signed license #{} -> {} ({} bytes)",
                id,
                output.display(),
                signed.to_bytes().len()
            );
        }
        LicenseAction::Verify {
            public_key,
            product,
            license,
            hwid,
            hwid_min_matches,
            require_features,
            revoked,
            crl,
            min_crl_seq,
            last_seen,
        } => {
            let pk_bytes = load_key_32(&public_key)?;
            let armored = fs::read_to_string(&license)?;
            let req_mask = parse_u64_mask(&require_features)?;

            let mut verifier = LicenseVerifier::new(pk_bytes, product)
                .require_features(req_mask)
                .with_hwid_min_matches(hwid_min_matches);
            if let Some(h) = hwid {
                verifier = verifier.with_expected_hwid(Hwid::parse_hex(&h)?);
            }
            if let Some(ts) = last_seen {
                verifier = verifier.with_last_seen_time(ts);
            }
            if !revoked.trim().is_empty() {
                let mut ids = Vec::new();
                for part in revoked.split(',') {
                    let t = part.trim();
                    if !t.is_empty() {
                        ids.push(t.parse::<u64>()?);
                    }
                }
                verifier = verifier.with_revoked_ids(ids);
            }
            if let Some(crl_path) = crl {
                let crl_text = fs::read_to_string(&crl_path)?;
                let signed_crl = SignedCrl::from_armored(&crl_text)?;
                verifier = verifier.with_signed_crl(&signed_crl, min_crl_seq)?;
            }

            let payload = verifier.verify_armored(&armored)?;
            println!("VALID LICENSE (Ed25519 signature verified)");
            print_license_payload(&payload);
        }
        LicenseAction::IssueCrl {
            private_key,
            sequence,
            revoked,
            output,
        } => {
            let key_bytes = load_key_32(&private_key)?;
            let kp = VendorKeyPair::from_private_bytes(&key_bytes);
            let mut ids = Vec::new();
            for part in revoked.split(',') {
                let t = part.trim();
                if !t.is_empty() {
                    ids.push(t.parse::<u64>()?);
                }
            }
            let now = current_unix_timestamp();
            let crl = kp.issue_crl(sequence, now, now + 86_400, ids);
            fs::write(&output, crl.to_armored())?;
            println!(
                "Issued Signed CRL seq={} ({} revoked IDs) -> {}",
                crl.payload.sequence,
                crl.payload.revoked_ids.len(),
                output.display()
            );
        }
        LicenseAction::Inspect { license } => {
            let armored = fs::read_to_string(&license)?;
            let signed = SignedLicense::from_armored(&armored)?;
            println!("License File: {} (WARNING: signature NOT verified in inspect mode)", license.display());
            print_license_payload(&signed.payload);
        }
    }
    Ok(())
}

fn print_license_payload(p: &LicensePayload) {
    println!("  Version:    {}", p.version);
    println!("  License ID: {}", p.license_id);
    println!("  Product ID: {}", p.product_id);
    println!("  Licensee:   {}", p.licensee);
    println!("  Issued At:  {} (unix)", p.issued_at);
    println!("  Not Before: {} (unix)", p.not_before);
    if p.is_perpetual() {
        println!("  Expires At: PERPETUAL");
    } else {
        println!("  Expires At: {} (unix)", p.expires_at);
    }
    println!("  Max Seats:  {}", p.max_seats);
    println!("  Features:   {:#018x}", p.features);
    match p.hwid {
        Some(hw) => println!("  HWID Bound: {}", Hwid(hw)),
        None => println!("  HWID Bound: none (floating)"),
    }
    if !p.metadata.is_empty() {
        println!("  Metadata:");
        for (k, v) in &p.metadata {
            println!("    {} = {}", k, v);
        }
    }
}

fn load_key_32(arg: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let p = Path::new(arg);
    let content = if p.is_file() {
        fs::read_to_string(p)?
    } else {
        arg.to_owned()
    };
    Ok(decode_key_32(&content)?)
}

fn parse_u64_mask(s: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Ok(u64::from_str_radix(hex, 16)?)
    } else {
        Ok(t.parse::<u64>()?)
    }
}

#[derive(Serialize)]
struct VmMarkerReport {
    section: String,
    code_rva: u32,
    code_len: usize,
    resume_rva: u32,
}

#[derive(Serialize)]
struct FullInspectJsonReport {
    file: String,
    pe: DeepPeReport,
    vm_markers: Vec<VmMarkerReport>,
}

fn cmd_inspect(
    path: &PathBuf,
    deep_view: bool,
    as_json: bool,
    output: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let raw = fs::read(path)?;
    let pe = parse_pe64(&raw)?;
    let deep = analyze_pe64_deep(&pe);

    let mut vm_markers = Vec::new();
    for (idx, sec) in pe.sections.iter().enumerate() {
        if !sec.is_executable() {
            continue;
        }
        let regions = scanner::scan_section_for_vm_regions(idx, sec.virtual_address, &sec.data);
        for r in regions {
            vm_markers.push(VmMarkerReport {
                section: sec.name_str(),
                code_rva: r.code_rva,
                code_len: r.code_len,
                resume_rva: r.resume_rva,
            });
        }
    }

    if as_json || output.is_some() {
        let full = FullInspectJsonReport {
            file: path.display().to_string(),
            pe: deep.clone(),
            vm_markers,
        };
        let serialized = serde_json::to_string_pretty(&full)?;
        if let Some(out_path) = output {
            fs::write(out_path, format!("{}\n", serialized))?;
            if !as_json {
                println!(
                    "Wrote deep PE32+ JSON diagnostic report ({} bytes) to {}",
                    serialized.len(),
                    out_path.display()
                );
                return Ok(());
            }
        }
        if as_json {
            println!("{}", serialized);
            return Ok(());
        }
        return Ok(());
    }

    let s = &deep.summary;
    println!("File: {}", path.display());
    println!("Type: {} (PE32+ / x86-64)", if s.is_dll { "DLL" } else { "EXE" });
    println!("ImageBase:   {:#018x}", s.image_base);
    println!("EntryPoint:  {:#010x}", s.entry_point_rva);
    println!("Mitigations: ASLR={} NX={} CFG={}", s.has_aslr, s.has_nx, s.has_cfg);
    println!("Overlay:     {} bytes", s.overlay_size);

    println!("\nSections ({}):", deep.sections.len());
    for sec in &deep.sections {
        println!(
            "  [{:2}] {:<8} RVA={:#010x} VSize={:#010x} RawSize={:#010x} Perm={} Entropy={:.3}{}",
            sec.index,
            sec.name,
            sec.virtual_address,
            sec.virtual_size,
            sec.raw_size,
            sec.permissions,
            sec.shannon_entropy,
            if sec.is_rwx { " [RWX!]" } else { "" }
        );
    }

    println!(
        "\nImports: {} DLL(s), {} function(s)",
        deep.imports.len(),
        deep.total_imported_functions
    );
    for dll in &deep.imports {
        println!("  - {} ({} imports)", dll.dll_name, dll.functions.len());
        if deep_view {
            for func in &dll.functions {
                match (&func.name, func.ordinal) {
                    (Some(name), _) => println!("      {}", name),
                    (None, Some(ord)) => println!("      #{}", ord),
                    _ => {}
                }
            }
        }
    }

    if let Some(ref exp) = deep.exports {
        println!(
            "\nExports: {} ({} functions, {} named, base={})",
            exp.dll_name, exp.function_count, exp.named_count, exp.ordinal_base
        );
        if deep_view {
            for sym in &exp.symbols {
                let label = sym.name.as_deref().unwrap_or("<ordinal-only>");
                if let Some(ref fwd) = sym.forwarder {
                    println!("  [ord={:4}] {} -> FORWARD({})", sym.ordinal, label, fwd);
                } else {
                    println!("  [ord={:4}] {} @ RVA {:#010x}", sym.ordinal, label, sym.rva);
                }
            }
        }
    }

    if let Some(ref rel) = deep.relocations {
        println!(
            "\nRelocations (.reloc): {} block(s), {} entries (DIR64={}, HIGHLOW={}, PAD={}, OTHER={})",
            rel.block_count,
            rel.total_entries,
            rel.dir64_count,
            rel.highlow_count,
            rel.padding_count,
            rel.other_count
        );
    }

    if let Some(ref exc) = deep.exceptions {
        println!(
            "Exceptions (.pdata):  {} RUNTIME_FUNCTION entries (sorted={})",
            exc.runtime_function_count, exc.is_sorted
        );
    }

    if let Some(ref tls) = deep.tls {
        println!(
            "TLS Directory:        {} static callback(s), ZeroFill={} bytes",
            tls.callback_vas.len(),
            tls.size_of_zero_fill
        );
        if deep_view {
            for (i, va) in tls.callback_vas.iter().enumerate() {
                println!("  callback[{}] VA={:#018x}", i, va);
            }
        }
    }

    if let Some(ref lc) = deep.load_config {
        println!(
            "LoadConfig64:         size={}, SecurityCookie={:#018x}, GuardFlags={:#010x}, CFGFuncs={}",
            lc.struct_size,
            lc.security_cookie_va,
            lc.guard_flags,
            lc.guard_cf_function_count
        );
    }

    if !deep.delay_imports.is_empty() {
        println!("Delay Imports:        {} DLL(s)", deep.delay_imports.len());
    }

    if vm_markers.is_empty() {
        println!("\nVM Markers: none found");
    } else {
        println!("\nVM Markers ({}):", vm_markers.len());
        for (i, m) in vm_markers.iter().enumerate() {
            println!(
                "  [VM #{}] section={} code_rva={:#010x} code_len={} bytes resume_rva={:#010x}",
                i + 1,
                m.section,
                m.code_rva,
                m.code_len,
                m.resume_rva
            );
        }
    }

    if !deep.findings.is_empty() {
        println!("\nDiagnostics ({}):", deep.findings.len());
        for f in &deep.findings {
            let tag = match f.severity {
                FindingSeverity::Info => "INFO",
                FindingSeverity::Warning => "WARN",
                FindingSeverity::Critical => "CRIT",
            };
            println!("  [{}] {}: {}", tag, f.code, f.message);
        }
    }

    Ok(())
}

fn cmd_vm_compile(
    path: &PathBuf,
    enable_obfuscate: bool,
    output: Option<&Path>,
    key_out: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let raw = fs::read(path)?;
    let pe = parse_pe64(&raw)?;

    let mut master_key = [0u8; 32];
    rand::thread_rng().fill(&mut master_key);

    let mut first_avm: Option<Vec<u8>> = None;
    let mut compiled_count = 0usize;

    for (idx, sec) in pe.sections.iter().enumerate() {
        if !sec.is_executable() {
            continue;
        }
        let regions = scanner::scan_section_for_vm_regions(idx, sec.virtual_address, &sec.data);
        for r in regions {
            let code = &sec.data[r.code_offset..r.end_offset];
            match lifter::lift_x64_region(code, r.code_rva as u64) {
                Ok(ir) => {
                    let final_ir = if enable_obfuscate {
                        obfuscate::obfuscate_vm_ir(&ir)
                    } else {
                        ir.clone()
                    };
                    let block = compiler::compile_vm_ir(&final_ir, &master_key);
                    let mut decrypted = block.encrypted_bytecode.clone();
                    chacha20_apply(&master_key, &block.nonce, 1, &mut decrypted);
                    assert_eq!(decrypted, block.masked_bytecode);

                    let avm_bytes = block.to_avm_bytes();
                    compiled_count += 1;
                    println!(
                        "[OK] Block #{} (RVA {:#010x}, {} x64 bytes -> {} IR ops{} -> {} AVM bytes)",
                        compiled_count,
                        r.code_rva,
                        code.len(),
                        final_ir.len(),
                        if enable_obfuscate {
                            format!(" [obfuscated from {}]", ir.len())
                        } else {
                            String::new()
                        },
                        avm_bytes.len()
                    );
                    if first_avm.is_none() {
                        first_avm = Some(avm_bytes);
                    }
                }
                Err(e) => {
                    eprintln!(
                        "[WARN] Skipping region at RVA {:#010x}: {}",
                        r.code_rva, e
                    );
                }
            }
        }
    }

    println!("Compiled {} VM block(s) successfully.", compiled_count);
    if let (Some(out_path), Some(avm)) = (output, first_avm) {
        fs::write(out_path, &avm)?;
        println!("Wrote {} bytes (.avm package) to {}", avm.len(), out_path.display());
    }
    if let Some(kpath) = key_out {
        let hex: String = master_key.iter().map(|b| format!("{:02x}", b)).collect();
        fs::write(kpath, format!("{}\n", hex))?;
        println!("Wrote 32-byte ChaCha20 key (hex) to {}", kpath.display());
    }
    Ok(())
}

fn cmd_vm_run(
    package_path: &PathBuf,
    key_arg: &str,
    arg0: &str,
    arg1: &str,
    arg2: &str,
    arg3: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let raw = fs::read(package_path)?;
    let pkg = AvmPackage::decode(&raw)?;
    let key = load_key_32(key_arg)?;
    let a0 = parse_u64_mask(arg0)?;
    let a1 = parse_u64_mask(arg1)?;
    let a2 = parse_u64_mask(arg2)?;
    let a3 = parse_u64_mask(arg3)?;

    let rax = execute_win64_call(&pkg, &key, a0, a1, a2, a3)?;
    println!("VM executed successfully:");
    println!("  Args: RCX={:#x}, RDX={:#x}, R8={:#x}, R9={:#x}", a0, a1, a2, a3);
    println!("  RAX:  {:#018x} ({})", rax, rax);
    Ok(())
}
