use aegis_common::crypto::chacha20_apply;
use aegis_license::{
    collect_local_hwid, collect_local_signals, current_unix_timestamp, decode_key_32, Hwid,
    LicensePayload, LicenseVerifier, SignedLicense, VendorKeyPair, LICENSE_VERSION,
};
use aegis_pe::{inspect_pe64, parse_pe64};
use aegis_vm::{compiler, lifter, obfuscate, scanner};
use aegis_vm_runtime::{execute_win64_call, AvmPackage};
use clap::{Parser, Subcommand};
use rand::Rng;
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
    /// Inspect a Windows x64 EXE/DLL (headers, sections, data directories, and AEGIS_VM markers)
    Inspect {
        /// Path to the PE32+ EXE or DLL
        input: PathBuf,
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
        /// Required feature bitmask in decimal or 0x hex (e.g. 0x03)
        #[arg(long, default_value = "0")]
        require_features: String,
        /// Comma-separated revoked license IDs (e.g. 1001,1002)
        #[arg(long, default_value = "")]
        revoked: String,
        /// Persisted high-water Unix timestamp to detect system clock rollback
        #[arg(long)]
        last_seen: Option<u64>,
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
        Commands::Inspect { input } => cmd_inspect(&input),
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
                println!("CPU Vendor: {}", sig.cpu_vendor);
                println!("CPU Brand:  {}", sig.cpu_brand);
                println!("Machine ID: {}", sig.machine_id);
                println!("Hostname:   {}", sig.hostname);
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
            require_features,
            revoked,
            last_seen,
        } => {
            let pk_bytes = load_key_32(&public_key)?;
            let armored = fs::read_to_string(&license)?;
            let req_mask = parse_u64_mask(&require_features)?;

            let mut verifier = LicenseVerifier::new(pk_bytes, product).require_features(req_mask);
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

            let payload = verifier.verify_armored(&armored)?;
            println!("VALID LICENSE (Ed25519 signature verified)");
            print_license_payload(&payload);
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

fn cmd_inspect(path: &PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let raw = fs::read(path)?;
    let pe = parse_pe64(&raw)?;
    let report = inspect_pe64(&pe);

    println!("File: {}", path.display());
    println!(
        "Type: {} (PE32+ / x86-64)",
        if report.is_dll { "DLL" } else { "EXE" }
    );
    println!("ImageBase:   {:#018x}", report.image_base);
    println!("EntryPoint:  {:#010x}", report.entry_point_rva);
    println!(
        "Mitigations: ASLR={} NX={} CFG={}",
        report.has_aslr, report.has_nx, report.has_cfg
    );
    println!(
        "Directories: Export={} Import={} Resource={} Exception(.pdata)={} Reloc={} TLS={} LoadConfig={} DelayImport={}",
        report.has_exports,
        report.has_imports,
        report.has_resources,
        report.has_exceptions,
        report.has_relocs,
        report.has_tls,
        report.has_load_config,
        report.has_delay_imports
    );
    println!("Overlay:     {} bytes", report.overlay_size);
    println!("\nSections ({}):", pe.sections.len());
    for (idx, sec) in pe.sections.iter().enumerate() {
        let r = if (sec.characteristics & aegis_pe::IMAGE_SCN_MEM_READ) != 0 {
            'R'
        } else {
            '-'
        };
        let w = if (sec.characteristics & aegis_pe::IMAGE_SCN_MEM_WRITE) != 0 {
            'W'
        } else {
            '-'
        };
        let x = if (sec.characteristics & aegis_pe::IMAGE_SCN_MEM_EXECUTE) != 0 {
            'X'
        } else {
            '-'
        };
        println!(
            "  [{:2}] {:<8} RVA={:#010x} VSize={:#010x} RawSize={:#010x} Perm={}{}{}",
            idx,
            sec.name_str(),
            sec.virtual_address,
            sec.virtual_size,
            sec.size_of_raw_data,
            r,
            w,
            x
        );
    }

    let mut total_vm = 0usize;
    for (idx, sec) in pe.sections.iter().enumerate() {
        if !sec.is_executable() {
            continue;
        }
        let regions = scanner::scan_section_for_vm_regions(idx, sec.virtual_address, &sec.data);
        for r in &regions {
            total_vm += 1;
            println!(
                "  [VM Marker #{}] section={} code_rva={:#010x} code_len={} bytes resume_rva={:#010x}",
                total_vm,
                sec.name_str(),
                r.code_rva,
                r.code_len,
                r.resume_rva
            );
        }
    }
    if total_vm == 0 {
        println!("\nVM Markers: none found");
    } else {
        println!("\nVM Markers: {} region(s) detected", total_vm);
    }

    if let Some(rsrc) = aegis_pe::resource::rebuild_preserved_resources(&pe, 0x20000) {
        println!("Preserved System Resources (.rsrc): {} bytes", rsrc.len());
    }
    if let Some(edata) = aegis_pe::export::relocate_export_directory(&pe, 0x30000) {
        println!("Relocated Export Directory (.edata): {} bytes", edata.len());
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
                    assert_eq!(decrypted, block.plaintext_bytecode);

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
