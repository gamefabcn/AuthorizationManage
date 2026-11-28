use aegis_common::crypto::chacha20_apply;
use aegis_pe::{inspect_pe64, parse_pe64};
use aegis_vm::{compiler, lifter, scanner};
use clap::{Parser, Subcommand};
use rand::Rng;
use std::fs;
use std::path::PathBuf;
use std::process;

#[derive(Parser)]
#[command(
    name = "aegis-pack",
    version,
    about = "Rust PE32+ analyzer & L3 VM bytecode compiler prototype"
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
    /// Scan AEGIS_VM_START/END markers, lift x64 code to VM IR, and compile randomized bytecode
    VmCompile {
        /// Path to the PE32+ EXE or DLL compiled with aegis-sdk markers
        input: PathBuf,
        /// Optional output path to write serialized VM bytecode report
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Inspect { input } => cmd_inspect(&input),
        Commands::VmCompile { input, output } => cmd_vm_compile(&input, output.as_deref()),
    };

    if let Err(err) = res {
        eprintln!("error: {}", err);
        process::exit(1);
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
    output: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let raw = fs::read(path)?;
    let pe = parse_pe64(&raw)?;

    let mut master_key = [0u8; 32];
    rand::thread_rng().fill(&mut master_key);

    let mut all_bytecode = Vec::new();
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
                    let block = compiler::compile_vm_ir(&ir, &master_key);
                    // Round-trip sanity verification
                    let mut decrypted = block.encrypted_bytecode.clone();
                    chacha20_apply(&master_key, &block.nonce, 1, &mut decrypted);
                    assert_eq!(decrypted, block.plaintext_bytecode);

                    compiled_count += 1;
                    println!(
                        "[OK] Block #{} (RVA {:#010x}, {} x64 bytes -> {} IR ops -> {} encrypted VM bytes)",
                        compiled_count,
                        r.code_rva,
                        code.len(),
                        ir.len(),
                        block.encrypted_bytecode.len()
                    );
                    all_bytecode.extend_from_slice(&block.encrypted_bytecode);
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
    if let Some(out_path) = output {
        fs::write(out_path, &all_bytecode)?;
        println!(
            "Wrote {} bytes of encrypted VM bytecode to {}",
            all_bytecode.len(),
            out_path.display()
        );
    }
    Ok(())
}
