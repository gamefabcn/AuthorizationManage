use aegis_license::{decode_key_32, VendorKeyPair};
use aegis_server::api::{build_router, AppState};
use aegis_server::db::AuthStore;
use clap::Parser;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "aegis-server",
    version,
    about = "Online Authorization & Licensing Server (Ed25519 + SQLite + Signed CRL)"
)]
struct Args {
    /// Listen address (e.g. 0.0.0.0:8080)
    #[arg(long, env = "AEGIS_BIND", default_value = "127.0.0.1:8080")]
    bind: String,
    /// SQLite database file path
    #[arg(long, env = "AEGIS_DB", default_value = "aegis_auth.db")]
    db: PathBuf,
    /// Path to Ed25519 vendor private key file (auto-generated if file does not exist)
    #[arg(long, env = "AEGIS_PRIVATE_KEY", default_value = "vendor_private.key")]
    private_key: PathBuf,
    /// Admin Bearer API token for /api/v1/admin/* endpoints
    #[arg(long, env = "AEGIS_ADMIN_TOKEN")]
    admin_token: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    let keypair = if args.private_key.exists() {
        let content = fs::read_to_string(&args.private_key)?;
        let bytes = decode_key_32(&content)?;
        VendorKeyPair::from_private_bytes(&bytes)
    } else {
        let kp = VendorKeyPair::generate();
        if let Some(parent) = args.private_key.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(&args.private_key, format!("{}\n", kp.private_key_base64()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&args.private_key, fs::Permissions::from_mode(0o600))?;
        }
        println!(
            "Generated new Ed25519 private key at {}",
            args.private_key.display()
        );
        kp
    };

    let store = AuthStore::open(&args.db)?;
    println!("Aegis Authorization Server starting on http://{}", args.bind);
    println!("  Web Console:     http://{}/", args.bind);
    println!("  SQLite DB:       {}", args.db.display());
    println!("  Vendor PubKey:   {}", keypair.public_key_base64());

    let app = build_router(AppState {
        store,
        keypair: Arc::new(keypair),
        admin_token: Arc::new(args.admin_token),
    });

    let listener = tokio::net::TcpListener::bind(&args.bind).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    println!("Shutting down aegis-server...");
}
