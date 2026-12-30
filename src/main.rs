//! vuln-lab - a deliberately vulnerable web app for learning web security.
//!
//! Run it locally and attack it. Do NOT expose it to the internet.

mod db;
mod flags;
mod handlers;
mod util;

use clap::Parser;
use std::fs;
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tiny_http::Server;

#[derive(Parser, Debug)]
#[command(
    name = "vuln-lab",
    version,
    about = "Deliberately vulnerable web app with 8 OWASP-style challenges"
)]
struct Cli {
    /// Port to listen on
    #[arg(short, long, default_value_t = 8080)]
    port: u16,

    /// Bind address (keep 127.0.0.1 unless you know what you are doing)
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
}

pub struct AppState {
    pub db: Mutex<rusqlite::Connection>,
    pub otp: Mutex<String>,
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = prepare_labdata() {
        eprintln!("error: cannot initialize labdata: {e}");
        std::process::exit(1);
    }

    let state = Arc::new(AppState {
        db: Mutex::new(db::init()),
        otp: Mutex::new(random_otp()),
    });

    let addr = format!("{}:{}", cli.host, cli.port);
    let server = match Server::http(&addr) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: cannot bind {addr}: {e}");
            std::process::exit(1);
        }
    };

    println!("vuln-lab {} listening on http://{addr}", env!("CARGO_PKG_VERSION"));
    println!("WARNING: this app is intentionally vulnerable. Local use only.");
    println!("Open http://{addr}/ for the challenge list.");

    for request in server.incoming_requests() {
        handlers::handle(&state, request);
    }
}

fn random_otp() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0) as u64;
    format!("{:03}", (nanos.wrapping_mul(2654435761) >> 7) % 1000)
}

fn prepare_labdata() -> std::io::Result<()> {
    fs::create_dir_all("labdata/public")?;
    fs::write(
        "labdata/public/report.txt",
        "Quarterly report - nothing secret here.\n",
    )?;
    fs::write("labdata/flag.txt", format!("{}\n", flags::TRAVERSAL))
}
