//! The scancipher-rs binary.
//!
//! Phase 1: subcommand skeleton and exit contract. The scan engine
//! arrives in phase 2, the TLS audit in phase 4, the MCP server in
//! phase 5. Until then, every subcommand refuses cleanly with exit
//! code 3 (runtime error).

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "scancipher-rs",
    version,
    about = "Cryptographic inventory and post-quantum compliance scanner"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a code base and produce the report (phase 2)
    ScanRepo {
        /// Root of the repository or directory to scan
        path: String,
    },
    /// Audit the TLS configuration of a host (phase 4)
    ScanEndpoint {
        /// Host to audit
        host: String,
        /// Port to audit
        #[arg(long, default_value_t = 443)]
        port: u16,
    },
    /// MCP server over stdio for coding assistants (phase 5)
    Mcp,
}

/// Exit code 3: runtime error, distinct from usage (2) and from the
/// detection threshold being reached (1). See specification 8.3.
const EXIT_RUNTIME_ERROR: i32 = 3;

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Command::ScanRepo { .. } => refuse("code base scanning arrives in phase 2"),
        Command::ScanEndpoint { .. } => refuse("the TLS audit arrives in phase 4"),
        Command::Mcp => run_mcp_server(),
    }
}

fn refuse(message: &str) -> ! {
    eprintln!("scancipher-rs: {message}");
    std::process::exit(EXIT_RUNTIME_ERROR);
}

fn run_mcp_server() -> ! {
    match scancipher_mcp::serve() {
        Ok(()) => std::process::exit(0),
        Err(error) => {
            eprintln!("scancipher-rs: {error}");
            std::process::exit(EXIT_RUNTIME_ERROR);
        }
    }
}
