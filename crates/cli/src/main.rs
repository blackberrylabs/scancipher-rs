//! Binaire scan-crypto-rs.
//!
//! Phase 1 : squelette des sous-commandes et contrat de sortie. Le
//! moteur de scan arrive en phase 2, l'audit TLS en phase 4, le
//! serveur MCP en phase 5. En attendant, chaque sous-commande refuse
//! proprement avec le code de retour 3 (erreur d'exécution).

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "scan-crypto-rs",
    version,
    about = "Scanner d'inventaire cryptographique et d'analyse de conformité post-quantique"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scanne une base de code et produit le rapport (phase 2)
    ScanRepo {
        /// Racine du dépôt ou du dossier à scanner
        chemin: String,
    },
    /// Audite la configuration TLS d'un hôte (phase 4)
    ScanEndpoint {
        /// Hôte à auditer
        hote: String,
        /// Port à auditer
        #[arg(long, default_value_t = 443)]
        port: u16,
    },
    /// Serveur MCP sur stdio pour les assistants de code (phase 5)
    Mcp,
}

/// Code de retour 3 : erreur d'exécution, distincte de l'usage (2) et
/// du seuil de détections atteint (1). Voir cahier des charges 8.3.
const EXIT_ERREUR_EXECUTION: i32 = 3;

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Command::ScanRepo { .. } => refuse("le scan de base de code arrive en phase 2"),
        Command::ScanEndpoint { .. } => refuse("l'audit TLS arrive en phase 4"),
        Command::Mcp => lance_serveur_mcp(),
    }
}

fn refuse(message: &str) -> ! {
    eprintln!("scan-crypto-rs : {message}");
    std::process::exit(EXIT_ERREUR_EXECUTION);
}

fn lance_serveur_mcp() -> ! {
    match scan_crypto_mcp::serve() {
        Ok(()) => std::process::exit(0),
        Err(erreur) => {
            eprintln!("scan-crypto-rs : {erreur}");
            std::process::exit(EXIT_ERREUR_EXECUTION);
        }
    }
}
