//! Serveur MCP de scan-crypto-rs, sur stdio.
//!
//! Phase 1 : coquille. L'implémentation (crate `rmcp`, deux outils
//! `crypto_scan` et `crypto_export_cbom`, canonisation des chemins)
//! arrive en phase 5. Le serveur est lancé par la sous-commande
//! `scan-crypto-rs mcp`, le crate `cli` dépend de celui-ci.

/// Lance la boucle MCP sur stdio.
///
/// En phase 1, refuse proprement : le protocole n'est pas encore branché.
pub fn serve() -> std::io::Result<()> {
    Err(std::io::Error::other(
        "serveur MCP non implémenté (phase 5)",
    ))
}
