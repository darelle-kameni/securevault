// src/exec.rs
use std::process::Command;
use std::path::Path;
use crate::vault::VaultError;
use crate::storage::load_vault;
use crate::cli::prompt_password;
use crate::audit::{AuditLog, Operation};

/// Exécute une commande avec tous les secrets injectés en variables d'env
pub fn handle_exec(
    vault_path: &Path,
    command_args: Vec<String>,
) -> Result<(), VaultError> {
    // Vérifier qu'une commande a été fournie
    if command_args.is_empty() {
        eprintln!("[!] Usage : vault exec -- <commande> [args...]");
        return Ok(());
    }

    // 1. Charger le vault avec le mot de passe maître
    let password = prompt_password("Mot de passe maître : ")?;
    let (vault, _) = load_vault(vault_path, &password)?;

    // 2. Préparer la commande à exécuter
    let program = &command_args[0];
    let args = &command_args[1..];
    let mut child = Command::new(program);
    child.args(args);

    // 3. Injecter les secrets non expirés dans l'environnement du processus enfant
    for secret_entry in &vault.entries {
        // Vérifier si le secret a expiré
        let is_expired = secret_entry
            .expires_at
            .map(|expiry_date| chrono::Utc::now() > expiry_date)
            .unwrap_or(false);

        if is_expired {
            eprintln!("[!] Secret '{}' expiré, non injecté.", secret_entry.secret.key);
            continue;
        }

        child.env(&secret_entry.secret.key, &secret_entry.secret.value);
    }

    // 4. Exécuter la commande et attendre son terme
    let exit_status = child.status()?;

    // 5. Enregistrer l'opération dans le journal d'audit
    AuditLog::append(vault_path, Operation::Exec {
        command: command_args.join(" "),
    });

    // 6. Transmettre le code de retour du processus enfant
    if !exit_status.success() {
        std::process::exit(exit_status.code().unwrap_or(1));
    }

    Ok(())
}

// ─── EXPORT .env ──────────────────────────────────────────────────────

/// Exporte tous les secrets au format .env
#[allow(dead_code)]
pub fn export_dotenv(
    vault_path: &Path,
    output_path: &Path,
) -> Result<(), VaultError> {
    let password = prompt_password("Mot de passe maître : ")?;
    let (vault, _) = load_vault(vault_path, &password)?;

    let mut content = String::from("# Généré par SecureVault\n");
    for entry in &vault.entries {
        // Échapper les guillemets dans la valeur
        let escaped = entry.secret.value.replace('"', "\\\"");
        content.push_str(&format!("{}=\"{}\"\n",
            entry.secret.key, escaped));
    }

    std::fs::write(output_path, content)?;
    eprintln!("[!] ATTENTION : Le fichier .env contient des secrets en clair !");
    eprintln!("    Ajoutez-le à votre .gitignore immédiatement.");
    Ok(())
}