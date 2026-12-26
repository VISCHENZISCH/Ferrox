//! Fichiers réservés à l'utilisateur de Ferrox : configuration (mot de passe du proxy,
//! jeton) et clé de la CA.

use std::path::Path;

/// Écrit un fichier lisible par son seul propriétaire, même s'il existait avec d'autres droits.
pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        f.write_all(data)
    }
    #[cfg(windows)]
    {
        std::fs::write(path, data)?;
        restrict_windows_acl(path);
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::fs::write(path, data)
    }
}

/// Retire au groupe et aux autres l'accès à un fichier existant. Sans effet hors Unix.
pub fn restrict_existing(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let open = std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o077 != 0);
        if open {
            match std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
                Ok(()) => tracing::warn!(
                    "{} contient un secret et était lisible par d'autres comptes : droits limités à 0600",
                    path.display()
                ),
                Err(e) => tracing::warn!(
                    "{} contient un secret et reste lisible par d'autres comptes : {e}",
                    path.display()
                ),
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Sous Windows : retire l'héritage des droits et ne laisse l'accès qu'à l'utilisateur courant,
/// aux administrateurs et au système.
#[cfg(windows)]
fn restrict_windows_acl(path: &Path) {
    let user = std::env::var("USERNAME").unwrap_or_default();
    let mut cmd = std::process::Command::new("icacls");
    cmd.arg(path).arg("/inheritance:r");
    if !user.is_empty() {
        cmd.arg("/grant:r").arg(format!("{user}:F"));
    }
    cmd.args(["/grant:r", "*S-1-5-18:F", "/grant:r", "*S-1-5-32-544:F"]);
    match cmd.output() {
        Ok(o) if o.status.success() => {}
        _ => tracing::warn!("icacls : droits de {} non restreints", path.display()),
    }
}
