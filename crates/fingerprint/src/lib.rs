//! Camada de fingerprint (bootstrap SP-00).
// TODO(SP-06): implementar generate.rs, validate.rs e drift.rs.

/// Retorna o identificador do crate para verificação de bootstrap.
pub fn crate_id() -> &'static str {
    "fingerprint"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bootstrap_fingerprint() {
        assert_eq!(crate_id(), "fingerprint");
    }
}
