//! Camada de cofre criptográfico (bootstrap SP-00).
// TODO(SP-06): implementar envelope encryption da seed e do payload.

/// Retorna o identificador do crate para verificação de bootstrap.
pub fn crate_id() -> &'static str {
    "vault"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bootstrap_vault() {
        assert_eq!(crate_id(), "vault");
    }
}
