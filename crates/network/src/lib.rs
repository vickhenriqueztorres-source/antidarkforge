//! Camada de rede (bootstrap SP-00).
// TODO(SP-07): implementar provider.rs, direct.rs, proxied.rs, interface.rs e wfp.rs.

/// Retorna o identificador do crate para verificação de bootstrap.
pub fn crate_id() -> &'static str {
    "network"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bootstrap_network() {
        assert_eq!(crate_id(), "network");
    }
}
