//! Camada de domínio central (bootstrap SP-00).
// TODO(SP-01): implementar mode.rs, lock.rs, profile.rs e telemetry.rs.

#[doc(hidden)]
pub use ::core::*;

/// Retorna o identificador do crate para verificação de bootstrap.
pub fn crate_id() -> &'static str {
    "core"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bootstrap_core() {
        assert_eq!(crate_id(), "core");
    }
}
