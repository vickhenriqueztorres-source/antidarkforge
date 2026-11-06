//! Camada de domínio central: modo de operação, lock por heartbeat, alocação de perfil, banco e telemetria.

#[doc(hidden)]
pub use ::core::*;

pub mod cohort;
pub mod db;
pub mod lock;
pub mod mode;
pub mod parity;
pub mod profile;
pub mod telemetry;

/// Retorna o identificador do crate.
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
