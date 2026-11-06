//! Camada de supervisão de processos (bootstrap SP-00).
// TODO(SP-02): implementar launch.rs, terminate.rs e watchdog.rs.

/// Retorna o identificador do crate para verificação de bootstrap.
pub fn crate_id() -> &'static str {
    "supervisor"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bootstrap_supervisor() {
        assert_eq!(crate_id(), "supervisor");
    }
}
