//! Serviço Agent local/remoto em modo PULL sem porta de entrada (SP-14 / SP-15 / R-SEC-08).

pub mod pull;
pub mod service;
pub mod shutdown;

use std::path::Path;

use anyhow::Result;
use axum::{routing::get, Router};

use crate::pull::AgentPullWorker;

async fn health() -> &'static str {
    "ok"
}

fn ensure_deployment_config(path: &Path) -> Result<()> {
    antidetect_core::mode::DeploymentMode::init_once(path)
        .map(|_| ())
        .map_err(|err| anyhow::anyhow!("{err}"))
}

pub fn app() -> Router {
    Router::new().route("/health", get(health))
}

#[tokio::main]
async fn main() -> Result<()> {
    let config_path = std::env::var("DEPLOYMENT_CONFIG")
        .unwrap_or_else(|_| "config/deployment.yaml".to_string());
    ensure_deployment_config(Path::new(&config_path))?;

    // R-SEC-08: O agente opera exclusivamente por PULL de saída e nunca abre porta de escuta.
    let worker = AgentPullWorker::new_outbound_only("host-pc-01", "https://127.0.0.1:8080");
    worker.verify_zero_inbound_ports()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_health_handler() {
        assert_eq!(health().await, "ok");
    }

    #[test]
    fn test_missing_deployment_config_fails() {
        let missing = Path::new("config/nao-existe-sp00.yaml");
        assert!(ensure_deployment_config(missing).is_err());
    }
}
