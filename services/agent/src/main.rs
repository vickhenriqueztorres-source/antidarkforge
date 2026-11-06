//! Serviço Agent local (bootstrap SP-00).
// TODO(SP-14): implementar shutdown.rs.
// TODO(SP-15): implementar pull.rs sem expor porta de entrada em operação remota.

use std::net::SocketAddr;
use std::path::Path;

use anyhow::{Context, Result};
use axum::{routing::get, Router};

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

    let addr = SocketAddr::from(([127, 0, 0, 1], 8081));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .context("Falha ao abrir socket do agent")?;
    axum::serve(listener, app())
        .await
        .context("Erro no servidor HTTP do agent")?;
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
