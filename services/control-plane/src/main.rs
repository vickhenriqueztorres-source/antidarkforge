use anyhow::Context;
use control_plane::auth::JwtSecret;
use control_plane::{build_router, AppState};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // O serviço NÃO sobe sem JWT_SECRET definido em variável de ambiente.
    let jwt_secret = JwtSecret::from_env()
        .context("recusando iniciar o control-plane sem variável JWT_SECRET")?;

    let db_url = std::env::var("DATABASE_URL")
        .context("variável DATABASE_URL obrigatória para iniciar o control-plane")?;

    let pool = antidetect_core::db::create_pool(&db_url, 10)
        .await
        .context("falha ao criar pool PostgreSQL")?;

    antidetect_core::db::run_migrations(&pool)
        .await
        .context("falha ao executar migrations")?;

    let state = AppState::new(pool, jwt_secret);
    let app = build_router(state);

    let bind_addr =
        std::env::var("CONTROL_PLANE_BIND").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("falha ao fazer bind em {bind_addr}"))?;

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .context("erro no loop principal do servidor Axum")?;

    Ok(())
}
