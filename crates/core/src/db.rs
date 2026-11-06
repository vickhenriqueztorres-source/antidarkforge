//! Pool de conexão PostgreSQL, execução de migrations SQLx, health check e invariantes de banco (SP-03 e SP-03-R2 / ALT-002).

use sha2::{Digest, Sha256};
use sqlx::postgres::{PgPool, PgPoolOptions};
use sqlx::Row;
use thiserror::Error;
use uuid::Uuid;

/// Erros da camada de banco de dados.
#[derive(Debug, Error)]
pub enum DbError {
    #[error("Falha ao conectar ao banco PostgreSQL: {0}")]
    ConnectionFailed(String),

    #[error("Falha ao executar migrations SQLx: {0}")]
    MigrationFailed(String),

    #[error("Falha no health check do banco de dados: {0}")]
    HealthCheckFailed(String),

    #[error("Erro em consulta SQL: {0}")]
    QueryFailed(#[from] sqlx::Error),

    #[error("Quebra na cadeia de hashes de audit_events no registro id={id}: esperado prev_hash={expected:?}, encontrado={found:?} (R-SEC-04)")]
    AuditChainBroken {
        id: i64,
        expected: Option<String>,
        found: Option<String>,
    },
}

/// Retorna a URL de conexão configurada em `DATABASE_URL` ou o padrão local do `docker-compose.yml`.
pub fn default_database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://antidetect:antidetect_dev@127.0.0.1:5433/antidetect".to_string()
    })
}

/// Cria o pool de conexões com o PostgreSQL.
pub async fn create_pool(database_url: &str, max_connections: u32) -> Result<PgPool, DbError> {
    PgPoolOptions::new()
        .max_connections(max_connections)
        .connect(database_url)
        .await
        .map_err(|err| DbError::ConnectionFailed(err.to_string()))
}

/// Executa todas as migrations pendentes de `migrations/` usando `sqlx::migrate!`.
pub async fn run_migrations(pool: &PgPool) -> Result<(), DbError> {
    sqlx::migrate!("../../migrations")
        .run(pool)
        .await
        .map_err(|err| DbError::MigrationFailed(err.to_string()))
}

/// Verifica a saúde da conexão com o PostgreSQL.
pub async fn health_check(pool: &PgPool) -> Result<(), DbError> {
    let row = sqlx::query("SELECT 1 AS ok")
        .fetch_one(pool)
        .await
        .map_err(|err| DbError::HealthCheckFailed(err.to_string()))?;
    let val: i32 = row
        .try_get("ok")
        .map_err(|err| DbError::HealthCheckFailed(err.to_string()))?;
    if val != 1 {
        return Err(DbError::HealthCheckFailed(format!(
            "Resposta inesperada do banco: {val}"
        )));
    }
    Ok(())
}

/// Calcula o hash SHA-256 encadeado de um evento de auditoria (R-SEC-04).
pub fn compute_audit_hash(
    prev_hash: Option<&str>,
    actor: &str,
    action: &str,
    profile_id: Option<Uuid>,
    detail: &serde_json::Value,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.unwrap_or("GENESIS").as_bytes());
    hasher.update(b"|");
    hasher.update(actor.as_bytes());
    hasher.update(b"|");
    hasher.update(action.as_bytes());
    hasher.update(b"|");
    if let Some(pid) = profile_id {
        hasher.update(pid.to_string().as_bytes());
    }
    hasher.update(b"|");
    hasher.update(detail.to_string().as_bytes());
    hex::encode(hasher.finalize())
}

/// Insere um novo evento em `audit_events` encadeando o hash do último registro (R-SEC-04).
pub async fn append_audit_event(
    pool: &PgPool,
    actor: &str,
    action: &str,
    profile_id: Option<Uuid>,
    detail: &serde_json::Value,
) -> Result<(i64, String), DbError> {
    let mut tx = pool.begin().await?;
    sqlx::query("LOCK TABLE audit_events IN EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;

    let prev_row = sqlx::query("SELECT hash FROM audit_events ORDER BY id DESC LIMIT 1")
        .fetch_optional(&mut *tx)
        .await?;

    let prev_hash: Option<String> = match prev_row {
        Some(r) => Some(r.try_get("hash")?),
        None => None,
    };

    let hash = compute_audit_hash(prev_hash.as_deref(), actor, action, profile_id, detail);

    let inserted = sqlx::query(
        "INSERT INTO audit_events (actor, action, profile_id, detail, prev_hash, hash)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id",
    )
    .bind(actor)
    .bind(action)
    .bind(profile_id)
    .bind(detail)
    .bind(prev_hash)
    .bind(&hash)
    .fetch_one(&mut *tx)
    .await?;

    let id: i64 = inserted.try_get("id")?;
    tx.commit().await?;
    Ok((id, hash))
}

/// Verifica a integridade do encadeamento de hashes em `audit_events` (R-SEC-04).
pub async fn verify_audit_chain(pool: &PgPool) -> Result<usize, DbError> {
    let rows = sqlx::query("SELECT id, prev_hash, hash FROM audit_events ORDER BY id ASC")
        .fetch_all(pool)
        .await?;

    let mut expected_prev: Option<String> = None;
    for row in &rows {
        let id: i64 = row.try_get("id")?;
        let prev_hash: Option<String> = row.try_get("prev_hash")?;
        let hash: String = row.try_get("hash")?;

        if prev_hash != expected_prev {
            return Err(DbError::AuditChainBroken {
                id,
                expected: expected_prev,
                found: prev_hash,
            });
        }
        expected_prev = Some(hash);
    }

    Ok(rows.len())
}

/// Reconstrói a tabela `traffic_daily` inteiramente a partir de `network_events` (R-SEC-05).
pub async fn rebuild_traffic_daily(pool: &PgPool) -> Result<u64, DbError> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM traffic_daily")
        .execute(&mut *tx)
        .await?;

    let res = sqlx::query(
        "INSERT INTO traffic_daily (profile_id, day, bytes_up, bytes_down)
         SELECT
           profile_id,
           (at AT TIME ZONE 'UTC')::date AS day,
           COALESCE(SUM(bytes_up), 0)::bigint AS bytes_up,
           COALESCE(SUM(bytes_down), 0)::bigint AS bytes_down
         FROM network_events
         WHERE profile_id IS NOT NULL
         GROUP BY profile_id, (at AT TIME ZONE 'UTC')::date",
    )
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(res.rows_affected())
}
