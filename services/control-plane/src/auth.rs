use axum::body::Body;
use axum::extract::State;
use axum::http::{header, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use thiserror::Error;
use uuid::Uuid;

use crate::rbac::Role;
use crate::AppState;

/// Segredo de assinatura JWT carregado exclusivamente de variável de ambiente.
#[derive(Clone)]
pub struct JwtSecret(Vec<u8>);

impl JwtSecret {
    /// Carrega o segredo da variável `JWT_SECRET`. Falha no boot se ausente ou vazio.
    pub fn from_env() -> Result<Self, AuthError> {
        let val = std::env::var("JWT_SECRET").map_err(|_| AuthError::MissingJwtSecret)?;
        Self::from_str_checked(&val)
    }

    /// Constrói `JwtSecret` validando que não está vazio.
    pub fn from_str_checked(secret: &str) -> Result<Self, AuthError> {
        if secret.trim().is_empty() {
            return Err(AuthError::MissingJwtSecret);
        }
        Ok(Self(secret.as_bytes().to_vec()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Claims contidas no token JWT do control-plane.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    /// Identificador do ator/usuário.
    pub sub: String,
    /// Papel RBAC (`admin`, `operator`, `viewer`).
    pub role: Role,
    /// Timestamp Unix de expiração em segundos.
    pub exp: i64,
    /// Execução (`run_id`) à qual este token está vinculado (R-SEC-15).
    #[serde(default)]
    pub run_id: Option<Uuid>,
    /// Lista de `profile_id` autorizados para este chamador.
    #[serde(default)]
    pub allowed_profiles: Option<Vec<Uuid>>,
}

/// Erros de autenticação e validação de sessão/token.
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("variável de ambiente obrigatória JWT_SECRET não definida ou vazia")]
    MissingJwtSecret,

    #[error("cabeçalho Authorization Bearer ausente ou malformado")]
    MissingBearerToken,

    #[error("formato de token JWT inválido")]
    InvalidTokenFormat,

    #[error("assinatura JWT inválida")]
    InvalidSignature,

    #[error("token JWT expirado")]
    TokenExpired,

    #[error("token vinculado ao run {0} expirou pois o run já encerrou ou não existe (R-SEC-15)")]
    RunEnded(Uuid),

    #[error("erro ao serializar/deserializar claims JWT: {0}")]
    Serialization(String),

    #[error("erro de banco ao verificar estado do run: {0}")]
    Database(String),
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let body = serde_json::json!({
            "error": "unauthorized",
            "message": self.to_string(),
        });
        (StatusCode::UNAUTHORIZED, axum::Json(body)).into_response()
    }
}

/// Calcula HMAC-SHA256 RFC 2104 usando `sha2::Sha256`.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let result = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// Comparação em tempo constante para evitar ataques de timing na assinatura.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Gera um token JWT HS256 assinado com o segredo fornecido.
pub fn encode_jwt(claims: &Claims, secret: &JwtSecret) -> Result<String, AuthError> {
    let header_json = br#"{"alg":"HS256","typ":"JWT"}"#;
    let payload_json =
        serde_json::to_vec(claims).map_err(|e| AuthError::Serialization(e.to_string()))?;

    let header_hex = hex::encode(header_json);
    let payload_hex = hex::encode(payload_json);
    let signing_input = format!("{header_hex}.{payload_hex}");
    let sig = hmac_sha256(secret.as_bytes(), signing_input.as_bytes());
    let sig_hex = hex::encode(sig);

    Ok(format!("{signing_input}.{sig_hex}"))
}

/// Decodifica e valida um token JWT, incluindo expiração temporal e término de `run` (R-SEC-15).
pub async fn decode_and_verify_jwt(
    token: &str,
    secret: &JwtSecret,
    pool: &PgPool,
) -> Result<Claims, AuthError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(AuthError::InvalidTokenFormat);
    }

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let expected_sig = hmac_sha256(secret.as_bytes(), signing_input.as_bytes());
    let provided_sig = hex::decode(parts[2]).map_err(|_| AuthError::InvalidTokenFormat)?;

    if !constant_time_eq(&expected_sig, &provided_sig) {
        return Err(AuthError::InvalidSignature);
    }

    let payload_bytes = hex::decode(parts[1]).map_err(|_| AuthError::InvalidTokenFormat)?;
    let claims: Claims = serde_json::from_slice(&payload_bytes)
        .map_err(|e| AuthError::Serialization(e.to_string()))?;

    let now = Utc::now().timestamp();
    if claims.exp <= now {
        return Err(AuthError::TokenExpired);
    }

    // R-SEC-15: Token vinculado a um run expira imediatamente ao fim do run.
    if let Some(run_id) = claims.run_id {
        let row: Option<(Option<DateTime<Utc>>,)> = sqlx::query_as(
            "SELECT ended_at FROM runs WHERE id = $1",
        )
        .bind(run_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| AuthError::Database(e.to_string()))?;

        match row {
            None => return Err(AuthError::RunEnded(run_id)),
            Some((Some(_ended_at),)) => return Err(AuthError::RunEnded(run_id)),
            Some((None,)) => {}
        }
    }

    Ok(claims)
}

/// Middleware Axum que exige autenticação JWT em todas as rotas protegidas.
pub async fn require_auth(
    State(state): State<AppState>,
    mut req: Request<Body>,
    next: Next,
) -> Result<Response, AuthError> {
    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(AuthError::MissingBearerToken)?;

    let token = auth_header
        .strip_prefix("Bearer ")
        .ok_or(AuthError::MissingBearerToken)?;

    let claims = decode_and_verify_jwt(token, &state.jwt_secret, &state.pool).await?;
    req.extensions_mut().insert(claims);

    Ok(next.run(req).await)
}
