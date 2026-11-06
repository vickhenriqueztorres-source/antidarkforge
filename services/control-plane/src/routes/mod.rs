pub mod cohorts;
pub mod hosts;
pub mod network;
pub mod profiles;
pub mod runs;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use thiserror::Error;

use crate::audit::AuditError;
use crate::rbac::RbacError;

/// Erro padronizado das rotas HTTP do control-plane.
#[derive(Debug, Error)]
pub enum ApiError {
    #[error(transparent)]
    Rbac(#[from] RbacError),

    #[error(transparent)]
    Audit(#[from] AuditError),

    #[error("recurso não encontrado: {0}")]
    NotFound(String),

    #[error("requisição inválida: {0}")]
    BadRequest(String),

    #[error("recusado por política (ALT-002): {0}")]
    PolicyRefused(String),

    #[error("erro de banco de dados: {0}")]
    Database(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            ApiError::Rbac(err) => err.into_response(),
            ApiError::NotFound(msg) => (
                StatusCode::NOT_FOUND,
                axum::Json(serde_json::json!({ "error": "not_found", "message": msg })),
            )
                .into_response(),
            ApiError::BadRequest(msg) => (
                StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({ "error": "bad_request", "message": msg })),
            )
                .into_response(),
            ApiError::PolicyRefused(msg) => (
                StatusCode::FORBIDDEN,
                axum::Json(serde_json::json!({ "error": "policy_refused", "message": msg })),
            )
                .into_response(),
            ApiError::Audit(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(serde_json::json!({ "error": "audit_error", "message": err.to_string() })),
            )
                .into_response(),
            ApiError::Database(msg) => (
                StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({ "error": "database_error", "message": msg })),
            )
                .into_response(),
        }
    }
}
