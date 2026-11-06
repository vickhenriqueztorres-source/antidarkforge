use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::auth::Claims;

/// Papéis de controle de acesso baseados em função (RBAC) conforme §12 e SP-04.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    Operator,
    Viewer,
}

impl Role {
    /// Verifica se o papel possui permissão de escrita (`admin` ou `operator`).
    pub fn can_write(self) -> bool {
        matches!(self, Role::Admin | Role::Operator)
    }

    /// Verifica se o papel é administrador.
    pub fn is_admin(self) -> bool {
        matches!(self, Role::Admin)
    }
}

/// Erros de autorização RBAC e escopo de recursos.
#[derive(Debug, Error)]
pub enum RbacError {
    #[error("papel '{0:?}' não possui permissão de escrita (R-SEC-10)")]
    ForbiddenWrite(Role),

    #[error("operação restrita ao papel 'admin'")]
    AdminRequired,

    #[error("acesso negado ao profile_id {0}")]
    ProfileAccessDenied(Uuid),
}

impl IntoResponse for RbacError {
    fn into_response(self) -> Response {
        let body = serde_json::json!({
            "error": "forbidden",
            "message": self.to_string(),
        });
        (StatusCode::FORBIDDEN, axum::Json(body)).into_response()
    }
}

/// Exige que o chamador tenha papel `operator` ou `admin` para rotas de escrita (R-SEC-10).
pub fn require_write_role(claims: &Claims) -> Result<(), RbacError> {
    if claims.role.can_write() {
        Ok(())
    } else {
        Err(RbacError::ForbiddenWrite(claims.role))
    }
}

/// Exige que o chamador tenha papel `admin`.
pub fn require_admin_role(claims: &Claims) -> Result<(), RbacError> {
    if claims.role.is_admin() {
        Ok(())
    } else {
        Err(RbacError::AdminRequired)
    }
}

/// Verifica se o chamador tem acesso ao `profile_id` informado (fail-closed).
pub fn verify_profile_access(claims: &Claims, profile_id: Uuid) -> Result<(), RbacError> {
    match &claims.allowed_profiles {
        Some(allowed) => {
            if allowed.contains(&profile_id) {
                Ok(())
            } else {
                Err(RbacError::ProfileAccessDenied(profile_id))
            }
        }
        None => {
            if claims.role.is_admin() {
                Ok(())
            } else {
                Err(RbacError::ProfileAccessDenied(profile_id))
            }
        }
    }
}
