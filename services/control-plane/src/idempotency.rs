use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{to_bytes, Body};
use axum::extract::State;
use axum::http::{HeaderValue, Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::Response;

use crate::auth::Claims;
use crate::AppState;

/// Cabeçalho HTTP padrão para chave de idempotência.
pub const IDEMPOTENCY_HEADER: &str = "idempotency-key";

/// Chave composta escopada por usuário, método HTTP, caminho e chave do cliente (R-INT-02).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ScopedIdempotencyKey {
    user_sub: String,
    method: String,
    path: String,
    client_key: String,
}

/// Resposta armazenada para repetição idempotente (R-INT-01).
#[derive(Debug, Clone)]
struct CachedResponse {
    status: StatusCode,
    content_type: Option<HeaderValue>,
    body: Vec<u8>,
    expires_at: Instant,
}

/// Armazenamento em memória com TTL e escopo por usuário para chaves de idempotência.
#[derive(Clone)]
pub struct IdempotencyStore {
    entries: Arc<Mutex<HashMap<ScopedIdempotencyKey, CachedResponse>>>,
    ttl: Duration,
}

impl IdempotencyStore {
    /// Cria um novo armazenamento de idempotência com o TTL especificado.
    pub fn new(ttl: Duration) -> Self {
        Self {
            entries: Arc::new(Mutex::new(HashMap::new())),
            ttl,
        }
    }

    /// Busca uma resposta válida (não expirada) para a chave escopada.
    fn get(&self, key: &ScopedIdempotencyKey) -> Option<CachedResponse> {
        let mut guard = self.entries.lock().ok()?;
        let now = Instant::now();
        guard.retain(|_, v| v.expires_at > now);
        guard.get(key).cloned()
    }

    /// Armazena a resposta associada à chave escopada pelo período de TTL configurado.
    fn insert(
        &self,
        key: ScopedIdempotencyKey,
        status: StatusCode,
        content_type: Option<HeaderValue>,
        body: Vec<u8>,
    ) {
        if let Ok(mut guard) = self.entries.lock() {
            let now = Instant::now();
            guard.retain(|_, v| v.expires_at > now);
            guard.insert(
                key,
                CachedResponse {
                    status,
                    content_type,
                    body,
                    expires_at: now + self.ttl,
                },
            );
        }
    }
}

/// Middleware Axum que aplica idempotência em requisições `POST` e `PUT` (R-INT-01, R-INT-02).
pub async fn idempotency_middleware(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let method = req.method().clone();
    if method != Method::POST && method != Method::PUT {
        return next.run(req).await;
    }

    let Some(client_key) = req
        .headers()
        .get(IDEMPOTENCY_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
    else {
        return next.run(req).await;
    };

    let user_sub = req
        .extensions()
        .get::<Claims>()
        .map(|c| c.sub.clone())
        .unwrap_or_else(|| "anonymous".to_string());

    let scoped_key = ScopedIdempotencyKey {
        user_sub,
        method: method.to_string(),
        path: req.uri().path().to_string(),
        client_key,
    };

    if let Some(cached) = state.idempotency.get(&scoped_key) {
        let mut builder = Response::builder()
            .status(cached.status)
            .header("x-idempotent-replay", "true");
        if let Some(ct) = cached.content_type {
            builder = builder.header(axum::http::header::CONTENT_TYPE, ct);
        }
        return builder
            .body(Body::from(cached.body))
            .unwrap_or_else(|_| Response::new(Body::empty()));
    }

    let response = next.run(req).await;
    let status = response.status();
    let content_type = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .cloned();

    let (parts, body) = response.into_parts();
    let bytes = match to_bytes(body, 4 * 1024 * 1024).await {
        Ok(b) => b.to_vec(),
        Err(_) => Vec::new(),
    };

    // Armazena respostas 2xx/4xx determinísticas para repetição idempotente
    if status.is_success() || status.is_client_error() {
        state
            .idempotency
            .insert(scoped_key, status, content_type, bytes.clone());
    }

    Response::from_parts(parts, Body::from(bytes))
}
