pub mod audit;
pub mod auth;
pub mod bandwidth;
pub mod builds;
pub mod canary;
pub mod idempotency;
pub mod network;
pub mod rbac;
pub mod release;
pub mod routes;
pub mod scheduler;

use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::middleware;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use sqlx::PgPool;

use crate::audit::{ExternalAuditAnchor, MemoryAuditAnchor};
use crate::auth::{require_auth, JwtSecret};
use crate::idempotency::{idempotency_middleware, IdempotencyStore};

/// Estado compartilhado do servidor Control Plane.
#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub jwt_secret: JwtSecret,
    pub idempotency: IdempotencyStore,
    pub audit_anchor: Arc<dyn ExternalAuditAnchor>,
}

impl AppState {
    /// Cria o estado do Control Plane com âncora externa em memória e TTL padrão de idempotência.
    pub fn new(pool: PgPool, jwt_secret: JwtSecret) -> Self {
        Self {
            pool,
            jwt_secret,
            idempotency: IdempotencyStore::new(Duration::from_secs(3600)),
            audit_anchor: Arc::new(MemoryAuditAnchor::new()),
        }
    }
}

/// Endpoint público de health check (`GET /health`).
async fn health_handler(State(state): State<AppState>) -> (StatusCode, Json<serde_json::Value>) {
    match antidetect_core::db::health_check(&state.pool).await {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({ "status": "ok" })),
        ),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "status": "unhealthy", "error": e.to_string() })),
        ),
    }
}

/// Constrói o roteador Axum completo do Control Plane com middlewares de autenticação e idempotência.
pub fn build_router(state: AppState) -> Router {
    let protected = Router::new()
        .route(
            "/cohorts",
            post(routes::cohorts::create_cohort).get(routes::cohorts::list_cohorts),
        )
        .route(
            "/hosts",
            post(routes::hosts::create_host).get(routes::hosts::list_hosts),
        )
        .route(
            "/hosts/:host_id/interfaces",
            post(routes::hosts::create_host_interface),
        )
        .route("/profiles", post(routes::profiles::create_profile))
        .route(
            "/profiles/:profile_id",
            get(routes::profiles::get_profile).delete(routes::profiles::delete_profile),
        )
        .route(
            "/profiles/:profile_id/state",
            put(routes::profiles::update_profile_state),
        )
        .route(
            "/profiles/:profile_id/phase",
            get(routes::profiles::get_profile_phase),
        )
        .route(
            "/profiles/:profile_id/phase/advance",
            post(routes::profiles::advance_profile_phase),
        )
        .route(
            "/profiles/:profile_id/phase/incident",
            post(routes::profiles::record_phase_incident),
        )
        .route(
            "/profiles/:profile_id/actions/upload",
            post(routes::profiles::register_upload_action),
        )
        .route(
            "/profiles/:profile_id/actions/metadata-edit",
            post(routes::profiles::register_metadata_edit_action),
        )
        .route(
            "/profiles/:profile_id/actions/channel-config",
            post(routes::profiles::register_channel_config_action),
        )
        .route(
            "/profiles/:profile_id/automation",
            put(routes::profiles::update_profile_automation),
        )
        .route(
            "/profiles/:profile_id/media/reuse-override",
            post(routes::profiles::override_media_reuse),
        )
        .route("/runs", post(routes::runs::start_run))
        .route("/runs/:run_id", get(routes::runs::get_run))
        .route("/runs/:run_id/end", post(routes::runs::end_run))
        .route(
            "/builds/:build_id/parity-report",
            post(routes::runs::record_build_parity_report),
        )
        .route(
            "/builds/:build_id/parity-gate",
            get(routes::runs::get_build_parity_gate),
        )
        .route(
            "/builds/:build_id/identity-path",
            put(routes::runs::switch_build_identity_path),
        )
        .route("/network/events", get(routes::network::list_network_events))
        .route("/network/bypass", get(routes::network::list_network_bypass))
        .route("/audit/verify", get(routes::network::verify_audit_endpoint))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            idempotency_middleware,
        ))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth));

    Router::new()
        .route("/health", get(health_handler))
        .merge(protected)
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::{header, Method, Request};
    use chrono::{Duration as ChronoDuration, Utc};
    use tower::Service;
    use uuid::Uuid;

    use crate::auth::{encode_jwt, AuthError, Claims};
    use crate::rbac::Role;
    use crate::routes::network::NetworkEventDto;

    fn test_db_url() -> String {
        std::env::var("DATABASE_URL").unwrap_or_else(|_| {
            "postgres://antidetect:antidetect_dev@127.0.0.1:5433/antidetect".to_string()
        })
    }

    async fn call_app(app: &mut Router, req: Request<Body>) -> (StatusCode, serde_json::Value) {
        let resp = app.call(req).await.expect("chamada ao router falhou");
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .expect("leitura do body falhou");
        if bytes.is_empty() {
            (status, serde_json::Value::Null)
        } else {
            let val = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
            (status, val)
        }
    }

    #[test]
    fn test_service_refuses_boot_without_jwt_secret() {
        std::env::remove_var("JWT_SECRET");
        let res = JwtSecret::from_env();
        assert!(matches!(res, Err(AuthError::MissingJwtSecret)));

        let empty_res = JwtSecret::from_str_checked("   ");
        assert!(matches!(empty_res, Err(AuthError::MissingJwtSecret)));
    }

    #[test]
    fn test_openapi_yaml_is_valid() {
        let content = std::fs::read_to_string("../../openapi.yaml")
            .expect("openapi.yaml deve existir na raiz do repositório");
        let parsed: serde_yaml::Value =
            serde_yaml::from_str(&content).expect("openapi.yaml deve ser YAML válido");

        assert_eq!(parsed["openapi"].as_str(), Some("3.0.3"));
        let paths = parsed["paths"]
            .as_mapping()
            .expect("paths deve ser um mapeamento");
        for expected in [
            "/health",
            "/cohorts",
            "/hosts",
            "/hosts/{host_id}/interfaces",
            "/profiles",
            "/profiles/{profile_id}",
            "/profiles/{profile_id}/state",
            "/runs",
            "/runs/{run_id}",
            "/runs/{run_id}/end",
            "/network/events",
            "/network/bypass",
            "/audit/verify",
        ] {
            assert!(
                paths.contains_key(serde_yaml::Value::String(expected.to_string())),
                "openapi.yaml deve documentar o path {expected}"
            );
        }
    }

    #[test]
    fn test_r_sec_16_network_event_domain_never_leaks_in_debug_or_logs() {
        let dto = NetworkEventDto {
            id: 1,
            at: Utc::now(),
            run_id: Some(Uuid::new_v4()),
            profile_id: Some(Uuid::new_v4()),
            pid: Some(4321),
            domain: Some("secret-domain-never-in-logs.youtube.com".to_string()),
            remote_ip: Some("142.250.190.46".to_string()),
            port: Some(443),
            protocol: Some("tcp".to_string()),
            bytes_up: 512,
            bytes_down: 2048,
            duration_ms: Some(15),
            decision: "allowed".to_string(),
            rule_id: Some("r1".to_string()),
        };
        let formatted = format!("{dto:?}");
        assert!(
            !formatted.contains("secret-domain-never-in-logs.youtube.com"),
            "R-SEC-16 violado: domain apareceu na formatação de log/debug"
        );
        assert!(formatted.contains("REDACTED_R_SEC_16"));
    }

    #[tokio::test]
    async fn test_sp04_api_rbac_idempotency_audit_and_run_token_expiration() {
        let pool = antidetect_core::db::create_pool(&test_db_url(), 5)
            .await
            .expect("conexão com postgres");
        antidetect_core::db::run_migrations(&pool)
            .await
            .expect("migrations executadas");

        // Limpa audit_events para iniciar cadeia limpa neste teste integrado
        sqlx::query("DELETE FROM audit_events")
            .execute(&pool)
            .await
            .expect("limpeza inicial de audit_events");

        // Garante que existe uma build (com paridade green para o teste base de token de run)
        let build_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO builds (id, channel, chromium_version, patch_set, integrity_budget, binary_sha256, status, parity_status)
             VALUES ($1, 'stable-N', $2, 'fork-a-2mod', 'v3.0', 'deadbeef', 'stable', 'green')",
        )
        .bind(build_id)
        .bind(format!("124.0.{}", &build_id.to_string()[..6]))
        .execute(&pool)
        .await
        .expect("build base inserida");

        let secret = JwtSecret::from_str_checked("sp04-super-secret-key-from-env-fixture")
            .expect("segredo válido");
        let state = AppState::new(pool.clone(), secret.clone());
        let mut app = build_router(state.clone());

        // 1. Health check público funciona sem token; rota protegida sem token retorna 401
        let (status, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri("/hosts")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // Tokens para viewer, operator e admin
        let exp = (Utc::now() + ChronoDuration::hours(2)).timestamp();
        let viewer_token = encode_jwt(
            &Claims {
                sub: "viewer-user".to_string(),
                role: Role::Viewer,
                exp,
                run_id: None,
                allowed_profiles: None,
            },
            &secret,
        )
        .unwrap();

        let authorized_profile_id = Uuid::new_v4();
        let unauthorized_profile_id = Uuid::new_v4();

        let operator_token = encode_jwt(
            &Claims {
                sub: "operator-user".to_string(),
                role: Role::Operator,
                exp,
                run_id: None,
                allowed_profiles: Some(vec![authorized_profile_id]),
            },
            &secret,
        )
        .unwrap();

        let admin_token = encode_jwt(
            &Claims {
                sub: "admin-user".to_string(),
                role: Role::Admin,
                exp,
                run_id: None,
                allowed_profiles: None,
            },
            &secret,
        )
        .unwrap();

        // 2. R-SEC-10: viewer recebe 403 em TODA rota de escrita
        for (method, uri, body_json) in [
            (
                Method::POST,
                "/hosts",
                serde_json::json!({
                    "label": "viewer-host",
                    "os_template": "Win11-23H2",
                    "gpu_renderer": "ANGLE (NVIDIA RTX 3060)",
                    "driver_version": "31.0.15.4633",
                    "fonts_profile": "win11-default",
                    "timezone": "America/Sao_Paulo",
                    "locale": "pt-BR",
                    "display_scale": 1.0
                }),
            ),
            (
                Method::POST,
                "/cohorts",
                serde_json::json!({
                    "host_id": Uuid::new_v4(),
                    "build_channel": "stable-N",
                    "max_profiles": 10
                }),
            ),
            (
                Method::POST,
                "/profiles",
                serde_json::json!({
                    "name": "viewer-profile",
                    "cohort_id": Uuid::new_v4(),
                    "build_id": build_id,
                    "fingerprint_id": Uuid::new_v4(),
                    "network_mode": "direct",
                    "data_dir": "D:/profiles/viewer",
                    "status": "ready"
                }),
            ),
        ] {
            let (st, _) = call_app(
                &mut app,
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(header::AUTHORIZATION, format!("Bearer {viewer_token}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body_json.to_string()))
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "viewer deve receber 403 em {uri}");
        }

        // 3. R-INT-01 e R-INT-02: repetir POST com a mesma chave devolve a mesma resposta sem duplicar
        let host_id = Uuid::new_v4();
        let create_host_body = serde_json::json!({
            "id": host_id,
            "label": "sp04-host-01",
            "os_template": "Win11-23H2",
            "gpu_renderer": "ANGLE (NVIDIA RTX 3060)",
            "driver_version": "31.0.15.4633",
            "fonts_profile": "win11-default",
            "timezone": "America/Sao_Paulo",
            "locale": "pt-BR",
            "display_scale": 1.0
        });

        let (st1, resp1) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/hosts")
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("Idempotency-Key", "idem-host-001")
                .body(Body::from(create_host_body.to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st1, StatusCode::CREATED);

        // Segunda chamada com a mesma chave devolve exatamente a mesma resposta sem tocar no banco
        let duplicate_attempt = serde_json::json!({
            "id": Uuid::new_v4(),
            "label": "sp04-host-dup",
            "os_template": "Win11-23H2",
            "gpu_renderer": "ANGLE (NVIDIA RTX 3060)",
            "driver_version": "31.0.15.4633",
            "fonts_profile": "win11-default",
            "timezone": "America/Sao_Paulo",
            "locale": "pt-BR",
            "display_scale": 1.0
        });
        let (st2, resp2) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/hosts")
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("Idempotency-Key", "idem-host-001")
                .body(Body::from(duplicate_attempt.to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st2, StatusCode::CREATED);
        assert_eq!(resp1, resp2, "R-INT-01: resposta deve ser idêntica");

        let host_count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM hosts WHERE id = $1")
            .bind(host_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(host_count.0, 1);

        // Cria cohort
        let cohort_id = Uuid::new_v4();
        let (st_cohort, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/cohorts")
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "id": cohort_id,
                        "host_id": host_id,
                        "build_channel": "stable-N",
                        "max_profiles": 10
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_cohort, StatusCode::CREATED);

        // 4. Verificação de acesso por profile_id: operator só pode criar/ler authorized_profile_id
        let (st_unauth_create, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/profiles")
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "profile_id": unauthorized_profile_id,
                        "name": "unauth-prof",
                        "cohort_id": cohort_id,
                        "build_id": build_id,
                        "fingerprint_id": Uuid::new_v4(),
                        "network_mode": "direct",
                        "data_dir": format!("D:/profiles/{unauthorized_profile_id}"),
                        "status": "ready"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_unauth_create,
            StatusCode::FORBIDDEN,
            "operator não pode criar perfil fora do seu escopo"
        );

        let (st_auth_create, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/profiles")
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "profile_id": authorized_profile_id,
                        "name": "auth-prof",
                        "cohort_id": cohort_id,
                        "build_id": build_id,
                        "fingerprint_id": Uuid::new_v4(),
                        "network_mode": "direct",
                        "data_dir": format!("D:/profiles/{authorized_profile_id}"),
                        "status": "ready"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_auth_create, StatusCode::CREATED);

        // Consulta a profile_id não autorizado retorna 403 em /profiles/:id e /network/events
        let (st_unauth_get, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/profiles/{unauthorized_profile_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_unauth_get, StatusCode::FORBIDDEN);

        let (st_unauth_net, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/network/events?profile_id={unauthorized_profile_id}"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_unauth_net, StatusCode::FORBIDDEN);

        // 5. R-SEC-15: Token vinculado ao run funciona enquanto ativo e expira imediatamente ao fim do run
        let (st_run, run_resp) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/runs")
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "profile_id": authorized_profile_id,
                        "build_id": build_id,
                        "agent_id": "agent-sp04-01",
                        "fingerprint_checksum": "chk-sp04"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_run, StatusCode::CREATED);
        let run_id = Uuid::parse_str(run_resp["id"].as_str().unwrap()).unwrap();
        let run_token = run_resp["run_token"].as_str().unwrap().to_string();

        // Enquanto o run está ativo, o run_token consegue consultar o perfil
        let (st_active_tok, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/profiles/{authorized_profile_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {run_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_active_tok, StatusCode::OK);

        // Encerra o run
        let (st_end, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/runs/{run_id}/end"))
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "exit_code": 0, "exit_reason": "normal" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_end, StatusCode::OK);

        // R-SEC-15: Agora o run_token DEVE ser rejeitado com 401 Unauthorized!
        let (st_expired_tok, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/profiles/{authorized_profile_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {run_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_expired_tok,
            StatusCode::UNAUTHORIZED,
            "R-SEC-15: token vinculado ao run deve expirar imediatamente após o término do run"
        );

        // 6. R-SEC-11 e R-SEC-12: Verificação de auditoria compara com a âncora externa
        let (st_verify, verify_resp) = call_app(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri("/audit/verify")
                .header(header::AUTHORIZATION, format!("Bearer {admin_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_verify, StatusCode::OK);
        assert_eq!(verify_resp["valid"].as_bool(), Some(true));
        assert!(verify_resp["anchored_count"].as_u64().unwrap_or(0) >= 4);

        // Simula um atacante que altera o último evento no banco mantendo a constraint interna satisfeita:
        let last_row: (i64,) = sqlx::query_as(
            "SELECT id FROM audit_events ORDER BY id DESC LIMIT 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        sqlx::query("UPDATE audit_events SET hash = 'tampered-hash-by-attacker' WHERE id = $1")
            .bind(last_row.0)
            .execute(&pool)
            .await
            .unwrap();

        // A verificação via âncora externa (R-SEC-12) DEVE detectar a adulteração!
        let (st_verify_tampered, tampered_resp) = call_app(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri("/audit/verify")
                .header(header::AUTHORIZATION, format!("Bearer {admin_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_verify_tampered, StatusCode::OK);
        assert_eq!(
            tampered_resp["valid"].as_bool(),
            Some(false),
            "R-SEC-12: adulteração de hash no banco deve ser detectada pela âncora externa"
        );
        assert_eq!(tampered_resp["external_anchor_valid"].as_bool(), Some(false));

        // Limpa dados criados pelo teste
        let _ = sqlx::query("DELETE FROM runs WHERE id = $1")
            .bind(run_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM profiles WHERE id = $1")
            .bind(authorized_profile_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM cohorts WHERE id = $1")
            .bind(cohort_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM hosts WHERE id = $1")
            .bind(host_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM builds WHERE id = $1")
            .bind(build_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM audit_events")
            .execute(&pool)
            .await;
    }

    #[test]
    fn test_sp05_build_catalog_rejects_unregistered_and_verifies_checksum_and_patch_budget() {
        use crate::builds::{BuildCatalog, BuildParityStatus, BuildRegistryError, CatalogBuild};
        use antidetect_core::mode::BrowserIdentityPath;
        use sha2::{Digest, Sha256};
        use std::path::Path;

        let arch_path = Path::new("../../docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md");
        let mut catalog =
            BuildCatalog::from_appendix_b(arch_path).expect("deve ler Apêndice B");

        let binary_bytes = b"chromium-124-patched-binary-artifact";
        let expected_sha = hex::encode(Sha256::digest(binary_bytes));
        let valid_build_id = Uuid::new_v4();

        // Build fora do catálogo não abre (R-BLD-01)
        assert_eq!(
            catalog.verify_build_before_launch(valid_build_id, binary_bytes),
            Err(BuildRegistryError::BuildNotInCatalog(valid_build_id))
        );

        // Build com módulo fora do Apêndice B falha ao registrar (R-BLD-03 / F18)
        let bad_build = CatalogBuild {
            id: Uuid::new_v4(),
            channel: "stable-N".to_string(),
            chromium_version: "124.0.6367.60".to_string(),
            patch_set: "illegal-tls-patch".to_string(),
            modified_modules: vec![
                "third_party/blink/renderer/core/frame/navigator.cc".to_string(),
                "net/socket/ssl_client_socket_impl.cc".to_string(),
            ],
            binary_sha256: expected_sha.clone(),
            status: "stable".to_string(),
            parity_status: BuildParityStatus::Pending,
            identity_path: BrowserIdentityPath::ForkA,
        };
        assert!(matches!(
            catalog.register_build(bad_build),
            Err(BuildRegistryError::UnauthorizedPatchModule { .. })
        ));

        // Build com os 2 módulos permitidos do Apêndice B registra e valida checksum (R-BLD-02)
        let good_build = CatalogBuild {
            id: valid_build_id,
            channel: "stable-N".to_string(),
            chromium_version: "124.0.6367.60".to_string(),
            patch_set: "fork-a-2mod".to_string(),
            modified_modules: vec![
                "third_party/blink/renderer/core/frame/navigator.cc".to_string(),
                "third_party/blink/renderer/core/frame/screen.cc".to_string(),
            ],
            binary_sha256: expected_sha.clone(),
            status: "stable".to_string(),
            parity_status: BuildParityStatus::Pending,
            identity_path: BrowserIdentityPath::ForkA,
        };
        catalog
            .register_build(good_build)
            .expect("build dentro do orçamento deve registrar");

        // Checksum incorreto é rejeitado antes do uso (R-BLD-02)
        assert!(matches!(
            catalog.verify_build_before_launch(valid_build_id, b"corrupted-binary"),
            Err(BuildRegistryError::ChecksumMismatch { .. })
        ));

        // Checksum íntegro permite abertura
        let verified = catalog
            .verify_build_before_launch(valid_build_id, binary_bytes)
            .expect("build íntegra do catálogo deve ser aprovada");
        assert_eq!(verified.id, valid_build_id);

        // SP-05-R3 (ALT-003): R-PAR-07 — enquanto parity_status for Pending ou Red, perfil real é bloqueado e sintético é permitido (R-PAR-06)
        assert_eq!(
            catalog.verify_build_for_profile_open(valid_build_id, binary_bytes, false),
            Err(BuildRegistryError::ParityGateClosedForRealProfile {
                build_id: valid_build_id,
                parity_status: BuildParityStatus::Pending,
            })
        );
        assert!(catalog
            .verify_build_for_profile_open(valid_build_id, binary_bytes, true)
            .is_ok());

        catalog
            .update_build_parity_status(valid_build_id, BuildParityStatus::Red)
            .unwrap();
        assert_eq!(
            catalog.verify_build_for_profile_open(valid_build_id, binary_bytes, false),
            Err(BuildRegistryError::ParityGateClosedForRealProfile {
                build_id: valid_build_id,
                parity_status: BuildParityStatus::Red,
            })
        );

        catalog
            .update_build_parity_status(valid_build_id, BuildParityStatus::Green)
            .unwrap();
        assert!(catalog
            .verify_build_for_profile_open(valid_build_id, binary_bytes, false)
            .is_ok());

        // SP-05-R3 (ALT-003): D-20 / R-PAR-03 — tentativa de registrar patch que forja X-Client-Data é recusada
        let forged_xcd_build = CatalogBuild {
            id: Uuid::new_v4(),
            channel: "stable-N".to_string(),
            chromium_version: "124.0.6367.60".to_string(),
            patch_set: "forge-x-client-data-variations".to_string(),
            modified_modules: vec![
                "third_party/blink/renderer/core/frame/navigator.cc".to_string(),
            ],
            binary_sha256: expected_sha,
            status: "stable".to_string(),
            parity_status: BuildParityStatus::Green,
            identity_path: BrowserIdentityPath::ForkA,
        };
        assert!(matches!(
            catalog.register_build(forged_xcd_build),
            Err(BuildRegistryError::SyntheticXClientDataPatchForbidden { .. })
        ));
    }

    #[test]
    fn test_sp05_stratified_scheduler_60_30_10_over_1000_allocations() {
        use crate::scheduler::{FleetBuildChannel, StratifiedChannelScheduler};

        let mut scheduler = StratifiedChannelScheduler::new(42);
        let allocations = scheduler.allocate_batch(1000);
        assert_eq!(allocations.len(), 1000);

        let stable_n = allocations
            .iter()
            .filter(|&&c| c == FleetBuildChannel::StableN)
            .count();
        let n_minus_1 = allocations
            .iter()
            .filter(|&&c| c == FleetBuildChannel::NMinus1)
            .count();
        let n_minus_2 = allocations
            .iter()
            .filter(|&&c| c == FleetBuildChannel::NMinus2)
            .count();

        // Amostragem estratificada garante exatamente 600 / 300 / 100 em 1000 alocações
        assert_eq!(stable_n, 600);
        assert_eq!(n_minus_1, 300);
        assert_eq!(n_minus_2, 100);
    }

    #[test]
    fn test_sp05_canary_degraded_opens_incident_with_suspected_build() {
        use crate::canary::{CanaryHealthObservation, CanarySuspectKind, PermanentCanary};

        let canary_profile_id = Uuid::new_v4();
        let cohort_id = Uuid::new_v4();
        let canary_build_id = Uuid::new_v4();
        let fleet_build_id = Uuid::new_v4();

        let canary = PermanentCanary::start_parallel(
            canary_profile_id,
            cohort_id,
            canary_build_id,
            fleet_build_id,
        );
        assert!(canary.is_running_in_parallel);

        // Canário saudável -> nenhum incidente
        let healthy = CanaryHealthObservation {
            canary_degraded: false,
            fleet_degraded: false,
            symptom: "ok".to_string(),
            observed_at: Utc::now(),
        };
        assert!(canary.evaluate_health(&healthy).is_none());

        // Canário degradado e frota saudável -> abre incidente apontando canary_build_id como suspeito (R-CAN-02)
        let degraded = CanaryHealthObservation {
            canary_degraded: true,
            fleet_degraded: false,
            symptom: "challenge_rate_spike_on_canary_channel".to_string(),
            observed_at: Utc::now(),
        };
        let incident = canary
            .evaluate_health(&degraded)
            .expect("deve abrir incidente quando canário degrada");
        assert_eq!(incident.suspected_build_id, Some(canary_build_id));
        assert_eq!(incident.suspect_kind, CanarySuspectKind::CanaryBuildSuspect);
    }

    #[tokio::test]
    async fn test_sp04_r2_alt002_lifecycle_limits_automation_admin_and_media_reuse_override() {
        let pool = antidetect_core::db::create_pool(&test_db_url(), 5)
            .await
            .expect("conexão com postgres");
        antidetect_core::db::run_migrations(&pool)
            .await
            .expect("migrations executadas");

        sqlx::query("DELETE FROM audit_events")
            .execute(&pool)
            .await
            .expect("limpeza inicial de audit_events");

        let build_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO builds (id, channel, chromium_version, patch_set, integrity_budget, binary_sha256, status)
             VALUES ($1, 'stable-N', $2, 'fork-a-2mod', 'v3.0', 'deadbeef', 'stable')",
        )
        .bind(build_id)
        .bind(format!("124.0.{}", &build_id.to_string()[..6]))
        .execute(&pool)
        .await
        .expect("build base inserida");

        let secret = JwtSecret::from_str_checked("sp04-r2-super-secret-key-from-env-fixture")
            .expect("segredo válido");
        let state = AppState::new(pool.clone(), secret.clone());
        let mut app = build_router(state.clone());

        let exp = (Utc::now() + ChronoDuration::hours(2)).timestamp();
        let prof_new_id = Uuid::new_v4();
        let prof_imported_id = Uuid::new_v4();

        let operator_token = encode_jwt(
            &Claims {
                sub: "operator-r2".to_string(),
                role: Role::Operator,
                exp,
                run_id: None,
                allowed_profiles: Some(vec![prof_new_id, prof_imported_id]),
            },
            &secret,
        )
        .unwrap();

        let admin_token = encode_jwt(
            &Claims {
                sub: "admin-r2".to_string(),
                role: Role::Admin,
                exp,
                run_id: None,
                allowed_profiles: None,
            },
            &secret,
        )
        .unwrap();

        // Cria host e cohort
        let host_id = Uuid::new_v4();
        let (st_host, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/hosts")
                .header(header::AUTHORIZATION, format!("Bearer {admin_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "id": host_id,
                        "label": "sp04-r2-host",
                        "os_template": "Win11-23H2",
                        "gpu_renderer": "ANGLE (NVIDIA RTX 3060)",
                        "driver_version": "31.0.15.4633",
                        "fonts_profile": "win11-default",
                        "timezone": "America/Sao_Paulo",
                        "locale": "pt-BR",
                        "display_scale": 1.0
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_host, StatusCode::CREATED);

        let cohort_id = Uuid::new_v4();
        let (st_cohort, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/cohorts")
                .header(header::AUTHORIZATION, format!("Bearer {admin_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "id": cohort_id,
                        "host_id": host_id,
                        "build_channel": "stable-N",
                        "max_profiles": 15
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_cohort, StatusCode::CREATED);

        // 1. Cria canal novo: entra em 'novo' e automation_enabled = false (D-14, R-MAN-01, R-LIF-01)
        let (st_create_new, new_prof_json) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/profiles")
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "profile_id": prof_new_id,
                        "name": "canal-novo",
                        "cohort_id": cohort_id,
                        "build_id": build_id,
                        "fingerprint_id": Uuid::new_v4(),
                        "network_mode": "direct",
                        "data_dir": format!("D:/profiles/{prof_new_id}"),
                        "status": "ready",
                        "channel_id": format!("UC{}", &prof_new_id.simple().to_string()[..16]),
                        "operator_checklist_confirmed": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_create_new, StatusCode::CREATED);
        assert_eq!(new_prof_json["automation_enabled"].as_bool(), Some(false));
        assert_eq!(
            new_prof_json["operator_checklist_confirmed_by"].as_str(),
            Some("operator-r2")
        );

        let (st_phase, phase_json) = call_app(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/profiles/{prof_new_id}/phase"))
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_phase, StatusCode::OK);
        assert_eq!(phase_json["current_phase"].as_str(), Some("novo"));

        // 2. R-LIF-02: Perfil em 'novo' NÃO consegue registrar upload nem editar metadados; configuração só perfil básico 1 vez
        let (st_upload_novo, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/profiles/{prof_new_id}/actions/upload"))
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "title": "video-proibido-em-novo" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_upload_novo,
            StatusCode::FORBIDDEN,
            "R-LIF-02: upload em fase 'novo' deve ser recusado"
        );

        let (st_edit_novo, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/profiles/{prof_new_id}/actions/metadata-edit"))
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "video_id": "v1", "field": "title" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_edit_novo,
            StatusCode::FORBIDDEN,
            "R-LIF-02: edição de metadados em fase 'novo' deve ser recusada"
        );

        // Configuração básica 1ª vez é aceita; 2ª vez é recusada
        let (st_cfg_1, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/profiles/{prof_new_id}/actions/channel-config"))
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "is_basic_profile": true, "setting_name": "avatar_banner" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_cfg_1, StatusCode::OK);

        let (st_cfg_2, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/profiles/{prof_new_id}/actions/channel-config"))
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "is_basic_profile": true, "setting_name": "second_change" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_cfg_2,
            StatusCode::FORBIDDEN,
            "R-LIF-02: segunda alteração de configuração em 'novo' deve ser recusada"
        );

        // 3. R-LIF-03: Pular fase ('novo' -> 'ativo') é recusado inclusive para admin; avançar antes do tempo mínimo (14d) também é recusado
        let (st_skip_admin, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/profiles/{prof_new_id}/phase/advance"))
                .header(header::AUTHORIZATION, format!("Bearer {admin_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "target_phase": "ativo", "reason": "admin tentando pular" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_skip_admin,
            StatusCode::FORBIDDEN,
            "R-LIF-03: pular fase deve ser recusado inclusive para admin"
        );

        let (st_early_admin, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/profiles/{prof_new_id}/phase/advance"))
                .header(header::AUTHORIZATION, format!("Bearer {admin_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "target_phase": "aquecendo", "reason": "antes de 14 dias" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_early_admin,
            StatusCode::FORBIDDEN,
            "R-LIF-03: avançar antes do tempo mínimo deve ser recusado inclusive para admin"
        );

        // Retrocede phase_started_at em 15 dias para permitir avanço 'novo' -> 'aquecendo'
        sqlx::query(
            "UPDATE profile_phase SET phase_started_at = now() - interval '15 days' WHERE profile_id = $1",
        )
        .bind(prof_new_id)
        .execute(&pool)
        .await
        .unwrap();

        let (st_adv_aquecendo, adv_json) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/profiles/{prof_new_id}/phase/advance"))
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "target_phase": "aquecendo", "reason": "14 dias sem incidente" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_adv_aquecendo, StatusCode::OK);
        assert_eq!(adv_json["current_phase"].as_str(), Some("aquecendo"));

        // Em 'aquecendo': 1 upload por semana permitido, 2º recusado (R-LIF-02)
        let (st_up_aq1, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/profiles/{prof_new_id}/actions/upload"))
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "title": "primeiro-video-aquecendo" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_up_aq1, StatusCode::OK);

        let (st_up_aq2, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/profiles/{prof_new_id}/actions/upload"))
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "title": "segundo-video-aquecendo-bloqueado" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_up_aq2,
            StatusCode::FORBIDDEN,
            "R-LIF-02: segundo upload na mesma semana em 'aquecendo' deve ser recusado"
        );

        // 4. R-LIF-04 e R-LIF-06: Incidente 'egress_changed' leva a 'resfriando', e ao sair volta para 'aquecendo'
        let (st_inc, inc_json) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/profiles/{prof_new_id}/phase/incident"))
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "trigger": "egress_changed", "detail": "ASN alterado na sonda" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_inc, StatusCode::OK);
        assert_eq!(inc_json["current_phase"].as_str(), Some("resfriando"));
        assert_eq!(inc_json["previous_phase"].as_str(), Some("aquecendo"));

        // Em 'resfriando', upload é recusado
        let (st_up_cool, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/profiles/{prof_new_id}/actions/upload"))
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "title": "video-em-resfriando" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_up_cool, StatusCode::FORBIDDEN);

        // 5. R-LIF-05: Canal antigo importado entra diretamente como 'ativo'
        let (st_imp, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/profiles")
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "profile_id": prof_imported_id,
                        "name": "canal-importado",
                        "cohort_id": cohort_id,
                        "build_id": build_id,
                        "fingerprint_id": Uuid::new_v4(),
                        "network_mode": "direct",
                        "data_dir": format!("D:/profiles/{prof_imported_id}"),
                        "status": "ready",
                        "channel_id": format!("UC{}", &prof_imported_id.simple().to_string()[..16]),
                        "is_existing_channel_with_history": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_imp, StatusCode::CREATED);

        let (_, imp_phase_json) = call_app(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/profiles/{prof_imported_id}/phase"))
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            imp_phase_json["current_phase"].as_str(),
            Some("ativo"),
            "R-LIF-05: canal antigo importado deve entrar como 'ativo'"
        );

        // 6. R-MAN-01: Ligar automação exige admin E motivo não vazio
        let (st_auto_op, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/profiles/{prof_new_id}/automation"))
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "enabled": true, "reason": "tentativa por operator" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_auto_op,
            StatusCode::FORBIDDEN,
            "R-MAN-01: operator não pode ligar automação"
        );

        let (st_auto_no_reason, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/profiles/{prof_new_id}/automation"))
                .header(header::AUTHORIZATION, format!("Bearer {admin_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "enabled": true, "reason": "   " }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_auto_no_reason,
            StatusCode::FORBIDDEN,
            "R-MAN-01: admin sem motivo não pode ligar automação"
        );

        let (st_auto_ok, auto_ok_json) = call_app(
            &mut app,
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/profiles/{prof_new_id}/automation"))
                .header(header::AUTHORIZATION, format!("Bearer {admin_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "enabled": true, "reason": "teste controlado de superfície de baixo risco" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_auto_ok, StatusCode::OK);
        assert_eq!(auto_ok_json["automation_enabled"].as_bool(), Some(true));

        // 7. D-13: Override de reuso de mídia exige admin E motivo não vazio
        let media_id = Uuid::new_v4();
        let (st_ovr_op, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/profiles/{prof_new_id}/media/reuse-override"))
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "media_asset_id": media_id, "reason": "operator tentando override" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_ovr_op,
            StatusCode::FORBIDDEN,
            "D-13: operator não pode aprovar override de reuso de mídia"
        );

        let (st_ovr_no_reason, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/profiles/{prof_new_id}/media/reuse-override"))
                .header(header::AUTHORIZATION, format!("Bearer {admin_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "media_asset_id": media_id, "reason": "" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_ovr_no_reason,
            StatusCode::FORBIDDEN,
            "D-13: admin sem motivo não pode aprovar override de reuso de mídia"
        );

        let (st_ovr_ok, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/profiles/{prof_new_id}/media/reuse-override"))
                .header(header::AUTHORIZATION, format!("Bearer {admin_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "media_asset_id": media_id, "reason": "falso-positivo verificado manualmente" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ovr_ok, StatusCode::OK);

        // Limpa registros criados no teste
        let _ = sqlx::query("DELETE FROM profiles WHERE id IN ($1, $2)")
            .bind(prof_new_id)
            .bind(prof_imported_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM cohorts WHERE id = $1")
            .bind(cohort_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM hosts WHERE id = $1")
            .bind(host_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM builds WHERE id = $1")
            .bind(build_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM audit_events")
            .execute(&pool)
            .await;
    }

    #[tokio::test]
    async fn test_sp04_r3_alt003_parity_gate_d19_path_lock_and_d20_x_client_data_guard() {
        let pool = antidetect_core::db::create_pool(&test_db_url(), 5)
            .await
            .expect("conexão com postgres");
        antidetect_core::db::run_migrations(&pool)
            .await
            .expect("migrations executadas");

        sqlx::query("DELETE FROM audit_events")
            .execute(&pool)
            .await
            .expect("limpeza inicial de audit_events");

        // Build criada inicialmente com parity_status default ('pending') e identity_path ('fork_a')
        let build_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO builds (id, channel, chromium_version, patch_set, integrity_budget, binary_sha256, status)
             VALUES ($1, 'stable-N', $2, 'fork-a-2mod', 'v3.0', 'deadbeef', 'stable')",
        )
        .bind(build_id)
        .bind(format!("130.0.{}", &build_id.to_string()[..6]))
        .execute(&pool)
        .await
        .expect("build base inserida");

        let secret = JwtSecret::from_str_checked("sp04-r3-super-secret-key-from-env-fixture")
            .expect("segredo válido");
        let state = AppState::new(pool.clone(), secret.clone());
        let mut app = build_router(state.clone());

        let exp = (Utc::now() + ChronoDuration::hours(2)).timestamp();
        let real_profile_id = Uuid::new_v4();
        let synthetic_profile_id = Uuid::new_v4();

        let operator_token = encode_jwt(
            &Claims {
                sub: "operator-r3".to_string(),
                role: Role::Operator,
                exp,
                run_id: None,
                allowed_profiles: Some(vec![real_profile_id, synthetic_profile_id]),
            },
            &secret,
        )
        .unwrap();

        let admin_token = encode_jwt(
            &Claims {
                sub: "admin-r3".to_string(),
                role: Role::Admin,
                exp,
                run_id: None,
                allowed_profiles: None,
            },
            &secret,
        )
        .unwrap();

        // Cria host e cohort
        let host_id = Uuid::new_v4();
        let (st_host, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/hosts")
                .header(header::AUTHORIZATION, format!("Bearer {admin_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "id": host_id,
                        "label": "sp04-r3-host",
                        "os_template": "Win11-23H2",
                        "gpu_renderer": "ANGLE (NVIDIA RTX 3060)",
                        "driver_version": "31.0.15.4633",
                        "fonts_profile": "win11-default",
                        "timezone": "America/Sao_Paulo",
                        "locale": "pt-BR",
                        "display_scale": 1.0
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_host, StatusCode::CREATED);

        let cohort_id = Uuid::new_v4();
        let (st_cohort, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/cohorts")
                .header(header::AUTHORIZATION, format!("Bearer {admin_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "id": cohort_id,
                        "host_id": host_id,
                        "build_channel": "stable-N",
                        "max_profiles": 15
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_cohort, StatusCode::CREATED);

        // Cria perfil real (is_synthetic = false) e perfil sintético (is_synthetic = true)
        let (st_real, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/profiles")
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "profile_id": real_profile_id,
                        "name": "real-prof-r3",
                        "cohort_id": cohort_id,
                        "build_id": build_id,
                        "fingerprint_id": Uuid::new_v4(),
                        "network_mode": "direct",
                        "data_dir": format!("D:/profiles/{real_profile_id}"),
                        "status": "ready",
                        "is_synthetic": false
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_real, StatusCode::CREATED);

        let (st_syn, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/profiles")
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "profile_id": synthetic_profile_id,
                        "name": "synthetic-prof-r3",
                        "cohort_id": cohort_id,
                        "build_id": build_id,
                        "fingerprint_id": Uuid::new_v4(),
                        "network_mode": "direct",
                        "data_dir": format!("D:/profiles/{synthetic_profile_id}"),
                        "status": "ready",
                        "is_synthetic": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_syn, StatusCode::CREATED);

        // 1. Consulta estado inicial da trava: pending -> gate_state = closed, real_profiles_allowed = false
        let (st_gate_init, gate_init_json) = call_app(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/builds/{build_id}/parity-gate"))
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_gate_init, StatusCode::OK);
        assert_eq!(gate_init_json["parity_status"].as_str(), Some("pending"));
        assert_eq!(gate_init_json["identity_path"].as_str(), Some("fork_a"));
        assert_eq!(gate_init_json["gate_state"].as_str(), Some("closed"));
        assert_eq!(gate_init_json["real_profiles_allowed"].as_bool(), Some(false));

        // 2. R-PAR-07: Tentar iniciar run de perfil real com build 'pending' DEVE ser bloqueado (403)
        let (st_run_pending, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/runs")
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "profile_id": real_profile_id,
                        "build_id": build_id,
                        "agent_id": "agent-r3",
                        "fingerprint_checksum": "chk-r3"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_run_pending,
            StatusCode::FORBIDDEN,
            "R-PAR-07: perfil real não pode abrir com paridade pending"
        );

        // 3. D-20 / R-PAR-03: Tentar registrar relatório com X-Client-Data forjado ou iniciar run com X-Client-Data sintético DEVE ser recusado (403)
        let (st_forged_rep, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/builds/{build_id}/parity-report"))
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "reference_version": "130.0.6723.58",
                        "identity_path": "fork_a",
                        "x_client_data_status": "forged_synthetic_header",
                        "diffs": [],
                        "blocking_diff_count": 0,
                        "verdict": "green"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_forged_rep,
            StatusCode::FORBIDDEN,
            "D-20: control-plane deve recusar x_client_data_status inventado"
        );

        let (st_forged_run, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/runs")
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "profile_id": synthetic_profile_id,
                        "build_id": build_id,
                        "agent_id": "agent-r3",
                        "fingerprint_checksum": "chk-r3",
                        "custom_x_client_data": "CIi2yQEIpbbJAQ=="
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_forged_run,
            StatusCode::FORBIDDEN,
            "D-20: control-plane deve recusar injeção de custom_x_client_data no run"
        );

        // 4. Registra relatório RED honesto (X-Client-Data ausente no fork reportado como diferença)
        let (st_red_rep, red_rep_json) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/builds/{build_id}/parity-report"))
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "reference_version": "130.0.6723.58",
                        "identity_path": "fork_a",
                        "x_client_data_status": "absent_reported",
                        "diffs": [{"surface": "x_client_data", "severity": "blocking"}],
                        "blocking_diff_count": 1,
                        "verdict": "red"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_red_rep, StatusCode::CREATED);
        assert_eq!(red_rep_json["gate_state"].as_str(), Some("closed"));
        assert_eq!(red_rep_json["real_profiles_allowed"].as_bool(), Some(false));

        // Com paridade RED, perfil real continua bloqueado (R-PAR-07), mas perfil sintético ABRE (R-PAR-06)
        let (st_run_red_real, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/runs")
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "profile_id": real_profile_id,
                        "build_id": build_id,
                        "agent_id": "agent-r3",
                        "fingerprint_checksum": "chk-r3"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_run_red_real, StatusCode::FORBIDDEN);

        let (st_run_red_syn, syn_run_json) = call_app(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/runs")
                .header(header::AUTHORIZATION, format!("Bearer {operator_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "profile_id": synthetic_profile_id,
                        "build_id": build_id,
                        "agent_id": "agent-r3-diag",
                        "fingerprint_checksum": "chk-r3-diag"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_run_red_syn,
            StatusCode::CREATED,
            "R-PAR-06: perfil sintético deve abrir mesmo com trava fechada (red)"
        );
        let syn_run_id = Uuid::parse_str(syn_run_json["id"].as_str().unwrap()).unwrap();

        // 5. D-19 / R-PAR-05: Tentativa de agente autônomo trocar para Caminho B DEVE ser recusada (mesmo com token admin)
        let (st_auto_b, _) = call_app(
            &mut app,
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/builds/{build_id}/identity-path"))
                .header(header::AUTHORIZATION, format!("Bearer {admin_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "target_path": "third_party_b",
                        "is_autonomous_agent": true,
                        "operator_reason": "agente tentando trocar sozinho"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_auto_b,
            StatusCode::FORBIDDEN,
            "D-19: agente autônomo NUNCA pode trocar para o Caminho B"
        );

        // Limpa dados criados no teste
        let _ = sqlx::query("DELETE FROM runs WHERE id = $1")
            .bind(syn_run_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM profiles WHERE id IN ($1, $2)")
            .bind(real_profile_id)
            .bind(synthetic_profile_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM cohorts WHERE id = $1")
            .bind(cohort_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM hosts WHERE id = $1")
            .bind(host_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM builds WHERE id = $1")
            .bind(build_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM audit_events")
            .execute(&pool)
            .await;
    }
}
