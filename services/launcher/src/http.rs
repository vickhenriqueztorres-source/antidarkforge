//! Servidor HTTP local (`127.0.0.1:4580`) do Painel Cyber-Telemetry de Perfis.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use axum::{
    body::Body,
    extract::{Path as AxumPath, State},
    http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode, Uri},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::analytics::{
    generate_supabase_sql_schema, ChannelAnalyticsSnapshot, CollectNowRequestBody,
    IntegrationChannelRecord, SupabaseConfig,
};
use crate::cycle4g::{CycleStatusDto, StartCycleInput};
use crate::logo::{generate_cyber_logo_ico, generate_cyber_logo_svg};
use crate::net4g_switch::Net4GSwitchStatusDto;
use crate::runner::{
    ActiveSessionDto, CleanVideoResultDto, CollectCommandError, LauncherRuntime,
    NetworkProbeSnapshot,
};
use crate::store::{
    AccountProfileRecord, CreateProfileInput, GroupProxyConfig, LauncherSettings,
    UpdateGroupProxyInput, UpdateProfileInput,
};

#[derive(Clone)]
pub struct LauncherHttpState {
    pub runtime: Arc<LauncherRuntime>,
    pub frontend_dist: PathBuf,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FullStateResponse {
    pub settings: LauncherSettings,
    pub network: NetworkProbeSnapshot,
    pub profiles: Vec<AccountProfileRecord>,
    pub active_sessions: Vec<ActiveSessionDto>,
    pub group_last_ip: BTreeMap<String, String>,
    pub group_proxies: BTreeMap<String, GroupProxyConfig>,
    pub cycle: CycleStatusDto,
    pub net4g: Net4GSwitchStatusDto,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiErrorBody {
    pub error: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSettingsBody {
    pub browser_executable: Option<String>,
    pub ffmpeg_executable: Option<String>,
    pub block_cross_group_same_ip: Option<bool>,
    pub adb_executable: Option<String>,
    pub airplane_hold_seconds: Option<u32>,
    pub blocked_home_ips: Option<Vec<String>>,
    pub preferred_4g_wifi_profile: Option<String>,
    pub auto_switch_network_on_4g: Option<bool>,
    pub restore_ethernet_on_stop_4g: Option<bool>,
    pub auto_open_studio_on_profile_open: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnableNet4GBody {
    pub preferred_wifi_profile: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HomeIpBody {
    pub ip: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenProfileBody {
    #[serde(default)]
    pub force_same_ip: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SanitizeVideoBody {
    pub source_video_path: String,
}

fn json_err(status: StatusCode, msg: impl Into<String>) -> Response {
    (
        status,
        Json(ApiErrorBody {
            error: msg.into(),
        }),
    )
        .into_response()
}

fn is_allowed_local_origin(origin: &str) -> bool {
    origin.starts_with("http://127.0.0.1:")
        || origin.starts_with("http://localhost:")
        || matches!(
            origin,
            "http://127.0.0.1"
                | "http://localhost"
                | "tauri://localhost"
                | "http://tauri.localhost"
                | "https://tauri.localhost"
        )
}

fn is_allowed_local_host(raw_host: &str) -> bool {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() {
        return false;
    }
    let host_only = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return false;
        };
        if !after.is_empty() {
            let Some(port) = after.strip_prefix(':') else {
                return false;
            };
            if port.parse::<u16>().is_err() {
                return false;
            }
        }
        inside
    } else if let Some((h, port)) = trimmed.rsplit_once(':') {
        if port.parse::<u16>().is_err() {
            return false;
        }
        h
    } else {
        trimmed
    };

    matches!(
        host_only.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1" | "tauri.localhost"
    )
}

async fn local_cors_guard(req: Request<Body>, next: Next) -> Response {
    if let Some(raw_host) = req.headers().get(header::HOST) {
        let Ok(host_str) = raw_host.to_str() else {
            return json_err(
                StatusCode::FORBIDDEN,
                "Cabeçalho Host inválido bloqueado por segurança.",
            );
        };
        if !is_allowed_local_host(host_str) {
            return json_err(
                StatusCode::FORBIDDEN,
                "Host externo bloqueado contra ataque de DNS Rebinding.",
            );
        }
    }

    let req_path = req.uri().path();
    let is_extension_allowed_path = req_path.starts_with("/api/profiles/")
        && (req_path.ends_with("/analytics") || req_path.ends_with("/collect-command"));

    let origin = match req.headers().get(header::ORIGIN) {
        Some(raw_orig) => {
            let Ok(orig_str) = raw_orig.to_str() else {
                return json_err(
                    StatusCode::FORBIDDEN,
                    "Cabeçalho Origin inválido bloqueado por segurança.",
                );
            };
            let allowed = is_allowed_local_origin(orig_str)
                || (is_extension_allowed_path && orig_str.starts_with("chrome-extension://"));
            if !allowed {
                return json_err(
                    StatusCode::FORBIDDEN,
                    "Origem externa bloqueada por segurança.",
                );
            }
            Some(orig_str.to_string())
        }
        None => None,
    };

    if let Some(raw_sfs) = req.headers().get("sec-fetch-site") {
        let Ok(sfs_str) = raw_sfs.to_str() else {
            return json_err(
                StatusCode::FORBIDDEN,
                "Cabeçalho Sec-Fetch-Site inválido bloqueado por segurança.",
            );
        };
        if sfs_str.trim().eq_ignore_ascii_case("cross-site") && origin.is_none() {
            return json_err(
                StatusCode::FORBIDDEN,
                "Requisição cross-site externa bloqueada por segurança.",
            );
        }
    }

    if req.method() == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        apply_cors_headers(&mut resp, origin.as_deref());
        return resp;
    }

    let mut resp = next.run(req).await;
    apply_cors_headers(&mut resp, origin.as_deref());
    resp
}

fn apply_cors_headers(resp: &mut Response, origin: Option<&str>) {
    if let Some(orig) = origin {
        if let Ok(val) = HeaderValue::from_str(orig) {
            resp.headers_mut()
                .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
        }
    }
    resp.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, DELETE, OPTIONS"),
    );
    resp.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "Content-Type, X-Antidetect-Analytics-Token, X-Antidetect-Collector-Version",
        ),
    );
    resp.headers_mut().insert(
        header::HeaderName::from_static("access-control-allow-private-network"),
        HeaderValue::from_static("true"),
    );
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrationChannelsResponse {
    pub schema_version: &'static str,
    pub generated_at: String,
    pub total_profiles: usize,
    pub channels: Vec<IntegrationChannelRecord>,
}

async fn get_integration_channels(State(st): State<LauncherHttpState>) -> Response {
    let rt = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<IntegrationChannelsResponse, String> {
        let channels = rt.list_integration_channels()?;
        Ok(IntegrationChannelsResponse {
            schema_version: "1.0",
            generated_at: Utc::now().to_rfc3339(),
            total_profiles: channels.len(),
            channels,
        })
    })
    .await
    .unwrap_or_else(|e| Err(format!("Falha interna ao montar catálogo sanitizado: {e}")));

    match res {
        Ok(payload) => Json(payload).into_response(),
        Err(msg) => json_err(StatusCode::INTERNAL_SERVER_ERROR, msg),
    }
}

async fn get_full_state(State(st): State<LauncherHttpState>) -> Response {
    let rt = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<FullStateResponse, String> {
        let active_sessions = rt.list_active_sessions();
        let network = rt.last_network_snapshot();
        let net4g = rt.net4g_status();
        let cycle = rt.cycle_status();

        let store = rt
            .store()
            .lock()
            .map_err(|_| "Erro ao ler catálogo.".to_string())?;
        let disk = store.state();

        Ok(FullStateResponse {
            settings: disk.settings.clone(),
            network,
            profiles: disk.profiles.clone(),
            active_sessions,
            group_last_ip: disk.group_last_ip.clone(),
            group_proxies: disk.group_proxies.clone(),
            cycle,
            net4g,
        })
    })
    .await
    .unwrap_or_else(|e| Err(format!("Falha interna ao carregar estado: {e}")));

    match res {
        Ok(payload) => Json(payload).into_response(),
        Err(msg) => json_err(StatusCode::INTERNAL_SERVER_ERROR, msg),
    }
}

async fn post_network_check(State(st): State<LauncherHttpState>) -> Json<NetworkProbeSnapshot> {
    let rt = st.runtime.clone();
    let snap = tokio::task::spawn_blocking(move || rt.refresh_network())
        .await
        .unwrap_or_else(|_| st.runtime.last_network_snapshot());
    Json(snap)
}

async fn post_shutdown() -> StatusCode {
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        std::process::exit(0);
    });
    StatusCode::NO_CONTENT
}

async fn put_group_proxy(
    State(st): State<LauncherHttpState>,
    AxumPath(group_id): AxumPath<String>,
    Json(body): Json<UpdateGroupProxyInput>,
) -> Response {
    let Ok(mut store) = st.runtime.store().lock() else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Erro ao acessar catálogo.");
    };
    match store.update_group_proxy(&group_id, body) {
        Ok(cfg) => Json(cfg).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn post_group_probe(
    State(st): State<LauncherHttpState>,
    AxumPath(group_id): AxumPath<String>,
) -> Response {
    let rt = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || rt.probe_group_network(&group_id))
        .await
        .unwrap_or_else(|e| Err(format!("Falha interna ao testar proxy: {e}")));
    match res {
        Ok(snap) => Json(snap).into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn put_settings(
    State(st): State<LauncherHttpState>,
    Json(body): Json<UpdateSettingsBody>,
) -> Response {
    let Ok(mut store) = st.runtime.store().lock() else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Erro ao acessar catálogo.");
    };
    if let Err(e) = store.update_settings(
        body.browser_executable,
        body.ffmpeg_executable,
        body.block_cross_group_same_ip,
    ) {
        return json_err(StatusCode::BAD_REQUEST, e.to_string());
    }
    if body.adb_executable.is_some()
        || body.airplane_hold_seconds.is_some()
        || body.blocked_home_ips.is_some()
    {
        if let Err(e) = store.update_cycle_4g_settings(
            body.adb_executable,
            body.airplane_hold_seconds,
            body.blocked_home_ips,
        ) {
            return json_err(StatusCode::BAD_REQUEST, e.to_string());
        }
    }
    if body.preferred_4g_wifi_profile.is_some()
        || body.auto_switch_network_on_4g.is_some()
        || body.restore_ethernet_on_stop_4g.is_some()
    {
        if let Err(e) = store.update_net4g_preferences(
            body.preferred_4g_wifi_profile,
            body.auto_switch_network_on_4g,
            body.restore_ethernet_on_stop_4g,
        ) {
            return json_err(StatusCode::BAD_REQUEST, e.to_string());
        }
    }
    if let Some(auto_studio) = body.auto_open_studio_on_profile_open {
        if let Err(e) = store.update_auto_open_studio(auto_studio) {
            return json_err(StatusCode::BAD_REQUEST, e.to_string());
        }
    }
    Json(store.state().settings.clone()).into_response()
}

async fn post_create_profile(
    State(st): State<LauncherHttpState>,
    Json(body): Json<CreateProfileInput>,
) -> Response {
    let Ok(mut store) = st.runtime.store().lock() else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Erro ao acessar catálogo.");
    };
    match store.create_profile(body) {
        Ok(created) => (StatusCode::CREATED, Json(created)).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn put_update_profile(
    State(st): State<LauncherHttpState>,
    AxumPath(profile_id): AxumPath<String>,
    Json(body): Json<UpdateProfileInput>,
) -> Response {
    let Ok(mut store) = st.runtime.store().lock() else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Erro ao acessar catálogo.");
    };
    match store.update_profile(&profile_id, body) {
        Ok(updated) => Json(updated).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn delete_profile_handler(
    State(st): State<LauncherHttpState>,
    AxumPath(profile_id): AxumPath<String>,
) -> Response {
    if st
        .runtime
        .list_active_sessions()
        .iter()
        .any(|s| s.profile_id == profile_id)
    {
        return json_err(
            StatusCode::CONFLICT,
            "Feche o navegador deste perfil antes de removê-lo.",
        );
    }
    let Ok(mut store) = st.runtime.store().lock() else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Erro ao acessar catálogo.");
    };
    match store.delete_profile(&profile_id) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => json_err(StatusCode::NOT_FOUND, e.to_string()),
    }
}

async fn post_open_profile(
    State(st): State<LauncherHttpState>,
    AxumPath(profile_id): AxumPath<String>,
    body: Option<Json<OpenProfileBody>>,
) -> Response {
    let force_same_ip = body.map(|b| b.0.force_same_ip).unwrap_or(false);
    let runtime = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || runtime.open_profile(&profile_id, force_same_ip))
        .await
        .unwrap_or_else(|e| Err(format!("Falha interna ao abrir perfil: {e}")));

    match res {
        Ok(dto) => Json(dto).into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn post_close_profile(
    State(st): State<LauncherHttpState>,
    AxumPath(profile_id): AxumPath<String>,
) -> Response {
    let runtime = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || runtime.close_profile(&profile_id))
        .await
        .unwrap_or_else(|e| Err(format!("Falha interna ao fechar perfil: {e}")));

    match res {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn post_advance_day(
    State(st): State<LauncherHttpState>,
    AxumPath(profile_id): AxumPath<String>,
) -> Response {
    let Ok(mut store) = st.runtime.store().lock() else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Erro ao acessar catálogo.");
    };
    match store.advance_warmup_day(&profile_id) {
        Ok(updated) => Json(updated).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn post_open_staging(
    State(st): State<LauncherHttpState>,
    AxumPath(profile_id): AxumPath<String>,
) -> Response {
    match st.runtime.open_staging_in_explorer(&profile_id) {
        Ok(path) => Json(serde_json::json!({ "stagingPath": path })).into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn post_sanitize_video(
    State(st): State<LauncherHttpState>,
    AxumPath(profile_id): AxumPath<String>,
    Json(body): Json<SanitizeVideoBody>,
) -> Response {
    let runtime = st.runtime.clone();
    let src = body.source_video_path;
    let res: Result<CleanVideoResultDto, String> =
        tokio::task::spawn_blocking(move || runtime.sanitize_video_file(&profile_id, &src))
            .await
            .unwrap_or_else(|e| Err(format!("Falha na tarefa de limpeza: {e}")));

    match res {
        Ok(dto) => Json(dto).into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

fn content_type_for_path(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        _ => "application/octet-stream",
    }
}

async fn serve_static_fallback(State(st): State<LauncherHttpState>, uri: Uri) -> Response {
    let rel = uri.path().trim_start_matches('/');
    let mut clean_rel = PathBuf::new();
    for comp in Path::new(rel).components() {
        if let Component::Normal(seg) = comp {
            clean_rel.push(seg);
        }
    }

    let target = if clean_rel.as_os_str().is_empty() {
        st.frontend_dist.join("index.html")
    } else {
        let candidate = st.frontend_dist.join(&clean_rel);
        if candidate.is_file() {
            candidate
        } else {
            st.frontend_dist.join("index.html")
        }
    };

    match fs::read(&target) {
        Ok(bytes) => {
            let mime = content_type_for_path(&target);
            ([(header::CONTENT_TYPE, mime)], bytes).into_response()
        }
        Err(_) => (
            StatusCode::NOT_FOUND,
            "Interface estática ainda não compilada. Execute 'pnpm --filter desktop build'.",
        )
            .into_response(),
    }
}

async fn get_logo_ico() -> Response {
    let bytes = generate_cyber_logo_ico("#52f21d");
    ([(header::CONTENT_TYPE, "image/x-icon")], bytes).into_response()
}

async fn get_logo_svg() -> Response {
    let svg = generate_cyber_logo_svg("#52f21d");
    ([(header::CONTENT_TYPE, "image/svg+xml")], svg).into_response()
}

async fn get_web_manifest() -> Response {
    let manifest = serde_json::json!({
        "name": "Antidetect • Painel de Perfis",
        "short_name": "Antidetect",
        "start_url": "/",
        "display": "standalone",
        "background_color": "#0b0f13",
        "theme_color": "#0b0f13",
        "icons": [
            {
                "src": "/antidetect-logo.svg",
                "sizes": "any",
                "type": "image/svg+xml"
            },
            {
                "src": "/antidetect-logo.ico",
                "sizes": "64x64 48x48 32x32 16x16",
                "type": "image/x-icon"
            }
        ]
    });
    (
        [(header::CONTENT_TYPE, "application/manifest+json; charset=utf-8")],
        manifest.to_string(),
    )
        .into_response()
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OptionalHomeIpBody {
    pub ip: Option<String>,
}

async fn get_net4g_status(State(st): State<LauncherHttpState>) -> Response {
    let rt = st.runtime.clone();
    match tokio::task::spawn_blocking(move || rt.net4g_status()).await {
        Ok(dto) => Json(dto).into_response(),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Falha interna ao inspecionar placas 4G: {e}"),
        ),
    }
}

async fn post_net4g_enable(
    State(st): State<LauncherHttpState>,
    body: Option<Json<EnableNet4GBody>>,
) -> Response {
    let override_profile = body.and_then(|b| b.0.preferred_wifi_profile);
    let rt = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || rt.enable_4g_network_mode(override_profile))
        .await
        .unwrap_or_else(|e| Err(format!("Falha interna ao ligar o Modo 4G: {e}")));
    match res {
        Ok(dto) => Json(dto).into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn post_net4g_disable(State(st): State<LauncherHttpState>) -> Response {
    let rt = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || rt.disable_4g_network_mode())
        .await
        .unwrap_or_else(|e| Err(format!("Falha interna ao desligar o Modo 4G: {e}")));
    match res {
        Ok(dto) => Json(dto).into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn get_cycle_status(State(st): State<LauncherHttpState>) -> Response {
    let rt = st.runtime.clone();
    match tokio::task::spawn_blocking(move || rt.cycle_status()).await {
        Ok(dto) => Json(dto).into_response(),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Falha interna ao ler ciclo 4G: {e}"),
        ),
    }
}

async fn post_block_home_ip(
    State(st): State<LauncherHttpState>,
    body: Option<Json<OptionalHomeIpBody>>,
) -> Response {
    let manual_ip = body
        .and_then(|b| b.0.ip)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let rt = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<(String, Vec<String>), String> {
        if let Some(ip) = manual_ip {
            let mut store = rt
                .store()
                .lock()
                .map_err(|_| "Falha ao acessar catálogo.".to_string())?;
            let list = store.add_blocked_home_ip(&ip).map_err(|e| e.to_string())?;
            Ok((ip, list))
        } else {
            rt.block_current_home_ip()
        }
    })
    .await
    .unwrap_or_else(|e| Err(format!("Falha interna ao bloquear IP fixo: {e}")));

    match res {
        Ok((blocked_ip, list)) => Json(serde_json::json!({
            "blockedIp": blocked_ip,
            "blockedHomeIps": list
        }))
        .into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn post_unblock_home_ip(
    State(st): State<LauncherHttpState>,
    Json(body): Json<HomeIpBody>,
) -> Response {
    match st.runtime.remove_blocked_home_ip(&body.ip) {
        Ok(list) => Json(serde_json::json!({ "blockedHomeIps": list })).into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn post_cycle_start(
    State(st): State<LauncherHttpState>,
    Json(body): Json<StartCycleInput>,
) -> Response {
    let rt = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || rt.start_4g_cycle(body))
        .await
        .unwrap_or_else(|e| Err(format!("Falha interna ao iniciar ciclo 4G: {e}")));
    match res {
        Ok(dto) => Json(dto).into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn post_cycle_stop(State(st): State<LauncherHttpState>) -> Response {
    let rt = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || rt.stop_4g_cycle())
        .await
        .unwrap_or_else(|e| Err(format!("Falha interna ao encerrar ciclo 4G: {e}")));
    match res {
        Ok(dto) => Json(dto).into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn post_cycle_probe(State(st): State<LauncherHttpState>) -> Response {
    let rt = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || rt.probe_4g_cycle())
        .await
        .unwrap_or_else(|e| Err(format!("Falha interna no radar 4G: {e}")));
    match res {
        Ok(dto) => Json(dto).into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn post_cycle_rotate_adb(State(st): State<LauncherHttpState>) -> Response {
    let rt = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || rt.rotate_4g_via_adb())
        .await
        .unwrap_or_else(|e| Err(format!("Falha interna na rotação ADB: {e}")));
    match res {
        Ok(dto) => Json(dto).into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn post_cycle_open_current(State(st): State<LauncherHttpState>) -> Response {
    let rt = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || rt.open_current_cycle_profile())
        .await
        .unwrap_or_else(|e| Err(format!("Falha interna ao abrir perfil do ciclo: {e}")));
    match res {
        Ok((session, cycle)) => Json(serde_json::json!({
            "session": session,
            "cycle": cycle
        }))
        .into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn post_cycle_complete_current(State(st): State<LauncherHttpState>) -> Response {
    let rt = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || rt.complete_current_cycle_profile(false))
        .await
        .unwrap_or_else(|e| Err(format!("Falha interna ao concluir etapa: {e}")));
    match res {
        Ok(dto) => Json(dto).into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn post_cycle_skip_current(State(st): State<LauncherHttpState>) -> Response {
    let rt = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || rt.complete_current_cycle_profile(true))
        .await
        .unwrap_or_else(|e| Err(format!("Falha interna ao pular perfil: {e}")));
    match res {
        Ok(dto) => Json(dto).into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn put_supabase_settings(
    State(st): State<LauncherHttpState>,
    Json(body): Json<SupabaseConfig>,
) -> Response {
    let Ok(mut store) = st.runtime.store().lock() else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Erro ao acessar catálogo.");
    };
    match store.update_supabase_config(body) {
        Ok(settings) => Json(settings.clone()).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn get_supabase_sql(State(st): State<LauncherHttpState>) -> Response {
    let cfg = st
        .runtime
        .store()
        .lock()
        .map(|s| s.state().settings.supabase.clone())
        .unwrap_or_default();
    let sql = generate_supabase_sql_schema(&cfg);
    Json(serde_json::json!({ "sql": sql })).into_response()
}

async fn post_ingest_profile_analytics(
    State(st): State<LauncherHttpState>,
    AxumPath(profile_id): AxumPath<String>,
    headers: HeaderMap,
    Json(body): Json<ChannelAnalyticsSnapshot>,
) -> Response {
    let is_extension_origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|o| o.starts_with("chrome-extension://"))
        .unwrap_or(false);
    let token = headers
        .get("x-antidetect-analytics-token")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if is_extension_origin && token.as_deref().map(str::trim).unwrap_or("").is_empty() {
        return json_err(
            StatusCode::UNAUTHORIZED,
            "Cabeçalho X-Antidetect-Analytics-Token obrigatório para extensão.",
        );
    }
    let rt = st.runtime.clone();
    let rt_bg = st.runtime.clone();
    let pid_bg = profile_id.clone();
    let res = tokio::task::spawn_blocking(move || {
        rt.ingest_profile_analytics(&profile_id, token.as_deref(), body)
    })
    .await
    .unwrap_or_else(|e| Err(format!("Falha interna ao salvar analytics: {e}")));

    match res {
        Ok(updated_prof) => {
            let _ = rt_bg.spawn_auto_public_enrichment_if_needed(&pid_bg);
            Json(updated_prof).into_response()
        }
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn post_collect_public_profile_analytics(
    State(st): State<LauncherHttpState>,
    AxumPath(profile_id): AxumPath<String>,
) -> Response {
    let rt = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || rt.collect_public_analytics_for_profile(&profile_id))
        .await
        .unwrap_or_else(|e| Err(format!("Falha interna ao coletar dados públicos: {e}")));

    match res {
        Ok(updated_prof) => Json(updated_prof).into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn post_collect_all_public_analytics(State(st): State<LauncherHttpState>) -> Response {
    let rt = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || rt.collect_public_analytics_all())
        .await
        .unwrap_or_else(|e| Err(format!("Falha interna ao coletar canais: {e}")));

    match res {
        Ok(list) => Json(list).into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn post_sync_profile_supabase(
    State(st): State<LauncherHttpState>,
    AxumPath(profile_id): AxumPath<String>,
) -> Response {
    let rt = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || rt.sync_profile_to_supabase_now(&profile_id))
        .await
        .unwrap_or_else(|e| Err(format!("Falha interna ao sincronizar com Supabase: {e}")));

    match res {
        Ok(dto) => Json(dto).into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn post_sync_all_supabase(State(st): State<LauncherHttpState>) -> Response {
    let rt = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || rt.sync_all_profiles_to_supabase_now())
        .await
        .unwrap_or_else(|e| Err(format!("Falha interna ao sincronizar todos com Supabase: {e}")));

    match res {
        Ok(list) => Json(list).into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn post_open_extension_dir(
    State(st): State<LauncherHttpState>,
    AxumPath(profile_id): AxumPath<String>,
) -> Response {
    let rt = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || rt.open_extension_folder_in_explorer(&profile_id))
        .await
        .unwrap_or_else(|e| Err(format!("Falha ao gerar pasta da extensão: {e}")));

    match res {
        Ok(path) => Json(serde_json::json!({ "extensionPath": path })).into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

fn collect_command_error_response(err: CollectCommandError) -> Response {
    match err {
        CollectCommandError::InvalidProfileId(msg) => json_err(StatusCode::BAD_REQUEST, msg),
        CollectCommandError::ProfileNotFound(msg) => json_err(StatusCode::NOT_FOUND, msg),
        CollectCommandError::Unauthorized(msg) => json_err(StatusCode::UNAUTHORIZED, msg),
        CollectCommandError::Internal(msg) => json_err(StatusCode::INTERNAL_SERVER_ERROR, msg),
    }
}

async fn post_integration_collect_now(
    State(st): State<LauncherHttpState>,
    AxumPath(profile_id): AxumPath<String>,
    body: Option<Json<CollectNowRequestBody>>,
) -> Response {
    let req_body = body.map(|b| b.0).unwrap_or_default();
    let rt = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || {
        rt.enqueue_browser_collect_command(&profile_id, req_body.force, req_body.reason.as_deref())
    })
    .await
    .unwrap_or_else(|e| {
        Err(CollectCommandError::Internal(format!(
            "Falha interna ao enfileirar coleta segura: {e}"
        )))
    });

    match res {
        Ok(dto) => Json(dto).into_response(),
        Err(err) => collect_command_error_response(err),
    }
}

async fn get_profile_collect_command(
    State(st): State<LauncherHttpState>,
    AxumPath(profile_id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let token = headers
        .get("x-antidetect-analytics-token")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if token.as_deref().map(str::trim).unwrap_or("").is_empty() {
        return json_err(
            StatusCode::UNAUTHORIZED,
            "Cabeçalho X-Antidetect-Analytics-Token obrigatório.",
        );
    }
    let collector_ver = headers
        .get("x-antidetect-collector-version")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let rt = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || {
        rt.claim_browser_collect_command(&profile_id, token.as_deref(), collector_ver.as_deref())
    })
    .await
    .unwrap_or_else(|e| {
        Err(CollectCommandError::Internal(format!(
            "Falha interna ao consultar comando de coleta: {e}"
        )))
    });

    match res {
        Ok(dto) => Json(dto).into_response(),
        Err(err) => collect_command_error_response(err),
    }
}

pub fn build_launcher_router(state: LauncherHttpState) -> Router {
    Router::new()
        .route("/antidetect-logo.ico", get(get_logo_ico))
        .route("/antidetect-logo.svg", get(get_logo_svg))
        .route("/manifest.webmanifest", get(get_web_manifest))
        .route("/api/state", get(get_full_state))
        .route("/api/integration/channels", get(get_integration_channels))
        .route(
            "/api/integration/channels/:id/collect-now",
            post(post_integration_collect_now),
        )
        .route("/api/shutdown", post(post_shutdown))
        .route("/api/network/check", post(post_network_check))
        .route("/api/groups/:group_id/proxy", put(put_group_proxy))
        .route("/api/groups/:group_id/probe", post(post_group_probe))
        .route("/api/settings", put(put_settings))
        .route("/api/settings/supabase", put(put_supabase_settings))
        .route("/api/analytics/supabase-sql", get(get_supabase_sql))
        .route("/api/analytics/collect-all-public", post(post_collect_all_public_analytics))
        .route("/api/analytics/sync-supabase-all", post(post_sync_all_supabase))
        .route("/api/profiles", post(post_create_profile))
        .route(
            "/api/profiles/:id",
            put(put_update_profile).delete(delete_profile_handler),
        )
        .route("/api/profiles/:id/open", post(post_open_profile))
        .route("/api/profiles/:id/close", post(post_close_profile))
        .route("/api/profiles/:id/advance-day", post(post_advance_day))
        .route("/api/profiles/:id/open-staging", post(post_open_staging))
        .route("/api/profiles/:id/open-extension-dir", post(post_open_extension_dir))
        .route("/api/profiles/:id/sanitize-video", post(post_sanitize_video))
        .route("/api/profiles/:id/analytics", post(post_ingest_profile_analytics))
        .route(
            "/api/profiles/:id/collect-command",
            get(get_profile_collect_command),
        )
        .route(
            "/api/profiles/:id/analytics/collect-public",
            post(post_collect_public_profile_analytics),
        )
        .route(
            "/api/profiles/:id/analytics/sync-supabase",
            post(post_sync_profile_supabase),
        )
        .route("/api/net4g/status", get(get_net4g_status))
        .route("/api/net4g/enable", post(post_net4g_enable))
        .route("/api/net4g/disable", post(post_net4g_disable))
        .route("/api/cycle/status", get(get_cycle_status))
        .route("/api/cycle/block-current-home-ip", post(post_block_home_ip))
        .route("/api/cycle/unblock-home-ip", post(post_unblock_home_ip))
        .route("/api/cycle/start", post(post_cycle_start))
        .route("/api/cycle/stop", post(post_cycle_stop))
        .route("/api/cycle/probe", post(post_cycle_probe))
        .route("/api/cycle/rotate-adb", post(post_cycle_rotate_adb))
        .route("/api/cycle/open-current", post(post_cycle_open_current))
        .route("/api/cycle/complete-current", post(post_cycle_complete_current))
        .route("/api/cycle/skip-current", post(post_cycle_skip_current))
        .fallback(serve_static_fallback)
        .layer(middleware::from_fn(local_cors_guard))
        .with_state(state)
}
