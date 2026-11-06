//! Proxy autenticado do CDP com token efêmero de uso único (R-SEC-15) e fronteira manual/automação (SP-15-R2 / R-MAN-01..04).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Erros do CDP Gateway (`R-SEC-15`, `R-MAN-01..04`, `R-CAP-01`).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CdpGatewayError {
    #[error("R-SEC-15: token efêmero do CDP ausente ou inválido")]
    MissingOrInvalidToken,

    #[error("R-SEC-15: token efêmero do CDP já foi consumido (uso único obrigatório)")]
    SingleUseTokenAlreadyConsumed,

    #[error("R-SEC-15: token efêmero do CDP expirou ao final do run ({0})")]
    TokenExpiredWithRun(Uuid),

    #[error("R-MAN-01: automação está desligada por padrão no perfil real ({0})")]
    AutomationDisabledOnRealProfile(Uuid),

    #[error("R-MAN-02: apenas admin com motivo auditado pode ligar automação em perfil real")]
    AdminReasonRequiredToEnableAutomation,

    #[error("R-MAN-03: superfície sensível '{url}' detectada — sessão CDP desconectada imediatamente (somente operação manual)")]
    SensitiveSurfaceDetached { url: String },

    #[error("R-MAN-03: comando CDP '{method}' é proibido em superfície sensível ou com sessão desconectada")]
    ForbiddenCdpCommand { method: String },

    #[error("R-MAN-04: suíte E2E automatizada só pode rodar em perfis sintéticos (is_synthetic = true)")]
    E2eForbiddenOnRealProfile(Uuid),
}

/// Estado de uma sessão CDP intermediada pelo gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CdpSessionState {
    Attached,
    DetachedOnSensitiveSurface,
    ClosedWithRun,
}

/// Registro de token efêmero de uso único vinculado a um `run_id` (`R-SEC-15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralCdpToken {
    pub token_secret: String,
    pub profile_id: Uuid,
    pub run_id: Uuid,
    pub is_synthetic: bool,
    pub consumed: bool,
    pub run_active: bool,
    pub session_state: CdpSessionState,
}

/// Verifica se uma URL pertence às superfícies sensíveis de operação exclusivamente manual (`R-MAN-03`).
/// Inclui login Google, segurança da conta, upload/configuração/monetização no YouTube Studio e AdSense.
pub fn is_sensitive_manual_only_surface(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    lower.contains("accounts.google.com")
        || lower.contains("myaccount.google.com")
        || lower.contains("adsense.google.com")
        || (lower.contains("studio.youtube.com")
            && (lower.contains("/videos/upload")
                || lower.contains("/monetization")
                || lower.contains("/editing")
                || lower.contains("/settings")
                || lower.contains("/copyright")))
}

/// Verifica se um comando CDP pertence à lista proibida em superfícies sensíveis (`R-MAN-03`).
pub fn is_restricted_cdp_command(method: &str) -> bool {
    let m = method.trim();
    m.starts_with("Input.") || m == "Runtime.evaluate" || m == "DOM.setFileInputFiles"
}

/// Estado do CDP Gateway em memória.
#[derive(Debug, Default, Clone)]
pub struct CdpGatewayRegistry {
    tokens: HashMap<String, EphemeralCdpToken>,
}

impl CdpGatewayRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Emite um token efêmero de uso único para um `run` (`R-SEC-15`, `R-MAN-01`).
    pub fn issue_ephemeral_token(
        &mut self,
        profile_id: Uuid,
        run_id: Uuid,
        is_synthetic: bool,
        automation_enabled: bool,
    ) -> Result<String, CdpGatewayError> {
        if !is_synthetic && !automation_enabled {
            return Err(CdpGatewayError::AutomationDisabledOnRealProfile(profile_id));
        }
        let secret = format!("cdp-eph-{}-{}", run_id, Uuid::new_v4());
        self.tokens.insert(
            secret.clone(),
            EphemeralCdpToken {
                token_secret: secret.clone(),
                profile_id,
                run_id,
                is_synthetic,
                consumed: false,
                run_active: true,
                session_state: CdpSessionState::Attached,
            },
        );
        Ok(secret)
    }

    /// Consome o token efêmero de uso único para abrir a conexão WebSocket do CDP (`R-SEC-15`).
    pub fn consume_token_for_handshake(
        &mut self,
        token: Option<&str>,
    ) -> Result<EphemeralCdpToken, CdpGatewayError> {
        let raw = token.ok_or(CdpGatewayError::MissingOrInvalidToken)?;
        let entry = self
            .tokens
            .get_mut(raw)
            .ok_or(CdpGatewayError::MissingOrInvalidToken)?;

        if !entry.run_active {
            return Err(CdpGatewayError::TokenExpiredWithRun(entry.run_id));
        }
        if entry.consumed {
            return Err(CdpGatewayError::SingleUseTokenAlreadyConsumed);
        }

        entry.consumed = true;
        Ok(entry.clone())
    }

    /// Notifica navegação de página na sessão CDP; se entrar em superfície sensível (`R-MAN-03`),
    /// desconecta a sessão CDP imediatamente.
    pub fn on_navigate(
        &mut self,
        token: &str,
        target_url: &str,
    ) -> Result<CdpSessionState, CdpGatewayError> {
        let entry = self
            .tokens
            .get_mut(token)
            .ok_or(CdpGatewayError::MissingOrInvalidToken)?;
        if !entry.run_active {
            return Err(CdpGatewayError::TokenExpiredWithRun(entry.run_id));
        }
        if is_sensitive_manual_only_surface(target_url) {
            entry.session_state = CdpSessionState::DetachedOnSensitiveSurface;
            return Err(CdpGatewayError::SensitiveSurfaceDetached {
                url: target_url.to_string(),
            });
        }
        Ok(entry.session_state)
    }

    /// Encaminha um comando CDP se a sessão estiver ativa e fora de superfície sensível (`R-MAN-03`).
    pub fn dispatch_cdp_command(
        &self,
        token: &str,
        method: &str,
        current_url: &str,
    ) -> Result<&'static str, CdpGatewayError> {
        let entry = self
            .tokens
            .get(token)
            .ok_or(CdpGatewayError::MissingOrInvalidToken)?;
        if !entry.run_active {
            return Err(CdpGatewayError::TokenExpiredWithRun(entry.run_id));
        }
        if entry.session_state != CdpSessionState::Attached
            || is_sensitive_manual_only_surface(current_url)
        {
            if is_restricted_cdp_command(method) {
                return Err(CdpGatewayError::ForbiddenCdpCommand {
                    method: method.to_string(),
                });
            }
            return Err(CdpGatewayError::SensitiveSurfaceDetached {
                url: current_url.to_string(),
            });
        }
        Ok("dispatched")
    }

    /// Expira imediatamente todos os tokens efêmeros vinculados ao `run_id` encerrado (`R-SEC-15`).
    pub fn expire_run(&mut self, run_id: Uuid) {
        for token in self.tokens.values_mut() {
            if token.run_id == run_id {
                token.run_active = false;
                token.session_state = CdpSessionState::ClosedWithRun;
            }
        }
    }

    /// Executa um fluxo E2E Playwright (`R-CAP-01`, `R-MAN-04`): abre sessão, executa navegação segura e encerra o run.
    pub fn execute_playwright_e2e_session(
        &mut self,
        profile_id: Uuid,
        run_id: Uuid,
        is_synthetic: bool,
    ) -> Result<Vec<&'static str>, CdpGatewayError> {
        if !is_synthetic {
            return Err(CdpGatewayError::E2eForbiddenOnRealProfile(profile_id));
        }
        let token = self.issue_ephemeral_token(profile_id, run_id, true, true)?;
        let _handshake = self.consume_token_for_handshake(Some(&token))?;
        self.on_navigate(&token, "https://www.youtube.com/")?;
        let step1 = self.dispatch_cdp_command(&token, "Page.navigate", "https://www.youtube.com/")?;
        self.expire_run(run_id);
        Ok(vec!["opened", step1, "closed"])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_r_sec_15_ephemeral_token_single_use_and_expires_with_run() {
        let mut gw = CdpGatewayRegistry::new();
        let profile_id = Uuid::new_v4();
        let run_id = Uuid::new_v4();

        // Sem token -> recusado
        assert_eq!(
            gw.consume_token_for_handshake(None),
            Err(CdpGatewayError::MissingOrInvalidToken)
        );
        assert_eq!(
            gw.consume_token_for_handshake(Some("token-inexistente")),
            Err(CdpGatewayError::MissingOrInvalidToken)
        );

        let token = gw
            .issue_ephemeral_token(profile_id, run_id, true, true)
            .expect("deve emitir token para perfil sintético");

        // 1º uso no handshake -> OK
        assert!(gw.consume_token_for_handshake(Some(&token)).is_ok());

        // 2º uso do mesmo token -> recusado (uso único R-SEC-15)
        assert_eq!(
            gw.consume_token_for_handshake(Some(&token)),
            Err(CdpGatewayError::SingleUseTokenAlreadyConsumed)
        );

        // Encerrar o run expira o token imediatamente
        gw.expire_run(run_id);
        assert_eq!(
            gw.dispatch_cdp_command(&token, "Page.reload", "https://www.youtube.com/"),
            Err(CdpGatewayError::TokenExpiredWithRun(run_id))
        );
    }

    #[test]
    fn test_sp15_r2_r_man_01_to_04_sensitive_surface_detach_and_e2e_synthetic_only() {
        let mut gw = CdpGatewayRegistry::new();
        let real_profile_id = Uuid::new_v4();
        let run_id = Uuid::new_v4();

        // R-MAN-01: Perfil real com automation_enabled=false (default) recusa emissão de token CDP
        assert_eq!(
            gw.issue_ephemeral_token(real_profile_id, run_id, false, false),
            Err(CdpGatewayError::AutomationDisabledOnRealProfile(
                real_profile_id
            ))
        );

        // R-MAN-04: E2E é proibido em perfil real (is_synthetic=false)
        assert_eq!(
            gw.execute_playwright_e2e_session(real_profile_id, run_id, false),
            Err(CdpGatewayError::E2eForbiddenOnRealProfile(real_profile_id))
        );

        // R-CAP-01 + R-MAN-04: E2E abre, executa e encerra em perfil sintético
        let synth_id = Uuid::new_v4();
        let steps = gw
            .execute_playwright_e2e_session(synth_id, Uuid::new_v4(), true)
            .unwrap();
        assert_eq!(steps, vec!["opened", "dispatched", "closed"]);

        // R-MAN-03: Quando automação está habilitada (por admin), navegar para superfície sensível
        // desconecta o CDP imediatamente e recusa Input.*, Runtime.evaluate e DOM.setFileInputFiles
        let admin_token = gw
            .issue_ephemeral_token(real_profile_id, run_id, false, true)
            .unwrap();
        gw.consume_token_for_handshake(Some(&admin_token)).unwrap();

        assert_eq!(
            gw.on_navigate(&admin_token, "https://accounts.google.com/signin"),
            Err(CdpGatewayError::SensitiveSurfaceDetached {
                url: "https://accounts.google.com/signin".to_string(),
            })
        );
        assert_eq!(
            gw.dispatch_cdp_command(
                &admin_token,
                "Input.dispatchKeyEvent",
                "https://accounts.google.com/signin"
            ),
            Err(CdpGatewayError::ForbiddenCdpCommand {
                method: "Input.dispatchKeyEvent".to_string(),
            })
        );
        assert_eq!(
            gw.dispatch_cdp_command(
                &admin_token,
                "Runtime.evaluate",
                "https://studio.youtube.com/channel/UC123/videos/upload"
            ),
            Err(CdpGatewayError::ForbiddenCdpCommand {
                method: "Runtime.evaluate".to_string(),
            })
        );
        assert_eq!(
            gw.dispatch_cdp_command(
                &admin_token,
                "DOM.setFileInputFiles",
                "https://studio.youtube.com/channel/UC123/videos/upload"
            ),
            Err(CdpGatewayError::ForbiddenCdpCommand {
                method: "DOM.setFileInputFiles".to_string(),
            })
        );
    }
}
