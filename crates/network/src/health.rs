//! Verificação de integridade de proxy: exclusividade por perfil (R-NET-02) e validação de handshake TLS JA3/JA4 contra baseline (R-NET-10 / F17).

use std::collections::HashMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Erros de saúde e integridade de proxy (`R-NET-02`, `R-NET-10`).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProxyHealthError {
    #[error("R-NET-02: endpoint de proxy '{endpoint_id}' já está alocado ao perfil {existing_profile_id} (proibido compartilhar proxy entre perfis)")]
    SharedProxyForbidden {
        endpoint_id: String,
        existing_profile_id: Uuid,
    },

    #[error("R-NET-02: proxy residencial rotativo compartilhado é proibido ('{endpoint_id}')")]
    RotatingSharedPoolForbidden { endpoint_id: String },

    #[error("R-NET-10 / F17: proxy '{endpoint_id}' alterou o handshake TLS (JA3/JA4 esperado '{expected_ja4}', observado '{observed_ja4}') — proxy MITM rejeitado")]
    HandshakeAlteredByProxy {
        endpoint_id: String,
        expected_ja4: String,
        observed_ja4: String,
    },
}

/// Descritor de um endpoint de proxy dedicado (sem credenciais em texto claro).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DedicatedProxyDescriptor {
    pub endpoint_id: String,
    pub egress_ip: IpAddr,
    pub is_rotating_shared_pool: bool,
    pub baseline_ja3_ja4: String,
    pub observed_ja3_ja4: String,
}

/// Registro de alocação exclusiva de proxy por perfil (`R-NET-02`) e validador de handshake (`R-NET-10`).
#[derive(Debug, Default, Clone)]
pub struct ProxyExclusivityRegistry {
    endpoint_to_profile: HashMap<String, Uuid>,
    egress_to_profile: HashMap<IpAddr, Uuid>,
}

impl ProxyExclusivityRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Aloca um proxy dedicado a um perfil após validar `R-NET-02` (exclusividade e proibição de pool rotativo)
    /// e `R-NET-10` / `F17` (integridade do handshake TLS JA3/JA4).
    pub fn validate_and_assign_proxy(
        &mut self,
        profile_id: Uuid,
        proxy: &DedicatedProxyDescriptor,
    ) -> Result<(), ProxyHealthError> {
        if proxy.is_rotating_shared_pool {
            return Err(ProxyHealthError::RotatingSharedPoolForbidden {
                endpoint_id: proxy.endpoint_id.clone(),
            });
        }

        if let Some(&owner) = self.endpoint_to_profile.get(&proxy.endpoint_id) {
            if owner != profile_id {
                return Err(ProxyHealthError::SharedProxyForbidden {
                    endpoint_id: proxy.endpoint_id.clone(),
                    existing_profile_id: owner,
                });
            }
        }

        if let Some(&owner) = self.egress_to_profile.get(&proxy.egress_ip) {
            if owner != profile_id {
                return Err(ProxyHealthError::SharedProxyForbidden {
                    endpoint_id: proxy.endpoint_id.clone(),
                    existing_profile_id: owner,
                });
            }
        }

        verify_proxy_tls_handshake(
            &proxy.endpoint_id,
            &proxy.baseline_ja3_ja4,
            &proxy.observed_ja3_ja4,
        )?;

        self.endpoint_to_profile
            .insert(proxy.endpoint_id.clone(), profile_id);
        self.egress_to_profile.insert(proxy.egress_ip, profile_id);
        Ok(())
    }
}

/// Verifica que o proxy não intercepta nem altera o handshake TLS JA3/JA4 do Chromium (`R-NET-10` / `F17`).
pub fn verify_proxy_tls_handshake(
    endpoint_id: &str,
    expected_ja4: &str,
    observed_ja4: &str,
) -> Result<(), ProxyHealthError> {
    if expected_ja4.trim() != observed_ja4.trim() {
        return Err(ProxyHealthError::HandshakeAlteredByProxy {
            endpoint_id: endpoint_id.to_string(),
            expected_ja4: expected_ja4.to_string(),
            observed_ja4: observed_ja4.to_string(),
        });
    }
    Ok(())
}
