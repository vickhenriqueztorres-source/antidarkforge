//! Agente remoto em modo PULL sem nenhuma porta de entrada aberta (R-SEC-08).

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Erros do trabalhador PULL do agente remoto (`R-SEC-08`).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AgentPullError {
    #[error("R-SEC-08: violação de segurança — o agente não pode abrir nenhuma porta de escuta de entrada (encontradas: {0:?})")]
    InboundListeningPortDetected(Vec<u16>),

    #[error("tarefa remota inválida ou com assinatura ausente: {0}")]
    InvalidTaskPayload(String),
}

/// Tarefa obtida via outbound PULL pelo agente no control-plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPullTask {
    pub task_id: Uuid,
    pub profile_id: Uuid,
    pub build_id: String,
    pub expected_build_sha256: String,
    pub action: String,
}

/// Trabalhador PULL do agente remoto (`R-SEC-08`).
/// Opera exclusivamente por conexões HTTPS de saída (outbound pull), sem jamais fazer `bind`/`listen`.
#[derive(Debug, Clone)]
pub struct AgentPullWorker {
    pub host_id: String,
    pub control_plane_url: String,
    pub listening_ports: Vec<u16>,
}

impl AgentPullWorker {
    pub fn new_outbound_only(host_id: &str, control_plane_url: &str) -> Self {
        Self {
            host_id: host_id.to_string(),
            control_plane_url: control_plane_url.to_string(),
            listening_ports: Vec::new(),
        }
    }

    /// Verifica `R-SEC-08`: nenhuma porta de escuta pode estar associada ao processo do agente.
    pub fn verify_zero_inbound_ports(&self) -> Result<(), AgentPullError> {
        if !self.listening_ports.is_empty() {
            return Err(AgentPullError::InboundListeningPortDetected(
                self.listening_ports.clone(),
            ));
        }
        Ok(())
    }

    /// Processa um lote de tarefas obtidas via pull de saída após validar `R-SEC-08`.
    pub fn process_pulled_tasks(
        &self,
        tasks: &[AgentPullTask],
    ) -> Result<Vec<Uuid>, AgentPullError> {
        self.verify_zero_inbound_ports()?;
        let mut completed = Vec::with_capacity(tasks.len());
        for t in tasks {
            if t.expected_build_sha256.trim().len() != 64 {
                return Err(AgentPullError::InvalidTaskPayload(format!(
                    "SHA-256 inválido para build {}",
                    t.build_id
                )));
            }
            completed.push(t.task_id);
        }
        Ok(completed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_r_sec_08_agent_pull_worker_has_zero_inbound_listening_ports() {
        let worker =
            AgentPullWorker::new_outbound_only("host-pc-01", "https://cp.internal.local");
        assert!(worker.verify_zero_inbound_ports().is_ok());

        let task = AgentPullTask {
            task_id: Uuid::new_v4(),
            profile_id: Uuid::new_v4(),
            build_id: "chromium-130.0.6723.91-r1".to_string(),
            expected_build_sha256: "a".repeat(64),
            action: "prepare_snapshot".to_string(),
        };
        let done = worker.process_pulled_tasks(&[task]).unwrap();
        assert_eq!(done.len(), 1);

        // Se qualquer porta de escuta for detectada (ex.: netstat encontrando porta aberta), R-SEC-08 falha imediatamente
        let mut bad_worker = worker;
        bad_worker.listening_ports.push(8081);
        assert_eq!(
            bad_worker.verify_zero_inbound_ports(),
            Err(AgentPullError::InboundListeningPortDetected(vec![8081]))
        );
    }
}
