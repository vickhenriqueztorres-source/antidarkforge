import React from "react";
import { isNetworkHealthy, NetworkHealthDto } from "../lib/api";

export interface NetworkStatusProps {
  health: NetworkHealthDto;
}

/**
 * Componente de estado de rede (SP-11 e SP-11-R2):
 * - Exibe modo, transporte (wireguard/socks5), interface, IP de saida, conexoes, nota da sonda e RTT (R-SHT-01, R-NX-03, R-NX-04).
 * - Alerta de bypass exibido com polling <= 5s (R-SHT-02).
 * - Nunca mostra "Saudavel" quando o health probe nao respondeu ou a interface esta sem link.
 */
export function NetworkStatus({ health }: NetworkStatusProps): React.JSX.Element {
  const healthy = isNetworkHealthy(health);
  const statusLabel = !health.probeResponded
    ? "SONDA SEM RESPOSTA (NAO SAUDAVEL)"
    : !health.interfaceLinkUp
      ? "INTERFACE SEM LINK (BLOQUEADO)"
      : health.bypassAlertActive
        ? "ALERTA CRITICO DE BYPASS ATIVO"
        : healthy
          ? "REDE VERIFICADA"
          : "REDE DEGRADADA";

  return (
    <section
      aria-label="Estado de rede do perfil"
      style={{
        border: "2px solid",
        borderColor: healthy ? "#14532d" : "#7f1d1d",
        backgroundColor: healthy ? "#f0fdf4" : "#fef2f2",
        color: "#111827",
        padding: "12px",
        borderRadius: "6px",
        marginBottom: "12px",
      }}
    >
      <div style={{ fontWeight: 700, marginBottom: "6px" }}>
        Estado de Rede: <span>{statusLabel}</span>
      </div>
      <dl
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(3, minmax(0, 1fr))",
          gap: "8px",
          margin: 0,
          fontSize: "14px",
        }}
      >
        <div>
          <dt style={{ fontWeight: 600 }}>Modo / Transporte</dt>
          <dd style={{ margin: 0 }}>
            {health.mode} ({health.transport} / {health.groupId})
          </dd>
        </div>
        <div>
          <dt style={{ fontWeight: 600 }}>Interface</dt>
          <dd style={{ margin: 0 }}>
            {health.interfaceName} ({health.interfaceLinkUp ? "Link UP" : "Link DOWN"})
          </dd>
        </div>
        <div>
          <dt style={{ fontWeight: 600 }}>IP de Saida</dt>
          <dd style={{ margin: 0 }}>{health.egressIp ?? "Nao verificado"}</dd>
        </div>
        <div>
          <dt style={{ fontWeight: 600 }}>Conexoes Ativas</dt>
          <dd style={{ margin: 0 }}>{health.activeConnections} / 200</dd>
        </div>
        <div>
          <dt style={{ fontWeight: 600 }}>Sonda TCP/IP e Latencia</dt>
          <dd style={{ margin: 0 }}>
            SO: {health.tcpIpOsClass} | RTT: {health.rttMs} ms | Nota: {health.proxyScore}/100
          </dd>
        </div>
        <div>
          <dt style={{ fontWeight: 600 }}>Janela de Alerta Bypass</dt>
          <dd style={{ margin: 0 }}>{health.bypassAlertPollIntervalMs} ms (&lt;= 5000 ms)</dd>
        </div>
      </dl>

      {health.osMismatchAlert && (
        <div
          role="alert"
          style={{
            marginTop: "8px",
            padding: "6px 8px",
            backgroundColor: "#fef3c7",
            color: "#78350f",
            border: "1px solid #92400e",
          }}
        >
          Alerta R-NX-03: SO aparente na saida ({health.tcpIpOsClass}) diverge do cohort Windows (nao bloqueante).
        </div>
      )}

      {health.bypassAlertActive && (
        <div
          role="alert"
          style={{
            marginTop: "8px",
            padding: "6px 8px",
            backgroundColor: "#fee2e2",
            color: "#7f1d1d",
            border: "1px solid #991b1b",
            fontWeight: 700,
          }}
        >
          Alerta R-SHT-02 / R-RN-21: Conexao fora de run_id detectada via ETW. Perfil movido para quarentena.
        </div>
      )}
    </section>
  );
}
