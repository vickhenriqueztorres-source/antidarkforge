import React from "react";
import {
  canPerformWriteAction,
  filterNetworkEvents,
  getConsoleSnapshot,
  type UserRole,
} from "@/lib/api";

export default function NetworkAuditPage({
  searchParams,
}: {
  searchParams?: {
    role?: string;
    profileId?: string;
    domain?: string;
    decision?: "all" | "allow" | "block" | "bypass_quarantine";
    period?: "24h" | "7d" | "30d";
  };
}): React.JSX.Element {
  const role: UserRole =
    searchParams?.role === "viewer" || searchParams?.role === "operator"
      ? searchParams.role
      : "admin";
  const canWrite = canPerformWriteAction(role);
  const { networkEvents, egressProbes } = getConsoleSnapshot();

  const filteredEvents = filterNetworkEvents(networkEvents, {
    profileId: searchParams?.profileId ?? "all",
    domainQuery: searchParams?.domain ?? "",
    decision: searchParams?.decision ?? "all",
    period: searchParams?.period ?? "24h",
  });

  return (
    <main
      style={{
        fontFamily: "system-ui, -apple-system, sans-serif",
        backgroundColor: "#020617",
        color: "#f8fafc",
        minHeight: "100vh",
        padding: "24px",
      }}
    >
      <header
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          borderBottom: "1px solid #1e293b",
          paddingBottom: "16px",
          marginBottom: "24px",
        }}
      >
        <div>
          <h1 style={{ margin: 0, fontSize: "20px", fontWeight: 700 }}>
            Auditoria de Rede, Allowlist, Bypass e Sonda Passiva (SP-12 / R2)
          </h1>
          <div style={{ fontSize: "12px", color: "#94a3b8", marginTop: "4px" }}>
            R-SEC-16 ativo: nenhum dominio de <code>network_events</code> e
            emitido em logs do servidor.
          </div>
        </div>
        <nav style={{ display: "flex", gap: "12px", fontSize: "13px" }}>
          <a href={`/?role=${role}`} style={{ color: "#cbd5e1" }}>
            Visao Geral
          </a>
          <a href={`/profiles?role=${role}`} style={{ color: "#cbd5e1" }}>
            Perfis
          </a>
          <a href={`/network?role=${role}`} style={{ color: "#38bdf8" }}>
            Rede & Allowlist
          </a>
          <a href={`/audit?role=${role}`} style={{ color: "#cbd5e1" }}>
            Integridade da Auditoria
          </a>
        </nav>
      </header>

      <section
        aria-label="Sondas de Egress e Qualidade de Proxy (SP-12-R2)"
        style={{
          border: "1px solid #1e293b",
          backgroundColor: "#0f172a",
          borderRadius: "8px",
          padding: "16px",
          marginBottom: "24px",
        }}
      >
        <h2 style={{ margin: "0 0 12px 0", fontSize: "15px" }}>
          Sonda TCP/IP Passiva (R-NX-03), Coerencia de Latencia (R-NX-04) e Nota
          de Proxy (R-NX-08)
        </h2>
        <table
          style={{
            width: "100%",
            borderCollapse: "collapse",
            fontSize: "12px",
          }}
        >
          <thead>
            <tr
              style={{ borderBottom: "1px solid #334155", textAlign: "left" }}
            >
              <th style={{ padding: "6px" }}>Grupo</th>
              <th style={{ padding: "6px" }}>Transporte</th>
              <th style={{ padding: "6px" }}>Pais</th>
              <th style={{ padding: "6px" }}>RTT Mediano</th>
              <th style={{ padding: "6px" }}>Coerencia Geo/RTT</th>
              <th style={{ padding: "6px" }}>TCP/IP Passivo</th>
              <th style={{ padding: "6px" }}>Residual MSS (R-NX-02)</th>
              <th style={{ padding: "6px" }}>Nota Proxy</th>
            </tr>
          </thead>
          <tbody>
            {egressProbes.map((probe) => (
              <tr
                key={probe.groupId}
                style={{ borderBottom: "1px solid #1e293b" }}
              >
                <td style={{ padding: "6px", fontFamily: "monospace" }}>
                  {probe.groupId}
                </td>
                <td style={{ padding: "6px" }}>
                  {probe.transport.toUpperCase()}
                </td>
                <td style={{ padding: "6px" }}>{probe.claimedCountry}</td>
                <td style={{ padding: "6px" }}>{probe.rttMedianMs} ms</td>
                <td style={{ padding: "6px" }}>
                  {probe.latencyCoherent ? "COERENTE" : "DIVERGENTE"}
                </td>
                <td style={{ padding: "6px" }}>
                  {probe.passiveTcpOsMatch ? "WINDOWS NATIVO" : "MISMATCH"}
                </td>
                <td style={{ padding: "6px" }}>
                  {probe.mssResidualDocumented
                    ? "DOCUMENTADO (1380 WG)"
                    : "N/A (SOCKS5 1460)"}
                </td>
                <td style={{ padding: "6px", fontWeight: 700 }}>
                  {probe.proxyScore}/100 (
                  {probe.approvedForRealAccounts ? "APROVADO" : "REPROVADO"})
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section
        aria-label="Filtros e Eventos de Auditoria de Rede"
        style={{
          border: "1px solid #1e293b",
          backgroundColor: "#0f172a",
          borderRadius: "8px",
          padding: "16px",
        }}
      >
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            marginBottom: "12px",
          }}
        >
          <h2 style={{ margin: 0, fontSize: "15px" }}>
            Auditoria de Conexoes ({filteredEvents.length} registro(s))
          </h2>
          {canWrite && (
            <span style={{ fontSize: "12px", color: "#38bdf8" }}>
              Modo da Allowlist: ENFORCE (Transicao auditada apos 7d observe)
            </span>
          )}
        </div>

        <form
          method="get"
          action="/network"
          style={{
            display: "flex",
            gap: "10px",
            flexWrap: "wrap",
            marginBottom: "16px",
            fontSize: "12px",
          }}
        >
          <input type="hidden" name="role" value={role} />
          <label>
            Perfil:{" "}
            <input
              type="text"
              name="profileId"
              defaultValue={searchParams?.profileId ?? "all"}
              style={{
                backgroundColor: "#020617",
                color: "#f8fafc",
                border: "1px solid #334155",
                padding: "4px 8px",
                borderRadius: "4px",
              }}
            />
          </label>
          <label>
            Dominio:{" "}
            <input
              type="text"
              name="domain"
              defaultValue={searchParams?.domain ?? ""}
              style={{
                backgroundColor: "#020617",
                color: "#f8fafc",
                border: "1px solid #334155",
                padding: "4px 8px",
                borderRadius: "4px",
              }}
            />
          </label>
          <label>
            Decisao:{" "}
            <select
              name="decision"
              defaultValue={searchParams?.decision ?? "all"}
              style={{
                backgroundColor: "#020617",
                color: "#f8fafc",
                border: "1px solid #334155",
                padding: "4px 8px",
                borderRadius: "4px",
              }}
            >
              <option value="all">Todas</option>
              <option value="allow">allow</option>
              <option value="block">block</option>
              <option value="bypass_quarantine">bypass_quarantine</option>
            </select>
          </label>
          <label>
            Periodo:{" "}
            <select
              name="period"
              defaultValue={searchParams?.period ?? "24h"}
              style={{
                backgroundColor: "#020617",
                color: "#f8fafc",
                border: "1px solid #334155",
                padding: "4px 8px",
                borderRadius: "4px",
              }}
            >
              <option value="24h">Ultimas 24h</option>
              <option value="7d">Ultimos 7 dias</option>
              <option value="30d">Ultimos 30 dias</option>
            </select>
          </label>
          <button
            type="submit"
            style={{
              padding: "4px 12px",
              backgroundColor: "#2563eb",
              color: "#ffffff",
              border: "none",
              borderRadius: "4px",
              fontWeight: 600,
            }}
          >
            Filtrar
          </button>
        </form>

        <table
          style={{
            width: "100%",
            borderCollapse: "collapse",
            fontSize: "12px",
          }}
        >
          <thead>
            <tr
              style={{ borderBottom: "1px solid #334155", textAlign: "left" }}
            >
              <th style={{ padding: "6px" }}>Timestamp</th>
              <th style={{ padding: "6px" }}>Perfil</th>
              <th style={{ padding: "6px" }}>Grupo</th>
              <th style={{ padding: "6px" }}>Dominio (Oculto em Logs R-SEC-16)</th>
              <th style={{ padding: "6px" }}>Porta/Proto</th>
              <th style={{ padding: "6px" }}>Decisao</th>
              <th style={{ padding: "6px" }}>Bytes</th>
            </tr>
          </thead>
          <tbody>
            {filteredEvents.map((ev) => (
              <tr
                key={ev.eventId}
                style={{ borderBottom: "1px solid #1e293b" }}
              >
                <td style={{ padding: "6px", fontFamily: "monospace" }}>
                  {ev.timestampIso}
                </td>
                <td style={{ padding: "6px", fontFamily: "monospace" }}>
                  {ev.profileId}
                </td>
                <td style={{ padding: "6px", fontFamily: "monospace" }}>
                  {ev.groupId}
                </td>
                <td style={{ padding: "6px", fontFamily: "monospace" }}>
                  {ev.domain}
                </td>
                <td style={{ padding: "6px" }}>
                  {ev.destPort}/{ev.protocol.toUpperCase()}
                </td>
                <td style={{ padding: "6px", fontWeight: 700 }}>
                  {ev.decision.toUpperCase()}
                </td>
                <td style={{ padding: "6px" }}>{ev.bytesSent}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </main>
  );
}
