import React from "react";
import {
  canPerformAdminOverride,
  canPerformWriteAction,
  getConsoleSnapshot,
  type UserRole,
} from "@/lib/api";

export default function DashboardOverviewPage({
  searchParams,
}: {
  searchParams?: { role?: string };
}): React.JSX.Element {
  const role: UserRole =
    searchParams?.role === "viewer" || searchParams?.role === "operator"
      ? searchParams.role
      : "admin";
  const canWrite = canPerformWriteAction(role);
  const isAdmin = canPerformAdminOverride(role);
  const { hosts, alerts, parityReport, profiles } = getConsoleSnapshot();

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
            Console Web — Administracao Remota (SP-12 / ALT-002 / ALT-003)
          </h1>
          <div style={{ fontSize: "12px", color: "#94a3b8", marginTop: "4px" }}>
            Sessao autenticada (R-SEC-17) | Papel RBAC atual:{" "}
            <strong style={{ color: "#e2e8f0" }}>{role.toUpperCase()}</strong>{" "}
            {!canWrite && "(Somente leitura — R-SEC-10)"}
          </div>
        </div>
        <nav style={{ display: "flex", gap: "12px", fontSize: "13px" }}>
          <a href={`/?role=${role}`} style={{ color: "#38bdf8" }}>
            Visao Geral
          </a>
          <a href={`/profiles?role=${role}`} style={{ color: "#cbd5e1" }}>
            Perfis
          </a>
          <a href={`/network?role=${role}`} style={{ color: "#cbd5e1" }}>
            Rede & Allowlist
          </a>
          <a href={`/audit?role=${role}`} style={{ color: "#cbd5e1" }}>
            Integridade da Auditoria
          </a>
        </nav>
      </header>

      <section
        aria-label="Relatorio de Paridade da Build (ALT-003 / R-PAR-07)"
        style={{
          border:
            parityReport.parityStatus === "green"
              ? "1px solid #15803d"
              : "1px solid #b91c1c",
          backgroundColor:
            parityReport.parityStatus === "green" ? "#052e16" : "#450a0a",
          borderRadius: "8px",
          padding: "16px",
          marginBottom: "24px",
        }}
      >
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            marginBottom: "8px",
          }}
        >
          <strong style={{ fontSize: "14px" }}>
            ALT-003 — Trava de Paridade da Build (R-PAR-07):{" "}
            {parityReport.gateOpenForRealProfiles
              ? "ABERTA (PARIDADE VERDE)"
              : "FECHADA (PERFIS REAIS BLOQUEADOS)"}
          </strong>
          <span style={{ fontSize: "12px", fontFamily: "monospace" }}>
            Build: {parityReport.buildId} | Caminho: {parityReport.identityPath}{" "}
            (D-19) | Veredito: {parityReport.parityStatus.toUpperCase()} |
            X-Client-Data: {parityReport.xClientDataSource} (D-20)
          </span>
        </div>
        <div style={{ fontSize: "12px", color: "#fecaca" }}>
          Tentativas de remediacao no Caminho A executadas:{" "}
          {parityReport.remediationAttemptsRun}. Diferencas bloqueantes abertas:{" "}
          {parityReport.diffs.length}. Troca de caminho para B exige decisao do
          operador (D-19).
        </div>
        <table
          style={{
            width: "100%",
            borderCollapse: "collapse",
            marginTop: "12px",
            fontSize: "12px",
          }}
        >
          <thead>
            <tr style={{ borderBottom: "1px solid #7f1d1d", textAlign: "left" }}>
              <th style={{ padding: "6px" }}>Superficie</th>
              <th style={{ padding: "6px" }}>Chrome Oficial</th>
              <th style={{ padding: "6px" }}>Build Candidata</th>
              <th style={{ padding: "6px" }}>Severidade</th>
              <th style={{ padding: "6px" }}>Justificativa</th>
            </tr>
          </thead>
          <tbody>
            {parityReport.diffs.map((d) => (
              <tr
                key={d.surface}
                style={{ borderBottom: "1px solid rgba(127, 29, 29, 0.5)" }}
              >
                <td style={{ padding: "6px", fontFamily: "monospace" }}>
                  {d.surface}
                </td>
                <td style={{ padding: "6px" }}>{d.officialValue}</td>
                <td style={{ padding: "6px" }}>{d.candidateValue}</td>
                <td style={{ padding: "6px", fontWeight: 700 }}>
                  {d.severity.toUpperCase()}
                </td>
                <td style={{ padding: "6px" }}>{d.rationale}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))",
          gap: "16px",
          marginBottom: "24px",
        }}
      >
        <section
          style={{
            border: "1px solid #1e293b",
            backgroundColor: "#0f172a",
            borderRadius: "8px",
            padding: "16px",
          }}
        >
          <h2 style={{ margin: "0 0 12px 0", fontSize: "15px" }}>
            Resumo de Perfis ({profiles.length})
          </h2>
          <ul style={{ margin: 0, paddingLeft: "18px", fontSize: "13px" }}>
            {profiles.map((p) => (
              <li key={p.id} style={{ marginBottom: "8px" }}>
                <strong>{p.label}</strong> — Host: <code>{p.hostId}</code> —
                Fase: <code>{p.phase.toUpperCase()}</code> —{" "}
                {p.isSynthetic ? "SINTETICO" : "CONTA REAL"}
              </li>
            ))}
          </ul>
          {canWrite && (
            <div style={{ marginTop: "12px", fontSize: "12px" }}>
              <a href={`/profiles?role=${role}`} style={{ color: "#38bdf8" }}>
                Gerenciar perfis e fases
              </a>
            </div>
          )}
        </section>

        <section
          style={{
            border: "1px solid #1e293b",
            backgroundColor: "#0f172a",
            borderRadius: "8px",
            padding: "16px",
          }}
        >
          <h2 style={{ margin: "0 0 12px 0", fontSize: "15px" }}>
            Hosts Fisicos ({hosts.length})
          </h2>
          <ul style={{ margin: 0, paddingLeft: "18px", fontSize: "13px" }}>
            {hosts.map((h) => (
              <li key={h.hostId} style={{ marginBottom: "8px" }}>
                <code>{h.hostId}</code> ({h.osClass} / {h.gpuClass} / {h.ramGb}{" "}
                GB) — Perfis ativos: {h.activeProfiles} — Status:{" "}
                <strong>{h.healthy ? "SAUDAVEL" : "DEGRADADO"}</strong>
              </li>
            ))}
          </ul>
          {isAdmin && (
            <div style={{ marginTop: "12px", fontSize: "12px", color: "#94a3b8" }}>
              Escala horizontal controlada por <code>config/deployment.yaml</code>{" "}
              (R-ISO-01).
            </div>
          )}
        </section>

        <section
          style={{
            border: "1px solid #1e293b",
            backgroundColor: "#0f172a",
            borderRadius: "8px",
            padding: "16px",
          }}
        >
          <h2 style={{ margin: "0 0 12px 0", fontSize: "15px" }}>
            Alertas Abertos ({alerts.length})
          </h2>
          <ul style={{ margin: 0, paddingLeft: "18px", fontSize: "13px" }}>
            {alerts.map((a) => (
              <li key={a.alertId} style={{ marginBottom: "8px" }}>
                <strong>[{a.severity.toUpperCase()}]</strong>{" "}
                <code>{a.category}</code>: {a.summary}
              </li>
            ))}
          </ul>
        </section>
      </div>
    </main>
  );
}
