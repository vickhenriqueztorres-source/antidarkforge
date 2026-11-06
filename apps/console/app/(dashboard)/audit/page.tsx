import React from "react";
import { getConsoleSnapshot, type UserRole } from "@/lib/api";

export default function AuditIntegrityPage({
  searchParams,
}: {
  searchParams?: { role?: string; simulateOfflineAnchor?: string };
}): React.JSX.Element {
  const role: UserRole =
    searchParams?.role === "viewer" || searchParams?.role === "operator"
      ? searchParams.role
      : "admin";
  const { auditAnchored, auditOfflineAnchor } = getConsoleSnapshot();

  const activeVerification =
    searchParams?.simulateOfflineAnchor === "1"
      ? auditOfflineAnchor
      : auditAnchored;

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
            Verificacao de Integridade da Auditoria e Ancora Externa (R-SEC-12)
          </h1>
          <div style={{ fontSize: "12px", color: "#94a3b8", marginTop: "4px" }}>
            Regra R-SEC-12: Ancora externa indisponivel aparece sempre como
            &quot;NAO VERIFICADO&quot;, nunca como &quot;INTEGRO&quot;.
          </div>
        </div>
        <nav style={{ display: "flex", gap: "12px", fontSize: "13px" }}>
          <a href={`/?role=${role}`} style={{ color: "#cbd5e1" }}>
            Visao Geral
          </a>
          <a href={`/profiles?role=${role}`} style={{ color: "#cbd5e1" }}>
            Perfis
          </a>
          <a href={`/network?role=${role}`} style={{ color: "#cbd5e1" }}>
            Rede & Allowlist
          </a>
          <a href={`/audit?role=${role}`} style={{ color: "#38bdf8" }}>
            Integridade da Auditoria
          </a>
        </nav>
      </header>

      <section
        aria-label="Resultado da Verificacao de Ancora Externa"
        style={{
          border:
            activeVerification.state === "INTEGRO"
              ? "1px solid #15803d"
              : activeVerification.state === "NAO_VERIFICADO"
                ? "1px solid #ca8a04"
                : "1px solid #b91c1c",
          backgroundColor:
            activeVerification.state === "INTEGRO"
              ? "#052e16"
              : activeVerification.state === "NAO_VERIFICADO"
                ? "#422006"
                : "#450a0a",
          borderRadius: "8px",
          padding: "16px",
          marginBottom: "24px",
        }}
      >
        <div style={{ fontSize: "16px", fontWeight: 700, marginBottom: "8px" }}>
          Estado Atual: {activeVerification.statusLabel}
        </div>
        <div style={{ fontSize: "13px", lineHeight: 1.6 }}>
          <div>
            Comprimento da cadeia local:{" "}
            <strong>{activeVerification.localChainLength}</strong> eventos
          </div>
          <div>
            Ultimo hash local (SHA-256):{" "}
            <code>{activeVerification.localLastHash}</code>
          </div>
          <div>
            Ancora externa acessivel:{" "}
            <strong>{activeVerification.anchorReachable ? "SIM" : "NAO"}</strong>
          </div>
          <div>
            Hash registrado na ancora externa:{" "}
            <code>
              {activeVerification.anchorLastHash ??
                "INDISPONIVEL (NAO VERIFICADO)"}
            </code>
          </div>
        </div>
        <div style={{ marginTop: "12px", fontSize: "12px" }}>
          <a
            href={`/audit?role=${role}&simulateOfflineAnchor=0`}
            style={{ color: "#38bdf8", marginRight: "16px" }}
          >
            Verificar com Ancora Online
          </a>
          <a
            href={`/audit?role=${role}&simulateOfflineAnchor=1`}
            style={{ color: "#fde047" }}
          >
            Simular Ancora Externa Indisponivel (Prova R-SEC-12)
          </a>
        </div>
      </section>

      <section
        aria-label="Matriz de Estados de Verificacao R-SEC-12"
        style={{
          border: "1px solid #1e293b",
          backgroundColor: "#0f172a",
          borderRadius: "8px",
          padding: "16px",
        }}
      >
        <h2 style={{ margin: "0 0 12px 0", fontSize: "15px" }}>
          Comparativo de Estados (Online vs Ancora Indisponivel)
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
              <th style={{ padding: "6px" }}>Cenario</th>
              <th style={{ padding: "6px" }}>Ancora Respondeu</th>
              <th style={{ padding: "6px" }}>Ultimo Hash Local</th>
              <th style={{ padding: "6px" }}>Hash da Ancora</th>
              <th style={{ padding: "6px" }}>Veredito Exibido</th>
            </tr>
          </thead>
          <tbody>
            <tr style={{ borderBottom: "1px solid #1e293b" }}>
              <td style={{ padding: "6px" }}>Ancora Externa Online</td>
              <td style={{ padding: "6px" }}>SIM</td>
              <td style={{ padding: "6px", fontFamily: "monospace" }}>
                {auditAnchored.localLastHash.slice(0, 16)}...
              </td>
              <td style={{ padding: "6px", fontFamily: "monospace" }}>
                {auditAnchored.anchorLastHash?.slice(0, 16)}...
              </td>
              <td style={{ padding: "6px", fontWeight: 700, color: "#4ade80" }}>
                {auditAnchored.statusLabel}
              </td>
            </tr>
            <tr>
              <td style={{ padding: "6px" }}>Ancora Externa Indisponivel</td>
              <td style={{ padding: "6px" }}>NAO</td>
              <td style={{ padding: "6px", fontFamily: "monospace" }}>
                {auditOfflineAnchor.localLastHash.slice(0, 16)}...
              </td>
              <td style={{ padding: "6px", fontFamily: "monospace" }}>
                AUSENTE
              </td>
              <td style={{ padding: "6px", fontWeight: 700, color: "#facc15" }}>
                {auditOfflineAnchor.statusLabel}
              </td>
            </tr>
          </tbody>
        </table>
      </section>
    </main>
  );
}
