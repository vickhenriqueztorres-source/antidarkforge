import React, { useState } from "react";
import {
  BuildParityGateDto,
  DesktopProfileDto,
  NetworkHealthDto,
  OPERATOR_CHECKLIST_ITEMS,
} from "../lib/api";
import { ProfileCard } from "../components/ProfileCard";

export type DesktopRouteTab = "perfis" | "hosts" | "saude";

const DEFAULT_PARITY_GATE: BuildParityGateDto = {
  buildId: "build-stable-n-130",
  parityStatus: "green",
  identityPath: "fork_a",
  gateState: "open",
  realProfilesAllowed: true,
  syntheticProfilesAllowed: true,
  xClientDataStatus: "variations_native",
  diffs: [],
};

const INITIAL_PROFILES: DesktopProfileDto[] = [
  {
    id: "prof-real-novo-01",
    name: "Canal Real 01 (Fase Novo)",
    cohortKey: "coh-a",
    hostId: "host-01",
    channelId: "UC_REAL_CHANNEL_0001",
    isSynthetic: false,
    automationEnabled: false,
    status: "ready",
    phase: "novo",
    allowlistMode: "enforce",
    persona: {
      timezone: "America/Sao_Paulo",
      activityWindow: "09:00 - 13:00",
      filenamePattern: "render_{date}_{seq}.mp4",
      exportProfileLabel: "H.264 CRF 18 1080p30 AAC 192k",
    },
    stagingAssets: [
      {
        id: "asset-01",
        sanitizedFilename: "render_20261106_01.mp4",
        stagingPath: "D:/staging/prof-real-novo-01/render_20261106_01.mp4",
        sanitizedVerified: true,
      },
    ],
    operatorChecklistConfirmedBy: "operator-01",
  },
  {
    id: "prof-synthetic-diag-01",
    name: "Perfil Sintetico de Diagnostico (SP-17 / E2E)",
    cohortKey: "coh-a",
    hostId: "host-01",
    channelId: null,
    isSynthetic: true,
    automationEnabled: true,
    status: "ready",
    phase: "ativo",
    allowlistMode: "observe",
    persona: {
      timezone: "America/Sao_Paulo",
      activityWindow: "00:00 - 23:59",
      filenamePattern: "diag_{date}_{seq}.mp4",
      exportProfileLabel: "Synthetic Test Profile",
    },
    stagingAssets: [],
    operatorChecklistConfirmedBy: "operator-01",
  },
];

const INITIAL_HEALTH: NetworkHealthDto = {
  mode: "proxied",
  transport: "wireguard",
  groupId: "net-a",
  interfaceName: "wg-net-a",
  interfaceLinkUp: true,
  probeResponded: true,
  egressIp: "177.54.144.10",
  activeConnections: 18,
  tcpIpOsClass: "Windows",
  osMismatchAlert: false,
  rttMs: 26,
  proxyScore: 95,
  bypassAlertActive: false,
  bypassAlertPollIntervalMs: 2500,
};

export function DesktopRoutesView(): React.JSX.Element {
  const [activeTab, setActiveTab] = useState<DesktopRouteTab>("perfis");
  const [profiles] = useState<DesktopProfileDto[]>(INITIAL_PROFILES);
  const [checklistConfirmed, setChecklistConfirmed] = useState<boolean>(false);
  const [lastActionLog, setLastActionLog] = useState<string>("Nenhuma acao executada.");

  return (
    <div style={{ fontFamily: "Segoe UI, sans-serif", padding: "20px", color: "#111827" }}>
      <header style={{ marginBottom: "16px" }}>
        <h1 style={{ margin: "0 0 8px 0", fontSize: "22px" }}>
          Antidetect Desktop — Operacao de Perfis e Rede (SP-11 / ALT-002 / ALT-003)
        </h1>
        <nav aria-label="Navegacao principal" style={{ display: "flex", gap: "8px" }}>
          {(["perfis", "hosts", "saude"] as const).map((tab) => (
            <button
              key={tab}
              type="button"
              onClick={() => setActiveTab(tab)}
              aria-current={activeTab === tab ? "page" : undefined}
              style={{
                padding: "8px 16px",
                fontWeight: 700,
                backgroundColor: activeTab === tab ? "#111827" : "#e5e7eb",
                color: activeTab === tab ? "#ffffff" : "#111827",
                border: "1px solid #374151",
                borderRadius: "4px",
                cursor: "pointer",
              }}
            >
              {tab.toUpperCase()}
            </button>
          ))}
        </nav>
      </header>

      <div
        role="status"
        style={{
          padding: "8px 12px",
          backgroundColor: "#f3f4f6",
          border: "1px solid #9ca3af",
          marginBottom: "16px",
          fontSize: "13px",
        }}
      >
        Ultima acao: {lastActionLog}
      </div>

      {activeTab === "perfis" && (
        <section aria-label="Rota de Perfis">
          <div
            style={{
              padding: "12px",
              border: "1px solid #1f2937",
              borderRadius: "6px",
              marginBottom: "16px",
              backgroundColor: "#f9fafb",
            }}
          >
            <h2 style={{ marginTop: 0, fontSize: "16px" }}>
              Checklist Obrigatório do Operador na Criação de Perfil (ALT-002 §7 / R-ACC-04)
            </h2>
            <ul style={{ margin: "0 0 8px 0", paddingLeft: "20px", fontSize: "13px" }}>
              {OPERATOR_CHECKLIST_ITEMS.map((item) => (
                <li key={item.id}>
                  <strong>{item.rule}:</strong> {item.reason}
                </li>
              ))}
            </ul>
            <label style={{ fontSize: "13px", fontWeight: 600 }}>
              <input
                type="checkbox"
                checked={checklistConfirmed}
                onChange={(e) => setChecklistConfirmed(e.target.checked)}
              />{" "}
              Confirmo leitura e cumprimento integral do checklist do operador (R-ACC-04)
            </label>
          </div>

          {profiles.map((prof) => (
            <ProfileCard
              key={prof.id}
              profile={prof}
              networkHealth={INITIAL_HEALTH}
              parityGate={DEFAULT_PARITY_GATE}
              onOpenProfile={(id) => setLastActionLog(`Abrindo perfil ${id}`)}
              onStopProfile={(id) => setLastActionLog(`Sessao encerrada para ${id}`)}
              onUploadStagingMedia={(id, assetId) =>
                setLastActionLog(`Enviando midia saneada ${assetId} do staging de ${id}`)
              }
            />
          ))}
        </section>
      )}

      {activeTab === "hosts" && (
        <section aria-label="Rota de Hosts">
          <h2>Hosts Fisicos e Cohorts (R-HW-01..08 / SP-18 / SP-20)</h2>
          <p>
            Topologia Multi-Host ativa (hardware_shared = false entre grupos):{" "}
            <strong>host-01</strong> (net-a / RTX 3060, MSS 1380 WG),{" "}
            <strong>host-02</strong> (net-b / RTX 4060, MSS 1380 WG) e{" "}
            <strong>host-03</strong> (net-c / AMD RX 7600, MSS 1380 WG) em
            WireGuard com motor WFP <code>NT AUTHORITY\SYSTEM</code> (S-1-5-18).
          </p>
        </section>
      )}

      {activeTab === "saude" && (
        <section aria-label="Rota de Saude e Paridade da Build">
          <h2>Relatorio de Paridade da Build e Saude de Rede (SP-17 / R-PAR-04)</h2>
          <p>
            Build: <code>{DEFAULT_PARITY_GATE.buildId}</code> | Veredito:{" "}
            <strong>{DEFAULT_PARITY_GATE.parityStatus.toUpperCase()}</strong> | Trava:{" "}
            <strong>{DEFAULT_PARITY_GATE.gateState.toUpperCase()}</strong>
          </p>
          <ul>
            {DEFAULT_PARITY_GATE.diffs.map((d) => (
              <li key={d.surface}>
                <strong>{d.surface}</strong> ({d.severity}): fork=<code>{d.forkValue}</code> vs
                chrome=<code>{d.referenceValue}</code> — {d.remediation}
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
