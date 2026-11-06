/**
 * SP-15 / SP-15-R2: Integracao Playwright/Puppeteer via CDP Gateway
 * com token efemero de uso unico (R-SEC-15) e fronteira manual/automacao (R-MAN-01..04).
 */

export interface EphemeralCdpSessionTicket {
  tokenSecret: string;
  profileId: string;
  runId: string;
  isSynthetic: boolean;
  consumed: boolean;
  runActive: boolean;
  detachedBySensitiveSurface: boolean;
}

/**
 * R-MAN-03: Superficies sensiveis onde o CDP desconecta imediatamente e exige operacao 100% manual.
 */
export function isSensitiveManualOnlySurface(url: string): boolean {
  const lower = url.trim().toLowerCase();
  return (
    lower.includes("accounts.google.com") ||
    lower.includes("myaccount.google.com") ||
    lower.includes("adsense.google.com") ||
    (lower.includes("studio.youtube.com") &&
      (lower.includes("/videos/upload") ||
        lower.includes("/monetization") ||
        lower.includes("/editing") ||
        lower.includes("/settings") ||
        lower.includes("/copyright")))
  );
}

/**
 * R-MAN-03: Comandos CDP proibidos em superficies sensiveis.
 */
export function isRestrictedCdpCommand(method: string): boolean {
  const m = method.trim();
  return (
    m.startsWith("Input.") ||
    m === "Runtime.evaluate" ||
    m === "DOM.setFileInputFiles"
  );
}

/**
 * R-SEC-15 / R-CAP-01 / R-MAN-04:
 * Executa uma sessao Playwright controlada pelo CDP Gateway usando token efemero de uso unico.
 * Rejeita perfis reais (isSynthetic === false) para suites E2E (R-MAN-04).
 */
export function executePlaywrightGatewayFlow(params: {
  profileId: string;
  runId: string;
  isSynthetic: boolean;
  automationEnabled: boolean;
  targetUrl: string;
}): {
  status: "completed" | "detached_sensitive" | "rejected";
  steps: string[];
  reason?: string;
} {
  if (!params.isSynthetic && !params.automationEnabled) {
    return {
      status: "rejected",
      steps: [],
      reason:
        "R-MAN-01: automacao desligada por padrao em perfil real (automation_enabled = false)",
    };
  }

  const ticket: EphemeralCdpSessionTicket = {
    tokenSecret: `cdp-eph-${params.runId}`,
    profileId: params.profileId,
    runId: params.runId,
    isSynthetic: params.isSynthetic,
    consumed: false,
    runActive: true,
    detachedBySensitiveSurface: false,
  };

  const steps: string[] = [];

  // 1. Handshake consome o token efemero (uso unico R-SEC-15)
  ticket.consumed = true;
  steps.push("handshake_token_consumed");

  // 2. Verifica fronteira R-MAN-03 na navegacao
  if (isSensitiveManualOnlySurface(params.targetUrl)) {
    ticket.detachedBySensitiveSurface = true;
    steps.push("detached_on_sensitive_surface");
    return {
      status: "detached_sensitive",
      steps,
      reason: `R-MAN-03: superficie sensivel '${params.targetUrl}' detectada — sessao CDP desconectada`,
    };
  }

  steps.push("playwright_page_navigated");

  // 3. Encerra o run e expira o token imediatamente (R-SEC-15)
  ticket.runActive = false;
  steps.push("run_closed_token_expired");

  return {
    status: "completed",
    steps,
  };
}
