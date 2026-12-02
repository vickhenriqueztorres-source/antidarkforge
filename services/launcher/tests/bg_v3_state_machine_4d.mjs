#!/usr/bin/env node
/**
 * Bateria 4D (Funcional, Segurança/Zero-Pegada, Estresse Concorrente e Caos)
 * para a máquina de estados do Service Worker MV3 `background.js` v3.0.0.
 *
 * Uso:
 *   node services/launcher/tests/bg_v3_state_machine_4d.mjs [caminho-opcional-background.js]
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function loadBackgroundJsSource() {
  const explicitPath = process.argv[2];
  if (explicitPath) {
    return fs.readFileSync(explicitPath, "utf8");
  }
  const analyticsRsPath = path.resolve(__dirname, "..", "src", "analytics.rs");
  const rsSrc = fs.readFileSync(analyticsRsPath, "utf8");
  const startMarker = 'let background_js = format!(\n        r#"';
  const startIdx = rsSrc.indexOf(startMarker);
  assert.ok(startIdx !== -1, "Marcador background_js não encontrado em analytics.rs");
  const afterStart = rsSrc.slice(startIdx + startMarker.length);
  const endMarker = '\n"#\n    );';
  const endIdx = afterStart.indexOf(endMarker);
  assert.ok(endIdx !== -1, "Fim do literal background_js não encontrado em analytics.rs");
  let tpl = afterStart.slice(0, endIdx);
  tpl = tpl
    .replaceAll("{profile_id_js}", JSON.stringify("prof-test-v3"))
    .replaceAll("{profile_name_js}", JSON.stringify("Canal Teste V3"))
    .replaceAll("{token_js}", JSON.stringify("adt-test-token-v3-secret"))
    .replaceAll("{{", "{")
    .replaceAll("}}", "}");
  return tpl;
}

const BG_SOURCE = loadBackgroundJsSource();

function createHarness(options = {}) {
  const storage = { ...(options.initialStorage || {}) };
  let nextTabId = 200;
  const userTabId = options.userTabId ?? 101;
  const userWindowId = options.userWindowId ?? 10;
  const tabs = new Map();
  if (!options.omitUserTab) {
    tabs.set(userTabId, {
      id: userTabId,
      windowId: userWindowId,
      active: true,
      url: options.userTabUrl || "https://studio.youtube.com/channel/UC1234567890123456789012"
    });
  }

  const events = {
    createdTabs: [],
    updatedTabs: [],
    removedTabs: [],
    fetchCalls: [],
    postedSnapshots: [],
    alarmsCreated: [],
    jitterDelays: [],
    reloadCalls: 0
  };

  const listeners = {
    onUpdated: [],
    onRemoved: [],
    onMessage: [],
    onAlarm: [],
    onInstalled: [],
    onStartup: []
  };

  let timerSeq = 1;
  const pendingTimers = new Map();

  function fakeSetTimeout(fn, ms) {
    const id = timerSeq++;
    const delay = Number(ms) || 0;
    const isJitter = delay >= 2200 && delay <= 4200 && delay !== 3500;
    if (isJitter) {
      events.jitterDelays.push(delay);
    }
    const effectiveMs = options.fastTimers && isJitter ? 10 : delay;
    const handle = setTimeout(() => {
      pendingTimers.delete(id);
      fn();
    }, effectiveMs);
    pendingTimers.set(id, handle);
    return id;
  }

  function fakeClearTimeout(id) {
    const h = pendingTimers.get(id);
    if (h) {
      clearTimeout(h);
      pendingTimers.delete(id);
    }
  }

  function cleanupTimers() {
    for (const h of pendingTimers.values()) clearTimeout(h);
    pendingTimers.clear();
  }

  const chrome = {
    storage: {
      local: {
        get(keys, cb) {
          const out = {};
          const arr = Array.isArray(keys) ? keys : [keys];
          for (const k of arr) {
            if (k in storage) out[k] = storage[k];
          }
          if (typeof cb === "function") {
            cb(out);
            return;
          }
          return Promise.resolve(out);
        },
        set(obj, cb) {
          Object.assign(storage, obj);
          if (typeof cb === "function") {
            cb();
            return;
          }
          return Promise.resolve();
        }
      }
    },
    alarms: {
      create(name, info) {
        events.alarmsCreated.push({ name, info });
      },
      onAlarm: {
        addListener(fn) {
          listeners.onAlarm.push(fn);
        }
      }
    },
    tabs: {
      async query(opts = {}) {
        const all = Array.from(tabs.values());
        return all.filter((t) => {
          if (opts.active && !t.active) return false;
          if (opts.windowId != null && t.windowId !== opts.windowId) return false;
          if (opts.url === "https://studio.youtube.com/*") {
            return String(t.url || "").startsWith("https://studio.youtube.com/");
          }
          return true;
        });
      },
      async create(opts) {
        if (options.failTabCreate) throw new Error("Simulated create failure");
        const id = nextTabId++;
        const tab = {
          id,
          windowId: opts.windowId ?? userWindowId,
          active: Boolean(opts.active),
          url: opts.url
        };
        if (tab.active) {
          for (const existing of tabs.values()) {
            if (existing.windowId === tab.windowId) existing.active = false;
          }
        }
        tabs.set(id, tab);
        events.createdTabs.push({ ...opts, id });
        return { ...tab };
      },
      async update(tabId, opts) {
        if (options.failRestoreUserTab && tabId === userTabId) {
          throw new Error("No tab with id: " + tabId);
        }
        const tab = tabs.get(tabId);
        if (!tab) throw new Error("No tab with id: " + tabId);
        if (opts.url) tab.url = opts.url;
        if (opts.active) {
          for (const existing of tabs.values()) {
            if (existing.windowId === tab.windowId) existing.active = false;
          }
          tab.active = true;
        }
        events.updatedTabs.push({ tabId, ...opts });
        return { ...tab };
      },
      async remove(tabId) {
        events.removedTabs.push(tabId);
        tabs.delete(tabId);
      },
      onUpdated: {
        addListener(fn) {
          listeners.onUpdated.push(fn);
        }
      },
      onRemoved: {
        addListener(fn) {
          listeners.onRemoved.push(fn);
        }
      }
    },
    runtime: {
      reload() {
        events.reloadCalls += 1;
      },
      onMessage: {
        addListener(fn) {
          listeners.onMessage.push(fn);
        }
      },
      onInstalled: {
        addListener(fn) {
          listeners.onInstalled.push(fn);
        }
      },
      onStartup: {
        addListener(fn) {
          listeners.onStartup.push(fn);
        }
      }
    }
  };

  let commandQueue = Array.isArray(options.commands) ? [...options.commands] : [];

  async function fakeFetch(url, init = {}) {
    events.fetchCalls.push({ url, method: init.method || "GET", headers: init.headers || {} });
    if (options.panelOffline) {
      throw new Error("ECONNREFUSED 127.0.0.1");
    }
    if (url.includes("/collect-command")) {
      const next = commandQueue.shift() || null;
      const expVer = Object.prototype.hasOwnProperty.call(options, "expectedExtensionVersion")
        ? options.expectedExtensionVersion
        : "3.1.0";
      return {
        ok: true,
        status: 200,
        async json() {
          return next
            ? { hasCommand: true, command: next, expectedExtensionVersion: expVer }
            : { hasCommand: false, command: null, expectedExtensionVersion: expVer };
        },
        async text() {
          return "";
        }
      };
    }
    if (url.includes("/analytics")) {
      const parsed = JSON.parse(init.body || "{}");
      events.postedSnapshots.push(parsed);
      return {
        ok: true,
        status: 200,
        async json() {
          return { id: "prof-test-v3", analytics: parsed };
        },
        async text() {
          return "";
        }
      };
    }
    return { ok: false, status: 404, async text() { return "not found"; } };
  }

  const sandbox = {
    chrome,
    fetch: fakeFetch,
    crypto: {
      getRandomValues(arr) {
        return crypto.webcrypto.getRandomValues(arr);
      }
    },
    setTimeout: fakeSetTimeout,
    clearTimeout: fakeClearTimeout,
    Date,
    Math,
    Map,
    Set,
    Array,
    Object,
    String,
    Number,
    Boolean,
    Promise,
    JSON,
    encodeURIComponent,
    console
  };

  vm.createContext(sandbox);
  vm.runInContext(
    BG_SOURCE +
      "\n;globalThis.__TEST_EXPORTS__ = { humanDelayMs, isSensitiveStudioOrAuthUrl, isAllowedStudioCollectorUrl, maybeStartAutoSweep, pollCollectCommandOnce, finalizeSweep, compareSemver, maybeAutoReloadExtension, buildExploreVideosUrl, getActiveSweep: () => activeSweep };",
    sandbox
  );

  function sendMessage(msg, sender = {}) {
    return new Promise((resolve) => {
      let responded = false;
      const sendResponse = (resp) => {
        responded = true;
        resolve(resp);
      };
      for (const fn of listeners.onMessage) {
        const keepAsync = fn(msg, sender, sendResponse);
        if (!keepAsync && !responded) resolve(undefined);
      }
    });
  }

  function fireTabUpdated(tabId, url) {
    const tab = tabs.get(tabId) || { id: tabId, url };
    tab.url = url;
    for (const fn of listeners.onUpdated) {
      fn(tabId, { url }, tab);
    }
  }

  function fireTabRemoved(tabId) {
    tabs.delete(tabId);
    for (const fn of listeners.onRemoved) {
      fn(tabId);
    }
  }

  return {
    exports: sandbox.__TEST_EXPORTS__,
    storage,
    tabs,
    events,
    sendMessage,
    fireTabUpdated,
    fireTabRemoved,
    cleanupTimers,
    userTabId
  };
}

const wait = (ms) => new Promise((r) => setTimeout(r, ms));

async function runAllTests() {
  // -------------------------------------------------------------------------
  // D2: SAST Zero-Pegada na fonte real do background.js v3.0.0
  // -------------------------------------------------------------------------
  const forbiddenPatterns = [
    "active: false",
    "chrome.debugger",
    "playwright",
    "puppeteer",
    "selenium",
    "innerHTML",
    "appendChild",
    "setAttribute(",
    ".click(",
    "dispatchEvent(",
    "web_accessible_resources"
  ];
  for (const pat of forbiddenPatterns) {
    assert.ok(
      !BG_SOURCE.includes(pat),
      `SAST Zero-Pegada falhou: background.js contém '${pat}'`
    );
  }
  assert.ok(BG_SOURCE.includes("active: true"), "background.js deve abrir aba com active: true");
  assert.ok(BG_SOURCE.includes("previousActiveTabId"), "background.js deve salvar e restaurar aba anterior");

  // -------------------------------------------------------------------------
  // D1.1: Jitter humano aleatório estritamente em [2200, 4200] ms com variância
  // -------------------------------------------------------------------------
  {
    const h = createHarness({ fastTimers: true });
    try {
      const samples = new Set();
      for (let i = 0; i < 200; i++) {
        const d = h.exports.humanDelayMs(2200, 4200);
        assert.ok(d >= 2200 && d <= 4200, `Jitter fora da faixa: ${d}`);
        samples.add(d);
      }
      assert.ok(samples.size > 50, `Jitter parece constante/robótico (${samples.size} valores únicos)`);
    } finally {
      h.cleanupTimers();
    }
  }

  // -------------------------------------------------------------------------
  // D1.2: Comando remoto via collect-command -> aba active:true -> passo a passo com jitter -> restaura aba do usuário
  // -------------------------------------------------------------------------
  {
    const h = createHarness({
      fastTimers: true,
      commands: [
        {
          commandId: "cmd-remote-001",
          action: "safe_studio_sweep",
          force: true,
          issuedAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
          knownChannelId: "UC1234567890123456789012"
        }
      ]
    });
    try {
      await wait(40);
      assert.equal(h.events.createdTabs.length, 1, "Deve criar exatamente 1 aba coletora");
      assert.equal(h.events.createdTabs[0].active, true, "Aba coletora deve ser visível (active: true)");
      const collectorTabId = h.events.createdTabs[0].id;
      assert.equal(h.tabs.get(h.userTabId).active, false);
      assert.equal(h.tabs.get(collectorTabId).active, true);

      // Verifica que todos os fetches foram estritamente loopback + headers de token e versão v3.1.0
      assert.ok(h.events.fetchCalls.length >= 2);
      for (const fc of h.events.fetchCalls) {
        assert.ok(fc.url.startsWith("http://127.0.0.1:"), `URL não-loopback: ${fc.url}`);
        assert.equal(fc.headers["X-Antidetect-Analytics-Token"], "adt-test-token-v3-secret");
        assert.equal(fc.headers["X-Antidetect-Collector-Version"], "3.1.0");
      }

      // Avança todas as rotas simulando SWEEP_ROUTE_DONE do content.js
      for (let guard = 0; guard < 12; guard++) {
        if (!h.exports.getActiveSweep()) break;
        await h.sendMessage({ type: "SWEEP_ROUTE_DONE" }, { tab: { id: collectorTabId } });
        await wait(30);
      }
      await wait(30);

      assert.equal(h.exports.getActiveSweep(), null, "Sweep deve finalizar completamente");
      assert.ok(h.events.jitterDelays.length >= 4, "Deve registrar múltiplos atrasos com jitter humano");
      for (const d of h.events.jitterDelays) {
        assert.ok(d >= 2200 && d <= 4200, `Atraso de passo fora de 2.2s-4.2s: ${d}`);
      }
      assert.ok(h.events.removedTabs.includes(collectorTabId), "Aba coletora deve ser fechada");
      assert.equal(h.tabs.get(h.userTabId).active, true, "Aba original do usuário deve ser restaurada");
      const lastSnap = h.events.postedSnapshots.at(-1);
      assert.equal(lastSnap.studioSweepStatus, "completed");
      assert.equal(lastSnap.collectorVersion, "3.1.0");
      assert.equal(lastSnap.extensionSwStatus, "active_v3");
      assert.equal(lastSnap.collectMode, "mv3_visible_tab");
      assert.equal(lastSnap.extensionSwVersion, "3.1.0");
      assert.equal(lastSnap.expectedExtensionVersion, "3.1.0");
      assert.equal(lastSnap.swOutdated, false);
      assert.ok(lastSnap.sweepDiagnostics && typeof lastSnap.sweepDiagnostics === "object");
      assert.equal(Object.keys(lastSnap.sweepDiagnostics).length, 14);
      assert.equal(lastSnap.sweepDiagnostics.mode, "visible_active_tab");
      assert.equal(lastSnap.sweepDiagnostics.collectorVersion, "3.1.0");
      assert.equal(lastSnap.sweepDiagnostics.tabRestored, true);
      assert.equal(h.storage.sweepLock, null);
      assert.equal(h.storage.channelSweepState["UC1234567890123456789012"].tabRestored, true);
      const exploreUrl = h.exports.buildExploreVideosUrl("UC1234567890123456789012", "4_weeks");
      assert.ok(exploreUrl.includes("/analytics/hub_overview/explore?"), "URL explore deve apontar para hub_overview/explore");
      assert.ok(exploreUrl.includes("metrics_computation_type=DELTA"), "URL explore deve incluir metrics_computation_type=DELTA");
      assert.ok(exploreUrl.includes("t_metrics=EXTERNAL_VIEWS"), "URL explore deve incluir EXTERNAL_VIEWS");
      assert.ok(exploreUrl.includes("t_metrics=EXTERNAL_WATCH_TIME"), "URL explore deve incluir EXTERNAL_WATCH_TIME");
      assert.ok(exploreUrl.includes("t_metrics=SUBSCRIBERS_NET_CHANGE"), "URL explore deve incluir SUBSCRIBERS_NET_CHANGE");
      assert.ok(exploreUrl.includes("t_metrics=VIDEO_THUMBNAIL_IMPRESSIONS"), "URL explore deve incluir VIDEO_THUMBNAIL_IMPRESSIONS");
      assert.ok(exploreUrl.includes("t_metrics=VIDEO_THUMBNAIL_IMPRESSIONS_VTR"), "URL explore deve incluir VIDEO_THUMBNAIL_IMPRESSIONS_VTR");
      assert.ok(h.events.createdTabs.length > 0 && h.events.createdTabs[0].url.includes("/analytics/hub_overview/explore"), "Primeiro passo do sweep deve ir direto para hub_overview/explore");
    } finally {
      h.cleanupTimers();
    }
  }

  // -------------------------------------------------------------------------
  // D1.3: Discovery mode quando knownChannelId é null -> abre studio.youtube.com e descobre UC...
  // -------------------------------------------------------------------------
  {
    const h = createHarness({
      fastTimers: true,
      userTabUrl: "https://www.youtube.com/",
      commands: [
        {
          commandId: "cmd-discover-001",
          action: "safe_studio_sweep",
          force: true,
          issuedAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
          knownChannelId: null
        }
      ]
    });
    try {
      await wait(40);
      assert.equal(h.events.createdTabs.length, 1);
      assert.equal(h.events.createdTabs[0].url, "https://studio.youtube.com/");
      const colId = h.events.createdTabs[0].id;
      h.fireTabUpdated(colId, "https://studio.youtube.com/channel/UC9999999999999999999999");
      const sw = h.exports.getActiveSweep();
      assert.equal(sw.channelId, "UC9999999999999999999999");
      assert.ok(sw.queue.length >= 6, "Fila completa deve ser expandida após descoberta do UC...");
      await h.exports.finalizeSweep("completed");
    } finally {
      h.cleanupTimers();
    }
  }

  // -------------------------------------------------------------------------
  // D2.2: Comando expirado ou ação desconhecida é ignorado (0 abas abertas)
  // -------------------------------------------------------------------------
  {
    const h = createHarness({
      fastTimers: true,
      commands: [
        {
          commandId: "cmd-expired",
          action: "safe_studio_sweep",
          force: true,
          issuedAt: new Date(Date.now() - 120_000).toISOString(),
          expiresAt: new Date(Date.now() - 10_000).toISOString(),
          knownChannelId: "UC1234567890123456789012"
        }
      ]
    });
    try {
      await wait(40);
      assert.equal(h.events.createdTabs.length, 0, "Comando expirado não deve abrir aba");
    } finally {
      h.cleanupTimers();
    }
  }

  // -------------------------------------------------------------------------
  // D3: Estresse Concorrente — 25 disparos simultâneos FORCE_SWEEP_NOW abrem apenas 1 aba (single-flight)
  // -------------------------------------------------------------------------
  {
    const h = createHarness({ fastTimers: true });
    try {
      await wait(20);
      const promises = [];
      for (let i = 0; i < 25; i++) {
        promises.push(
          h.sendMessage({ type: "FORCE_SWEEP_NOW", channelId: "UC1234567890123456789012" })
        );
      }
      const results = await Promise.all(promises);
      const startedCount = results.filter((r) => r && r.ok).length;
      assert.equal(startedCount, 1, `Esperado exatamente 1 vencedor single-flight, obtido ${startedCount}`);
      assert.equal(h.events.createdTabs.length, 1, "Single-flight deve abrir apenas 1 aba");
      await h.exports.finalizeSweep("completed");
    } finally {
      h.cleanupTimers();
    }
  }

  // -------------------------------------------------------------------------
  // D4.1 Caos: Usuário fecha a aba coletora no meio -> aborto imediato, ZERO recriação, restaura aba anterior
  // -------------------------------------------------------------------------
  {
    const h = createHarness({ fastTimers: true });
    try {
      await wait(20);
      await h.sendMessage({ type: "FORCE_SWEEP_NOW", channelId: "UC1234567890123456789012" });
      assert.equal(h.events.createdTabs.length, 1);
      const colId = h.events.createdTabs[0].id;
      h.fireTabRemoved(colId);
      await wait(40);
      assert.equal(h.exports.getActiveSweep(), null);
      assert.equal(h.events.createdTabs.length, 1, "NUNCA pode recriar aba fechada pelo usuário");
      assert.equal(h.tabs.get(h.userTabId).active, true, "Deve restaurar aba anterior do usuário");
      const lastSnap = h.events.postedSnapshots.at(-1);
      assert.equal(lastSnap.studioSweepStatus, "aborted");
      assert.equal(h.storage.channelSweepState["UC1234567890123456789012"].abortedReason, "user_closed_tab");
      assert.equal(h.storage.sweepLock, null);
    } finally {
      h.cleanupTimers();
    }
  }

  // -------------------------------------------------------------------------
  // D4.2 Caos: Redirect para accounts.google.com -> auth_required + fecha aba + restaura aba do usuário
  // -------------------------------------------------------------------------
  {
    const h = createHarness({ fastTimers: true });
    try {
      await wait(20);
      await h.sendMessage({ type: "FORCE_SWEEP_NOW", channelId: "UC1234567890123456789012" });
      const colId = h.events.createdTabs[0].id;
      h.fireTabUpdated(colId, "https://accounts.google.com/v3/signin/identifier");
      await wait(40);
      assert.equal(h.exports.getActiveSweep(), null);
      assert.ok(h.events.removedTabs.includes(colId));
      assert.equal(h.tabs.get(h.userTabId).active, true);
      const lastSnap = h.events.postedSnapshots.at(-1);
      assert.equal(lastSnap.studioSweepStatus, "auth_required");
      assert.equal(lastSnap.studioAuthRequired, true);
    } finally {
      h.cleanupTimers();
    }
  }

  // -------------------------------------------------------------------------
  // D4.3 Caos: Redirect para URL sensível (/monetization, /settings, /upload, /copyright) ou domínio externo -> aborted
  // -------------------------------------------------------------------------
  for (const sensitiveUrl of [
    "https://studio.youtube.com/channel/UC1234567890123456789012/monetization",
    "https://studio.youtube.com/channel/UC1234567890123456789012/settings",
    "https://studio.youtube.com/channel/UC1234567890123456789012/videos/upload",
    "https://studio.youtube.com/channel/UC1234567890123456789012/copyright",
    "https://www.google.com/"
  ]) {
    const h = createHarness({ fastTimers: true });
    try {
      await wait(15);
      await h.sendMessage({ type: "FORCE_SWEEP_NOW", channelId: "UC1234567890123456789012" });
      const colId = h.events.createdTabs[0].id;
      h.fireTabUpdated(colId, sensitiveUrl);
      await wait(30);
      assert.equal(h.exports.getActiveSweep(), null, `Deveria abortar em ${sensitiveUrl}`);
      assert.ok(h.events.removedTabs.includes(colId));
      assert.equal(h.tabs.get(h.userTabId).active, true);
      const lastSnap = h.events.postedSnapshots.at(-1);
      assert.equal(lastSnap.studioSweepStatus, "aborted");
    } finally {
      h.cleanupTimers();
    }
  }

  // -------------------------------------------------------------------------
  // D4.4 Caos: Aba anterior do usuário fechada antes do fim -> restauração fail-safe sem throw
  // -------------------------------------------------------------------------
  {
    const h = createHarness({ fastTimers: true, failRestoreUserTab: true });
    try {
      await wait(20);
      await h.sendMessage({ type: "FORCE_SWEEP_NOW", channelId: "UC1234567890123456789012" });
      await h.exports.finalizeSweep("completed");
      assert.equal(h.exports.getActiveSweep(), null);
      assert.equal(h.storage.channelSweepState["UC1234567890123456789012"].tabRestored, false);
    } finally {
      h.cleanupTimers();
    }
  }

  // -------------------------------------------------------------------------
  // D4.5 Caos: painel.exe offline durante polling -> falha silenciosa sem crash
  // -------------------------------------------------------------------------
  {
    const h = createHarness({ fastTimers: true, panelOffline: true });
    try {
      await wait(30);
      const res = await h.exports.pollCollectCommandOnce();
      assert.equal(res.polled, false);
      assert.equal(res.reason, "panel_offline");
      assert.equal(h.events.createdTabs.length, 0);
    } finally {
      h.cleanupTimers();
    }
  }

  // -------------------------------------------------------------------------
  // D1.6 / D4.6: Auto-reload quando expectedExtensionVersion > 3.1.0 + cooldown >= 60s + bloqueado em sweep ativo + semver malformado
  // -------------------------------------------------------------------------
  {
    const hReload = createHarness({
      fastTimers: true,
      expectedExtensionVersion: "3.2.0"
    });
    try {
      await wait(40);
      assert.equal(hReload.events.reloadCalls, 1, "Deve acionar chrome.runtime.reload() quando expectedExtensionVersion > 3.1.0 e ocioso");
      assert.ok(Number(hReload.storage.lastAutoReloadAt) > 0, "Deve registrar timestamp do auto-reload");

      // Segunda tentativa imediata dentro de < 60s deve respeitar cooldown (mesmo resetando memória com novo maybeAutoReloadExtension)
      const second = await hReload.exports.maybeAutoReloadExtension("3.2.0", { hasCommand: false });
      assert.equal(second.reloaded, false);
      assert.equal(hReload.events.reloadCalls, 1);
    } finally {
      hReload.cleanupTimers();
    }

    // Recente lastAutoReloadAt em storage (< 60s) não deve recarregar em loop após restart do SW
    const hCooldown = createHarness({
      fastTimers: true,
      expectedExtensionVersion: "3.2.0",
      initialStorage: { lastAutoReloadAt: Date.now() - 10_000 }
    });
    try {
      await wait(40);
      assert.equal(hCooldown.events.reloadCalls, 0, "Cooldown de 60s deve impedir loop de auto-reload");
    } finally {
      hCooldown.cleanupTimers();
    }

    // Durante activeSweep, expectedExtensionVersion > 3.1.0 NÃO pode interromper coleta
    const hBusy = createHarness({
      fastTimers: true,
      expectedExtensionVersion: "3.2.0",
      commands: [
        {
          commandId: "cmd-busy-01",
          action: "safe_studio_sweep",
          force: true,
          issuedAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
          knownChannelId: "UC1234567890123456789012"
        }
      ]
    });
    try {
      await wait(30);
      assert.ok(hBusy.exports.getActiveSweep() !== null, "Sweep deve estar ativo");
      const blocked = await hBusy.exports.maybeAutoReloadExtension("3.2.0", { hasCommand: false });
      assert.equal(blocked.reloaded, false);
      assert.equal(blocked.reason, "busy");
      assert.equal(hBusy.events.reloadCalls, 0);
    } finally {
      hBusy.cleanupTimers();
    }

    // Semver malformado ou downgrade NÃO pode disparar reload (Caos)
    const hMalformed = createHarness({
      fastTimers: true,
      expectedExtensionVersion: "not-a-semver!!!"
    });
    try {
      await wait(35);
      assert.equal(hMalformed.events.reloadCalls, 0);
      assert.equal(hMalformed.exports.compareSemver("3.2.0", "3.1.0"), 1);
      assert.equal(hMalformed.exports.compareSemver("3.10.0", "3.2.0"), 1);
      assert.equal(hMalformed.exports.compareSemver("3.0.0", "3.1.0"), -1);
      assert.equal(hMalformed.exports.compareSemver("garbage", "3.1.0"), 0);
      const down = await hMalformed.exports.maybeAutoReloadExtension("3.0.0", { hasCommand: false });
      assert.equal(down.reloaded, false);
      assert.equal(down.reason, "up_to_date");
    } finally {
      hMalformed.cleanupTimers();
    }
  }

  console.log("PASS: bg_v3_state_machine_4d.mjs — 100% dos testes 4D v3.1.0 (Funcional, Zero-Pegada, Auto-Reload Cooldown, Estresse, Caos) verdes.");
}

runAllTests().catch((err) => {
  console.error("FAIL:", err);
  process.exit(1);
});
