/**
 * GTT Desktop Live Engine Modules (`T-134`, `ADR-024`, `ADR-025`):
 * Cleanly separated by domain so each sidebar category owns only its matching features:
 * - Networking: Overlay Network (Tailscale / Radmin) & Web Panel Pairing
 * - My Servers: Multi-Server Manager (Minecraft: Java Edition & Vanilla Terraria),
 *   Properties/serverconfig.txt, Whitelist/Banlist, Console, World Sync, and Daily Backups.
 * Uses only tokens.css custom properties; zero inline styles, zero raw hex colors, vault-only secrets.
 */
(function () {
  let activeTransportPane = "tailscale";

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function sessionHeaders(json = false) {
    const h = {};
    if (json) h["Content-Type"] = "application/json";
    const meta = typeof document !== "undefined" ? document.querySelector('meta[name="gtt-session"]') : null;
    if (meta && meta.content) h["X-GTT-Session"] = meta.content;
    return h;
  }

  async function api(method, path, body) {
    const opts = { method, headers: sessionHeaders(body !== undefined) };
    if (body !== undefined) opts.body = JSON.stringify(body);
    const res = await window.fetch(path, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function notify(msg, tone) {
    const el = document.getElementById("ext-status-banner");
    if (!el) return;
    el.textContent = msg;
    el.className = `pill ${tone === "err" ? "pill--err" : tone === "warn" ? "pill--warn" : tone === "info" ? "pill--info" : "pill--ok"}`;
    el.hidden = false;
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      notify(`Copied ${label} to clipboard.`, "ok");
    } catch (_) {
      notify(`Could not copy ${label} automatically; select and copy manually.`, "warn");
    }
  }

  // =========================================================================
  // 1. NETWORKING -> OVERLAY NETWORK (Tailscale Node Sharing & Radmin VPN)
  // =========================================================================
  function selectTransportPane(mode) {
    activeTransportPane = mode === "radmin" ? "radmin" : "tailscale";
    for (const btn of document.querySelectorAll("[data-sh-transport]")) {
      const active = btn.getAttribute("data-sh-transport") === activeTransportPane;
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    }
    const tsPanel = document.getElementById("ext-pane-tailscale");
    const radPanel = document.getElementById("ext-pane-radmin");
    if (tsPanel) tsPanel.hidden = activeTransportPane !== "tailscale";
    if (radPanel) radPanel.hidden = activeTransportPane !== "radmin";
  }

  async function mountOverlayNetwork(container) {
    container.innerHTML = `
      <div class="sh-shell">
        <div class="sheet-header">
          <div class="sheet-header__titles">
            <h2 class="sheet-title">Overlay Network</h2>
            <p class="sheet-subtitle">Assign a separate listen port to your Tailscale IP and Radmin IP so both can forward into your local server (<code data-ui>127.0.0.1</code>) at the same time.</p>
          </div>
          <span id="ext-status-banner" class="pill pill--info">Checking…</span>
        </div>

        <div class="sh-grid-2" aria-label="Active overlay forwarders">
          <div class="panel sh-stack">
            <div class="panel__head">
              <h3 class="panel__title">Tailscale Endpoint</h3>
              <span class="pill pill--idle" id="ext-ts-fwd-pill">Stopped</span>
            </div>
            <p id="ext-ts-endpoint-live" class="sh-summary-text">Checking…</p>
          </div>
          <div class="panel sh-stack">
            <div class="panel__head">
              <h3 class="panel__title">Radmin VPN Endpoint</h3>
              <span class="pill pill--idle" id="ext-rad-fwd-pill">Stopped</span>
            </div>
            <p id="ext-rad-endpoint-live" class="sh-summary-text">Checking…</p>
          </div>
        </div>

        <div class="sh-segment" role="group" aria-label="Select Overlay Transport">
          <button type="button" class="sh-segment__btn" data-sh-transport="tailscale" aria-pressed="true">
            <span>Tailscale Node Sharing</span>
            <span class="pill pill--idle" id="ext-ts-pill">Checking…</span>
          </button>
          <button type="button" class="sh-segment__btn" data-sh-transport="radmin" aria-pressed="false">
            <span>Radmin VPN (Windows)</span>
            <span class="pill pill--idle" id="ext-rad-pill">Checking…</span>
          </button>
        </div>

        <section class="panel sh-stack" id="ext-pane-tailscale" aria-label="Tailscale Node Sharing">
          <div class="panel__head">
            <div>
              <h3 class="panel__title">Tailscale Node Sharing</h3>
              <span class="panel__sub">Recommended · Share only this PC with friends on its own dedicated Tailscale listen port</span>
            </div>
            <a href="https://login.tailscale.com/admin/machines" target="_blank" rel="noopener noreferrer" class="gtt-btn gtt-btn-xs gtt-btn-secondary">Open Tailscale Admin</a>
          </div>
          <p id="ext-ts-summary" class="sh-summary-text"></p>
          <div class="sh-grid-wide">
            <div class="sh-field">
              <label class="field-label" for="ext-ts-token">Optional Tailscale API Token (<code data-ui>tskey-api-...</code>, vault-only, never uploaded)</label>
              <div class="copy-field-container">
                <input id="ext-ts-token" class="field-input sh-input-grow" type="password" autocomplete="off" placeholder="Leave blank for manual Admin Console sharing" />
                <button type="button" id="ext-btn-ts-save-token" class="gtt-btn gtt-btn-secondary">Save Token</button>
                <button type="button" id="ext-btn-ts-del-token" class="gtt-btn gtt-btn-secondary">Remove</button>
              </div>
            </div>
            <div class="sh-field">
              <label class="field-label" for="ext-ts-port">Tailscale Listen Port (1024–65535)</label>
              <div class="copy-field-container">
                <input id="ext-ts-port" class="field-input sh-input-grow" type="number" min="1024" max="65535" value="25565" />
                <button type="button" id="ext-btn-ts-save-port" class="gtt-btn gtt-btn-secondary">Save Port</button>
              </div>
            </div>
          </div>
          <div class="sh-actions">
            <button type="button" id="ext-btn-ts-start" class="gtt-btn gtt-btn-primary">Start Tailscale Forwarder</button>
            <button type="button" id="ext-btn-ts-stop" class="gtt-btn gtt-btn-secondary">Stop Tailscale</button>
            <button type="button" id="ext-btn-ts-invite" class="gtt-btn gtt-btn-secondary">Create 1-Use Share Link</button>
          </div>
          <div id="ext-ts-invite-out" class="sh-invite-out" hidden></div>
          <details class="sh-group">
            <summary class="sh-group__summary">
              <span>Recommended Tailnet ACL snippet</span>
              <span class="sh-group__meta">Restrict shared peers to your Tailscale port</span>
            </summary>
            <div class="sh-group__body">
              <pre id="ext-ts-acl" class="sh-code-box"></pre>
              <div class="sh-actions">
                <button type="button" id="ext-btn-ts-copy-acl" class="gtt-btn gtt-btn-xs gtt-btn-secondary">Copy ACL JSON</button>
              </div>
            </div>
          </details>
        </section>

        <section class="panel sh-stack" id="ext-pane-radmin" aria-label="Radmin VPN Assisted Mode" hidden>
          <div class="panel__head">
            <div>
              <h3 class="panel__title">Radmin VPN Assisted Mode</h3>
              <span class="panel__sub">Windows-only virtual LAN · Runs on its own listen port alongside Tailscale</span>
            </div>
          </div>
          <p id="ext-rad-summary" class="sh-summary-text"></p>
          <div class="disclosure-callout" role="note" id="ext-rad-note"></div>
          <div class="sh-grid-3">
            <div class="sh-field">
              <label class="field-label" for="ext-rad-port">Radmin Listen Port (1024–65535)</label>
              <input id="ext-rad-port" class="field-input" type="number" min="1024" max="65535" value="25566" />
            </div>
            <div class="sh-field">
              <label class="field-label" for="ext-rad-name">Radmin Network Name (created in Radmin VPN)</label>
              <input id="ext-rad-name" class="field-input" type="text" placeholder="e.g. friends-mc-room" />
            </div>
            <div class="sh-field">
              <label class="field-label" for="ext-rad-pw">Room Password (vault-only; NEVER uploaded, share directly)</label>
              <input id="ext-rad-pw" class="field-input" type="password" autocomplete="off" placeholder="Optional, stored locally for quick copy" />
            </div>
          </div>
          <div class="sh-actions">
            <button type="button" id="ext-btn-rad-start" class="gtt-btn gtt-btn-primary">Start Radmin Forwarder</button>
            <button type="button" id="ext-btn-rad-stop" class="gtt-btn gtt-btn-secondary">Stop Radmin</button>
            <button type="button" id="ext-btn-rad-save" class="gtt-btn gtt-btn-secondary">Save Radmin Info</button>
            <button type="button" id="ext-btn-rad-copy-pw" class="gtt-btn gtt-btn-secondary">Copy Saved Password</button>
          </div>
        </section>
      </div>
    `;

    for (const btn of container.querySelectorAll("[data-sh-transport]")) {
      btn.onclick = () => selectTransportPane(btn.getAttribute("data-sh-transport"));
    }
    selectTransportPane(activeTransportPane);

    document.getElementById("ext-btn-ts-save-token").onclick = async () => {
      try {
        await api("POST", "/api/engine/tailscale/token", { api_token: document.getElementById("ext-ts-token").value });
        document.getElementById("ext-ts-token").value = "";
        notify("Tailscale API token saved in encrypted vault.", "ok");
        await refreshOverlayNetwork();
      } catch (e) { notify(e.message, "err"); }
    };
    document.getElementById("ext-btn-ts-del-token").onclick = async () => {
      try {
        await api("DELETE", "/api/engine/tailscale/token");
        notify("Removed Tailscale API token from vault.", "ok");
        await refreshOverlayNetwork();
      } catch (e) { notify(e.message, "err"); }
    };
    document.getElementById("ext-btn-ts-save-port").onclick = async () => {
      try {
        const port = Number(document.getElementById("ext-ts-port").value);
        await api("POST", "/api/engine/tailscale/config", { port });
        notify(`Saved Tailscale listen port (${port}).`, "ok");
        await refreshOverlayNetwork();
      } catch (e) { notify(e.message, "err"); }
    };
    document.getElementById("ext-btn-ts-start").onclick = async () => {
      try {
        const port = Number(document.getElementById("ext-ts-port").value);
        const res = await api("POST", "/api/engine/tailscale/start", { port });
        notify(`Tailscale forwarder active: ${(res.endpoints || []).map((e) => e.address).join(", ")}`, "ok");
        await refreshOverlayNetwork();
      } catch (e) { notify(e.message, "err"); }
    };
    document.getElementById("ext-btn-ts-stop").onclick = async () => {
      try {
        await api("POST", "/api/engine/tailscale/stop", {});
        notify("Stopped Tailscale forwarder.", "ok");
        await refreshOverlayNetwork();
      } catch (e) { notify(e.message, "err"); }
    };
    document.getElementById("ext-btn-ts-invite").onclick = async () => {
      try {
        const res = await api("POST", "/api/engine/tailscale/invite", { multi_use: false });
        const out = document.getElementById("ext-ts-invite-out");
        out.hidden = false;
        out.innerHTML = `<div class="copy-field-container"><input class="copy-input" readonly value="${esc(res.invite.inviteUrl || "")}" /><button type="button" class="gtt-btn gtt-btn-xs gtt-btn-secondary" id="ext-btn-copy-inv">Copy Link</button></div><p class="sh-caption">${esc(res.note)}</p>`;
        document.getElementById("ext-btn-copy-inv").onclick = () => copyText(res.invite.inviteUrl || "", "Tailscale share link");
      } catch (e) { notify(e.message, "err"); }
    };
    document.getElementById("ext-btn-ts-copy-acl").onclick = () =>
      copyText(document.getElementById("ext-ts-acl").textContent || "", "ACL JSON");

    document.getElementById("ext-btn-rad-save").onclick = async () => {
      try {
        const port = Number(document.getElementById("ext-rad-port").value);
        await api("POST", "/api/engine/radmin/config", {
          network_name: document.getElementById("ext-rad-name").value,
          password: document.getElementById("ext-rad-pw").value || undefined,
          port,
        });
        document.getElementById("ext-rad-pw").value = "";
        notify(`Saved Radmin info (port ${port}). The password stays in the local vault.`, "ok");
        await refreshOverlayNetwork();
      } catch (e) { notify(e.message, "err"); }
    };
    document.getElementById("ext-btn-rad-copy-pw").onclick = async () => {
      try {
        const res = await api("POST", "/api/engine/radmin/copy-password", {});
        await copyText(res.password, "Radmin password");
      } catch (e) { notify(e.message, "err"); }
    };
    document.getElementById("ext-btn-rad-start").onclick = async () => {
      try {
        const port = Number(document.getElementById("ext-rad-port").value);
        const res = await api("POST", "/api/engine/radmin/start", { port });
        notify(`Radmin forwarder active: ${(res.endpoints || []).map((e) => e.address).join(", ")}`, "ok");
        await refreshOverlayNetwork();
      } catch (e) { notify(e.message, "err"); }
    };
    document.getElementById("ext-btn-rad-stop").onclick = async () => {
      try {
        await api("POST", "/api/engine/radmin/stop", {});
        notify("Stopped Radmin forwarder.", "ok");
        await refreshOverlayNetwork();
      } catch (e) { notify(e.message, "err"); }
    };

    await refreshOverlayNetwork();
  }

  async function refreshOverlayNetwork() {
    try {
      const [ts, rad] = await Promise.all([
        api("GET", "/api/engine/tailscale/status"),
        api("GET", "/api/engine/radmin/status"),
      ]);
      const tsPort = ts.listen_port || 25565;
      const radPort = rad.listen_port || 25566;

      const tsPortInput = document.getElementById("ext-ts-port");
      if (tsPortInput) tsPortInput.value = tsPort;
      const radPortInput = document.getElementById("ext-rad-port");
      if (radPortInput) radPortInput.value = radPort;

      const tsPill = document.getElementById("ext-ts-pill");
      if (tsPill) {
        tsPill.textContent = ts.forwarder_active ? `Live :${tsPort}` : ts.online ? "Online" : ts.backend_state || "Unavailable";
        tsPill.className = `pill ${ts.forwarder_active || ts.online ? "pill--ok" : "pill--warn"}`;
      }
      const tsFwdPill = document.getElementById("ext-ts-fwd-pill");
      if (tsFwdPill) {
        tsFwdPill.textContent = ts.forwarder_active ? "Forwarding" : "Stopped";
        tsFwdPill.className = `pill ${ts.forwarder_active ? "pill--ok" : "pill--idle"}`;
      }
      const tsLive = document.getElementById("ext-ts-endpoint-live");
      if (tsLive) {
        const activeAddr = ts.active_endpoints && ts.active_endpoints[0] && ts.active_endpoints[0].address;
        tsLive.textContent = activeAddr
          ? `Listening on ${activeAddr}`
          : ts.tailscale_ipv4
            ? `Ready to bind ${ts.tailscale_ipv4}:${tsPort}`
            : `Configured port ${tsPort} (Tailscale offline)`;
      }
      const tsStopBtn = document.getElementById("ext-btn-ts-stop");
      if (tsStopBtn) tsStopBtn.disabled = !ts.forwarder_active;

      const tsSum = document.getElementById("ext-ts-summary");
      if (tsSum) {
        tsSum.textContent = ts.tailscale_ipv4
          ? `IP: ${ts.tailscale_ipv4}:${tsPort}${ts.dns_name ? ` · MagicDNS: ${ts.dns_name}:${tsPort}` : ""} · API token: ${ts.api_token_configured ? "saved in vault" : "not set (manual mode)"}`
          : ts.error || "Tailscale is not online yet. Run `tailscale up` and refresh.";
      }
      const tsAcl = document.getElementById("ext-ts-acl");
      if (tsAcl) {
        tsAcl.textContent = ts.acl_snippet || "// Start Tailscale to generate a node-specific ACL snippet.";
      }

      const rPill = document.getElementById("ext-rad-pill");
      if (rPill) {
        rPill.textContent = rad.forwarder_active
          ? `Live :${radPort}`
          : rad.radmin_ipv4
            ? "Connected"
            : rad.adapter_present
              ? "Disconnected"
              : rad.supported_os
                ? "Not found"
                : "Windows only";
        rPill.className = `pill ${rad.forwarder_active || rad.radmin_ipv4 ? "pill--ok" : "pill--warn"}`;
      }
      const radFwdPill = document.getElementById("ext-rad-fwd-pill");
      if (radFwdPill) {
        radFwdPill.textContent = rad.forwarder_active ? "Forwarding" : "Stopped";
        radFwdPill.className = `pill ${rad.forwarder_active ? "pill--ok" : "pill--idle"}`;
      }
      const radLive = document.getElementById("ext-rad-endpoint-live");
      if (radLive) {
        const activeAddr = rad.active_endpoints && rad.active_endpoints[0] && rad.active_endpoints[0].address;
        radLive.textContent = activeAddr
          ? `Listening on ${activeAddr}`
          : rad.radmin_ipv4
            ? `Ready to bind ${rad.radmin_ipv4}:${radPort}`
            : `Configured port ${radPort} (Radmin disconnected)`;
      }
      const radStopBtn = document.getElementById("ext-btn-rad-stop");
      if (radStopBtn) radStopBtn.disabled = !rad.forwarder_active;

      const radSum = document.getElementById("ext-rad-summary");
      if (radSum) {
        radSum.textContent = rad.radmin_ipv4
          ? `Adapter: ${rad.adapter_name || "Radmin VPN"} · IP: ${rad.radmin_ipv4}:${radPort} · Password: ${rad.password_configured ? "saved in vault" : "not saved"}`
          : rad.error || "Open Radmin VPN and connect to get a 26.x.x.x IP.";
      }
      const radNote = document.getElementById("ext-rad-note");
      if (radNote) radNote.textContent = rad.security_note || "";
      const radName = document.getElementById("ext-rad-name");
      if (radName && rad.network_name) radName.value = rad.network_name;

      const navOverlay = document.getElementById("nav-badge-overlay");
      if (navOverlay) {
        if (ts.forwarder_active && rad.forwarder_active) {
          navOverlay.textContent = "Both";
        } else if (ts.forwarder_active) {
          navOverlay.textContent = `:${tsPort}`;
        } else if (rad.forwarder_active) {
          navOverlay.textContent = `:${radPort}`;
        } else {
          navOverlay.textContent = ts.online ? "TS" : rad.radmin_ipv4 ? "Radmin" : "VPN";
        }
      }
      notify("Synced overlay status.", "ok");
    } catch (e) {
      notify(`Engine offline: ${e.message}`, "warn");
    }
  }

  // =========================================================================
  // 2. NETWORKING -> WEB PANEL (Control Plane Pairing & Friend Start Approvals)
  // =========================================================================
  function renderApprovals(list) {
    const panel = document.getElementById("ext-approvals-panel");
    const box = document.getElementById("ext-approvals-list");
    const badge = document.getElementById("ext-approvals-count");
    if (!panel || !box || !badge) return;
    if (!list || list.length === 0) {
      panel.hidden = true;
      return;
    }
    panel.hidden = false;
    badge.textContent = String(list.length);
    box.innerHTML = "";
    for (const cmd of list) {
      const row = document.createElement("div");
      row.className = "sh-approval-row";
      const label = document.createElement("span");
      label.textContent = `Request ${cmd.kind} for "${cmd.server_slug}" (user ${cmd.requested_by.slice(0, 8)}…)`;
      const actions = document.createElement("div");
      actions.className = "sh-actions";
      const okBtn = document.createElement("button");
      okBtn.className = "gtt-btn gtt-btn-xs gtt-btn-primary";
      okBtn.textContent = "Approve";
      okBtn.onclick = () => decideApproval(cmd.id, true);
      const noBtn = document.createElement("button");
      noBtn.className = "gtt-btn gtt-btn-xs gtt-btn-secondary";
      noBtn.textContent = "Deny";
      noBtn.onclick = () => decideApproval(cmd.id, false);
      actions.append(okBtn, noBtn);
      row.append(label, actions);
      box.appendChild(row);
    }
  }

  async function decideApproval(commandId, approve) {
    try {
      await api("POST", "/api/engine/agent/approve", { command_id: commandId, approve });
      notify(approve ? "Start request approved; executing on next poll." : "Start request denied.", "ok");
      await refreshWebPanel();
    } catch (e) {
      notify(e.message, "err");
    }
  }

  async function mountWebPanel(container) {
    container.innerHTML = `
      <div class="sh-shell">
        <div class="sheet-header">
          <div class="sheet-header__titles">
            <h2 class="sheet-title">Web Panel Pairing</h2>
            <p class="sheet-subtitle">Pair this PC with the shared web panel so invited friends can see live status and request server starts.</p>
          </div>
          <span id="ext-status-banner" class="pill pill--info">Checking…</span>
        </div>

        <section class="panel sh-stack" id="ext-approvals-panel" hidden aria-label="Pending remote start requests">
          <div class="panel__head">
            <h3 class="panel__title">Pending Start Requests</h3>
            <span class="pill pill--warn" id="ext-approvals-count">0</span>
          </div>
          <div id="ext-approvals-list"></div>
        </section>

        <section class="panel sh-stack" aria-label="Shared Web Panel Pairing">
          <div class="panel__head">
            <div>
              <h3 class="panel__title">Host Agent Connection</h3>
              <span class="panel__sub" id="ext-agent-slug-summary">Local slug: minecraft-java</span>
            </div>
            <span class="pill pill--idle" id="ext-agent-pill">Not paired</span>
          </div>

          <div class="sh-grid-2">
            <div class="sh-field">
              <label class="field-label" for="ext-cp-url">Control Plane URL (HTTPS)</label>
              <input id="ext-cp-url" class="field-input" type="url" placeholder="https://panel.example.com" />
            </div>
            <div class="sh-field">
              <label class="field-label" for="ext-agent-token">Host Agent Token (<code data-ui>gtt_ha_...</code>, vault-only)</label>
              <input id="ext-agent-token" class="field-input" type="password" autocomplete="off" placeholder="gtt_ha_..." />
            </div>
          </div>

          <div class="sh-grid-3">
            <div class="sh-field">
              <label class="field-label" for="ext-server-id">Shared Server UUID</label>
              <input id="ext-server-id" class="field-input" type="text" placeholder="UUID from web panel" />
            </div>
            <div class="sh-field">
              <label class="field-label" for="ext-server-slug">Local Server Slug</label>
              <input id="ext-server-slug" class="field-input" type="text" value="minecraft-java" />
            </div>
            <div class="sh-field">
              <label class="field-label" for="ext-pref-transport">Connectivity Mode</label>
              <select id="ext-pref-transport" class="field-input">
                <option value="tailscale">Tailscale Node Share (Recommended)</option>
                <option value="radmin">Radmin VPN (Manual, Windows)</option>
                <option value="both">Both Tailscale &amp; Radmin VPN (Simultaneous)</option>
                <option value="relay">GTT Relay (Optional Relay Tunnel)</option>
              </select>
            </div>
          </div>

          <div class="sh-idle-bar">
            <label class="checkbox-label"><input type="checkbox" id="ext-idle-enabled" checked /> Auto-stop server when idle</label>
            <div class="sh-inline-row">
              <label class="field-label" for="ext-idle-mins">After (min)</label>
              <input id="ext-idle-mins" class="field-input sh-input-num-sm" type="number" min="1" max="240" value="15" />
            </div>
            <span id="ext-idle-countdown" class="sh-caption"></span>
          </div>

          <div class="sh-actions">
            <button type="button" id="ext-btn-pair" class="gtt-btn gtt-btn-primary">Pair PC</button>
            <button type="button" id="ext-btn-save-agent" class="gtt-btn gtt-btn-secondary">Save Preferences</button>
            <button type="button" id="ext-btn-unpair" class="gtt-btn gtt-btn-secondary">Unpair</button>
          </div>
        </section>
      </div>
    `;

    document.getElementById("ext-btn-pair").onclick = async () => {
      try {
        await api("POST", "/api/engine/agent/pair", {
          control_plane_url: document.getElementById("ext-cp-url").value,
          agent_token: document.getElementById("ext-agent-token").value,
          server_id: document.getElementById("ext-server-id").value || null,
        });
        document.getElementById("ext-agent-token").value = "";
        notify("Paired with control plane (token saved encrypted in vault).", "ok");
        await refreshWebPanel();
      } catch (e) { notify(e.message, "err"); }
    };
    document.getElementById("ext-btn-unpair").onclick = async () => {
      try {
        await api("POST", "/api/engine/agent/unpair", {});
        notify("Unpaired host agent and deleted vault token.", "ok");
        await refreshWebPanel();
      } catch (e) { notify(e.message, "err"); }
    };
    document.getElementById("ext-btn-save-agent").onclick = async () => {
      try {
        await api("POST", "/api/engine/agent/config", {
          server_id: document.getElementById("ext-server-id").value,
          server_slug: document.getElementById("ext-server-slug").value,
          preferred_transport: document.getElementById("ext-pref-transport").value,
          idle_shutdown_enabled: document.getElementById("ext-idle-enabled").checked,
          idle_shutdown_minutes: Number(document.getElementById("ext-idle-mins").value || 15),
        });
        notify("Saved host-agent preferences.", "ok");
      } catch (e) { notify(e.message, "err"); }
    };

    await refreshWebPanel();
  }

  async function refreshWebPanel() {
    try {
      const agent = await api("GET", "/api/engine/agent/status");
      const aPill = document.getElementById("ext-agent-pill");
      if (aPill) {
        aPill.textContent = !agent.paired ? "Not paired" : agent.connected ? "Connected" : "Paired (offline)";
        aPill.className = `pill ${agent.connected ? "pill--ok" : agent.paired ? "pill--warn" : "pill--idle"}`;
      }
      const navBadge = document.getElementById("nav-badge-shared");
      if (navBadge) {
        navBadge.textContent = agent.connected ? "Live" : agent.paired ? "Paired" : "Pair";
      }
      if (agent.control_plane_url) document.getElementById("ext-cp-url").value = agent.control_plane_url;
      if (agent.server_id) document.getElementById("ext-server-id").value = agent.server_id;
      const slug = agent.server_slug || "minecraft-java";
      document.getElementById("ext-server-slug").value = slug;
      const slugSummary = document.getElementById("ext-agent-slug-summary");
      if (slugSummary) slugSummary.textContent = `Local slug: ${slug}`;
      document.getElementById("ext-pref-transport").value = agent.preferred_transport || "tailscale";
      document.getElementById("ext-idle-enabled").checked = !!agent.idle_shutdown_enabled;
      document.getElementById("ext-idle-mins").value = agent.idle_shutdown_minutes || 15;
      document.getElementById("ext-idle-countdown").textContent =
        typeof agent.idle_seconds_remaining === "number" ? `Stopping in ${agent.idle_seconds_remaining}s` : "";
      renderApprovals(agent.pending_approvals || []);
      notify("Synced with host agent.", "ok");
    } catch (e) {
      notify(`Engine offline: ${e.message}`, "warn");
    }
  }

  // =========================================================================
  // 3. SERVER -> SERVER PROPERTIES (27 Allow-Listed Keys + Locked Defaults)
  // =========================================================================
  function applySettingsToForm(s) {
    document.getElementById("ext-set-motd").value = s.motd ?? "";
    document.getElementById("ext-set-max").value = s.max_players ?? 20;
    document.getElementById("ext-set-diff").value = s.difficulty || "normal";
    document.getElementById("ext-set-mode").value = s.gamemode || "survival";
    document.getElementById("ext-set-spawn-prot").value = s.spawn_protection ?? 16;
    document.getElementById("ext-set-hardcore").checked = !!s.hardcore;
    document.getElementById("ext-set-force-mode").checked = !!s.force_gamemode;
    document.getElementById("ext-set-pvp").checked = s.pvp !== false;
    document.getElementById("ext-set-flight").checked = !!s.allow_flight;
    document.getElementById("ext-set-cmdblock").checked = !!s.enable_command_block;
    document.getElementById("ext-set-seed").value = s.level_seed ?? "";
    document.getElementById("ext-set-level-type").value = s.level_type || "minecraft:normal";
    document.getElementById("ext-set-structures").checked = s.generate_structures !== false;
    document.getElementById("ext-set-nether").checked = s.allow_nether !== false;
    document.getElementById("ext-set-animals").checked = s.spawn_animals !== false;
    document.getElementById("ext-set-monsters").checked = s.spawn_monsters !== false;
    document.getElementById("ext-set-npcs").checked = s.spawn_npcs !== false;
    document.getElementById("ext-set-view-dist").value = s.view_distance ?? 10;
    document.getElementById("ext-set-sim-dist").value = s.simulation_distance ?? 10;
    document.getElementById("ext-set-entity-range").value = s.entity_broadcast_range_percentage ?? 100;
    document.getElementById("ext-set-player-idle").value = s.player_idle_timeout ?? 0;
    document.getElementById("ext-set-wl").checked = !!s.white_list;
    document.getElementById("ext-set-ewl").checked = !!s.enforce_whitelist;
    document.getElementById("ext-set-online").checked = s.online_mode !== false;
    document.getElementById("ext-set-req-rp").checked = !!s.require_resource_pack;
    document.getElementById("ext-set-rp-url").value = s.resource_pack ?? "";
    document.getElementById("ext-set-rp-sha1").value = s.resource_pack_sha1 ?? "";
    document.getElementById("ext-online-warn").hidden = s.online_mode !== false;
  }

  async function mountServerProperties(container, opts = {}) {
    const settingsEndpoint = opts.settingsEndpoint || "/api/engine/server/settings";
    const embedded = Boolean(opts.embedded);
    const displayPort = opts.localPort || 25565;

    container.innerHTML = `
      <div class="sh-shell">
        ${
          embedded
            ? ""
            : `
          <div class="sheet-header">
            <div class="sheet-header__titles">
              <h2 class="sheet-title">Server Properties</h2>
              <p class="sheet-subtitle">Customize gameplay, world generation, performance, and access in <code data-ui>server.properties</code>.</p>
            </div>
            <div class="sheet-header__actions">
              <span id="ext-status-banner" class="pill pill--info">Loading…</span>
              <button type="button" id="ext-btn-save-settings-top" class="gtt-btn gtt-btn-sm gtt-btn-primary">Save server.properties</button>
            </div>
          </div>
        `
        }

        <section class="panel sh-stack" aria-label="Minecraft Server Properties">
          ${
            embedded
              ? `
            <div class="panel__head">
              <h3 class="panel__title">Minecraft <code data-ui>server.properties</code></h3>
              <button type="button" id="ext-btn-save-settings-top" class="gtt-btn gtt-btn-sm gtt-btn-primary">Save server.properties</button>
            </div>
          `
              : ""
          }
          <div class="sh-preset-bar" aria-label="Property Presets">
            <span class="sh-preset-bar__label">Presets</span>
            <button type="button" id="ext-preset-smp" class="gtt-btn gtt-btn-xs gtt-btn-secondary">Survival SMP</button>
            <button type="button" id="ext-preset-creative" class="gtt-btn gtt-btn-xs gtt-btn-secondary">Peaceful Creative</button>
            <button type="button" id="ext-preset-hardcore" class="gtt-btn gtt-btn-xs gtt-btn-secondary">Hardcore Challenge</button>
            <button type="button" id="ext-preset-defaults" class="gtt-btn gtt-btn-xs gtt-btn-secondary">Reset to Defaults</button>
          </div>

          <details open class="sh-group">
            <summary class="sh-group__summary">
              <span>Gameplay &amp; Rules</span>
              <span class="sh-group__meta">10 properties</span>
            </summary>
            <div class="sh-group__body">
              <div class="sh-grid-wide">
                <div class="sh-field">
                  <label class="field-label" for="ext-set-motd">Server MOTD</label>
                  <input id="ext-set-motd" class="field-input" maxlength="59" />
                </div>
                <div class="sh-field">
                  <label class="field-label" for="ext-set-max">Max Players (1–100)</label>
                  <input id="ext-set-max" class="field-input" type="number" min="1" max="100" />
                </div>
              </div>
              <div class="sh-grid-3">
                <div class="sh-field">
                  <label class="field-label" for="ext-set-diff">Difficulty</label>
                  <select id="ext-set-diff" class="field-input"><option>peaceful</option><option>easy</option><option>normal</option><option>hard</option></select>
                </div>
                <div class="sh-field">
                  <label class="field-label" for="ext-set-mode">Gamemode</label>
                  <select id="ext-set-mode" class="field-input"><option>survival</option><option>creative</option><option>adventure</option><option>spectator</option></select>
                </div>
                <div class="sh-field">
                  <label class="field-label" for="ext-set-spawn-prot">Spawn Protection (0–64)</label>
                  <input id="ext-set-spawn-prot" class="field-input" type="number" min="0" max="64" value="16" />
                </div>
              </div>
              <div class="sh-toggle-grid">
                <label class="sh-toggle"><input type="checkbox" id="ext-set-pvp" checked /> PvP</label>
                <label class="sh-toggle"><input type="checkbox" id="ext-set-hardcore" /> Hardcore</label>
                <label class="sh-toggle"><input type="checkbox" id="ext-set-force-mode" /> Force Gamemode</label>
                <label class="sh-toggle"><input type="checkbox" id="ext-set-flight" /> Allow Flight</label>
                <label class="sh-toggle"><input type="checkbox" id="ext-set-cmdblock" /> Command Blocks</label>
              </div>
            </div>
          </details>

          <details class="sh-group">
            <summary class="sh-group__summary">
              <span>World &amp; Spawning</span>
              <span class="sh-group__meta">7 properties</span>
            </summary>
            <div class="sh-group__body">
              <div class="sh-grid-wide">
                <div class="sh-field">
                  <label class="field-label" for="ext-set-seed">World Seed (optional)</label>
                  <input id="ext-set-seed" class="field-input" maxlength="128" placeholder="Leave blank for random" />
                </div>
                <div class="sh-field">
                  <label class="field-label" for="ext-set-level-type">World Type</label>
                  <select id="ext-set-level-type" class="field-input">
                    <option value="minecraft:normal">Default (normal)</option>
                    <option value="minecraft:flat">Superflat</option>
                    <option value="minecraft:large_biomes">Large Biomes</option>
                    <option value="minecraft:amplified">Amplified</option>
                    <option value="minecraft:single_biome_surface">Single Biome</option>
                  </select>
                </div>
              </div>
              <div class="sh-toggle-grid">
                <label class="sh-toggle"><input type="checkbox" id="ext-set-structures" checked /> Generate Structures</label>
                <label class="sh-toggle"><input type="checkbox" id="ext-set-nether" checked /> Allow Nether</label>
                <label class="sh-toggle"><input type="checkbox" id="ext-set-animals" checked /> Spawn Animals</label>
                <label class="sh-toggle"><input type="checkbox" id="ext-set-monsters" checked /> Spawn Monsters</label>
                <label class="sh-toggle"><input type="checkbox" id="ext-set-npcs" checked /> Spawn Villagers/NPCs</label>
              </div>
            </div>
          </details>

          <details class="sh-group">
            <summary class="sh-group__summary">
              <span>Performance &amp; Limits</span>
              <span class="sh-group__meta">4 properties</span>
            </summary>
            <div class="sh-group__body">
              <div class="sh-grid-auto">
                <div class="sh-field"><label class="field-label" for="ext-set-view-dist">View Distance (2–32)</label><input id="ext-set-view-dist" class="field-input" type="number" min="2" max="32" value="10" /></div>
                <div class="sh-field"><label class="field-label" for="ext-set-sim-dist">Sim Distance (3–32)</label><input id="ext-set-sim-dist" class="field-input" type="number" min="3" max="32" value="10" /></div>
                <div class="sh-field"><label class="field-label" for="ext-set-entity-range">Entity Range % (10–1000)</label><input id="ext-set-entity-range" class="field-input" type="number" min="10" max="1000" value="100" /></div>
                <div class="sh-field"><label class="field-label" for="ext-set-player-idle">Idle Kick (min, 0=off)</label><input id="ext-set-player-idle" class="field-input" type="number" min="0" max="1440" value="0" /></div>
              </div>
            </div>
          </details>

          <details class="sh-group">
            <summary class="sh-group__summary">
              <span>Access &amp; Resource Pack</span>
              <span class="sh-group__meta">6 properties</span>
            </summary>
            <div class="sh-group__body">
              <div class="sh-toggle-grid">
                <label class="sh-toggle"><input type="checkbox" id="ext-set-wl" /> Whitelist</label>
                <label class="sh-toggle"><input type="checkbox" id="ext-set-ewl" /> Enforce Whitelist</label>
                <label class="sh-toggle"><input type="checkbox" id="ext-set-online" checked /> Online Mode (Mojang auth)</label>
                <label class="sh-toggle"><input type="checkbox" id="ext-set-req-rp" /> Require Resource Pack</label>
              </div>
              <div class="sh-grid-wide">
                <div class="sh-field">
                  <label class="field-label" for="ext-set-rp-url">Resource Pack URL (HTTPS only, optional)</label>
                  <input id="ext-set-rp-url" class="field-input" type="url" maxlength="256" placeholder="https://example.com/pack.zip" />
                </div>
                <div class="sh-field">
                  <label class="field-label" for="ext-set-rp-sha1">Resource Pack SHA-1 (40 hex chars)</label>
                  <input id="ext-set-rp-sha1" class="field-input" maxlength="40" placeholder="Optional SHA-1" />
                </div>
              </div>
            </div>
          </details>

          <details class="sh-group">
            <summary class="sh-group__summary">
              <span>Locked Safe Defaults</span>
              <span class="sh-group__meta">Read-only security guard</span>
            </summary>
            <div class="sh-group__body">
              <div class="table-scroll">
                <table class="data-table">
                  <thead>
                    <tr>
                      <th>Setting</th>
                      <th>Locked Value</th>
                      <th>Reason</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr><td><code data-ui>server-ip</code></td><td><code data-ui>127.0.0.1</code></td><td>Loopback only; never exposed on LAN automatically</td></tr>
                    <tr><td><code data-ui>server-port</code></td><td><code data-ui>${esc(displayPort)}</code></td><td>Managed from Server Setup / Ports</td></tr>
                    <tr><td><code data-ui>enable-rcon</code></td><td><code data-ui>false</code></td><td>Remote admin console stays disabled</td></tr>
                    <tr><td><code data-ui>enable-query</code></td><td><code data-ui>false</code></td><td>UDP status query stays disabled</td></tr>
                    <tr><td><code data-ui>eula</code></td><td><code data-ui>Host confirmed</code></td><td>Confirmed explicitly in Managed Server</td></tr>
                  </tbody>
                </table>
              </div>
            </div>
          </details>

          <p id="ext-online-warn" class="disclosure-callout" hidden>Warning (SRV-013): Disabling online-mode disables Mojang account verification. Minecraft Usage Guidelines require limiting access to genuine paid-for copies.</p>
          <div class="sh-actions sh-actions--between">
            <p class="sh-caption">Protected keys (<code data-ui>server-ip=127.0.0.1</code>, <code data-ui>server-port</code>, <code data-ui>enable-rcon</code>, <code data-ui>enable-query</code>, <code data-ui>eula</code>) stay locked. Restart for world, seed, or distance changes.</p>
            <button type="button" id="ext-btn-save-settings" class="gtt-btn gtt-btn-primary">Save server.properties</button>
          </div>
        </section>
      </div>
    `;

    document.getElementById("ext-preset-smp").onclick = () => {
      applySettingsToForm({
        motd: "Friends Survival SMP",
        max_players: 20,
        difficulty: "normal",
        gamemode: "survival",
        hardcore: false,
        force_gamemode: false,
        pvp: true,
        allow_flight: false,
        enable_command_block: false,
        spawn_protection: 16,
        level_seed: document.getElementById("ext-set-seed").value,
        level_type: "minecraft:normal",
        generate_structures: true,
        allow_nether: true,
        spawn_animals: true,
        spawn_monsters: true,
        spawn_npcs: true,
        view_distance: 10,
        simulation_distance: 10,
        entity_broadcast_range_percentage: 100,
        player_idle_timeout: 0,
        white_list: true,
        enforce_whitelist: true,
        online_mode: true,
        require_resource_pack: false,
        resource_pack: "",
        resource_pack_sha1: "",
      });
      notify("Loaded Survival SMP preset. Click Save server.properties to apply.", "info");
    };
    document.getElementById("ext-preset-creative").onclick = () => {
      applySettingsToForm({
        motd: "Friends Creative Build",
        max_players: 10,
        difficulty: "peaceful",
        gamemode: "creative",
        hardcore: false,
        force_gamemode: true,
        pvp: false,
        allow_flight: true,
        enable_command_block: true,
        spawn_protection: 0,
        level_seed: document.getElementById("ext-set-seed").value,
        level_type: "minecraft:flat",
        generate_structures: false,
        allow_nether: true,
        spawn_animals: true,
        spawn_monsters: false,
        spawn_npcs: true,
        view_distance: 12,
        simulation_distance: 8,
        entity_broadcast_range_percentage: 100,
        player_idle_timeout: 0,
        white_list: true,
        enforce_whitelist: true,
        online_mode: true,
        require_resource_pack: false,
        resource_pack: "",
        resource_pack_sha1: "",
      });
      notify("Loaded Peaceful Creative preset. Click Save server.properties to apply.", "info");
    };
    document.getElementById("ext-preset-hardcore").onclick = () => {
      applySettingsToForm({
        motd: "Hardcore Survival Challenge",
        max_players: 10,
        difficulty: "hard",
        gamemode: "survival",
        hardcore: true,
        force_gamemode: true,
        pvp: true,
        allow_flight: false,
        enable_command_block: false,
        spawn_protection: 16,
        level_seed: document.getElementById("ext-set-seed").value,
        level_type: "minecraft:normal",
        generate_structures: true,
        allow_nether: true,
        spawn_animals: true,
        spawn_monsters: true,
        spawn_npcs: true,
        view_distance: 10,
        simulation_distance: 10,
        entity_broadcast_range_percentage: 100,
        player_idle_timeout: 0,
        white_list: true,
        enforce_whitelist: true,
        online_mode: true,
        require_resource_pack: false,
        resource_pack: "",
        resource_pack_sha1: "",
      });
      notify("Loaded Hardcore Challenge preset. Click Save server.properties to apply.", "info");
    };
    document.getElementById("ext-preset-defaults").onclick = () => {
      applySettingsToForm({
        motd: "A GTT Managed Minecraft Server",
        max_players: 20,
        difficulty: "normal",
        gamemode: "survival",
        hardcore: false,
        force_gamemode: false,
        pvp: true,
        allow_flight: false,
        enable_command_block: false,
        spawn_protection: 16,
        level_seed: "",
        level_type: "minecraft:normal",
        generate_structures: true,
        allow_nether: true,
        spawn_animals: true,
        spawn_monsters: true,
        spawn_npcs: true,
        view_distance: 10,
        simulation_distance: 10,
        entity_broadcast_range_percentage: 100,
        player_idle_timeout: 0,
        white_list: false,
        enforce_whitelist: false,
        online_mode: true,
        require_resource_pack: false,
        resource_pack: "",
        resource_pack_sha1: "",
      });
      notify("Reset form to default Minecraft values. Click Save server.properties to apply.", "info");
    };
    document.getElementById("ext-set-online").onchange = (ev) => {
      document.getElementById("ext-online-warn").hidden = ev.target.checked;
    };

    const saveSettingsHandler = async () => {
      try {
        await api("POST", settingsEndpoint, {
          motd: document.getElementById("ext-set-motd").value,
          "max-players": String(document.getElementById("ext-set-max").value),
          difficulty: document.getElementById("ext-set-diff").value,
          gamemode: document.getElementById("ext-set-mode").value,
          hardcore: String(document.getElementById("ext-set-hardcore").checked),
          "force-gamemode": String(document.getElementById("ext-set-force-mode").checked),
          pvp: String(document.getElementById("ext-set-pvp").checked),
          "allow-flight": String(document.getElementById("ext-set-flight").checked),
          "enable-command-block": String(document.getElementById("ext-set-cmdblock").checked),
          "spawn-protection": String(document.getElementById("ext-set-spawn-prot").value),
          "level-seed": document.getElementById("ext-set-seed").value,
          "level-type": document.getElementById("ext-set-level-type").value,
          "generate-structures": String(document.getElementById("ext-set-structures").checked),
          "allow-nether": String(document.getElementById("ext-set-nether").checked),
          "spawn-animals": String(document.getElementById("ext-set-animals").checked),
          "spawn-monsters": String(document.getElementById("ext-set-monsters").checked),
          "spawn-npcs": String(document.getElementById("ext-set-npcs").checked),
          "view-distance": String(document.getElementById("ext-set-view-dist").value),
          "simulation-distance": String(document.getElementById("ext-set-sim-dist").value),
          "entity-broadcast-range-percentage": String(document.getElementById("ext-set-entity-range").value),
          "player-idle-timeout": String(document.getElementById("ext-set-player-idle").value),
          "white-list": String(document.getElementById("ext-set-wl").checked),
          "enforce-whitelist": String(document.getElementById("ext-set-ewl").checked),
          "online-mode": String(document.getElementById("ext-set-online").checked),
          "require-resource-pack": String(document.getElementById("ext-set-req-rp").checked),
          "resource-pack": document.getElementById("ext-set-rp-url").value,
          "resource-pack-sha1": document.getElementById("ext-set-rp-sha1").value,
        });
        notify("Saved all allow-listed server.properties keys.", "ok");
      } catch (e) { notify(e.message, "err"); }
    };
    document.getElementById("ext-btn-save-settings").onclick = saveSettingsHandler;
    document.getElementById("ext-btn-save-settings-top").onclick = saveSettingsHandler;

    try {
      const cfg = await api("GET", settingsEndpoint);
      if (cfg.settings) applySettingsToForm(cfg.settings);
      notify("Loaded server.properties.", "ok");
    } catch (e) {
      notify(`Engine offline: ${e.message}`, "warn");
    }
  }

  // =========================================================================
  // 4. SERVER -> WHITELIST & CONSOLE
  // =========================================================================
  function renderWhitelist(entries) {
    const box = document.getElementById("ext-wl-list");
    if (!box) return;
    box.textContent = "";
    if (!entries || entries.length === 0) {
      const empty = document.createElement("span");
      empty.textContent = "No whitelisted players yet.";
      box.appendChild(empty);
      return;
    }
    for (const entry of entries) {
      const name = String(entry && entry.name ? entry.name : "");
      if (!name) continue;
      const chip = document.createElement("span");
      chip.className = "sh-chip";
      const label = document.createElement("span");
      label.textContent = name;
      const rmBtn = document.createElement("button");
      rmBtn.type = "button";
      rmBtn.className = "gtt-btn gtt-btn-xs gtt-btn-secondary";
      rmBtn.textContent = "Remove";
      rmBtn.onclick = () => sendWhitelistCommand("remove", name);
      chip.append(label, rmBtn);
      box.appendChild(chip);
    }
  }

  async function sendWhitelistCommand(action, rawName) {
    const name = String(rawName || "").trim();
    if (!/^[A-Za-z0-9_]{3,16}$/.test(name)) {
      notify("Minecraft usernames must be 3-16 characters (letters, digits, or underscore).", "err");
      return;
    }
    try {
      await api("POST", "/api/engine/server/console", { command: `whitelist ${action} ${name}` });
      notify(`Sent "whitelist ${action} ${name}" to the running server.`, "ok");
      const wl = await api("GET", "/api/engine/server/whitelist");
      renderWhitelist(wl.entries || []);
    } catch (e) {
      notify(e.message, "err");
    }
  }

  async function mountWhitelistConsole(container) {
    container.innerHTML = `
      <div class="sh-shell">
        <div class="sheet-header">
          <div class="sheet-header__titles">
            <h2 class="sheet-title">Whitelist &amp; Console</h2>
            <p class="sheet-subtitle">Manage allowed players (<code data-ui>whitelist.json</code>) and interact with your running Minecraft server.</p>
          </div>
          <span id="ext-status-banner" class="pill pill--info">Loading…</span>
        </div>

        <section class="panel sh-stack" aria-label="Minecraft Whitelist">
          <div class="panel__head">
            <h3 class="panel__title">Whitelist Players (<code data-ui>whitelist.json</code>)</h3>
            <button type="button" id="ext-btn-wl-refresh" class="gtt-btn gtt-btn-xs gtt-btn-secondary">Refresh</button>
          </div>
          <div class="copy-field-container">
            <input id="ext-wl-user" class="field-input sh-input-grow" maxlength="16" placeholder="Minecraft username (3-16 chars, A-Z, 0-9, _)" />
            <button type="button" id="ext-btn-wl-add" class="gtt-btn gtt-btn-primary">Add to Whitelist</button>
          </div>
          <div id="ext-wl-list" class="sh-chip-list"></div>
        </section>

        <section class="panel sh-stack" aria-label="Server Console">
          <div class="panel__head">
            <h3 class="panel__title">Live Console &amp; Logs</h3>
            <button type="button" id="ext-btn-refresh-logs" class="gtt-btn gtt-btn-xs gtt-btn-secondary">Refresh Logs</button>
          </div>
          <pre id="ext-console-logs" class="sh-code-box sh-console"></pre>
          <form id="ext-console-form" class="copy-field-container">
            <input id="ext-console-input" class="field-input sh-input-grow" maxlength="512" placeholder="Send single-line command (e.g. list, whitelist add Alex)" />
            <button type="submit" class="gtt-btn gtt-btn-secondary">Send</button>
          </form>
        </section>
      </div>
    `;

    document.getElementById("ext-btn-wl-add").onclick = async () => {
      const input = document.getElementById("ext-wl-user");
      await sendWhitelistCommand("add", input.value);
      input.value = "";
    };
    document.getElementById("ext-btn-wl-refresh").onclick = async () => {
      try {
        const wl = await api("GET", "/api/engine/server/whitelist");
        renderWhitelist(wl.entries || []);
        notify("Refreshed whitelist.json.", "ok");
      } catch (e) { notify(e.message, "err"); }
    };
    const loadLegacyLogs = async (forceScroll = false) => {
      const res = await api("GET", "/api/engine/server/logs");
      const pre = document.getElementById("ext-console-logs");
      renderConsoleText(
        pre,
        res.lines,
        "(No server log lines yet. IP addresses are redacted.)",
        forceScroll
      );
      return res;
    };

    document.getElementById("ext-btn-refresh-logs").onclick = async () => {
      try {
        await loadLegacyLogs(true);
        notify("Refreshed server logs.", "ok");
      } catch (e) { notify(e.message, "err"); }
    };
    document.getElementById("ext-console-form").onsubmit = async (ev) => {
      ev.preventDefault();
      const input = document.getElementById("ext-console-input");
      const cmd = input.value.trim();
      if (!cmd) return;
      try {
        await api("POST", "/api/engine/server/console", { command: cmd });
        input.value = "";
        notify("Sent command to server console.", "ok");
        await loadLegacyLogs(true);
        setTimeout(() => {
          if (container.isConnected) loadLegacyLogs(true).catch(() => {});
        }, 400);
      } catch (e) { notify(e.message, "err"); }
    };

    try {
      const [wl, logs] = await Promise.all([
        api("GET", "/api/engine/server/whitelist").catch(() => ({ entries: [] })),
        loadLegacyLogs(true),
      ]);
      renderWhitelist((wl && wl.entries) || []);
      notify(logs && logs.slug ? `Connected to "${logs.slug}" console.` : "Synced whitelist & logs.", "ok");
    } catch (e) {
      notify(`Engine offline: ${e.message}`, "warn");
    }

    const scheduleLegacyConsolePoll = () => {
      serverAutoPollTimer = setTimeout(async () => {
        if (!container.isConnected || !document.getElementById("ext-console-logs")) return;
        try {
          await loadLegacyLogs(false);
        } catch (_) {
          // Ignore transient poll errors.
        }
        if (container.isConnected && document.getElementById("ext-console-logs")) {
          scheduleLegacyConsolePoll();
        }
      }, 2000);
    };
    clearServerAutoPoll();
    scheduleLegacyConsolePoll();
  }

  // =========================================================================
  // 5. EMBEDDED MOJANG SERVER.JAR DOWNLOADER
  // =========================================================================
  function mountVersionDownloader(container, opts = {}) {
    if (!container) return;
    const downloadUrl = opts.downloadUrl || "/api/engine/server/download";
    const onInstalled = typeof opts.onInstalled === "function" ? opts.onInstalled : null;

    container.innerHTML = `
      <div class="sh-field">
        <label class="field-label" for="ext-mc-version">Download Official Mojang <code data-ui>server.jar</code> (HTTPS + SHA-1 verified)</label>
        <div class="copy-field-container">
          <select id="ext-mc-version" class="field-input sh-input-grow" aria-label="Minecraft release version"><option value="">Click "Load Versions"…</option></select>
          <button type="button" id="ext-btn-load-vers" class="gtt-btn gtt-btn-secondary">Load Versions</button>
          <button type="button" id="ext-btn-dl-ver" class="gtt-btn gtt-btn-secondary">Download &amp; Verify</button>
        </div>
        <span id="ext-ver-status" class="sh-caption">Downloads official releases directly from Mojang into this server folder.</span>
      </div>
    `;
    const setStatus = (text) => {
      const el = document.getElementById("ext-ver-status");
      if (el) el.textContent = text;
    };
    document.getElementById("ext-btn-load-vers").onclick = async () => {
      try {
        setStatus("Loading official Mojang releases…");
        const res = await api("GET", "/api/engine/server/versions");
        const sel = document.getElementById("ext-mc-version");
        sel.innerHTML = "";
        for (const v of res.versions || []) {
          const opt = document.createElement("option");
          opt.value = v.url;
          opt.textContent = v.id;
          sel.appendChild(opt);
        }
        setStatus(`Loaded ${(res.versions || []).length} official Mojang releases.`);
      } catch (e) {
        setStatus(`Could not load versions: ${e.message}`);
      }
    };
    document.getElementById("ext-btn-dl-ver").onclick = async () => {
      try {
        const sel = document.getElementById("ext-mc-version");
        const opt = sel.options[sel.selectedIndex];
        if (!opt || !opt.value) return setStatus("Load and select a Minecraft version first.");
        setStatus(`Downloading ${opt.textContent} and verifying SHA-1…`);
        const res = await api("POST", downloadUrl, {
          version_id: opt.textContent,
          version_url: opt.value,
        });
        setStatus(`Installed ${res.version_id} (SHA-1 verified, Java ${res.java_major_version}+ required).`);
        if (onInstalled) await onInstalled(res);
      } catch (e) {
        setStatus(`Download failed: ${e.message}`);
      }
    };
  }

  // =========================================================================
  // 5b. TERRARIA PROPERTIES & HYBRID BINARY INSTALLER (`ADR-025`, `T-144`)
  // =========================================================================
  const TERRARIA_PRESETS = {
    "classic-coop": {
      motd: "Friends Terraria Co-op",
      max_players: 8,
      world_size: "medium",
      difficulty: "classic",
      secure: true,
      language: "en-US",
      npc_stream: 60,
      priority: 1,
      slow_liquids: false,
    },
    "expert-coop": {
      motd: "Expert Boss Rush",
      max_players: 8,
      world_size: "medium",
      difficulty: "expert",
      secure: true,
      language: "en-US",
      npc_stream: 60,
      priority: 1,
      slow_liquids: false,
    },
    master: {
      motd: "Master Mode Challenge",
      max_players: 8,
      world_size: "large",
      difficulty: "master",
      secure: true,
      language: "en-US",
      npc_stream: 60,
      priority: 1,
      slow_liquids: false,
    },
    journey: {
      motd: "Journey Sandbox",
      max_players: 8,
      world_size: "medium",
      difficulty: "journey",
      secure: true,
      language: "en-US",
      npc_stream: 60,
      priority: 1,
      slow_liquids: false,
    },
  };

  function applyTerrariaSettingsToForm(s) {
    document.getElementById("ter-set-worldname").value = s.world_name ?? "GTTWorld";
    document.getElementById("ter-set-size").value = s.world_size || "medium";
    document.getElementById("ter-set-diff").value = s.difficulty || "classic";
    document.getElementById("ter-set-max").value = s.max_players ?? 8;
    document.getElementById("ter-set-motd").value = s.motd ?? "";
    document.getElementById("ter-set-seed").value = s.seed ?? "";
    document.getElementById("ter-set-lang").value = s.language || "en-US";
    document.getElementById("ter-set-npcstream").value = s.npc_stream ?? 60;
    document.getElementById("ter-set-priority").value = s.priority ?? 1;
    document.getElementById("ter-set-secure").checked = s.secure !== false;
    document.getElementById("ter-set-slowliquids").checked = Boolean(s.slow_liquids);
  }

  async function mountTerrariaProperties(container, opts = {}) {
    const settingsEndpoint = opts.settingsEndpoint;
    const displayPort = opts.localPort || 7777;
    const tml = Boolean(opts.isTModLoader);

    container.innerHTML = `
      <div class="sh-shell">
        <section class="panel sh-stack" aria-label="${tml ? "tModLoader" : "Terraria"} Server Config">
          <div class="panel__head">
            <h3 class="panel__title">${tml ? "tModLoader" : "Terraria"} <code data-ui>serverconfig.txt</code></h3>
            <button type="button" id="ter-btn-save-top" class="gtt-btn gtt-btn-sm gtt-btn-primary">Save serverconfig.txt</button>
          </div>

          <div class="sh-preset-bar" aria-label="Terraria Presets">
            <span class="sh-preset-bar__label">Presets</span>
            <button type="button" id="ter-preset-classic" class="gtt-btn gtt-btn-xs gtt-btn-secondary">Classic Co-op</button>
            <button type="button" id="ter-preset-expert" class="gtt-btn gtt-btn-xs gtt-btn-secondary">Expert Co-op</button>
            <button type="button" id="ter-preset-master" class="gtt-btn gtt-btn-xs gtt-btn-secondary">Master Challenge</button>
            <button type="button" id="ter-preset-journey" class="gtt-btn gtt-btn-xs gtt-btn-secondary">Journey Sandbox</button>
          </div>

          <details open class="sh-group">
            <summary class="sh-group__summary">
              <span>World &amp; Gameplay</span>
              <span class="sh-group__meta">6 settings</span>
            </summary>
            <div class="sh-group__body">
              <div class="sh-grid-3">
                <div class="sh-field">
                  <label class="field-label" for="ter-set-worldname">World Name (1–32 safe chars)</label>
                  <input id="ter-set-worldname" class="field-input" maxlength="32" value="GTTWorld" />
                </div>
                <div class="sh-field">
                  <label class="field-label" for="ter-set-size">Auto-Create World Size</label>
                  <select id="ter-set-size" class="field-input">
                    <option value="small">Small (1)</option>
                    <option value="medium" selected>Medium (2)</option>
                    <option value="large">Large (3)</option>
                  </select>
                </div>
                <div class="sh-field">
                  <label class="field-label" for="ter-set-diff">Difficulty</label>
                  <select id="ter-set-diff" class="field-input">
                    <option value="classic">Classic (0)</option>
                    <option value="expert">Expert (1)</option>
                    <option value="master">Master (2)</option>
                    <option value="journey">Journey (3)</option>
                  </select>
                </div>
              </div>
              <div class="sh-grid-wide">
                <div class="sh-field">
                  <label class="field-label" for="ter-set-motd">Server MOTD</label>
                  <input id="ter-set-motd" class="field-input" maxlength="128" />
                </div>
                <div class="sh-field">
                  <label class="field-label" for="ter-set-max">Max Players (1–255)</label>
                  <input id="ter-set-max" class="field-input" type="number" min="1" max="255" value="8" />
                </div>
              </div>
              <div class="sh-field">
                <label class="field-label" for="ter-set-seed">World Seed (optional, used when auto-creating a new world)</label>
                <input id="ter-set-seed" class="field-input" maxlength="128" placeholder="Leave blank for random seed" />
              </div>
            </div>
          </details>

          <details class="sh-group">
            <summary class="sh-group__summary">
              <span>Performance, Language &amp; Anti-Cheat</span>
              <span class="sh-group__meta">5 settings</span>
            </summary>
            <div class="sh-group__body">
              <div class="sh-grid-3">
                <div class="sh-field">
                  <label class="field-label" for="ter-set-lang">Language</label>
                  <select id="ter-set-lang" class="field-input">
                    <option value="en-US">English (en-US)</option>
                    <option value="de-DE">German (de-DE)</option>
                    <option value="it-IT">Italian (it-IT)</option>
                    <option value="fr-FR">French (fr-FR)</option>
                    <option value="es-ES">Spanish (es-ES)</option>
                    <option value="ru-RU">Russian (ru-RU)</option>
                    <option value="zh-Hans">Chinese (zh-Hans)</option>
                    <option value="pt-BR">Portuguese (pt-BR)</option>
                    <option value="pl-PL">Polish (pl-PL)</option>
                  </select>
                </div>
                <div class="sh-field">
                  <label class="field-label" for="ter-set-npcstream">NPC Stream Reduction (0–60)</label>
                  <input id="ter-set-npcstream" class="field-input" type="number" min="0" max="60" value="60" />
                </div>
                <div class="sh-field">
                  <label class="field-label" for="ter-set-priority">Windows Process Priority (0–5)</label>
                  <select id="ter-set-priority" class="field-input">
                    <option value="0">Realtime (0)</option>
                    <option value="1" selected>Above Normal (1)</option>
                    <option value="2">Normal (2)</option>
                    <option value="3">Below Normal (3)</option>
                    <option value="4">Idle (4)</option>
                    <option value="5">High (5)</option>
                  </select>
                </div>
              </div>
              <div class="sh-toggle-grid">
                <label class="sh-toggle"><input type="checkbox" id="ter-set-secure" checked /> Cheat Protection (secure=1)</label>
                <label class="sh-toggle"><input type="checkbox" id="ter-set-slowliquids" /> Slow Liquid Settling (slowliquids=1)</label>
              </div>
            </div>
          </details>

          <details class="sh-group">
            <summary class="sh-group__summary">
              <span>Locked Safe Defaults</span>
              <span class="sh-group__meta">Read-only security guard (ADR-025)</span>
            </summary>
            <div class="sh-group__body">
              <div class="table-scroll">
                <table class="data-table">
                  <thead>
                    <tr>
                      <th>Setting</th>
                      <th>Locked Value</th>
                      <th>Reason</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr><td><code data-ui>ip</code></td><td><code data-ui>127.0.0.1</code></td><td>Loopback only; never exposed on LAN automatically</td></tr>
                    <tr><td><code data-ui>port</code></td><td><code data-ui>${esc(displayPort)}</code></td><td>Managed from Server Overview / Ports</td></tr>
                    <tr><td><code data-ui>upnp</code></td><td><code data-ui>0</code> (<code data-ui>-noupnp</code>)</td><td>Blocks router UPnP port forwarding (SEC-012 / ADR-025)</td></tr>
                    <tr><td><code data-ui>worldpath</code></td><td><code data-ui>servers/&lt;slug&gt;/worlds/</code></td><td>Confined per-server world folder (SRV-010)</td></tr>
                    ${
                      tml
                        ? `<tr><td><code data-ui>modpath</code></td><td><code data-ui>servers/&lt;slug&gt;/mods/</code></td><td>Confined per-server .tmod and enabled.json folder (ADR-026)</td></tr>`
                        : ""
                    }
                    <tr><td><code data-ui>password</code></td><td><code data-ui>Vault-only (stdin)</code></td><td>Never stored plaintext in serverconfig.txt (SEC-002)</td></tr>
                  </tbody>
                </table>
              </div>
            </div>
          </details>

          <div class="sh-actions sh-actions--between">
            <p class="sh-caption">Protected keys (<code data-ui>ip=127.0.0.1</code>, <code data-ui>port</code>, <code data-ui>upnp=0</code>, <code data-ui>worldpath</code>${tml ? `, <code data-ui>modpath</code>` : ""}, <code data-ui>banlist</code>, <code data-ui>password</code>) stay locked.</p>
            <button type="button" id="ter-btn-save" class="gtt-btn gtt-btn-primary">Save serverconfig.txt</button>
          </div>
        </section>
      </div>
    `;

    for (const [btnId, presetKey] of [
      ["ter-preset-classic", "classic-coop"],
      ["ter-preset-expert", "expert-coop"],
      ["ter-preset-master", "master"],
      ["ter-preset-journey", "journey"],
    ]) {
      document.getElementById(btnId).onclick = () => {
        applyTerrariaSettingsToForm({
          ...TERRARIA_PRESETS[presetKey],
          world_name: document.getElementById("ter-set-worldname").value || "GTTWorld",
          seed: document.getElementById("ter-set-seed").value || "",
        });
        notify(`Loaded ${presetKey} preset. Click Save serverconfig.txt to apply.`, "info");
      };
    }

    const saveHandler = async () => {
      try {
        await api("POST", settingsEndpoint, {
          worldname: document.getElementById("ter-set-worldname").value.trim(),
          autocreate: document.getElementById("ter-set-size").value,
          difficulty: document.getElementById("ter-set-diff").value,
          maxplayers: String(document.getElementById("ter-set-max").value),
          motd: document.getElementById("ter-set-motd").value,
          seed: document.getElementById("ter-set-seed").value,
          language: document.getElementById("ter-set-lang").value,
          npcstream: String(document.getElementById("ter-set-npcstream").value),
          priority: String(document.getElementById("ter-set-priority").value),
          secure: document.getElementById("ter-set-secure").checked ? "1" : "0",
          slowliquids: document.getElementById("ter-set-slowliquids").checked ? "1" : "0",
        });
        notify("Saved allow-listed Terraria serverconfig.txt settings.", "ok");
      } catch (e) { notify(e.message, "err"); }
    };
    document.getElementById("ter-btn-save").onclick = saveHandler;
    document.getElementById("ter-btn-save-top").onclick = saveHandler;

    try {
      const cfg = await api("GET", settingsEndpoint);
      if (cfg.settings) applyTerrariaSettingsToForm(cfg.settings);
      notify("Loaded Terraria serverconfig.txt.", "ok");
    } catch (e) {
      notify(`Could not load Terraria config: ${e.message}`, "warn");
    }
  }

  async function mountTerrariaBinarySetup(container, slug, srv, onInstalled) {
    if (!container) return;
    const encSlug = encodeURIComponent(slug);
    container.innerHTML = `
      <div class="sh-stack">
        <div class="sh-field">
          <label class="field-label">Option A — Import Local Steam / GOG <code data-ui>TerrariaServer.exe</code></label>
          <div id="ter-detected-list" class="sh-stack">
            <span class="sh-caption">Scanning local Steam &amp; GOG folders…</span>
          </div>
          <div class="copy-field-container">
            <input id="ter-local-path" class="field-input sh-input-grow" type="text" placeholder="e.g. C:\\Program Files (x86)\\Steam\\steamapps\\common\\Terraria\\TerrariaServer.exe" />
            <button type="button" id="ter-btn-import-local" class="gtt-btn gtt-btn-secondary" ${srv.running ? "disabled" : ""}>Import Local Binary</button>
          </div>
        </div>

        <div class="sh-field">
          <label class="field-label" for="ter-zip-version">Option B — Download Official <code data-ui>terraria.org</code> Dedicated Server ZIP (HTTPS + SHA-256 verified)</label>
          <div class="copy-field-container">
            <select id="ter-zip-version" class="field-input sh-input-grow" aria-label="Pinned Terraria version">
              <option value="1462">Terraria 1.4.6.2 (Pinned SHA-256)</option>
              <option value="1458">Terraria 1.4.5.8 (Pinned SHA-256)</option>
              <option value="1449">Terraria 1.4.4.9 (Pinned SHA-256)</option>
            </select>
            <button type="button" id="ter-btn-dl-zip" class="gtt-btn gtt-btn-primary" ${srv.running ? "disabled" : ""}>Download &amp; Verify ZIP</button>
          </div>
          <details class="sh-group">
            <summary class="sh-group__summary">
              <span>Newer / Custom Official Version (Manual SHA-256)</span>
              <span class="sh-group__meta">SRV-002</span>
            </summary>
            <div class="sh-group__body">
              <div class="sh-grid-wide">
                <div class="sh-field">
                  <label class="field-label" for="ter-custom-digits">Version Digits (e.g. 1463)</label>
                  <input id="ter-custom-digits" class="field-input" maxlength="5" placeholder="Optional 4-5 digits" />
                </div>
                <div class="sh-field">
                  <label class="field-label" for="ter-custom-sha256">Expected SHA-256 (64 hex chars)</label>
                  <input id="ter-custom-sha256" class="field-input" maxlength="64" placeholder="Required for non-pinned versions" />
                </div>
              </div>
            </div>
          </details>
          <span id="ter-install-status" class="sh-caption">${srv.has_binary ? `Installed (${esc(srv.server_version || "local")} · ${esc(srv.binary_source || "verified")}).` : "Installs TerrariaServer.exe into this server's isolated bin/ directory."}</span>
        </div>
      </div>
    `;

    const setStatus = (msg) => {
      const el = document.getElementById("ter-install-status");
      if (el) el.textContent = msg;
    };

    try {
      const sources = await api("GET", "/api/engine/terraria/sources");
      const sel = document.getElementById("ter-zip-version");
      if (sel && Array.isArray(sources.releases) && sources.releases.length > 0) {
        sel.innerHTML = "";
        for (const r of sources.releases) {
          const opt = document.createElement("option");
          opt.value = r.version_digits;
          opt.textContent = `Terraria ${r.version_label} (Pinned SHA-256)`;
          sel.appendChild(opt);
        }
      }
      const detBox = document.getElementById("ter-detected-list");
      if (detBox) {
        detBox.innerHTML = "";
        const installs = Array.isArray(sources.local_installs) ? sources.local_installs : [];
        if (installs.length === 0) {
          const msg = document.createElement("span");
          msg.className = "sh-caption";
          msg.textContent = "No Steam/GOG TerrariaServer.exe auto-detected; paste a path below or download the official ZIP.";
          detBox.appendChild(msg);
        } else {
          for (const inst of installs) {
            const row = document.createElement("div");
            row.className = "sh-approval-row";
            const lbl = document.createElement("span");
            lbl.textContent = `${inst.source_label}: ${inst.executable_path}`;
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "gtt-btn gtt-btn-xs gtt-btn-primary";
            btn.textContent = "Import";
            btn.disabled = Boolean(srv.running);
            btn.onclick = async () => {
              try {
                setStatus(`Importing ${inst.source_label} TerrariaServer.exe…`);
                const res = await api("POST", `/api/engine/servers/${encSlug}/terraria/install`, {
                  mode: "local",
                  local_path: inst.executable_path,
                });
                setStatus(`Imported ${res.files_installed} file(s) (SHA-256: ${String(res.sha256 || "").slice(0, 12)}…).`);
                if (onInstalled) await onInstalled(res);
              } catch (e) { setStatus(`Import failed: ${e.message}`); }
            };
            row.append(lbl, btn);
            detBox.appendChild(row);
          }
        }
      }
    } catch (e) {
      const detBox = document.getElementById("ter-detected-list");
      if (detBox) detBox.textContent = `Could not scan local installs: ${e.message}`;
    }

    document.getElementById("ter-btn-import-local").onclick = async () => {
      const p = document.getElementById("ter-local-path").value.trim();
      if (!p) return setStatus("Enter the full path to TerrariaServer.exe first.");
      try {
        setStatus("Importing local TerrariaServer.exe…");
        const res = await api("POST", `/api/engine/servers/${encSlug}/terraria/install`, {
          mode: "local",
          local_path: p,
        });
        setStatus(`Imported ${res.files_installed} file(s) (SHA-256: ${String(res.sha256 || "").slice(0, 12)}…).`);
        if (onInstalled) await onInstalled(res);
      } catch (e) { setStatus(`Import failed: ${e.message}`); }
    };

    document.getElementById("ter-btn-dl-zip").onclick = async () => {
      const customDigits = document.getElementById("ter-custom-digits").value.trim();
      const customSha = document.getElementById("ter-custom-sha256").value.trim();
      const versionDigits = customDigits || document.getElementById("ter-zip-version").value;
      try {
        setStatus(`Downloading official Terraria ${versionDigits} ZIP and verifying SHA-256…`);
        const res = await api("POST", `/api/engine/servers/${encSlug}/terraria/install`, {
          mode: "official_zip",
          version_digits: versionDigits,
          expected_sha256: customSha || undefined,
        });
        setStatus(`Installed Terraria ${res.version_label} (${res.files_installed} files, SHA-256 verified).`);
        if (onInstalled) await onInstalled(res);
      } catch (e) { setStatus(`Download failed: ${e.message}`); }
    };
  }

  // =========================================================================
  // 5c. TMODLOADER RUNTIME SETUP & INTERACTIVE MODS MANAGER (`ADR-026`)
  // =========================================================================
  async function mountTModLoaderBinarySetup(container, slug, srv, onInstalled) {
    if (!container) return;
    const encSlug = encodeURIComponent(slug);
    container.innerHTML = `
      <div class="sh-stack">
        <div class="sh-field">
          <label class="field-label">Option A — Link Local Steam / Custom <code data-ui>tModLoader</code> Install (Recommended · Read-Only, Zero Duplication)</label>
          <div id="tml-detected-list" class="sh-stack">
            <span class="sh-caption">Scanning local Steam libraries for tModLoader &amp; .NET 8+…</span>
          </div>
          <div class="copy-field-container">
            <input id="tml-local-dir" class="field-input sh-input-grow" type="text" value="${esc(srv.tmodloader_install_dir || "")}" placeholder="e.g. C:\\Program Files (x86)\\Steam\\steamapps\\common\\tModLoader" ${srv.running ? "disabled" : ""} />
            <button type="button" id="tml-btn-link-local" class="gtt-btn gtt-btn-primary" ${srv.running ? "disabled" : ""}>Link Local Install</button>
          </div>
          <span class="sh-caption">Runs <code data-ui>tModLoader.dll -server -nosteam -noupnp</code> read-only while confining worlds, mods, configs, and logs inside <code data-ui>servers/${esc(slug)}/</code>.</span>
        </div>

        <details class="sh-group">
          <summary class="sh-group__summary">
            <span>Option B — Download Standalone Official GitHub <code data-ui>tModLoader.zip</code> (SHA-256 Verified)</span>
            <span class="sh-group__meta">SRV-002</span>
          </summary>
          <div class="sh-group__body sh-stack">
            <div class="sh-grid-wide">
              <div class="sh-field">
                <label class="field-label" for="tml-gh-tag">GitHub Release Tag (e.g. 2025.06.3.0)</label>
                <input id="tml-gh-tag" class="field-input" maxlength="32" placeholder="2025.06.3.0" ${srv.running ? "disabled" : ""} />
              </div>
              <div class="sh-field">
                <label class="field-label" for="tml-gh-sha256">Expected SHA-256 (64 hex chars, required)</label>
                <input id="tml-gh-sha256" class="field-input" maxlength="64" placeholder="64-character hex SHA-256 of tModLoader.zip" ${srv.running ? "disabled" : ""} />
              </div>
            </div>
            <div class="sh-actions">
              <button type="button" id="tml-btn-dl-gh" class="gtt-btn gtt-btn-secondary" ${srv.running ? "disabled" : ""}>Download &amp; Verify GitHub ZIP</button>
            </div>
          </div>
        </details>

        <span id="tml-install-status" class="sh-caption">${
          srv.has_binary
            ? srv.tmodloader_install_dir
              ? `Linked read-only to ${esc(srv.tmodloader_install_dir)}.`
              : `Standalone runtime installed (${esc(srv.server_version || "github_zip")} · ${esc(srv.binary_source || "verified")}).`
            : "Link your Steam tModLoader folder or download an official GitHub release ZIP to launch."
        }</span>
      </div>
    `;

    const setStatus = (msg) => {
      const el = document.getElementById("tml-install-status");
      if (el) el.textContent = msg;
    };

    try {
      const sources = await api("GET", "/api/engine/tmodloader/sources");
      const detBox = document.getElementById("tml-detected-list");
      if (detBox) {
        detBox.textContent = "";
        const installs = Array.isArray(sources.local_installs) ? sources.local_installs : [];
        if (installs.length === 0) {
          const msg = document.createElement("span");
          msg.className = "sh-caption";
          msg.textContent =
            "No Steam tModLoader install auto-detected; paste your tModLoader folder path below or use Option B.";
          detBox.appendChild(msg);
        } else {
          for (const inst of installs) {
            const row = document.createElement("div");
            row.className = "sh-approval-row";
            const info = document.createElement("div");
            info.className = "sh-detected-info";
            const lbl = document.createElement("strong");
            lbl.textContent = `${inst.source_label}: ${inst.install_dir}`;
            const sub = document.createElement("span");
            sub.className = "sh-caption";
            sub.textContent = inst.dotnet_major
              ? `.NET ${inst.dotnet_major} runtime detected (${inst.dotnet_path || "ready"})`
              : "No .NET 8+ runtime detected yet — launch tModLoader once in Steam or install .NET 8 Runtime.";
            info.append(lbl, sub);

            const isLinked =
              srv.tmodloader_install_dir &&
              srv.tmodloader_install_dir.trim().toLowerCase() ===
                String(inst.install_dir || "").trim().toLowerCase();
            if (isLinked) {
              const pillEl = document.createElement("span");
              pillEl.className = "pill pill--ok";
              pillEl.textContent = "Linked";
              row.append(info, pillEl);
            } else {
              const btn = document.createElement("button");
              btn.type = "button";
              btn.className = "gtt-btn gtt-btn-xs gtt-btn-primary";
              btn.textContent = "Use Local Install";
              btn.disabled = Boolean(srv.running);
              btn.onclick = () =>
                withBusyButton(btn, "Linking…", async () => {
                  try {
                    setStatus(`Validating ${inst.install_dir}…`);
                    const res = await api("POST", `/api/engine/servers/${encSlug}/tmodloader/install`, {
                      mode: "local_link",
                      install_dir: inst.install_dir,
                    });
                    setStatus(`Linked tModLoader (.NET ${res.dotnet_major} verified).`);
                    if (onInstalled) await onInstalled(res);
                  } catch (e) { setStatus(`Link failed: ${e.message}`); }
                });
              row.append(info, btn);
            }
            detBox.appendChild(row);
          }
        }
      }
    } catch (e) {
      const detBox = document.getElementById("tml-detected-list");
      if (detBox) detBox.textContent = `Could not scan local tModLoader installs: ${e.message}`;
    }

    const linkBtn = document.getElementById("tml-btn-link-local");
    linkBtn.onclick = () =>
      withBusyButton(linkBtn, "Linking…", async () => {
        const dir = document.getElementById("tml-local-dir").value.trim();
        if (!dir) return setStatus("Enter the path to your tModLoader folder first.");
        try {
          setStatus("Validating tModLoader.dll and .NET 8+ runtime…");
          const res = await api("POST", `/api/engine/servers/${encSlug}/tmodloader/install`, {
            mode: "local_link",
            install_dir: dir,
          });
          setStatus(`Linked tModLoader (.NET ${res.dotnet_major} verified).`);
          if (onInstalled) await onInstalled(res);
        } catch (e) { setStatus(`Link failed: ${e.message}`); }
      });

    const dlBtn = document.getElementById("tml-btn-dl-gh");
    dlBtn.onclick = () =>
      withBusyButton(dlBtn, "Downloading…", async () => {
        const tag = document.getElementById("tml-gh-tag").value.trim();
        const sha = document.getElementById("tml-gh-sha256").value.trim();
        if (!tag) return setStatus("Enter a GitHub release tag (e.g. 2025.06.3.0) first.");
        if (!sha) return setStatus("Enter the 64-character SHA-256 digest of tModLoader.zip.");
        try {
          setStatus(`Downloading official tModLoader v${tag} ZIP and verifying SHA-256…`);
          const res = await api("POST", `/api/engine/servers/${encSlug}/tmodloader/install`, {
            mode: "github_zip",
            release_tag: tag,
            expected_sha256: sha,
          });
          setStatus(`Installed tModLoader ${res.version_label} (${res.files_installed} files, SHA-256 verified).`);
          if (onInstalled) await onInstalled(res);
        } catch (e) { setStatus(`Download failed: ${e.message}`); }
      });
  }

  async function mountTModLoaderModsTab(container, slug, srv, onChanged) {
    const encSlug = encodeURIComponent(slug);
    container.innerHTML = `
      <div class="sh-stack">
        <section class="panel sh-stack" aria-label="Installed Server Mods">
          <div class="panel__head">
            <div>
              <h3 class="panel__title">Installed Server Mods (<code data-ui>servers/${esc(slug)}/mods/</code>)</h3>
              <span class="panel__sub">Toggle mods on or off in <code data-ui>enabled.json</code>. ${srv.running ? "Stop the server to change mods." : "Starting the server automatically syncs staged mods to the latest compatible Steam Workshop / local build."}</span>
            </div>
            <div class="sh-actions">
              <button type="button" id="tml-btn-mods-resync" class="gtt-btn gtt-btn-xs gtt-btn-primary" ${srv.running ? "disabled" : ""}>Resync Compatible Builds</button>
              <button type="button" id="tml-btn-mods-refresh" class="gtt-btn gtt-btn-xs gtt-btn-secondary">Refresh</button>
            </div>
          </div>
          <div id="tml-missing-mods-warn" class="disclosure-callout" role="note" hidden></div>
          <div id="tml-installed-mods-list" class="sh-stack">
            <span class="sh-caption">Loading installed mods…</span>
          </div>
        </section>

        <section class="panel sh-stack" aria-label="Import Saved tModLoader ModPack">
          <div class="panel__head">
            <div>
              <h3 class="panel__title">1-Click Import ModPack</h3>
              <span class="panel__sub">Auto-detects packs from <code data-ui>Documents\\My Games\\Terraria\\tModLoader\\ModPacks</code> and resolves Steam Workshop (<code data-ui>1281930</code>) &amp; local <code data-ui>.tmod</code> files automatically.</span>
            </div>
          </div>
          <div id="tml-modpacks-list" class="sh-stack">
            <span class="sh-caption">Scanning saved ModPacks…</span>
          </div>
          <div class="copy-field-container">
            <input id="tml-pack-path-input" class="field-input sh-input-grow" type="text" placeholder="Full path to a ModPack folder (containing enabled.json)" ${srv.running ? "disabled" : ""} />
            <button type="button" id="tml-btn-import-pack" class="gtt-btn gtt-btn-secondary" ${srv.running ? "disabled" : ""}>Import ModPack</button>
          </div>
        </section>

        <section class="panel sh-stack" aria-label="Add Individual Mods from Local or Steam Workshop">
          <div class="panel__head">
            <div>
              <h3 class="panel__title">Add Mods from Local &amp; Steam Workshop</h3>
              <span class="panel__sub">Stages <code data-ui>.tmod</code> copies into <code data-ui>servers/${esc(slug)}/mods/</code> and enables them in <code data-ui>enabled.json</code>.</span>
            </div>
          </div>
          <div class="copy-field-container">
            <input id="tml-mod-search" class="field-input sh-input-grow" type="search" placeholder="Filter detected Steam Workshop &amp; local mods by name or Workshop ID…" />
          </div>
          <div id="tml-available-mods-list" class="sh-stack">
            <span class="sh-caption">Scanning local Mods &amp; Steam Workshop (1281930)…</span>
          </div>
          <div class="copy-field-container">
            <input id="tml-manual-tmod-path" class="field-input sh-input-grow" type="text" placeholder="Full path to a .tmod file" ${srv.running ? "disabled" : ""} />
            <button type="button" id="tml-btn-import-tmod" class="gtt-btn gtt-btn-secondary" ${srv.running ? "disabled" : ""}>Import .tmod</button>
          </div>
        </section>
      </div>
    `;

    let availableModsCache = [];
    let availableByName = new Map();
    let installedNamesLower = new Set();
    let lastInstalledModsStatus = null;

    const rebuildAvailableIndex = () => {
      availableByName = new Map();
      for (const m of availableModsCache) {
        const k = String(m.mod_name || "").toLowerCase();
        if (!k) continue;
        const prev = availableByName.get(k);
        if (!prev || (m.workshop_id && !prev.workshop_id)) {
          availableByName.set(k, m);
        }
      }
    };

    const renderInstalled = (modsStatus) => {
      lastInstalledModsStatus = modsStatus;
      const box = document.getElementById("tml-installed-mods-list");
      const warn = document.getElementById("tml-missing-mods-warn");
      if (!box) return;
      box.textContent = "";
      const installed = (modsStatus && Array.isArray(modsStatus.installed)) ? modsStatus.installed : [];
      const missing = (modsStatus && Array.isArray(modsStatus.missing_enabled)) ? modsStatus.missing_enabled : [];
      installedNamesLower = new Set(installed.map((m) => String(m.mod_name || "").toLowerCase()));

      const outdatedNames = [];
      for (const m of installed) {
        const src = availableByName.get(String(m.mod_name || "").toLowerCase());
        if (src && (src.size_bytes !== m.size_bytes || (src.mod_version && m.mod_version && src.mod_version !== m.mod_version) || (src.built_tml_version && m.built_tml_version && src.built_tml_version !== m.built_tml_version))) {
          outdatedNames.push(m.mod_name);
        }
      }

      if (warn) {
        const notices = [];
        if (missing.length > 0) {
          notices.push(`Enabled in enabled.json but missing .tmod file(s): ${missing.join(", ")}. Subscribe in Steam tModLoader or import the .tmod files below.`);
        }
        if (outdatedNames.length > 0) {
          notices.push(`${outdatedNames.length} staged mod(s) have a newer or more compatible build on disk (${outdatedNames.slice(0, 6).join(", ")}${outdatedNames.length > 6 ? "…" : ""}). Click "Resync Compatible Builds" or start the server to update automatically.`);
        }
        if (notices.length > 0) {
          warn.hidden = false;
          warn.textContent = notices.join(" ");
        } else {
          warn.hidden = true;
          warn.textContent = "";
        }
      }

      if (installed.length === 0) {
        const empty = document.createElement("span");
        empty.className = "sh-caption";
        empty.textContent = "No .tmod files staged yet. Import a ModPack or add mods from Steam Workshop below.";
        box.appendChild(empty);
        return;
      }

      for (const m of installed) {
        const row = document.createElement("div");
        row.className = "sh-approval-row";

        const label = document.createElement("label");
        label.className = "checkbox-label";
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.checked = Boolean(m.enabled);
        cb.disabled = Boolean(srv.running);
        cb.onchange = async () => {
          try {
            const res = await api("POST", `/api/engine/servers/${encSlug}/tmodloader/mods/toggle`, {
              mod_name: m.mod_name,
              enabled: cb.checked,
            });
            notify(`${cb.checked ? "Enabled" : "Disabled"} ${m.mod_name} in enabled.json.`, "ok");
            renderInstalled(res.mods);
            if (onChanged) await onChanged();
          } catch (e) {
            cb.checked = !cb.checked;
            notify(e.message, "err");
          }
        };
        const text = document.createElement("span");
        const verTag = m.mod_version ? ` v${m.mod_version}` : "";
        text.textContent = `${m.mod_name}${verTag} (${formatBytes(m.size_bytes)})`;
        label.append(cb, text);

        const actions = document.createElement("div");
        actions.className = "sh-actions";
        const src = availableByName.get(String(m.mod_name || "").toLowerCase());
        const isOutdated = Boolean(
          src && (
            src.size_bytes !== m.size_bytes ||
            (src.mod_version && m.mod_version && src.mod_version !== m.mod_version) ||
            (src.built_tml_version && m.built_tml_version && src.built_tml_version !== m.built_tml_version)
          )
        );
        if (isOutdated) {
          const updPill = document.createElement("span");
          updPill.className = "pill pill--warn";
          updPill.textContent = src.mod_version ? `Update v${src.mod_version}` : "Update Available";
          actions.appendChild(updPill);
        }
        const statePill = document.createElement("span");
        statePill.className = `pill ${m.enabled ? "pill--ok" : "pill--idle"}`;
        statePill.textContent = m.enabled ? "Enabled" : "Disabled";

        const rmBtn = document.createElement("button");
        rmBtn.type = "button";
        rmBtn.className = "gtt-btn gtt-btn-xs gtt-btn-secondary";
        rmBtn.textContent = "Remove";
        rmBtn.disabled = Boolean(srv.running);
        armTwoStepConfirm(rmBtn, "Confirm Remove", () =>
          withBusyButton(rmBtn, "Removing…", async () => {
            try {
              const res = await api("DELETE", `/api/engine/servers/${encSlug}/tmodloader/mods`, {
                mod_name: m.mod_name,
              });
              notify(`Removed ${m.mod_name}.`, "ok");
              renderInstalled(res.mods);
              renderAvailable(document.getElementById("tml-mod-search")?.value || "");
              if (onChanged) await onChanged();
            } catch (e) { notify(e.message, "err"); }
          })
        );
        actions.append(statePill, rmBtn);
        row.append(label, actions);
        box.appendChild(row);
      }
    };

    const renderAvailable = (query) => {
      const box = document.getElementById("tml-available-mods-list");
      if (!box) return;
      box.textContent = "";
      const q = String(query || "").trim().toLowerCase();
      const filtered = availableModsCache.filter((m) => {
        if (!q) return true;
        return (
          String(m.mod_name || "").toLowerCase().includes(q) ||
          String(m.workshop_id || "").toLowerCase().includes(q) ||
          String(m.source_label || "").toLowerCase().includes(q)
        );
      });
      if (filtered.length === 0) {
        const empty = document.createElement("span");
        empty.className = "sh-caption";
        empty.textContent = availableModsCache.length === 0
          ? "No local or Steam Workshop (1281930) .tmod files detected; paste a .tmod path below."
          : "No detected mods match your filter.";
        box.appendChild(empty);
        return;
      }

      for (const m of filtered.slice(0, 60)) {
        const row = document.createElement("div");
        row.className = "sh-approval-row";
        const info = document.createElement("div");
        info.className = "sh-detected-info";
        const title = document.createElement("strong");
        title.textContent = m.mod_version ? `${m.mod_name} v${m.mod_version}` : m.mod_name;
        const sub = document.createElement("span");
        sub.className = "sh-caption";
        sub.textContent = `${formatBytes(m.size_bytes)} · ${m.source_label}${m.workshop_id ? ` · Workshop #${m.workshop_id}` : ""}${m.workshop_version ? ` (${m.workshop_version})` : ""}`;
        info.append(title, sub);

        const already = installedNamesLower.has(String(m.mod_name || "").toLowerCase());
        if (already) {
          const pillEl = document.createElement("span");
          pillEl.className = "pill pill--ok";
          pillEl.textContent = "Installed";
          row.append(info, pillEl);
        } else {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "gtt-btn gtt-btn-xs gtt-btn-primary";
          btn.textContent = "Add & Enable";
          btn.disabled = Boolean(srv.running);
          btn.onclick = () =>
            withBusyButton(btn, "Adding…", async () => {
              try {
                await api("POST", `/api/engine/servers/${encSlug}/tmodloader/mods/import`, {
                  source_path: m.tmod_path,
                  enable: true,
                });
                notify(`Added and enabled ${m.mod_name}.`, "ok");
                await loadAll();
                if (onChanged) await onChanged();
              } catch (e) { notify(e.message, "err"); }
            });
          row.append(info, btn);
        }
        box.appendChild(row);
      }
      if (filtered.length > 60) {
        const more = document.createElement("span");
        more.className = "sh-caption";
        more.textContent = `Showing first 60 of ${filtered.length} mods — type above to narrow results.`;
        box.appendChild(more);
      }
    };

    const doImportPack = async (packPath) => {
      try {
        const res = await api("POST", `/api/engine/servers/${encSlug}/tmodloader/mods/import-pack`, {
          pack_path: packPath,
        });
        const r = res.result || {};
        const importedCount = Array.isArray(r.imported_mods) ? r.imported_mods.length : 0;
        const missingCount = Array.isArray(r.missing_mods) ? r.missing_mods.length : 0;
        const cfgCount = Number(r.configs_copied || 0);
        notify(
          `Imported ModPack "${r.pack_name || "pack"}": ${importedCount} mod(s) staged${cfgCount ? `, ${cfgCount} config(s)` : ""}${missingCount ? `, ${missingCount} missing` : ""}.`,
          missingCount > 0 ? "warn" : "ok"
        );
        await loadAll();
        if (onChanged) await onChanged();
      } catch (e) { notify(e.message, "err"); }
    };

    const loadAll = async () => {
      try {
        const [modsRes, sourcesRes] = await Promise.all([
          api("GET", `/api/engine/servers/${encSlug}/tmodloader/mods`),
          api("GET", "/api/engine/tmodloader/sources"),
        ]);
        availableModsCache = Array.isArray(sourcesRes.available_mods) ? sourcesRes.available_mods : [];
        rebuildAvailableIndex();
        renderInstalled(modsRes.mods);

        const packsBox = document.getElementById("tml-modpacks-list");
        if (packsBox) {
          packsBox.textContent = "";
          const packs = Array.isArray(sourcesRes.modpacks) ? sourcesRes.modpacks : [];
          if (packs.length === 0) {
            const empty = document.createElement("span");
            empty.className = "sh-caption";
            empty.textContent =
              "No saved ModPacks found in Documents\\My Games\\Terraria\\tModLoader\\ModPacks. Save one in-game via Workshop → Mod Packs, or add individual mods below.";
            packsBox.appendChild(empty);
          } else {
            for (const pack of packs) {
              const row = document.createElement("div");
              row.className = "sh-approval-row";
              const info = document.createElement("div");
              info.className = "sh-detected-info";
              const title = document.createElement("strong");
              title.textContent = pack.name;
              const sub = document.createElement("span");
              sub.className = "sh-caption";
              const count = Array.isArray(pack.enabled_mods) ? pack.enabled_mods.length : 0;
              sub.textContent = `${count} mod${count === 1 ? "" : "s"}${pack.has_mod_configs ? " · includes ModConfigs" : ""} · ${pack.source_label}`;
              info.append(title, sub);

              const btn = document.createElement("button");
              btn.type = "button";
              btn.className = "gtt-btn gtt-btn-xs gtt-btn-primary";
              btn.textContent = "Import ModPack";
              btn.disabled = Boolean(srv.running);
              btn.onclick = () => withBusyButton(btn, "Importing…", () => doImportPack(pack.pack_dir));
              row.append(info, btn);
              packsBox.appendChild(row);
            }
          }
        }

        renderAvailable(document.getElementById("tml-mod-search")?.value || "");
        if (lastInstalledModsStatus) {
          // Ensure outdated indicators reflect freshly loaded sources.
          renderInstalled(lastInstalledModsStatus);
        }
      } catch (e) {
        notify(`Could not load tModLoader mods: ${e.message}`, "err");
      }
    };

    document.getElementById("tml-btn-mods-refresh").onclick = () => loadAll();
    const resyncBtn = document.getElementById("tml-btn-mods-resync");
    if (resyncBtn) {
      resyncBtn.onclick = () =>
        withBusyButton(resyncBtn, "Resyncing…", async () => {
          try {
            const res = await api("POST", `/api/engine/servers/${encSlug}/tmodloader/mods/resync`, {
              reenable_disabled: true,
            });
            const r = res.result || {};
            const upd = Array.isArray(r.updated_mods) ? r.updated_mods.length : 0;
            const reen = Array.isArray(r.reenabled_mods) ? r.reenabled_mods.length : 0;
            notify(
              `Resynced mods${r.target_version ? ` for tModLoader ${r.target_version}` : ""}: ${upd} updated, ${reen} re-enabled.`,
              "ok"
            );
            if (res.mods) renderInstalled(res.mods);
            await loadAll();
            if (onChanged) await onChanged();
          } catch (e) { notify(e.message, "err"); }
        });
    }
    document.getElementById("tml-mod-search").oninput = (ev) => renderAvailable(ev.target.value);
    const importPackBtn = document.getElementById("tml-btn-import-pack");
    importPackBtn.onclick = () =>
      withBusyButton(importPackBtn, "Importing…", async () => {
        const p = document.getElementById("tml-pack-path-input").value.trim();
        if (!p) return notify("Enter the full path to a ModPack folder first.", "warn");
        await doImportPack(p);
      });
    const importTmodBtn = document.getElementById("tml-btn-import-tmod");
    importTmodBtn.onclick = () =>
      withBusyButton(importTmodBtn, "Importing…", async () => {
        const p = document.getElementById("tml-manual-tmod-path").value.trim();
        if (!p) return notify("Enter the full path to a .tmod file first.", "warn");
        try {
          const res = await api("POST", `/api/engine/servers/${encSlug}/tmodloader/mods/import`, {
            source_path: p,
            enable: true,
          });
          document.getElementById("tml-manual-tmod-path").value = "";
          notify(`Imported and enabled ${res.mod.mod_name}.`, "ok");
          await loadAll();
          if (onChanged) await onChanged();
        } catch (e) { notify(e.message, "err"); }
      });

    await loadAll();
  }

  // =========================================================================
  // 6. SERVER -> MY SERVERS HUB & DEDICATED PER-SERVER MANAGER
  // =========================================================================
  let selectedServerSlug = null;
  let selectedServerTab = "overview";
  let showCreateDrawer = false;
  let cachedServers = [];
  let serverAutoPollTimer = null;

  function clearServerAutoPoll() {
    if (serverAutoPollTimer !== null) {
      clearTimeout(serverAutoPollTimer);
      serverAutoPollTimer = null;
    }
  }

  function isTModLoader(srv) {
    return Boolean(srv && srv.game_profile_id === "tmodloader");
  }

  function isTerraria(srv) {
    return Boolean(srv && (srv.game_profile_id === "terraria" || srv.game_profile_id === "tmodloader"));
  }

  function hasServerBinary(srv) {
    return Boolean(srv && (srv.has_binary !== undefined ? srv.has_binary : srv.has_jar));
  }

  function canStartServer(srv) {
    return Boolean(srv && hasServerBinary(srv) && (isTerraria(srv) || srv.eula_accepted));
  }

  function slugifyClient(raw) {
    return String(raw || "")
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 31);
  }

  function renderConsoleText(preEl, lines, emptyMsg, forceScroll = false) {
    if (!preEl) return;
    const nextText = Array.isArray(lines) && lines.length ? lines.join("\n") : emptyMsg;
    const wasNearBottom =
      preEl.scrollHeight <= preEl.clientHeight + 24 ||
      preEl.scrollTop + preEl.clientHeight >= preEl.scrollHeight - 28;
    if (preEl.textContent !== nextText) {
      preEl.textContent = nextText;
      if (forceScroll || wasNearBottom) {
        preEl.scrollTop = preEl.scrollHeight;
      }
    } else if (forceScroll) {
      preEl.scrollTop = preEl.scrollHeight;
    }
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  }

  function formatEpochShort(epochSecs) {
    const n = Number(epochSecs);
    if (!Number.isFinite(n) || n <= 0) return "";
    try {
      return new Date(n * 1000).toLocaleString();
    } catch (_) {
      return "";
    }
  }

  async function withBusyButton(btn, busyLabel, fn) {
    if (!btn || btn.disabled) return;
    const prevText = btn.textContent;
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
    if (busyLabel) btn.textContent = busyLabel;
    try {
      await fn();
    } finally {
      if (btn.isConnected) {
        btn.disabled = false;
        btn.removeAttribute("aria-busy");
        btn.textContent = prevText;
      }
    }
  }

  function armTwoStepConfirm(btn, confirmLabel, onConfirm) {
    if (!btn) return;
    let resetTimer = null;
    const origLabel = btn.textContent;
    btn.onclick = async () => {
      if (btn.dataset.armed !== "1") {
        btn.dataset.armed = "1";
        btn.textContent = confirmLabel;
        if (resetTimer) clearTimeout(resetTimer);
        resetTimer = setTimeout(() => {
          if (btn.isConnected && btn.dataset.armed === "1") {
            delete btn.dataset.armed;
            btn.textContent = origLabel;
          }
        }, 4500);
        return;
      }
      if (resetTimer) clearTimeout(resetTimer);
      delete btn.dataset.armed;
      await onConfirm();
    };
  }

  function describeServerPill(srv) {
    if (srv.running && srv.state === "running") return { label: "Running", cls: "pill--ok" };
    if (srv.running || srv.state === "starting") return { label: "Starting", cls: "pill--info" };
    if (srv.state === "failed" || srv.state === "crashed") return { label: srv.state === "crashed" ? "Crashed" : "Failed", cls: "pill--err" };
    if (!hasServerBinary(srv)) return { label: "Setup Needed", cls: "pill--warn" };
    return { label: "Stopped", cls: "pill--idle" };
  }

  function updateServersNavBadge(list) {
    const badge = document.getElementById("nav-badge-servers");
    if (!badge) return;
    const runningCount = list.filter((s) => s.running).length;
    badge.textContent = runningCount > 0 ? `${runningCount}/${list.length}` : String(list.length);
  }

  function nextFreePortClient(list, preferredStart = 25565) {
    const used = new Set(list.map((s) => Number(s.local_port)));
    let p = preferredStart;
    while (used.has(p) && p < 65535) p += 1;
    return p;
  }

  async function mountServersHub(container) {
    if (selectedServerSlug) {
      await renderPerServerManager(container, selectedServerSlug);
      return;
    }
    await renderServersList(container);
  }

  async function renderServersList(container) {
    clearServerAutoPoll();
    let servers = [];
    let loadErr = null;
    try {
      const res = await api("GET", "/api/engine/servers");
      servers = Array.isArray(res.servers) ? res.servers : [];
      cachedServers = servers;
      updateServersNavBadge(servers);
    } catch (e) {
      loadErr = e.message;
      servers = cachedServers;
    }

    const runningCount = servers.filter((s) => s.running).length;
    const drawerOpen = showCreateDrawer || servers.length === 0;
    const suggestedMcPort = nextFreePortClient(servers, 25565);
    const suggestedTerrariaPort = nextFreePortClient(servers, 7777);

    container.innerHTML = `
      <div class="sh-shell">
        <div class="sheet-header">
          <div class="sheet-header__titles">
            <h2 class="sheet-title">My Game Servers</h2>
            <p class="sheet-subtitle">${runningCount} running · ${servers.length} total local server${servers.length === 1 ? "" : "s"} (Minecraft Java, Terraria &amp; tModLoader) · Each server runs independently on its own local loopback port.</p>
          </div>
          <div class="sheet-header__actions">
            <span id="ext-status-banner" class="pill ${loadErr ? "pill--warn" : "pill--ok"}" role="status" aria-live="polite">${loadErr ? esc(loadErr) : "Synced"}</span>
            <button type="button" id="mc-btn-refresh-list" class="gtt-btn gtt-btn-secondary gtt-btn-sm">Refresh</button>
            <button type="button" id="mc-btn-toggle-create" class="gtt-btn ${drawerOpen && servers.length > 0 ? "gtt-btn-secondary" : "gtt-btn-primary"} gtt-btn-sm">${drawerOpen && servers.length > 0 ? "Close Form" : "+ Create Server"}</button>
          </div>
        </div>

        <section class="panel sh-stack mc-create-drawer" id="mc-create-drawer" ${drawerOpen ? "" : "hidden"} aria-label="Create New Game Server">
          <div class="panel__head">
            <div>
              <h3 class="panel__title">Create New Game Server</h3>
              <span class="panel__sub" id="mc-create-sub">Creates an isolated server folder with safe loopback defaults (<code data-ui>127.0.0.1</code>, RCON/Query/UPnP off)</span>
            </div>
            ${servers.length > 0 ? `<button type="button" id="mc-btn-close-create" class="gtt-btn gtt-btn-xs gtt-btn-secondary">Close</button>` : ""}
          </div>
          <form id="mc-create-form" class="sh-stack">
            <div class="sh-grid-auto">
              <div class="sh-field">
                <label class="field-label" for="mc-new-game">Game</label>
                <select id="mc-new-game" class="field-input">
                  <option value="minecraft-java" selected>Minecraft: Java Edition</option>
                  <option value="terraria">Terraria (Vanilla)</option>
                  <option value="tmodloader">Terraria (tModLoader / Modded)</option>
                </select>
              </div>
              <div class="sh-field">
                <label class="field-label" for="mc-new-name">Server Name</label>
                <input id="mc-new-name" class="field-input" required maxlength="64" placeholder="e.g. Friday Survival SMP" />
              </div>
              <div class="sh-field">
                <label class="field-label" for="mc-new-slug">Folder Slug</label>
                <input id="mc-new-slug" class="field-input" maxlength="32" placeholder="friday-survival-smp" />
              </div>
              <div class="sh-field">
                <label class="field-label" for="mc-new-preset">Preset</label>
                <select id="mc-new-preset" class="field-input">
                  <option value="smp">Survival SMP</option>
                  <option value="creative">Peaceful Creative</option>
                  <option value="hardcore">Hardcore Challenge</option>
                  <option value="defaults">Vanilla Defaults</option>
                </select>
              </div>
            </div>
            <div class="sh-grid-auto">
              <div class="sh-field">
                <label class="field-label" for="mc-new-port">Local Port (1024–65535)</label>
                <input id="mc-new-port" class="field-input" type="number" min="1024" max="65535" value="${suggestedMcPort}" />
              </div>
              <div class="sh-field" id="mc-new-ram-wrap">
                <label class="field-label" for="mc-new-ram">Memory (RAM)</label>
                <select id="mc-new-ram" class="field-input">
                  <option value="1024">1 GB (1024 MB)</option>
                  <option value="2048" selected>2 GB (2048 MB)</option>
                  <option value="4096">4 GB (4096 MB)</option>
                  <option value="6144">6 GB (6144 MB)</option>
                  <option value="8192">8 GB (8192 MB)</option>
                </select>
              </div>
              <div class="sh-field">
                <label class="field-label" for="mc-new-max">Max Players</label>
                <input id="mc-new-max" class="field-input" type="number" min="1" max="100" value="20" />
              </div>
              <div class="sh-field">
                <label class="field-label" for="mc-new-diff">Difficulty</label>
                <select id="mc-new-diff" class="field-input">
                  <option value="peaceful">Peaceful</option>
                  <option value="easy">Easy</option>
                  <option value="normal" selected>Normal</option>
                  <option value="hard">Hard</option>
                </select>
              </div>
            </div>
            <div class="sh-grid-3" id="mc-terraria-fields" hidden>
              <div class="sh-field">
                <label class="field-label" for="mc-new-world-name">Terraria World Name</label>
                <input id="mc-new-world-name" class="field-input" maxlength="32" value="GTTWorld" placeholder="e.g. BossRushWorld" />
              </div>
              <div class="sh-field">
                <label class="field-label" for="mc-new-world-size">World Size</label>
                <select id="mc-new-world-size" class="field-input">
                  <option value="small">Small</option>
                  <option value="medium" selected>Medium</option>
                  <option value="large">Large</option>
                </select>
              </div>
              <div class="sh-field">
                <label class="field-label" for="mc-new-seed">World Seed (optional)</label>
                <input id="mc-new-seed" class="field-input" maxlength="128" placeholder="Leave blank for random" />
              </div>
            </div>
            <div class="sh-actions sh-actions--between">
              <span class="sh-caption" id="mc-create-hint">After creating, open its manager to confirm the EULA, download a Mojang version, and launch.</span>
              <button type="submit" id="mc-create-submit" class="gtt-btn gtt-btn-primary">Create Server</button>
            </div>
          </form>
        </section>

        ${
          servers.length === 0
            ? `
          <div class="mc-empty-state">
            <strong>No game servers created yet</strong>
            <span class="sh-caption">Create your first Minecraft: Java Edition, Vanilla Terraria, or Modded Terraria (tModLoader) server above. You can host multiple worlds concurrently on separate ports.</span>
          </div>
        `
            : `
          <div class="mc-server-grid" id="mc-server-grid">
            ${servers
              .map((srv) => {
                const pill = describeServerPill(srv);
                const terraria = isTerraria(srv);
                const tml = isTModLoader(srv);
                const binReady = hasServerBinary(srv);
                const startReady = canStartServer(srv);
                const verText = tml
                  ? srv.server_version
                    ? `tModLoader ${srv.server_version}`
                    : binReady
                      ? "tModLoader Ready"
                      : "No Runtime"
                  : terraria
                    ? srv.server_version
                      ? `Terraria ${srv.server_version}`
                      : binReady
                        ? "TerrariaServer.exe Ready"
                        : "No Binary"
                    : srv.mc_version
                      ? `MC ${srv.mc_version}`
                      : binReady
                        ? "JAR Installed"
                        : "No JAR";
                return `
                  <article class="mc-server-card" data-server-slug="${esc(srv.slug)}">
                    <div class="mc-server-card__head">
                      <div>
                        <h3 class="mc-server-card__title">${esc(srv.display_name)}</h3>
                        <span class="mc-server-card__slug">${esc(srv.slug)}</span>
                      </div>
                      <span class="pill ${pill.cls}">${esc(pill.label)}</span>
                    </div>
                    <div class="mc-server-card__pills">
                      <span class="pill pill--idle">${tml ? "tModLoader" : terraria ? "Terraria" : "Minecraft Java"}</span>
                      <span class="pill pill--info">${esc(verText)}</span>
                      ${
                        tml
                          ? `<span class="pill pill--ok">${esc(srv.enabled_mod_count || 0)} mod${Number(srv.enabled_mod_count || 0) === 1 ? "" : "s"}</span>`
                          : ""
                      }
                      ${
                        terraria
                          ? `<span class="pill pill--ok">UPnP Off</span>${srv.linked_world_sync ? `<span class="pill pill--ok">Two-Way Sync</span>` : ""}`
                          : `<span class="pill ${srv.eula_accepted ? "pill--ok" : "pill--warn"}">${srv.eula_accepted ? "EULA OK" : "EULA Needed"}</span>`
                      }
                    </div>
                    <div class="mc-server-card__meta">
                      <span>Local: <code data-ui>127.0.0.1:${esc(srv.local_port)}</code>${terraria ? "" : ` · RAM: ${esc(srv.memory_mb)} MB`}</span>
                      <span>Overlay ports: TS <code data-ui>:${esc(srv.tailscale_port)}</code> · Radmin <code data-ui>:${esc(srv.radmin_port)}</code></span>
                      <span>Backups: ${esc(srv.backup_count)} · ${
                        srv.daily_backup_enabled !== false
                          ? srv.last_daily_backup_date
                            ? `Daily: ${esc(srv.last_daily_backup_date)}`
                            : "Daily: scheduled"
                          : "Daily: paused"
                      }${terraria && srv.has_terraria_password ? " · Vault password" : ""}</span>
                    </div>
                    <div class="mc-server-card__actions">
                      <button type="button" class="gtt-btn gtt-btn-primary gtt-btn-sm" data-mc-open="${esc(srv.slug)}">Manage Server</button>
                      ${
                        srv.running
                          ? `<button type="button" class="gtt-btn gtt-btn-destructive gtt-btn-sm" data-mc-stop="${esc(srv.slug)}">Stop</button>`
                          : `<button type="button" class="gtt-btn gtt-btn-secondary gtt-btn-sm" data-mc-start="${esc(srv.slug)}" ${!startReady ? `disabled title="${tml ? "Open Manage Server to link Steam tModLoader or download a GitHub ZIP" : terraria ? "Open Manage Server to import or download TerrariaServer.exe" : "Open Manage Server to download server.jar and confirm EULA"}"` : ""}>Start</button>`
                      }
                    </div>
                  </article>
                `;
              })
              .join("")}
          </div>
        `
        }
      </div>
    `;

    document.getElementById("mc-btn-refresh-list").onclick = () => renderServersList(container);
    document.getElementById("mc-btn-toggle-create").onclick = () => {
      showCreateDrawer = !drawerOpen;
      renderServersList(container);
    };
    const closeBtn = document.getElementById("mc-btn-close-create");
    if (closeBtn) {
      closeBtn.onclick = () => {
        showCreateDrawer = false;
        renderServersList(container);
      };
    }

    const gameSelect = document.getElementById("mc-new-game");
    const syncCreateFormForGame = () => {
      const val = gameSelect ? gameSelect.value : "minecraft-java";
      const tml = val === "tmodloader";
      const terraria = val === "terraria" || tml;
      const portIn = document.getElementById("mc-new-port");
      const maxIn = document.getElementById("mc-new-max");
      const presetSel = document.getElementById("mc-new-preset");
      const diffSel = document.getElementById("mc-new-diff");
      const ramWrap = document.getElementById("mc-new-ram-wrap");
      const terFields = document.getElementById("mc-terraria-fields");
      const hint = document.getElementById("mc-create-hint");
      const nameIn = document.getElementById("mc-new-name");
      if (portIn) portIn.value = String(terraria ? suggestedTerrariaPort : suggestedMcPort);
      if (maxIn) {
        maxIn.max = terraria ? "255" : "100";
        maxIn.value = terraria ? "8" : "20";
      }
      if (ramWrap) ramWrap.hidden = terraria;
      if (terFields) terFields.hidden = !terraria;
      if (nameIn) {
        nameIn.placeholder = tml
          ? "e.g. Calamity Co-op"
          : terraria
            ? "e.g. Boss Rush Co-op"
            : "e.g. Friday Survival SMP";
      }
      if (presetSel) {
        presetSel.innerHTML = terraria
          ? `<option value="classic-coop">Classic Co-op</option><option value="expert-coop">Expert Co-op</option><option value="master">Master Challenge</option><option value="journey">Journey Sandbox</option>`
          : `<option value="smp">Survival SMP</option><option value="creative">Peaceful Creative</option><option value="hardcore">Hardcore Challenge</option><option value="defaults">Vanilla Defaults</option>`;
      }
      if (diffSel) {
        diffSel.innerHTML = terraria
          ? `<option value="classic" selected>Classic</option><option value="expert">Expert</option><option value="master">Master</option><option value="journey">Journey</option>`
          : `<option value="peaceful">Peaceful</option><option value="easy">Easy</option><option value="normal" selected>Normal</option><option value="hard">Hard</option>`;
      }
      if (hint) {
        hint.textContent = tml
          ? "Creates a confined tModLoader folder (ip=127.0.0.1, upnp=0, -nosteam, locked modpath). Next, link Steam tModLoader and import your ModPack or Workshop mods."
          : terraria
            ? "Creates a hardened serverconfig.txt (ip=127.0.0.1, upnp=0). Next, import Steam TerrariaServer.exe or download a SHA-256 verified ZIP."
            : "After creating, open its manager to confirm the EULA, download a Mojang version, and launch.";
      }
    };
    if (gameSelect) gameSelect.onchange = syncCreateFormForGame;

    let slugManuallyEdited = false;
    const nameInput = document.getElementById("mc-new-name");
    const slugInput = document.getElementById("mc-new-slug");
    if (slugInput) {
      slugInput.oninput = () => {
        slugManuallyEdited = slugInput.value.trim().length > 0;
      };
    }
    if (nameInput && slugInput) {
      nameInput.oninput = () => {
        if (!slugManuallyEdited) {
          slugInput.value = slugifyClient(nameInput.value);
        }
      };
    }

    const createForm = document.getElementById("mc-create-form");
    if (createForm) {
      createForm.onsubmit = async (ev) => {
        ev.preventDefault();
        try {
          const gameId = document.getElementById("mc-new-game").value;
          const payload = {
            game_profile_id: gameId,
            display_name: document.getElementById("mc-new-name").value.trim(),
            slug: document.getElementById("mc-new-slug").value.trim() || undefined,
            preset: document.getElementById("mc-new-preset").value,
            local_port: Number(document.getElementById("mc-new-port").value),
            max_players: Number(document.getElementById("mc-new-max").value),
            difficulty: document.getElementById("mc-new-diff").value,
          };
          if (gameId === "terraria" || gameId === "tmodloader") {
            payload.world_name = document.getElementById("mc-new-world-name").value.trim() || undefined;
            payload.world_size = document.getElementById("mc-new-world-size").value;
            payload.seed = document.getElementById("mc-new-seed").value.trim() || undefined;
          } else {
            payload.memory_mb = Number(document.getElementById("mc-new-ram").value);
          }
          const res = await api("POST", "/api/engine/servers", payload);
          showCreateDrawer = false;
          selectedServerSlug = res.server.slug;
          selectedServerTab = "overview";
          await renderPerServerManager(container, selectedServerSlug);
        } catch (e) {
          notify(e.message, "err");
        }
      };
    }

    for (const btn of container.querySelectorAll("[data-mc-open]")) {
      btn.onclick = () => {
        selectedServerSlug = btn.getAttribute("data-mc-open");
        selectedServerTab = "overview";
        renderPerServerManager(container, selectedServerSlug);
      };
    }
    for (const btn of container.querySelectorAll("[data-mc-start]")) {
      btn.onclick = () =>
        withBusyButton(btn, "Starting…", async () => {
          const slug = btn.getAttribute("data-mc-start");
          try {
            await api("POST", `/api/engine/servers/${encodeURIComponent(slug)}/start`, {});
            notify(`Started "${slug}".`, "ok");
            await renderServersList(container);
          } catch (e) {
            notify(e.message, "err");
          }
        });
    }
    for (const btn of container.querySelectorAll("[data-mc-stop]")) {
      btn.onclick = () =>
        withBusyButton(btn, "Stopping…", async () => {
          const slug = btn.getAttribute("data-mc-stop");
          try {
            await api("POST", `/api/engine/servers/${encodeURIComponent(slug)}/stop`, {});
            notify(`Stopped "${slug}".`, "ok");
            await renderServersList(container);
          } catch (e) {
            notify(e.message, "err");
          }
        });
    }

    const scheduleListPoll = (prevServers) => {
      if (!prevServers.some((s) => s.state === "starting") || showCreateDrawer) return;
      serverAutoPollTimer = setTimeout(async () => {
        if (!container.isConnected || selectedServerSlug !== null || showCreateDrawer) return;
        try {
          const res = await api("GET", "/api/engine/servers");
          const next = Array.isArray(res.servers) ? res.servers : [];
          const changed =
            next.length !== prevServers.length ||
            next.some(
              (s, idx) =>
                !prevServers[idx] ||
                s.state !== prevServers[idx].state ||
                s.running !== prevServers[idx].running
            );
          if (changed) {
            await renderServersList(container);
          } else if (next.some((s) => s.state === "starting")) {
            scheduleListPoll(next);
          }
        } catch (_) {
          // Ignore transient poll errors while server is starting.
        }
      }, 2000);
    };
    scheduleListPoll(servers);
  }

  async function renderPerServerManager(container, slug) {
    clearServerAutoPoll();
    let srv;
    try {
      const res = await api("GET", `/api/engine/servers/${encodeURIComponent(slug)}`);
      srv = res.server;
    } catch (e) {
      selectedServerSlug = null;
      await renderServersList(container);
      notify(e.message, "err");
      return;
    }

    const terraria = isTerraria(srv);
    const tml = isTModLoader(srv);
    const binReady = hasServerBinary(srv);
    const startReady = canStartServer(srv);
    const pill = describeServerPill(srv);
    const encSlug = encodeURIComponent(slug);
    const backups = Array.isArray(srv.backups) ? srv.backups : [];
    if (!tml && selectedServerTab === "mods") {
      selectedServerTab = "overview";
    }

    container.innerHTML = `
      <div class="sh-shell">
        <div class="sheet-header">
          <div class="sheet-header__titles">
            <div class="sh-inline-row">
              <button type="button" id="mc-btn-back-list" class="gtt-btn gtt-btn-xs gtt-btn-secondary">← All Servers</button>
              <span class="pill pill--idle">${tml ? "tModLoader" : terraria ? "Terraria" : "Minecraft Java"}</span>
              <span class="pill ${pill.cls}">${esc(pill.label)}</span>
              ${tml ? `<span class="pill pill--info">${esc(srv.enabled_mod_count || 0)}/${esc(srv.installed_mod_count || 0)} mods</span>` : ""}
              ${terraria && srv.linked_world_sync ? `<span class="pill pill--ok">Two-Way Sync</span>` : ""}
              <span id="ext-status-banner" class="pill pill--info" role="status" aria-live="polite">Ready</span>
            </div>
            <h2 class="sheet-title">${esc(srv.display_name)}</h2>
            <p class="sheet-subtitle">Folder: <code data-ui>servers/${esc(srv.slug)}</code> · Local target <code data-ui>127.0.0.1:${esc(srv.local_port)}</code></p>
          </div>
          <div class="sheet-header__actions">
            <button type="button" id="mc-btn-refresh-srv" class="gtt-btn gtt-btn-secondary gtt-btn-sm">Refresh</button>
            ${
              srv.running
                ? `<button type="button" id="mc-btn-stop-srv" class="gtt-btn gtt-btn-destructive gtt-btn-sm">Stop Server</button>`
                : `<button type="button" id="mc-btn-start-srv" class="gtt-btn gtt-btn-primary gtt-btn-sm" ${!startReady ? "disabled" : ""}>Start Server</button>`
            }
          </div>
        </div>

        <div class="mc-stat-strip" role="region" aria-label="Server summary">
          <div class="mc-stat-cell">
            <span class="mc-stat-label">Server Status</span>
            <span class="mc-stat-val">${esc(pill.label)}</span>
            <span class="mc-stat-sub">${
              tml
                ? `UPnP off · -nosteam · ${srv.has_terraria_password ? "Vault password set" : "No join password"}`
                : terraria
                  ? `UPnP disabled (upnp=0) · ${srv.has_terraria_password ? "Vault password set" : "No join password"}`
                  : srv.eula_accepted
                    ? "EULA confirmed"
                    : "Confirm EULA to launch"
            }</span>
          </div>
          <div class="mc-stat-cell">
            <span class="mc-stat-label">Ports &amp; Bind</span>
            <span class="mc-stat-val">127.0.0.1:${esc(srv.local_port)}</span>
            <span class="mc-stat-sub">TS :${esc(srv.tailscale_port)} · Radmin :${esc(srv.radmin_port)}</span>
          </div>
          <div class="mc-stat-cell">
            <span class="mc-stat-label">Runtime &amp; Backups</span>
            <span class="mc-stat-val">${
              tml
                ? srv.server_version
                  ? `tModLoader ${esc(srv.server_version)}`
                  : binReady
                    ? "tModLoader ready"
                    : "No runtime linked"
                : terraria
                  ? srv.server_version
                    ? `Terraria ${esc(srv.server_version)}`
                    : binReady
                      ? "TerrariaServer.exe ready"
                      : "No binary installed"
                  : srv.mc_version
                    ? `MC ${esc(srv.mc_version)}`
                    : binReady
                      ? "server.jar ready"
                      : "No JAR installed"
            }</span>
            <span class="mc-stat-sub">${
              tml
                ? `${srv.enabled_mod_count || 0} mod(s) enabled · ${srv.confirmed_players || 0} player(s) · ${backups.length} backup${backups.length === 1 ? "" : "s"}`
                : terraria
                  ? `${srv.confirmed_players || 0} confirmed player(s) · ${backups.length} backup${backups.length === 1 ? "" : "s"} · ${srv.daily_backup_enabled !== false ? "Daily on" : "Daily off"}`
                  : `${esc(srv.memory_mb)} MB RAM · ${backups.length} backup${backups.length === 1 ? "" : "s"} · ${srv.daily_backup_enabled !== false ? "Daily on" : "Daily off"}`
            }</span>
          </div>
        </div>

        <div class="sh-tabs" role="tablist" aria-label="Server Manager Sections">
          <button type="button" class="sh-tab" role="tab" data-mc-tab="overview" aria-selected="${selectedServerTab === "overview" ? "true" : "false"}">Overview &amp; Setup</button>
          ${
            tml
              ? `<button type="button" class="sh-tab" role="tab" data-mc-tab="mods" aria-selected="${selectedServerTab === "mods" ? "true" : "false"}"><span>Mods</span><span class="pill pill--idle">${esc(srv.enabled_mod_count || 0)}</span></button>`
              : ""
          }
          <button type="button" class="sh-tab" role="tab" data-mc-tab="properties" aria-selected="${selectedServerTab === "properties" ? "true" : "false"}">${terraria ? "serverconfig.txt" : "Properties"}</button>
          <button type="button" class="sh-tab" role="tab" data-mc-tab="console" aria-selected="${selectedServerTab === "console" ? "true" : "false"}">Console</button>
          <button type="button" class="sh-tab" role="tab" data-mc-tab="whitelist" aria-selected="${selectedServerTab === "whitelist" ? "true" : "false"}">${terraria ? "Banlist" : "Whitelist"}</button>
          <button type="button" class="sh-tab" role="tab" data-mc-tab="backups" aria-selected="${selectedServerTab === "backups" ? "true" : "false"}">
            <span>Backups</span>
            <span class="pill pill--idle">${backups.length}</span>
          </button>
        </div>

        <div id="mc-tab-body"></div>
      </div>
    `;

    document.getElementById("mc-btn-back-list").onclick = () => {
      selectedServerSlug = null;
      renderServersList(container);
    };
    document.getElementById("mc-btn-refresh-srv").onclick = () => renderPerServerManager(container, slug);

    const startBtn = document.getElementById("mc-btn-start-srv");
    if (startBtn) {
      startBtn.onclick = () =>
        withBusyButton(startBtn, "Starting…", async () => {
          try {
            await api("POST", `/api/engine/servers/${encSlug}/start`, {});
            notify("Server starting…", "ok");
            await renderPerServerManager(container, slug);
          } catch (e) { notify(e.message, "err"); }
        });
    }
    const stopBtn = document.getElementById("mc-btn-stop-srv");
    if (stopBtn) {
      stopBtn.onclick = () =>
        withBusyButton(stopBtn, "Stopping…", async () => {
          try {
            await api("POST", `/api/engine/servers/${encSlug}/stop`, {});
            notify("Server stopped gracefully.", "ok");
            await renderPerServerManager(container, slug);
          } catch (e) { notify(e.message, "err"); }
        });
    }

    for (const btn of container.querySelectorAll("[data-mc-tab]")) {
      btn.onclick = () => {
        selectedServerTab = btn.getAttribute("data-mc-tab") || "overview";
        renderPerServerManager(container, slug);
      };
    }

    const scheduleStartupPoll = () => {
      if (srv.state !== "starting") return;
      serverAutoPollTimer = setTimeout(async () => {
        if (!container.isConnected || selectedServerSlug !== slug) return;
        try {
          const res = await api("GET", `/api/engine/servers/${encSlug}`);
          const next = res.server;
          if (!next) return;
          if (next.state !== srv.state || next.running !== srv.running) {
            await renderPerServerManager(container, slug);
            return;
          }
          if (selectedServerTab === "console") {
            const logPre = document.getElementById("mc-console-logs");
            if (logPre) {
              const logRes = await api("GET", `/api/engine/servers/${encSlug}/logs`).catch(() => null);
              if (logRes && Array.isArray(logRes.lines)) {
                renderConsoleText(
                  logPre,
                  logRes.lines,
                  "(No log lines yet for this server. IP addresses are redacted.)",
                  false
                );
              }
            }
          }
          if (next.state === "starting") {
            scheduleStartupPoll();
          }
        } catch (_) {
          // Ignore transient poll errors.
        }
      }, 2000);
    };
    scheduleStartupPoll();

    const tabBody = document.getElementById("mc-tab-body");
    if (selectedServerTab === "mods" && tml) {
      await mountTModLoaderModsTab(tabBody, slug, srv, async () => {
        // Keep top summary pills in sync after mod mutations without resetting scroll.
        try {
          const fresh = await api("GET", `/api/engine/servers/${encSlug}`);
          if (fresh && fresh.server) srv = fresh.server;
        } catch (_) {}
      });
      return;
    }
    if (selectedServerTab === "properties") {
      if (terraria) {
        await mountTerrariaProperties(tabBody, {
          settingsEndpoint: `/api/engine/servers/${encSlug}/settings`,
          localPort: srv.local_port,
          isTModLoader: tml,
        });
      } else {
        await mountServerProperties(tabBody, {
          settingsEndpoint: `/api/engine/servers/${encSlug}/settings`,
          embedded: true,
          localPort: srv.local_port,
        });
      }
      return;
    }

    if (selectedServerTab === "console") {
      tabBody.innerHTML = `
        <section class="panel sh-stack" aria-label="Server Console">
          <div class="panel__head">
            <h3 class="panel__title">Live Console &amp; Logs</h3>
            <button type="button" id="mc-btn-refresh-logs" class="gtt-btn gtt-btn-xs gtt-btn-secondary">Refresh Logs</button>
          </div>
          <pre id="mc-console-logs" class="sh-code-box sh-console"></pre>
          <form id="mc-console-form" class="copy-field-container">
            <input id="mc-console-input" class="field-input sh-input-grow" maxlength="512" placeholder="${
              tml
                ? "Send single-line tModLoader command (e.g. modlist, playing, say Hello, save, dawn, kick Player, ban Player)"
                : terraria
                  ? "Send single-line Terraria command (e.g. playing, say Hello, save, dawn, kick Player, ban Player)"
                  : "Send single-line command (e.g. list, say Hello, whitelist add Alex)"
            }" ${srv.running ? "" : "disabled"} />
            <button type="submit" id="mc-btn-console-send" class="gtt-btn gtt-btn-primary" ${srv.running ? "" : "disabled"}>Send</button>
          </form>
        </section>
      `;
      const loadLogs = async (forceScroll = false) => {
        try {
          const res = await api("GET", `/api/engine/servers/${encSlug}/logs`);
          renderConsoleText(
            document.getElementById("mc-console-logs"),
            res.lines,
            "(No log lines yet for this server. IP addresses are redacted.)",
            forceScroll
          );
        } catch (e) { notify(e.message, "err"); }
      };
      document.getElementById("mc-btn-refresh-logs").onclick = async () => {
        await loadLogs(true);
        notify("Refreshed server logs.", "ok");
      };
      document.getElementById("mc-console-form").onsubmit = async (ev) => {
        ev.preventDefault();
        const input = document.getElementById("mc-console-input");
        const cmd = input.value.trim();
        if (!cmd) return;
        const sendBtn = document.getElementById("mc-btn-console-send");
        await withBusyButton(sendBtn, "Sending…", async () => {
          try {
            await api("POST", `/api/engine/servers/${encSlug}/console`, { command: cmd });
            input.value = "";
            notify("Sent command to server console.", "ok");
            await loadLogs(true);
            setTimeout(() => {
              if (container.isConnected && selectedServerSlug === slug && selectedServerTab === "console") {
                loadLogs(true).catch(() => {});
              }
            }, 400);
          } catch (e) { notify(e.message, "err"); }
        });
      };
      await loadLogs(true);

      // Keep polling live console logs every 1.5s while the server is running (without wiping input).
      const scheduleConsolePoll = () => {
        if (!srv.running || srv.state === "starting") return;
        serverAutoPollTimer = setTimeout(async () => {
          if (!container.isConnected || selectedServerSlug !== slug || selectedServerTab !== "console") return;
          try {
            const logRes = await api("GET", `/api/engine/servers/${encSlug}/logs`);
            renderConsoleText(
              document.getElementById("mc-console-logs"),
              logRes.lines,
              "(No log lines yet for this server. IP addresses are redacted.)",
              false
            );
          } catch (_) {
            // Ignore transient poll errors while server is running.
          }
          if (container.isConnected && selectedServerSlug === slug && selectedServerTab === "console") {
            scheduleConsolePoll();
          }
        }, 1500);
      };
      scheduleConsolePoll();
      return;
    }

    if (selectedServerTab === "whitelist") {
      if (terraria) {
        tabBody.innerHTML = `
          <section class="panel sh-stack" aria-label="Terraria Banlist">
            <div class="panel__head">
              <div>
                <h3 class="panel__title">Terraria Banlist (<code data-ui>banlist.txt</code>)</h3>
                <span class="panel__sub">Terraria does not use a Minecraft whitelist; use the vault join password and Tailscale/Radmin access controls. Raw IP addresses are redacted (PRIV-002).</span>
              </div>
              <button type="button" id="ter-btn-ban-refresh" class="gtt-btn gtt-btn-xs gtt-btn-secondary">Refresh</button>
            </div>
            <div id="ter-ban-list" class="sh-stack"></div>
          </section>
        `;
        const loadBans = async () => {
          try {
            const res = await api("GET", `/api/engine/servers/${encSlug}/banlist`);
            const box = document.getElementById("ter-ban-list");
            box.textContent = "";
            const entries = res.entries || [];
            if (!entries.length) {
              const p = document.createElement("span");
              p.className = "sh-caption";
              p.textContent = "No banned entries in banlist.txt.";
              box.appendChild(p);
              return;
            }
            for (const entry of entries) {
              const row = document.createElement("div");
              row.className = "sh-approval-row";
              const lbl = document.createElement("span");
              lbl.textContent = entry.label ? `${entry.label} (${entry.redacted_entry})` : entry.redacted_entry;
              row.appendChild(lbl);
              box.appendChild(row);
            }
          } catch (e) { notify(e.message, "err"); }
        };
        document.getElementById("ter-btn-ban-refresh").onclick = async () => {
          await loadBans();
          notify("Refreshed banlist.txt.", "ok");
        };
        await loadBans();
        return;
      }

      tabBody.innerHTML = `
        <section class="panel sh-stack" aria-label="Server Whitelist">
          <div class="panel__head">
            <h3 class="panel__title">Whitelist Players (<code data-ui>whitelist.json</code>)</h3>
            <button type="button" id="mc-btn-wl-refresh" class="gtt-btn gtt-btn-xs gtt-btn-secondary">Refresh</button>
          </div>
          <div class="copy-field-container">
            <input id="mc-wl-user" class="field-input sh-input-grow" maxlength="16" placeholder="Minecraft username (3-16 chars, A-Z, 0-9, _)" />
            <button type="button" id="mc-btn-wl-add" class="gtt-btn gtt-btn-primary" ${srv.running ? "" : "disabled title=\"Start this server to send whitelist commands\""}>Add to Whitelist</button>
          </div>
          <div id="mc-wl-list" class="sh-chip-list"></div>
        </section>
      `;
      const sendSrvWl = async (action, rawName) => {
        const name = String(rawName || "").trim();
        if (!/^[A-Za-z0-9_]{3,16}$/.test(name)) {
          notify("Minecraft usernames must be 3-16 characters (letters, digits, or underscore).", "err");
          return;
        }
        try {
          await api("POST", `/api/engine/servers/${encSlug}/console`, { command: `whitelist ${action} ${name}` });
          notify(`Sent "whitelist ${action} ${name}".`, "ok");
          await loadWl();
        } catch (e) { notify(e.message, "err"); }
      };
      const loadWl = async () => {
        try {
          const res = await api("GET", `/api/engine/servers/${encSlug}/whitelist`);
          const box = document.getElementById("mc-wl-list");
          box.textContent = "";
          const entries = res.entries || [];
          if (!entries.length) {
            box.textContent = "No whitelisted players yet.";
            return;
          }
          for (const entry of entries) {
            const name = String(entry && entry.name ? entry.name : "");
            if (!name) continue;
            const chip = document.createElement("span");
            chip.className = "sh-chip";
            const lbl = document.createElement("span");
            lbl.textContent = name;
            const rm = document.createElement("button");
            rm.type = "button";
            rm.className = "gtt-btn gtt-btn-xs gtt-btn-secondary";
            rm.textContent = "Remove";
            rm.disabled = !srv.running;
            rm.onclick = () => sendSrvWl("remove", name);
            chip.append(lbl, rm);
            box.appendChild(chip);
          }
        } catch (e) { notify(e.message, "err"); }
      };
      document.getElementById("mc-btn-wl-add").onclick = async () => {
        const inp = document.getElementById("mc-wl-user");
        await sendSrvWl("add", inp.value);
        inp.value = "";
      };
      document.getElementById("mc-btn-wl-refresh").onclick = async () => {
        await loadWl();
        notify("Refreshed whitelist.", "ok");
      };
      await loadWl();
      return;
    }

    if (selectedServerTab === "backups") {
      const dailyEnabled = srv.daily_backup_enabled !== false;
      const dailyRetention = Number(srv.daily_backup_retention || 7);
      const lastDaily = srv.last_daily_backup_date || "Not yet run today";
      tabBody.innerHTML = `
        <div class="sh-stack">
          <section class="panel sh-stack" aria-label="Automatic Daily Backups">
            <div class="panel__head">
              <div>
                <h3 class="panel__title">Automatic Daily Backups</h3>
                <span class="panel__sub">Creates one automatic snapshot (<code data-ui>daily-YYYY-MM-DD</code>) per day while GTT Desktop is open${terraria && srv.linked_world_sync ? " and syncs your linked .wld file" : ""}. Manual backups are never auto-deleted.</span>
              </div>
              <span class="pill ${dailyEnabled ? "pill--ok" : "pill--idle"}">${dailyEnabled ? `Keeping last ${esc(dailyRetention)} days` : "Paused"}</span>
            </div>
            <form id="mc-daily-policy-form" class="sh-stack">
              <div class="sh-idle-bar">
                <label class="checkbox-label"><input type="checkbox" id="mc-daily-enabled" ${dailyEnabled ? "checked" : ""} /> Automatically back up once a day</label>
                <div class="sh-inline-row">
                  <label class="field-label" for="mc-daily-retention">Keep last (days)</label>
                  <input id="mc-daily-retention" class="field-input sh-input-num-sm" type="number" min="1" max="30" value="${esc(dailyRetention)}" />
                </div>
                <span class="sh-caption">Last daily backup: <code data-ui>${esc(lastDaily)}</code></span>
              </div>
              <div class="sh-actions">
                <button type="submit" class="gtt-btn gtt-btn-primary">Save Daily Schedule</button>
                <button type="button" id="mc-btn-run-daily-now" class="gtt-btn gtt-btn-secondary">Run Daily Backup Now</button>
              </div>
            </form>
          </section>

          <section class="panel sh-stack" aria-label="World Backups">
            <div class="panel__head">
              <div>
                <h3 class="panel__title">World Backups</h3>
                <span class="panel__sub">Backs up <code data-ui>${terraria ? "worlds/" : "world/"}</code> into <code data-ui>servers/${esc(srv.slug)}/backups/</code>${srv.running ? " · Restoring stops the running server automatically" : ""}</span>
              </div>
            </div>
            <form id="mc-backup-form" class="copy-field-container">
              <input id="mc-bkp-label" class="field-input sh-input-grow" maxlength="32" placeholder="Optional snapshot label (e.g. ${terraria ? "before-wall-of-flesh" : "before-nether"})" />
              <button type="submit" id="mc-btn-create-bkp" class="gtt-btn gtt-btn-primary">Create Manual Backup</button>
            </form>
            ${
              backups.length === 0
                ? `<p class="sh-caption">No world backups created yet for this server.</p>`
                : `
              <div class="table-scroll">
                <table class="data-table">
                  <thead>
                    <tr>
                      <th>Backup ID</th>
                      <th>Type</th>
                      <th class="num">Size</th>
                      <th class="num">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${backups
                      .map((b) => {
                        const isDaily = String(b.id || "").startsWith("daily-");
                        return `
                      <tr>
                        <td><code data-ui>${esc(b.id)}</code></td>
                        <td><span class="pill ${isDaily ? "pill--info" : "pill--idle"}">${isDaily ? "Daily" : "Manual"}</span></td>
                        <td class="num">${esc(formatBytes(b.size_bytes))}</td>
                        <td class="num">
                          <button type="button" class="gtt-btn gtt-btn-xs gtt-btn-secondary" data-mc-restore="${esc(b.id)}">Restore</button>
                        </td>
                      </tr>
                    `;
                      })
                      .join("")}
                  </tbody>
                </table>
              </div>
            `
            }
          </section>
        </div>
      `;
      document.getElementById("mc-daily-policy-form").onsubmit = async (ev) => {
        ev.preventDefault();
        try {
          await api("POST", `/api/engine/servers/${encSlug}/backups/policy`, {
            daily_backup_enabled: document.getElementById("mc-daily-enabled").checked,
            daily_backup_retention: Number(document.getElementById("mc-daily-retention").value || 7),
          });
          notify("Saved automatic daily backup schedule.", "ok");
          await renderPerServerManager(container, slug);
        } catch (e) { notify(e.message, "err"); }
      };
      const runDailyBtn = document.getElementById("mc-btn-run-daily-now");
      runDailyBtn.onclick = () =>
        withBusyButton(runDailyBtn, "Backing up…", async () => {
          try {
            const res = await api("POST", `/api/engine/servers/${encSlug}/backups/run-daily`, { force: true });
            notify(
              res.created ? `Created daily backup ${res.backup_id}.` : "No world files found to back up yet.",
              res.created ? "ok" : "warn"
            );
            await renderPerServerManager(container, slug);
          } catch (e) { notify(e.message, "err"); }
        });
      document.getElementById("mc-backup-form").onsubmit = async (ev) => {
        ev.preventDefault();
        const submitBtn = document.getElementById("mc-btn-create-bkp");
        await withBusyButton(submitBtn, "Creating…", async () => {
          try {
            const label = document.getElementById("mc-bkp-label").value.trim() || undefined;
            const res = await api("POST", `/api/engine/servers/${encSlug}/backups`, { label });
            notify(`Created backup ${res.backup_id}.`, "ok");
            await renderPerServerManager(container, slug);
          } catch (e) { notify(e.message, "err"); }
        });
      };
      for (const btn of tabBody.querySelectorAll("[data-mc-restore]")) {
        const bkpId = btn.getAttribute("data-mc-restore");
        armTwoStepConfirm(btn, "Confirm Restore", () =>
          withBusyButton(btn, "Restoring…", async () => {
            try {
              await api("POST", `/api/engine/servers/${encSlug}/backups/restore`, { backup_id: bkpId });
              notify(`Restored backup ${bkpId}.`, "ok");
              await renderPerServerManager(container, slug);
            } catch (e) { notify(e.message, "err"); }
          })
        );
      }
      return;
    }

    // Default tab: Overview & Setup
    tabBody.innerHTML = `
      <div class="sh-stack">
        ${
          terraria
            ? `
          <section class="panel sh-stack" aria-label="${tml ? "tModLoader Runtime Setup" : "Terraria Binary Setup"}">
            <div class="panel__head">
              <div>
                <h3 class="panel__title">${tml ? "tModLoader Dedicated Server Runtime" : "Terraria Dedicated Server Binary"}</h3>
                <span class="panel__sub">${
                  tml
                    ? "Link your local Steam tModLoader install (read-only, .NET 8+) or download a SHA-256 verified official GitHub ZIP"
                    : "Import your local Steam/GOG <code data-ui>TerrariaServer.exe</code> or download a SHA-256 verified official ZIP"
                }</span>
              </div>
              <span class="pill ${binReady ? "pill--ok" : "pill--warn"}">${binReady ? (tml ? "Runtime Ready" : "Binary Ready") : (tml ? "Runtime Required" : "Binary Required")}</span>
            </div>
            <div id="${tml ? "tml-srv-installer" : "ter-srv-installer"}"></div>
          </section>

          <section class="panel sh-stack" aria-label="${tml ? "tModLoader" : "Terraria"} Existing World Import and Sync">
            <div class="panel__head">
              <div>
                <h3 class="panel__title">Import Existing World &amp; Two-Way Sync (<code data-ui>${tml ? ".wld + .twld" : ".wld"}</code>)</h3>
                <span class="panel__sub">Import a single-player ${tml ? "tModLoader" : "Terraria"} world and keep your original <code data-ui>${tml ? ".wld/.twld" : ".wld"}</code> updated atomically on start, stop, manual Sync, and daily backup.</span>
              </div>
              <span class="pill ${srv.linked_world_sync ? "pill--ok" : "pill--idle"}">${srv.linked_world_sync ? "Two-Way Linked" : "Not Linked"}</span>
            </div>
            ${
              srv.linked_world_path
                ? `
              <div class="ter-linked-box">
                <div class="sh-stack">
                  <span class="mc-stat-label">Linked External Save</span>
                  <code class="mc-path-code" data-ui>${esc(srv.linked_world_path)}</code>
                  ${srv.last_world_sync_at ? `<span class="sh-caption">Last synced: ${esc(formatEpochShort(srv.last_world_sync_at))}</span>` : `<span class="sh-caption">Syncs automatically on start, stop, and daily backup.</span>`}
                </div>
                <div class="sh-actions">
                  <button type="button" id="ter-btn-world-sync-auto" class="gtt-btn gtt-btn-primary gtt-btn-sm">Sync Now</button>
                  <button type="button" id="ter-btn-world-sync-push" class="gtt-btn gtt-btn-secondary gtt-btn-sm">Push Server → Original .wld</button>
                  <button type="button" id="ter-btn-world-sync-pull" class="gtt-btn gtt-btn-secondary gtt-btn-sm" ${srv.running ? "disabled title=\"Stop server before pulling external world\"" : ""}>Pull Original .wld → Server</button>
                  <button type="button" id="ter-btn-world-unlink" class="gtt-btn gtt-btn-secondary gtt-btn-sm">Unlink</button>
                </div>
              </div>
            `
                : ""
            }
            <div class="sh-field">
              <div class="sh-actions sh-actions--between">
                <label class="field-label">Auto-Detected ${tml ? "tModLoader" : "Terraria"} Single-Player Worlds (<code data-ui>${tml ? "Documents\\My Games\\Terraria\\tModLoader\\Worlds" : "Documents\\My Games\\Terraria\\Worlds"}</code>)</label>
                <button type="button" id="ter-btn-world-rescan" class="gtt-btn gtt-btn-xs gtt-btn-secondary">Rescan</button>
              </div>
              <div id="ter-detected-worlds" class="sh-stack">
                <span class="sh-caption">Scanning local ${tml ? "tModLoader" : "Terraria"} Worlds folders…</span>
              </div>
            </div>
            <div class="sh-stack">
              <div class="copy-field-container">
                <input id="ter-world-path-input" class="field-input sh-input-grow" type="text" placeholder="Full path to an existing .wld file" ${srv.running ? "disabled" : ""} />
                <button type="button" id="ter-btn-world-import" class="gtt-btn gtt-btn-secondary" ${srv.running ? "disabled" : ""}>Import .wld</button>
              </div>
              <label class="checkbox-label"><input type="checkbox" id="ter-world-link-sync" checked /> Keep original <code data-ui>.wld</code> file updated together (Safe Two-Way Sync + pre-overwrite <code data-ui>.gtt-prev.bak</code>)</label>
              <span id="ter-world-status" class="sh-caption">${srv.running ? "Stop the server before importing a different .wld file." : "Server stays confined to its GTT folder while syncing changes back to your save file."}</span>
            </div>
          </section>

          <section class="panel sh-stack" aria-label="Terraria Join Password">
            <div class="panel__head">
              <div>
                <h3 class="panel__title">Optional Join Password (Vault-Only)</h3>
                <span class="panel__sub">Applied over stdin after launch. Never stored in <code data-ui>serverconfig.txt</code> or uploaded to the web panel.</span>
              </div>
              <span class="pill ${srv.has_terraria_password ? "pill--ok" : "pill--idle"}">${srv.has_terraria_password ? "Saved in Vault" : "Not Set"}</span>
            </div>
            <div class="copy-field-container">
              <input id="ter-pw-input" class="field-input sh-input-grow" type="password" maxlength="64" autocomplete="off" placeholder="Enter new Terraria server password" />
              <button type="button" id="ter-btn-save-pw" class="gtt-btn gtt-btn-primary">Save Password</button>
              <button type="button" id="ter-btn-copy-pw" class="gtt-btn gtt-btn-secondary" ${srv.has_terraria_password ? "" : "disabled"}>Copy Password</button>
              <button type="button" id="ter-btn-clear-pw" class="gtt-btn gtt-btn-secondary" ${srv.has_terraria_password ? "" : "disabled"}>Clear</button>
            </div>
          </section>
        `
            : `
          <section class="panel sh-stack" aria-label="EULA and Mojang JAR Setup">
            <div class="panel__head">
              <div>
                <h3 class="panel__title">EULA &amp; Minecraft Version</h3>
                <span class="panel__sub">Accept the Minecraft EULA and install an official Mojang <code data-ui>server.jar</code> for this server</span>
              </div>
              <span class="pill ${srv.eula_accepted ? "pill--ok" : "pill--warn"}">${srv.eula_accepted ? "EULA Confirmed" : "EULA Required"}</span>
            </div>

            <label class="ms-eula-card" for="mc-srv-eula">
              <input type="checkbox" id="mc-srv-eula" ${srv.eula_accepted ? "checked" : ""} />
              <span>I have read and agree to the official Minecraft End User License Agreement (<code data-ui>https://aka.ms/MinecraftEULA</code>) for this server.</span>
            </label>

            <div id="mc-srv-downloader"></div>
          </section>
        `
        }

        <section class="panel sh-stack" aria-label="Overlay Network Forwarding">
          <div class="panel__head">
            <div>
              <h3 class="panel__title">Share via Overlay Network</h3>
              <span class="panel__sub">Bind Tailscale (<code data-ui>:${esc(srv.tailscale_port)}</code>) or Radmin VPN (<code data-ui>:${esc(srv.radmin_port)}</code>) directly to <code data-ui>127.0.0.1:${esc(srv.local_port)}</code></span>
            </div>
          </div>
          <div class="sh-actions">
            <button type="button" id="srv-btn-expose-ts" class="gtt-btn gtt-btn-primary">Expose on Tailscale (:${esc(srv.tailscale_port)})</button>
            <button type="button" id="srv-btn-expose-rad" class="gtt-btn gtt-btn-secondary">Expose on Radmin VPN (:${esc(srv.radmin_port)})</button>
            <button type="button" id="srv-btn-expose-stop" class="gtt-btn gtt-btn-secondary">Stop Overlay Forwarders</button>
          </div>
          <p id="srv-expose-out" class="sh-caption">${
            tml
              ? "Friends join in tModLoader via Multiplayer → Join via IP using your Tailscale or Radmin IP and port (enabled mods sync automatically)."
              : terraria
                ? "Friends join in Terraria via Multiplayer → Join via IP using your Tailscale or Radmin IP and port."
                : "Friends join in Minecraft via Multiplayer → Direct Connection using your Tailscale or Radmin IP:Port."
          }</p>
        </section>

        <section class="panel sh-stack" aria-label="Server Settings and Ports">
          <div class="panel__head">
            <div>
              <h3 class="panel__title">${terraria ? "Server Name & Ports" : "Server Name, Memory & Ports"}</h3>
              <span class="panel__sub">Local port changes require the server to be stopped</span>
            </div>
          </div>
          <form id="mc-meta-form" class="sh-stack">
            <div class="${terraria ? "sh-field" : "sh-grid-2"}">
              <div class="sh-field">
                <label class="field-label" for="mc-edit-name">Display Name</label>
                <input id="mc-edit-name" class="field-input" required maxlength="64" value="${esc(srv.display_name)}" />
              </div>
              ${
                terraria
                  ? ""
                  : `
                <div class="sh-field">
                  <label class="field-label" for="mc-edit-ram">Memory Allocation (MB, 512–32768)</label>
                  <input id="mc-edit-ram" class="field-input" type="number" min="512" max="32768" value="${esc(srv.memory_mb)}" />
                </div>
              `
              }
            </div>
            <div class="sh-grid-3">
              <div class="sh-field">
                <label class="field-label" for="mc-edit-local-port">Local Port (127.0.0.1)</label>
                <input id="mc-edit-local-port" class="field-input" type="number" min="1024" max="65535" value="${esc(srv.local_port)}" ${srv.running ? "disabled" : ""} />
              </div>
              <div class="sh-field">
                <label class="field-label" for="mc-edit-ts-port">Tailscale Port</label>
                <input id="mc-edit-ts-port" class="field-input" type="number" min="1024" max="65535" value="${esc(srv.tailscale_port)}" />
              </div>
              <div class="sh-field">
                <label class="field-label" for="mc-edit-rad-port">Radmin Port</label>
                <input id="mc-edit-rad-port" class="field-input" type="number" min="1024" max="65535" value="${esc(srv.radmin_port)}" />
              </div>
            </div>
            <div class="sh-actions">
              <button type="submit" class="gtt-btn gtt-btn-primary">Save Server Config</button>
            </div>
          </form>
        </section>

        <section class="panel sh-stack mc-danger-panel" aria-label="Remove Server">
          <div class="panel__head">
            <div>
              <h3 class="panel__title">Remove Server</h3>
              <span class="panel__sub">Stop the server first before removing it from your host PC</span>
            </div>
          </div>
          <div class="sh-actions">
            <button type="button" id="mc-btn-unlist-srv" class="gtt-btn gtt-btn-secondary" ${srv.running ? "disabled" : ""}>Remove from List (Keep Files)</button>
            <button type="button" id="mc-btn-delete-srv" class="gtt-btn gtt-btn-destructive" ${srv.running ? "disabled" : ""}>Delete Server &amp; World Files</button>
          </div>
        </section>
      </div>
    `;

    if (terraria) {
      if (tml) {
        await mountTModLoaderBinarySetup(document.getElementById("tml-srv-installer"), slug, srv, async () => {
          notify("tModLoader runtime configured.", "ok");
          await renderPerServerManager(container, slug);
        });
      } else {
        await mountTerrariaBinarySetup(document.getElementById("ter-srv-installer"), slug, srv, async () => {
          notify("TerrariaServer.exe installed.", "ok");
          await renderPerServerManager(container, slug);
        });
      }

      const doImportWorld = async (sourcePath) => {
        const statusEl = document.getElementById("ter-world-status");
        const linkCb = document.getElementById("ter-world-link-sync");
        const linkSync = linkCb ? linkCb.checked : true;
        try {
          if (statusEl) statusEl.textContent = "Importing world file…";
          const res = await api("POST", `/api/engine/servers/${encSlug}/terraria/world/import`, {
            source_path: sourcePath,
            link_sync: linkSync,
          });
          notify(
            `Imported world "${res.imported.world_name}"${linkSync ? " with two-way sync enabled" : ""}.`,
            "ok"
          );
          await renderPerServerManager(container, slug);
        } catch (e) {
          if (statusEl) statusEl.textContent = `Import failed: ${e.message}`;
          notify(e.message, "err");
        }
      };

      const loadDetectedWorlds = async () => {
        const wBox = document.getElementById("ter-detected-worlds");
        if (!wBox) return;
        const linkedLower = String(srv.linked_world_path || "").trim().toLowerCase();
        try {
          const worldsEndpoint = tml ? "/api/engine/tmodloader/worlds" : "/api/engine/terraria/worlds";
          const worldsRes = await api("GET", worldsEndpoint);
          wBox.textContent = "";
          const worlds = Array.isArray(worldsRes.worlds) ? worldsRes.worlds : [];
          if (!worlds.length) {
            const empty = document.createElement("span");
            empty.className = "sh-caption";
            empty.textContent = tml
              ? "No .wld files auto-detected in Documents\\My Games\\Terraria\\tModLoader\\Worlds; paste a .wld path below."
              : "No .wld files auto-detected in Documents\\My Games\\Terraria\\Worlds; paste a .wld path below.";
            wBox.appendChild(empty);
          } else {
            for (const w of worlds) {
              const row = document.createElement("div");
              row.className = "sh-approval-row";
              const info = document.createElement("div");
              info.className = "sh-detected-info";
              const title = document.createElement("strong");
              title.textContent = w.world_name;
              const sub = document.createElement("span");
              sub.className = "sh-caption";
              const modStr = formatEpochShort(w.modified_epoch_secs);
              sub.textContent = `${formatBytes(w.size_bytes)} · ${w.source_label}${modStr ? ` · Updated ${modStr}` : ""}`;
              info.append(title, sub);

              const isLinked = linkedLower && String(w.wld_path || "").trim().toLowerCase() === linkedLower;
              if (isLinked) {
                const pillEl = document.createElement("span");
                pillEl.className = "pill pill--ok";
                pillEl.textContent = "Currently Linked";
                row.append(info, pillEl);
              } else {
                const btn = document.createElement("button");
                btn.type = "button";
                btn.className = "gtt-btn gtt-btn-xs gtt-btn-primary";
                btn.textContent = "Import & Link";
                btn.disabled = Boolean(srv.running);
                btn.onclick = () => withBusyButton(btn, "Importing…", () => doImportWorld(w.wld_path));
                row.append(info, btn);
              }
              wBox.appendChild(row);
            }
          }
        } catch (e) {
          wBox.textContent = `Could not scan Terraria Worlds folder: ${e.message}`;
        }
      };
      await loadDetectedWorlds();
      const rescanWorldsBtn = document.getElementById("ter-btn-world-rescan");
      if (rescanWorldsBtn) {
        rescanWorldsBtn.onclick = () =>
          withBusyButton(rescanWorldsBtn, "Scanning…", async () => {
            await loadDetectedWorlds();
            notify("Rescanned local Terraria Worlds folders.", "ok");
          });
      }

      const importWorldBtn = document.getElementById("ter-btn-world-import");
      importWorldBtn.onclick = () =>
        withBusyButton(importWorldBtn, "Importing…", async () => {
          const p = document.getElementById("ter-world-path-input").value.trim();
          if (!p) return notify("Enter the full path to a .wld file first.", "warn");
          await doImportWorld(p);
        });

      const runWorldSync = async (btn, direction) => {
        await withBusyButton(btn, "Syncing…", async () => {
          try {
            const res = await api("POST", `/api/engine/servers/${encSlug}/terraria/world/sync`, { direction });
            const outcome = res.sync && res.sync.outcome ? res.sync.outcome : "synced";
            notify(`World sync complete (${outcome.replace(/_/g, " ")}).`, "ok");
            await renderPerServerManager(container, slug);
          } catch (e) { notify(e.message, "err"); }
        });
      };
      const syncAutoBtn = document.getElementById("ter-btn-world-sync-auto");
      if (syncAutoBtn) syncAutoBtn.onclick = () => runWorldSync(syncAutoBtn, "auto");
      const syncPushBtn = document.getElementById("ter-btn-world-sync-push");
      if (syncPushBtn) syncPushBtn.onclick = () => runWorldSync(syncPushBtn, "push");
      const syncPullBtn = document.getElementById("ter-btn-world-sync-pull");
      if (syncPullBtn) syncPullBtn.onclick = () => runWorldSync(syncPullBtn, "pull");
      const unlinkBtn = document.getElementById("ter-btn-world-unlink");
      if (unlinkBtn) {
        armTwoStepConfirm(unlinkBtn, "Confirm Unlink", () =>
          withBusyButton(unlinkBtn, "Unlinking…", async () => {
            try {
              await api("POST", `/api/engine/servers/${encSlug}/terraria/world/unlink`, {});
              notify("Unlinked external .wld file (GTT's confined copy was kept).", "ok");
              await renderPerServerManager(container, slug);
            } catch (e) { notify(e.message, "err"); }
          })
        );
      }

      document.getElementById("ter-btn-save-pw").onclick = async () => {
        const pw = document.getElementById("ter-pw-input").value;
        if (!pw.trim()) return notify("Enter a password to save, or click Clear.", "warn");
        try {
          await api("POST", `/api/engine/servers/${encSlug}/terraria/password`, { password: pw });
          document.getElementById("ter-pw-input").value = "";
          notify("Saved Terraria join password in encrypted vault.", "ok");
          await renderPerServerManager(container, slug);
        } catch (e) { notify(e.message, "err"); }
      };
      document.getElementById("ter-btn-copy-pw").onclick = async () => {
        try {
          const res = await api("POST", `/api/engine/servers/${encSlug}/terraria/copy-password`, {});
          await copyText(res.password, "Terraria join password");
        } catch (e) { notify(e.message, "err"); }
      };
      document.getElementById("ter-btn-clear-pw").onclick = async () => {
        try {
          await api("POST", `/api/engine/servers/${encSlug}/terraria/password`, { password: "" });
          notify("Cleared Terraria join password from vault.", "ok");
          await renderPerServerManager(container, slug);
        } catch (e) { notify(e.message, "err"); }
      };
    } else {
      mountVersionDownloader(document.getElementById("mc-srv-downloader"), {
        downloadUrl: `/api/engine/servers/${encSlug}/download`,
        onInstalled: async () => {
          notify("Installed official server.jar.", "ok");
          await renderPerServerManager(container, slug);
        },
      });
      document.getElementById("mc-srv-eula").onchange = async (ev) => {
        try {
          await api("POST", `/api/engine/servers/${encSlug}/eula`, { accepted: ev.target.checked });
          notify(ev.target.checked ? "EULA confirmed for this server." : "EULA confirmation revoked.", "ok");
          await renderPerServerManager(container, slug);
        } catch (e) { notify(e.message, "err"); }
      };
    }

    const runExpose = async (transport, action) => {
      try {
        const res = await api("POST", `/api/engine/servers/${encSlug}/expose`, { transport, action });
        const out = document.getElementById("srv-expose-out");
        if (action === "stop") {
          if (out) out.textContent = "Stopped overlay forwarders.";
          notify("Stopped overlay forwarders.", "ok");
        } else {
          const eps = [...(res.tailscale_endpoints || []), ...(res.radmin_endpoints || [])]
            .map((e) => e.address)
            .filter(Boolean);
          const summary = eps.length ? `Listening on ${eps.join(", ")}` : `Overlay active on ${transport}.`;
          if (out) out.textContent = summary;
          notify(summary, "ok");
        }
      } catch (e) { notify(e.message, "err"); }
    };
    document.getElementById("srv-btn-expose-ts").onclick = () => runExpose("tailscale", "start");
    document.getElementById("srv-btn-expose-rad").onclick = () => runExpose("radmin", "start");
    document.getElementById("srv-btn-expose-stop").onclick = () => runExpose("both", "stop");

    document.getElementById("mc-meta-form").onsubmit = async (ev) => {
      ev.preventDefault();
      try {
        const body = {
          display_name: document.getElementById("mc-edit-name").value.trim(),
          tailscale_port: Number(document.getElementById("mc-edit-ts-port").value),
          radmin_port: Number(document.getElementById("mc-edit-rad-port").value),
        };
        if (!terraria) {
          body.memory_mb = Number(document.getElementById("mc-edit-ram").value);
        }
        if (!srv.running) {
          body.local_port = Number(document.getElementById("mc-edit-local-port").value);
        }
        await api("POST", `/api/engine/servers/${encSlug}/meta`, body);
        notify("Updated server settings.", "ok");
        await renderPerServerManager(container, slug);
      } catch (e) { notify(e.message, "err"); }
    };

    const doDelete = async (btn, deleteFiles) => {
      await withBusyButton(btn, deleteFiles ? "Deleting…" : "Removing…", async () => {
        try {
          await api("DELETE", `/api/engine/servers/${encSlug}`, { delete_files: deleteFiles });
          selectedServerSlug = null;
          await renderServersList(container);
          notify(deleteFiles ? "Server and files deleted." : "Server removed from list.", "ok");
        } catch (e) { notify(e.message, "err"); }
      });
    };
    const unlistBtn = document.getElementById("mc-btn-unlist-srv");
    armTwoStepConfirm(unlistBtn, "Confirm Remove from List", () => doDelete(unlistBtn, false));
    const deleteBtn = document.getElementById("mc-btn-delete-srv");
    armTwoStepConfirm(deleteBtn, "Confirm Permanent Delete", () => doDelete(deleteBtn, true));
  }

  if (typeof window !== "undefined") {
    window.GttPanelExt = {
      mount: mountOverlayNetwork,
      mountOverlayNetwork,
      mountWebPanel,
      mountServerProperties,
      mountTerrariaProperties,
      mountTModLoaderModsTab,
      mountWhitelistConsole,
      mountVersionDownloader,
      mountServersHub,
    };
  }
})();
