/**
 * GTT Shared Web Panel SPA (T-135, ADR-024, PNL-001, PNL-004).
 *
 * Security & CSP invariants:
 * - Zero npm dependencies; zero build step.
 * - Builds DOM nodes with `document.createElement`, `textContent`, and CSS classes
 *   with no raw HTML string injection and no inline `style=` attributes, matching
 *   `script-src 'self'` and `style-src 'self'` CSP headers.
 * - Stores session tokens only in `sessionStorage` via `api.js` so they clear on tab close.
 * - Accepts Tailscale single-use share URLs only from `https://login.tailscale.com/admin/invite/`
 *   and holds them in memory until dismissed or route change.
 */
(function (root) {
  "use strict";

  const TAILSCALE_INVITE_PREFIX = "https://login.tailscale.com/admin/invite/";
  const REVOCATION_NOTICE =
    "Removing a member revokes panel access immediately, not an already-accepted Tailscale share, Radmin room password, Minecraft whitelist entry, or Terraria server password.";
  const RADMIN_PASSWORD_NOTICE =
    "Ask the host directly for the room password. It is never stored on this server.";
  const TERRARIA_PASSWORD_NOTICE =
    "If the host configured a Terraria join password, ask them directly. It is never stored on this server.";
  const TAILSCALE_MANUAL_INVITE_NOTICE =
    "Automatic Tailscale invites are not configured on the host PC. Ask the host to share this PC manually from the Tailscale Admin Console.";
  const PLAYER_COUNT_LABEL = "Observed / reported";

  const THEME_STORAGE_KEY = "gtt_panel_theme";

  function isSafeTailscaleInviteUrl(raw) {
    if (typeof raw !== "string") return false;
    if (!raw.startsWith(TAILSCALE_INVITE_PREFIX)) return false;
    if (raw.length <= TAILSCALE_INVITE_PREFIX.length || raw.length > 256) return false;
    for (let i = 0; i < raw.length; i += 1) {
      const code = raw.charCodeAt(i);
      if (code <= 0x20 || code >= 0x7f) return false;
    }
    return true;
  }

  function parseRoute(hash) {
    const cleaned = String(hash || "").replace(/^#/, "") || "/servers";
    const [pathPart, queryPart] = cleaned.split("?");
    const params = new URLSearchParams(queryPart || "");
    if (pathPart === "/login") return { name: "login", params };
    if (pathPart === "/join") return { name: "join", params };
    if (pathPart === "/servers" || pathPart === "/" || pathPart === "") {
      return { name: "servers", params };
    }
    const match = /^\/server\/([0-9a-zA-Z_-]+)$/.exec(pathPart);
    if (match) {
      return { name: "server", id: decodeURIComponent(match[1]), params };
    }
    return { name: "servers", params };
  }

  function describeState(effectiveState) {
    switch (effectiveState) {
      case "online":
        return { label: "Online", icon: "●", tone: "ok" };
      case "starting":
        return { label: "Starting", icon: "◌", tone: "info" };
      case "stopping":
        return { label: "Stopping", icon: "◌", tone: "warn" };
      case "failed":
        return { label: "Failed", icon: "✕", tone: "err" };
      case "offline":
        return { label: "Offline", icon: "○", tone: "idle" };
      case "host_offline":
      default:
        return { label: "Host PC offline", icon: "⊘", tone: "idle" };
    }
  }

  function describeTransport(mode) {
    if (mode === "tailscale") return "Tailscale";
    if (mode === "radmin") return "Radmin VPN";
    return "Not configured";
  }

  /**
   * Compute the single truthful primary power action for a server dashboard.
   */
  function describePrimaryAction(server, activeCommand) {
    if (!server || !server.host_online || server.effective_state === "host_offline") {
      return {
        kind: "disabled",
        label: "Host PC offline",
        variant: "secondary",
        hint: "The host PC is not reachable right now. Ask the host to turn it on and open GTT Desktop.",
      };
    }

    const isHost = server.caller_role === "host";
    const isPowerCmd =
      activeCommand &&
      (activeCommand.kind === "start_server" || activeCommand.kind === "stop_server");

    if (isPowerCmd && activeCommand.status === "pending_approval") {
      return {
        kind: "pending_approval",
        label: "Waiting for host approval…",
        variant: "secondary",
        canDecide: isHost,
        commandId: activeCommand.id,
        hint: isHost
          ? "Approve or deny this start request here, or inside GTT Desktop."
          : "The host must approve your start request in GTT Desktop before the server launches.",
      };
    }

    if (isPowerCmd && (activeCommand.status === "queued" || activeCommand.status === "dispatched")) {
      return {
        kind: "disabled",
        label: activeCommand.kind === "stop_server" ? "Stopping…" : "Starting…",
        variant: "secondary",
        hint: "Waiting for the host PC to finish applying the command.",
      };
    }

    if (!server.can_control_power && !isHost) {
      return {
        kind: "none",
        label: null,
        variant: null,
        hint: "View-only access. Ask the host or a member with Starter access to start or stop this server.",
      };
    }

    if (server.effective_state === "starting") {
      return { kind: "disabled", label: "Starting…", variant: "secondary", hint: null };
    }
    if (server.effective_state === "stopping") {
      return { kind: "disabled", label: "Stopping…", variant: "secondary", hint: null };
    }
    if (server.effective_state === "online") {
      return {
        kind: "stop",
        label: "Stop Server",
        variant: "danger",
        hint: "Saves the world and shuts down the server gracefully.",
      };
    }

    const needsApproval = !isHost && server.approval_mode === "host_approval_required";
    const gameName =
      server.game_profile_id === "tmodloader"
        ? "tModLoader"
        : server.game_profile_id === "terraria"
          ? "Terraria"
          : "Minecraft";
    return {
      kind: "start",
      label: needsApproval ? "Request Start" : "Start Server",
      variant: "accent",
      hint: needsApproval
        ? "Sends a start request to the host for approval."
        : `Starts the ${gameName} server on the host PC.`,
    };
  }

  /**
   * Build structured connection guidance for the active overlay transport.
   * Never includes or asks for a Radmin room password or Terraria server password.
   */
  function describeConnectSteps(server) {
    const connect = (server && server.connect) || {};
    const mode = connect.transport_mode || "none";
    const isTModLoader = Boolean(server && server.game_profile_id === "tmodloader");
    const isTerraria = Boolean(
      server && (server.game_profile_id === "terraria" || server.game_profile_id === "tmodloader")
    );
    const port = connect.overlay_port || (isTerraria ? 7777 : 25565);
    const magicDnsAddress = connect.overlay_dns_name ? `${connect.overlay_dns_name}:${port}` : null;
    const gameStep = isTModLoader
      ? "In tModLoader, open Multiplayer, then Join via IP, enter the Server IP and Port below, and enter the host's server password if one is set (required mods sync automatically)."
      : isTerraria
        ? "In Terraria, open Multiplayer, then Join via IP, enter the Server IP and Port below, and enter the host's server password if one is set."
        : "In Minecraft: Java Edition, open Multiplayer, then Direct Connection, and paste the server address below.";
    const terrariaPasswordNotice = isTerraria ? TERRARIA_PASSWORD_NOTICE : null;

    if (mode === "tailscale") {
      return {
        mode: "tailscale",
        isTerraria,
        title: "Connect via Tailscale Node Sharing",
        displayAddress: connect.display_address || null,
        overlayHost: connect.overlay_host || null,
        overlayPort: connect.overlay_port || (connect.overlay_host ? port : null),
        magicDnsAddress,
        radminNetworkName: null,
        includesPasswordField: false,
        passwordNotice: null,
        terrariaPasswordNotice,
        securityNote: connect.security_note || "",
        steps: [
          "Install Tailscale and sign in to your own Tailscale account.",
          "Click Get Tailscale Share Link below (or ask the host to share this PC from their Tailscale Admin Console).",
          gameStep,
        ],
      };
    }

    if (mode === "radmin") {
      return {
        mode: "radmin",
        isTerraria,
        title: "Connect via Radmin VPN (Windows)",
        displayAddress: connect.display_address || null,
        overlayHost: connect.overlay_host || null,
        overlayPort: connect.overlay_port || (connect.overlay_host ? port : null),
        magicDnsAddress: null,
        radminNetworkName: connect.radmin_network_name || null,
        includesPasswordField: false,
        passwordNotice: RADMIN_PASSWORD_NOTICE,
        terrariaPasswordNotice,
        securityNote: connect.security_note || "",
        steps: [
          "Install and open Radmin VPN on Windows.",
          "Open Network, then Join Network, and enter the room name below. Ask the host directly for the room password. It is never stored on this server.",
          gameStep,
        ],
      };
    }

    return {
      mode: "none",
      isTerraria,
      title: "Connection Not Configured",
      displayAddress: null,
      overlayHost: null,
      overlayPort: null,
      magicDnsAddress: null,
      radminNetworkName: null,
      includesPasswordField: false,
      passwordNotice: null,
      terrariaPasswordNotice,
      securityNote: connect.security_note || "",
      steps: ["The host has not enabled Tailscale Node Sharing or Radmin VPN for this server yet."],
    };
  }

  const DEFAULT_MINECRAFT_PROPERTIES = {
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
  };

  const MINECRAFT_PRESETS = {
    smp: {
      ...DEFAULT_MINECRAFT_PROPERTIES,
      motd: "Friends Survival SMP",
      white_list: true,
      enforce_whitelist: true,
    },
    creative: {
      ...DEFAULT_MINECRAFT_PROPERTIES,
      motd: "Friends Creative Build",
      max_players: 10,
      difficulty: "peaceful",
      gamemode: "creative",
      force_gamemode: true,
      pvp: false,
      allow_flight: true,
      enable_command_block: true,
      spawn_protection: 0,
      level_type: "minecraft:flat",
      generate_structures: false,
      spawn_monsters: false,
      view_distance: 12,
      simulation_distance: 8,
      white_list: true,
      enforce_whitelist: true,
    },
    hardcore: {
      ...DEFAULT_MINECRAFT_PROPERTIES,
      motd: "Hardcore Survival Challenge",
      max_players: 10,
      difficulty: "hard",
      hardcore: true,
      force_gamemode: true,
      white_list: true,
      enforce_whitelist: true,
    },
    defaults: { ...DEFAULT_MINECRAFT_PROPERTIES },
  };

  const DEFAULT_TERRARIA_PROPERTIES = {
    world_name: "GTTWorld",
    world_size: "medium",
    difficulty: "classic",
    max_players: 8,
    motd: "A GTT Managed Terraria Server",
    seed: "",
    secure: true,
    language: "en-US",
    npc_stream: 60,
    slow_liquids: false,
  };

  const TERRARIA_PRESETS = {
    classic_coop: {
      ...DEFAULT_TERRARIA_PROPERTIES,
      motd: "Friends Terraria Co-op",
      difficulty: "classic",
      world_size: "medium",
    },
    expert_coop: {
      ...DEFAULT_TERRARIA_PROPERTIES,
      motd: "Expert Boss Rush",
      difficulty: "expert",
      world_size: "medium",
    },
    master: {
      ...DEFAULT_TERRARIA_PROPERTIES,
      motd: "Master Mode Challenge",
      difficulty: "master",
      world_size: "large",
    },
    journey: {
      ...DEFAULT_TERRARIA_PROPERTIES,
      motd: "Journey Sandbox",
      difficulty: "journey",
      world_size: "medium",
    },
  };

  function isValidMinecraftUsername(raw) {
    return typeof raw === "string" && /^[A-Za-z0-9_]{3,16}$/.test(raw);
  }

  function isValidTerrariaWorldName(raw) {
    return (
      typeof raw === "string" &&
      raw.length >= 1 &&
      raw.length <= 32 &&
      /^[A-Za-z0-9 _-]+$/.test(raw) &&
      /[A-Za-z0-9]/.test(raw) &&
      !raw.includes("..")
    );
  }

  function canOperateServer(server) {
    if (!server) return false;
    return server.caller_role === "host" || server.caller_role === "operator" || server.can_operate === true;
  }

  function formatTimestamp(iso) {
    if (!iso) return "Never";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "Unknown";
    return d.toLocaleString();
  }

  const pureExports = {
    TAILSCALE_INVITE_PREFIX,
    REVOCATION_NOTICE,
    RADMIN_PASSWORD_NOTICE,
    TERRARIA_PASSWORD_NOTICE,
    TAILSCALE_MANUAL_INVITE_NOTICE,
    PLAYER_COUNT_LABEL,
    DEFAULT_MINECRAFT_PROPERTIES,
    MINECRAFT_PRESETS,
    DEFAULT_TERRARIA_PROPERTIES,
    TERRARIA_PRESETS,
    isSafeTailscaleInviteUrl,
    isValidMinecraftUsername,
    isValidTerrariaWorldName,
    canOperateServer,
    parseRoute,
    describeState,
    describeTransport,
    describePrimaryAction,
    describeConnectSteps,
    formatTimestamp,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = pureExports;
    return;
  }

  // --- Browser SPA runtime ---
  const doc = root.document;
  const api = root.GttPanelApi;

  const state = {
    config: { dev_auth: false, heartbeat_stale_seconds: 30 },
    me: null,
    servers: [],
    currentServer: null,
    currentMembers: [],
    activeTab: "overview",
    operatorSubTab: "properties",
    showHostSetup: false,
    activePowerCmd: null,
    inviteCmdState: null, // { status, message, url }
    operatorState: null, // { tone, message, logs }
    createdAgentSecret: null, // { id, label, agent_token } shown once
    createdServerInvite: null, // { id, secret, granted_role, max_claims, expires_at } shown once
    pollTimer: null,
    routeKey: "",
  };

  function el(tag, className, text) {
    const node = doc.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function showBanner(message, tone) {
    const region = doc.getElementById("panel-live-region");
    if (!region) return;
    clear(region);
    if (!message) return;
    const box = el("div", `banner banner--${tone || "info"}`, message);
    box.setAttribute("role", tone === "err" ? "alert" : "status");
    region.appendChild(box);
  }

  async function copyText(value, label) {
    try {
      await root.navigator.clipboard.writeText(value);
      showBanner(`Copied ${label} to clipboard.`, "ok");
    } catch (_) {
      showBanner(`Could not copy ${label} automatically; select and copy the field manually.`, "warn");
    }
  }

  function makePill(text, tone, icon) {
    const span = el("span", `pill pill--${tone || "idle"}`);
    if (icon) {
      const i = el("span", null, icon);
      i.setAttribute("aria-hidden", "true");
      span.appendChild(i);
    }
    span.appendChild(doc.createTextNode(text));
    return span;
  }

  function makeCopyRow(value, ariaLabel, copyLabel) {
    const row = el("div", "copy-row");
    const input = el("input", "input mono");
    input.type = "text";
    input.readOnly = true;
    input.value = value;
    input.setAttribute("aria-label", ariaLabel);
    const btn = el("button", "btn btn--secondary btn--sm", "Copy");
    btn.type = "button";
    btn.addEventListener("click", () => copyText(value, copyLabel || ariaLabel));
    row.append(input, btn);
    return row;
  }

  function makeField(id, labelText, control) {
    const wrap = el("div", "field");
    const label = el("label", "field__label", labelText);
    label.setAttribute("for", id);
    control.id = id;
    wrap.append(label, control);
    return wrap;
  }

  function initTheme() {
    const select = doc.getElementById("theme-select");
    if (!select) return;
    let saved = "system";
    try {
      saved = root.sessionStorage.getItem(THEME_STORAGE_KEY) || "system";
    } catch (_) {
      saved = "system";
    }
    applyTheme(saved);
    select.value = saved;
    select.addEventListener("change", () => {
      const val = select.value;
      applyTheme(val);
      try {
        root.sessionStorage.setItem(THEME_STORAGE_KEY, val);
      } catch (_) {
        // Ignore storage restrictions.
      }
    });
  }

  function applyTheme(mode) {
    if (mode === "light" || mode === "dark") {
      doc.documentElement.setAttribute("data-theme", mode);
    } else {
      doc.documentElement.removeAttribute("data-theme");
    }
  }

  function syncChrome(routeName) {
    const nav = doc.getElementById("panel-nav");
    const badge = doc.getElementById("user-badge");
    const signOut = doc.getElementById("btn-sign-out");
    const signedIn = Boolean(api.getToken() && state.me);

    if (nav) nav.hidden = !signedIn;
    if (signOut) signOut.hidden = !signedIn;
    if (badge) {
      badge.hidden = !signedIn;
      if (signedIn) {
        const user = state.me.user || state.me;
        const name = user.display_name || user.username || (user.id ? String(user.id).slice(0, 8) : "Signed in");
        badge.textContent = name;
      }
    }

    const links = doc.querySelectorAll(".nav-link");
    for (const link of links) {
      const isMatch = link.getAttribute("data-route") === routeName;
      link.classList.toggle("nav-link--active", isMatch);
      if (isMatch) {
        link.setAttribute("aria-current", "page");
      } else {
        link.removeAttribute("aria-current");
      }
    }
  }

  function stopPolling() {
    if (state.pollTimer !== null) {
      root.clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  function handleAuthError(err) {
    if (err && err.status === 401) {
      api.setToken(null);
      state.me = null;
      stopPolling();
      showBanner("Your session expired. Please sign in again.", "warn");
      root.location.hash = "#/login";
      return true;
    }
    return false;
  }

  // --- Views ---

  function renderLogin(mount) {
    clear(mount);
    const card = el("section", "card card--narrow");
    card.append(
      el("h1", "h1", "Sign in to GTT Shared Servers"),
      el(
        "p",
        "muted",
        "View status, request server starts, and grab Tailscale or Radmin VPN connection details for friend-hosted Minecraft and Terraria servers."
      )
    );

    if (state.config && state.config.dev_auth === true) {
      const devNote = el(
        "div",
        "callout",
        "Local development login is enabled on this debug control plane (GTT_DEV_AUTH=1). It is never compiled into release builds."
      );
      const devForm = el("form");
      const userInput = el("input", "input");
      userInput.type = "text";
      userInput.required = true;
      userInput.maxLength = 64;
      userInput.placeholder = "e.g. alex";
      userInput.autocomplete = "username";
      devForm.appendChild(makeField("login-dev-user", "Display name (local dev)", userInput));

      const btn = el("button", "btn btn--primary", "Continue with Local Dev Account");
      btn.type = "submit";
      devForm.appendChild(btn);

      devForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        btn.disabled = true;
        try {
          const res = await api.devLogin(userInput.value.trim());
          api.setToken(res.access_token);
          state.me = res.user ? { user: res.user } : await api.getMe();
          showBanner("Signed in.", "ok");
          root.location.hash = "#/servers";
        } catch (err) {
          showBanner(err.message, "err");
        } finally {
          btn.disabled = false;
        }
      });

      card.append(devNote, devForm, el("hr", "divider"));
    }

    const oidcTitle = el("h2", "h3", "OIDC / PKCE S256 Sign-In");
    const oidcText = el(
      "p",
      "muted",
      "Configure your identity provider redirect URI to this panel and exchange the authorization code + PKCE S256 verifier via POST /v1/auth/exchange."
    );
    const details = el("details");
    const summary = el("summary", "caption", "Manual OIDC code exchange (advanced)");
    const oidcForm = el("form");
    const codeIn = el("input", "input");
    codeIn.required = true;
    const verifierIn = el("input", "input");
    verifierIn.required = true;
    const redirectIn = el("input", "input");
    redirectIn.type = "url";
    redirectIn.value = root.location.origin + "/";
    redirectIn.required = true;
    const oidcBtn = el("button", "btn btn--secondary", "Exchange Authorization Code");
    oidcBtn.type = "submit";
    oidcForm.append(
      makeField("oidc-code", "Authorization code", codeIn),
      makeField("oidc-verifier", "PKCE S256 code verifier", verifierIn),
      makeField("oidc-redirect", "Redirect URI", redirectIn),
      oidcBtn
    );
    oidcForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      oidcBtn.disabled = true;
      try {
        const res = await api.exchangeOidc({
          code: codeIn.value.trim(),
          code_verifier: verifierIn.value.trim(),
          redirect_uri: redirectIn.value.trim(),
        });
        api.setToken(res.access_token);
        state.me = await api.getMe();
        showBanner("Signed in via OIDC.", "ok");
        root.location.hash = "#/servers";
      } catch (err) {
        showBanner(err.message, "err");
      } finally {
        oidcBtn.disabled = false;
      }
    });
    details.append(summary, oidcForm);

    card.append(oidcTitle, oidcText, details);
    mount.appendChild(card);
  }

  function renderJoin(mount) {
    clear(mount);
    const card = el("section", "card card--narrow");
    card.append(
      el("h1", "h1", "Claim a Server Invite"),
      el(
        "p",
        "muted",
        "Paste the invite code your friend generated in their server's Settings & Access tab (starts with gtt_sinv_)."
      )
    );

    const form = el("form");
    const secretIn = el("input", "input mono");
    secretIn.type = "text";
    secretIn.required = true;
    secretIn.autocomplete = "off";
    secretIn.placeholder = "gtt_sinv_...";
    form.appendChild(makeField("join-secret", "Invite code", secretIn));

    const btn = el("button", "btn btn--primary", "Join Server");
    btn.type = "submit";
    form.appendChild(btn);

    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      btn.disabled = true;
      try {
        const srv = await api.claimInvite(secretIn.value.trim());
        secretIn.value = "";
        showBanner(`Joined "${srv.display_name}".`, "ok");
        root.location.hash = `#/server/${encodeURIComponent(srv.id)}`;
      } catch (err) {
        if (!handleAuthError(err)) showBanner(err.message, "err");
      } finally {
        btn.disabled = false;
      }
    });

    card.appendChild(form);
    mount.appendChild(card);
  }

  function renderServers(mount) {
    clear(mount);

    const head = el("div", "page-head");
    const titles = el("div");
    titles.append(
      el("h1", "h1", "My Servers"),
      el("p", "muted", "Servers you host or were invited to join.")
    );
    const actions = el("div", "row-actions");
    const showDrawer = state.showHostSetup || !state.servers.length || Boolean(state.createdAgentSecret);
    if (state.servers.length) {
      const hostToggleBtn = el(
        "button",
        showDrawer ? "btn btn--secondary" : "btn btn--primary",
        showDrawer ? "Hide Host Setup" : "+ Host a Server"
      );
      hostToggleBtn.type = "button";
      hostToggleBtn.addEventListener("click", () => {
        state.showHostSetup = !showDrawer;
        renderServers(mount);
      });
      actions.appendChild(hostToggleBtn);
    }
    const joinLink = el("a", "btn btn--secondary", "Claim Invite");
    joinLink.href = "#/join";
    const refreshBtn = el("button", "btn btn--secondary", "Refresh");
    refreshBtn.type = "button";
    refreshBtn.addEventListener("click", () => loadServers(false));
    actions.append(joinLink, refreshBtn);
    head.append(titles, actions);
    mount.appendChild(head);

    if (!state.servers.length) {
      const empty = el("section", "card");
      empty.append(
        el("h2", "h3", "No servers yet"),
        el(
          "p",
          "muted",
          "Claim an invite from a friend, or pair your own PC below to publish a Minecraft: Java Edition or Terraria server."
        )
      );
      mount.appendChild(empty);
    } else {
      const grid = el("div", "grid-servers");
      for (const srv of state.servers) {
        const card = el("a", "server-card");
        card.href = `#/server/${encodeURIComponent(srv.id)}`;

        const top = el("div", "card__head");
        top.appendChild(el("strong", "h3", srv.display_name));
        const st = describeState(srv.effective_state);
        top.appendChild(makePill(st.label, st.tone, st.icon));

        const pills = el("div", "row-actions");
        pills.append(
          makePill(describeTransport(srv.connect && srv.connect.transport_mode), "info"),
          makePill(`Role: ${srv.caller_role}`, "idle")
        );

        const meta = el("div", "server-card__meta");
        const ver = srv.server_version ? `${srv.game_profile_id} ${srv.server_version}` : srv.game_profile_id;
        meta.append(
          el("span", null, ver),
          el("span", null, `· Host: ${srv.host_label}`),
          el("span", null, `· ${srv.player_count}/${srv.max_players} players (${PLAYER_COUNT_LABEL})`)
        );

        card.append(top, pills, meta);
        grid.appendChild(card);
      }
      mount.appendChild(grid);
    }

    // Host-only pairing & registration drawer (collapsed by default once servers exist)
    if (!showDrawer) return;

    const hostCard = el("section", "card drawer-card");
    hostCard.setAttribute("aria-label", "Pair New PC and Register Server");
    const hostHead = el("div", "card__head");
    hostHead.appendChild(el("h2", "h2", "Host a Server on Your PC"));
    if (state.servers.length) {
      const closeBtn = el("button", "btn btn--secondary btn--sm", "Close");
      closeBtn.type = "button";
      closeBtn.addEventListener("click", () => {
        state.showHostSetup = false;
        renderServers(mount);
      });
      hostHead.appendChild(closeBtn);
    }
    hostCard.append(
      hostHead,
      el(
        "p",
        "muted",
        "Step 1 registers your PC and returns a one-time gtt_ha_ token to paste into Shared Hosting in GTT Desktop. Step 2 creates the shared server card."
      )
    );

    if (state.createdAgentSecret) {
      const box = el("div", "secret-box");
      box.append(
        el("strong", null, `Host PC "${state.createdAgentSecret.label}" registered. Copy this token once:`),
        el("p", "caption", "This token is hashed on the server and cannot be displayed again. Paste it into GTT Desktop."),
        makeCopyRow(state.createdAgentSecret.agent_token, "Host agent token", "host agent token"),
        el("p", "caption", `Host Agent UUID: ${state.createdAgentSecret.id}`)
      );
      const dismiss = el("button", "btn btn--secondary btn--sm", "Dismiss token");
      dismiss.type = "button";
      dismiss.addEventListener("click", () => {
        state.createdAgentSecret = null;
        renderServers(mount);
      });
      box.appendChild(dismiss);
      hostCard.appendChild(box);
    }

    const two = el("div", "grid-two");

    // Step 1: Register host PC
    const agentForm = el("form");
    agentForm.appendChild(el("h3", "h3", "1. Pair New PC"));
    const labelIn = el("input", "input");
    labelIn.required = true;
    labelIn.maxLength = 64;
    labelIn.placeholder = "e.g. Chris Gaming PC";
    const osSel = el("select", "select");
    for (const [val, text] of [
      ["windows", "Windows"],
      ["linux", "Linux"],
      ["macos", "macOS"],
    ]) {
      const opt = el("option", null, text);
      opt.value = val;
      osSel.appendChild(opt);
    }
    const agentBtn = el("button", "btn btn--primary", "Register PC");
    agentBtn.type = "submit";
    agentForm.append(
      makeField("agent-label", "PC label", labelIn),
      makeField("agent-os", "Operating system", osSel),
      agentBtn
    );

    // Step 2: Register server
    const srvForm = el("form");
    srvForm.appendChild(el("h3", "h3", "2. Register Shared Server"));
    const agentIdIn = el("input", "input mono");
    agentIdIn.required = true;
    agentIdIn.placeholder = "Host Agent UUID from step 1";
    if (state.createdAgentSecret) agentIdIn.value = state.createdAgentSecret.id;
    const gameSel = el("select", "select");
    for (const [val, text] of [
      ["minecraft-java", "Minecraft: Java Edition"],
      ["terraria", "Terraria (Vanilla)"],
      ["tmodloader", "Terraria (tModLoader / Modded)"],
    ]) {
      const opt = el("option", null, text);
      opt.value = val;
      gameSel.appendChild(opt);
    }
    const nameIn = el("input", "input");
    nameIn.required = true;
    nameIn.maxLength = 64;
    nameIn.placeholder = "e.g. Friday Survival SMP";
    const slugIn = el("input", "input mono");
    slugIn.required = true;
    slugIn.value = "minecraft-java";
    slugIn.pattern = "^[a-z][a-z0-9-]{0,31}$";
    const transportSel = el("select", "select");
    for (const [val, text] of [
      ["tailscale", "Tailscale Node Sharing (Recommended)"],
      ["radmin", "Radmin VPN (Windows Manual)"],
    ]) {
      const opt = el("option", null, text);
      opt.value = val;
      transportSel.appendChild(opt);
    }
    const approvalSel = el("select", "select");
    for (const [val, text] of [
      ["host_approval_required", "Require my approval for friend starts (Default)"],
      ["auto_for_starters", "Allow Starters to start automatically"],
    ]) {
      const opt = el("option", null, text);
      opt.value = val;
      approvalSel.appendChild(opt);
    }
    const radminIn = el("input", "input");
    radminIn.maxLength = 64;
    radminIn.placeholder = "Optional Radmin room name (never a password)";
    const maxIn = el("input", "input");
    maxIn.type = "number";
    maxIn.min = "1";
    maxIn.max = "100";
    maxIn.value = "20";
    const idleIn = el("input", "input");
    idleIn.type = "number";
    idleIn.min = "1";
    idleIn.max = "240";
    idleIn.value = "15";

    gameSel.addEventListener("change", () => {
      const isTml = gameSel.value === "tmodloader";
      const isTer = gameSel.value === "terraria" || isTml;
      if (
        slugIn.value === "minecraft-java" ||
        slugIn.value === "terraria" ||
        slugIn.value === "tmodloader"
      ) {
        slugIn.value = isTml ? "tmodloader" : isTer ? "terraria" : "minecraft-java";
      }
      nameIn.placeholder = isTml
        ? "e.g. Calamity Co-op"
        : isTer
          ? "e.g. Boss Rush Co-op"
          : "e.g. Friday Survival SMP";
      maxIn.max = isTer ? "255" : "100";
      if (maxIn.value === "20" || maxIn.value === "8") {
        maxIn.value = isTer ? "8" : "20";
      }
    });

    const srvBtn = el("button", "btn btn--primary", "Create Shared Server");
    srvBtn.type = "submit";
    srvForm.append(
      makeField("srv-agent-id", "Host Agent UUID", agentIdIn),
      makeField("srv-game", "Game", gameSel),
      makeField("srv-name", "Display name", nameIn),
      makeField("srv-slug", "Local folder slug (lowercase, dashes)", slugIn),
      makeField("srv-transport", "Overlay transport", transportSel),
      makeField("srv-approval", "Remote start approval", approvalSel),
      makeField("srv-radmin", "Radmin network name (never password)", radminIn),
      makeField("srv-max", "Max players", maxIn),
      makeField("srv-idle", "Idle auto-stop (minutes)", idleIn),
      srvBtn
    );

    agentForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      agentBtn.disabled = true;
      try {
        const res = await api.registerHostAgent(labelIn.value.trim(), osSel.value);
        state.createdAgentSecret = res;
        labelIn.value = "";
        showBanner("Host PC registered. Copy the one-time token into GTT Desktop.", "ok");
        renderServers(mount);
      } catch (err) {
        if (!handleAuthError(err)) showBanner(err.message, "err");
      } finally {
        agentBtn.disabled = false;
      }
    });

    srvForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      srvBtn.disabled = true;
      try {
        const payload = {
          host_agent_id: agentIdIn.value.trim(),
          slug: slugIn.value.trim(),
          display_name: nameIn.value.trim(),
          game_profile_id: gameSel.value,
          transport_mode: transportSel.value,
          approval_mode: approvalSel.value,
          max_players: Number(
            maxIn.value ||
              (gameSel.value === "terraria" || gameSel.value === "tmodloader" ? 8 : 20)
          ),
          idle_shutdown_minutes: Number(idleIn.value || 15),
        };
        if (radminIn.value.trim()) {
          payload.radmin_network_name = radminIn.value.trim();
        }
        const created = await api.createServer(payload);
        showBanner(`Created "${created.display_name}".`, "ok");
        root.location.hash = `#/server/${encodeURIComponent(created.id)}`;
      } catch (err) {
        if (!handleAuthError(err)) showBanner(err.message, "err");
      } finally {
        srvBtn.disabled = false;
      }
    });

    two.append(agentForm, srvForm);
    hostCard.appendChild(two);
    mount.appendChild(hostCard);
  }

  function renderServerDashboard(mount) {
    clear(mount);
    const srv = state.currentServer;
    if (!srv) {
      const card = el("section", "card card--narrow");
      card.append(
        el("h1", "h1", "Server not found"),
        el("p", "muted", "This server does not exist or you do not have access.")
      );
      const back = el("a", "btn btn--secondary", "Back to My Servers");
      back.href = "#/servers";
      card.appendChild(back);
      mount.appendChild(card);
      return;
    }

    const isHost = srv.caller_role === "host";
    const canOperate = canOperateServer(srv);
    const backRow = el("div", "field");
    const backLink = el("a", "nav-link", "Back to My Servers");
    backLink.href = "#/servers";
    backRow.appendChild(backLink);
    mount.appendChild(backRow);

    // Status hero
    const hero = el("section", "hero");
    hero.setAttribute("aria-label", "Server status");
    const left = el("div");
    const titleRow = el("div", "hero__title-row");
    const st = describeState(srv.effective_state);
    titleRow.append(
      el("h1", "h1", srv.display_name),
      makePill(st.label, st.tone, st.icon),
      makePill(describeTransport(srv.connect && srv.connect.transport_mode), "info")
    );
    left.append(
      titleRow,
      el("p", "muted", `Host PC: ${srv.host_label} (${srv.host_os_family}) · Your role: ${srv.caller_role}`)
    );
    if (srv.status_message) {
      left.appendChild(el("p", "caption", srv.status_message));
    }

    const right = el("div", "hero__actions");
    const primary = describePrimaryAction(srv, state.activePowerCmd);
    if (primary.kind === "pending_approval") {
      const waitBtn = el("button", "btn btn--secondary btn--lg", primary.label);
      waitBtn.disabled = true;
      right.appendChild(waitBtn);
      if (primary.canDecide) {
        const approveBtn = el("button", "btn btn--primary", "Approve");
        approveBtn.type = "button";
        approveBtn.addEventListener("click", () => decidePowerCommand(srv.id, primary.commandId, true));
        const denyBtn = el("button", "btn btn--secondary", "Deny");
        denyBtn.type = "button";
        denyBtn.addEventListener("click", () => decidePowerCommand(srv.id, primary.commandId, false));
        right.append(approveBtn, denyBtn);
      }
    } else if (primary.kind === "start" || primary.kind === "stop") {
      const btn = el("button", `btn btn--${primary.variant} btn--lg`, primary.label);
      btn.type = "button";
      btn.addEventListener("click", () => {
        if (primary.kind === "stop") {
          const ok = root.confirm(
            `Stop "${srv.display_name}"? Active players will be disconnected after the world saves.`
          );
          if (!ok) return;
          triggerPowerCommand(srv.id, "stop_server");
        } else {
          triggerPowerCommand(srv.id, "start_server");
        }
      });
      right.appendChild(btn);
    } else if (primary.kind === "disabled") {
      const btn = el("button", "btn btn--secondary btn--lg", primary.label);
      btn.disabled = true;
      right.appendChild(btn);
    }
    if (primary.hint) {
      left.appendChild(el("p", "caption", primary.hint));
    }

    hero.append(left, right);
    mount.appendChild(hero);

    // Tabs (Operator Controls visible to host + operator; Settings & Access visible to host only)
    if (isHost || canOperate) {
      const tabs = el("div", "tabs");
      tabs.setAttribute("role", "tablist");
      const tabSpecs = [["overview", "Overview & Connect"]];
      if (canOperate) tabSpecs.push(["operator", "Operator Controls"]);
      if (isHost) tabSpecs.push(["settings", "Settings & Access"]);
      for (const [id, label] of tabSpecs) {
        const t = el("button", "tab-btn", label);
        t.type = "button";
        t.setAttribute("role", "tab");
        t.setAttribute("aria-selected", String(state.activeTab === id));
        t.addEventListener("click", async () => {
          state.activeTab = id;
          if (id === "settings") {
            await loadMembers(srv.id);
          }
          renderServerDashboard(mount);
          if (
            id === "operator" &&
            srv.host_online &&
            (!state.operatorState || !state.operatorState.settingsLoaded)
          ) {
            const cfgName =
              srv.game_profile_id === "terraria" || srv.game_profile_id === "tmodloader"
                ? "serverconfig.txt"
                : "server.properties";
            runOperatorCommand(srv.id, "fetch_settings", undefined, `Load current ${cfgName}`);
          }
        });
        tabs.appendChild(t);
      }
      mount.appendChild(tabs);
    }

    if (state.activeTab === "operator" && canOperate) {
      renderServerOperatorTab(mount, srv);
      return;
    }

    if (state.activeTab === "settings" && isHost) {
      renderServerSettingsTab(mount, srv);
      return;
    }

    // Details strip
    const strip = el("section", "details-strip");
    strip.setAttribute("aria-label", "Server details");
    const stats = [
      ["Game & Version", srv.server_version ? `${srv.game_profile_id} ${srv.server_version}` : srv.game_profile_id],
      [`Players (${PLAYER_COUNT_LABEL})`, `${srv.player_count} / ${srv.max_players}`],
      ["Idle Auto-Stop", `${srv.idle_shutdown_minutes} min`],
      ["Last Heartbeat", formatTimestamp(srv.last_status_at)],
    ];
    for (const [k, v] of stats) {
      const box = el("div", "stat");
      box.append(el("span", "stat__label", k), el("span", "stat__value", v));
      strip.appendChild(box);
    }
    mount.appendChild(strip);

    // Connect card
    const guide = describeConnectSteps(srv);
    const conn = el("section", "card");
    conn.setAttribute("aria-label", "Connection instructions");
    conn.appendChild(el("h2", "h2", guide.title));

    const ol = el("ol", "steps");
    for (const stepText of guide.steps) {
      ol.appendChild(el("li", null, stepText));
    }
    conn.appendChild(ol);

    if (guide.mode === "tailscale") {
      const tsRow = el("div", "field row-actions");
      const mintBtn = el("button", "btn btn--primary", "Get Tailscale Share Link");
      mintBtn.type = "button";
      mintBtn.disabled = !srv.host_online;
      mintBtn.addEventListener("click", () => requestTailscaleInvite(srv.id));
      const dlLink = el("a", "btn btn--secondary", "Download Tailscale");
      dlLink.href = "https://tailscale.com/download";
      dlLink.target = "_blank";
      dlLink.rel = "noopener noreferrer";
      tsRow.append(mintBtn, dlLink);
      conn.appendChild(tsRow);

      if (state.inviteCmdState) {
        if (state.inviteCmdState.url) {
          const box = el("div", "secret-box");
          box.append(
            el("strong", null, "One-time Tailscale share link (shown once):"),
            el(
              "p",
              "caption",
              "This link has been removed from control-plane RAM. Open it while signed into Tailscale to accept access (exit-node routing is disabled)."
            ),
            makeCopyRow(state.inviteCmdState.url, "Tailscale share link", "Tailscale share link")
          );
          const dismiss = el("button", "btn btn--secondary btn--sm", "Dismiss");
          dismiss.type = "button";
          dismiss.addEventListener("click", () => {
            state.inviteCmdState = null;
            renderServerDashboard(mount);
          });
          box.appendChild(dismiss);
          conn.appendChild(box);
        } else if (state.inviteCmdState.message) {
          conn.appendChild(
            el(
              "div",
              `banner banner--${state.inviteCmdState.tone || "info"}`,
              state.inviteCmdState.message
            )
          );
        }
      }
    }

    if (guide.mode === "radmin") {
      if (guide.radminNetworkName) {
        const netField = el("div", "field");
        netField.append(
          el("span", "field__label", "Radmin VPN Network Name"),
          makeCopyRow(guide.radminNetworkName, "Radmin VPN network name", "Radmin network name")
        );
        conn.appendChild(netField);
      } else {
        conn.appendChild(
          el("p", "muted", "The host has not entered a Radmin VPN network name yet. Ask them directly.")
        );
      }
      if (guide.passwordNotice) {
        conn.appendChild(el("div", "banner banner--info", guide.passwordNotice));
      }
    }

    if (guide.mode === "tailscale" || guide.mode === "radmin") {
      if (guide.isTerraria && guide.overlayHost && guide.overlayPort) {
        const ipField = el("div", "field");
        ipField.append(
          el("span", "field__label", "Terraria Server IP (Join via IP)"),
          makeCopyRow(guide.overlayHost, "Terraria server IP", "Terraria server IP")
        );
        const portField = el("div", "field");
        portField.append(
          el("span", "field__label", "Terraria Server Port"),
          makeCopyRow(String(guide.overlayPort), "Terraria server port", "Terraria server port")
        );
        conn.append(ipField, portField);
      }
      if (guide.displayAddress) {
        const addrField = el("div", "field");
        const addrLabel = guide.isTerraria ? "Full Address (IP:Port)" : "Minecraft Server Address";
        addrField.append(
          el("span", "field__label", addrLabel),
          makeCopyRow(guide.displayAddress, addrLabel, "server address")
        );
        conn.appendChild(addrField);
      } else {
        conn.appendChild(
          el("p", "muted", "Server overlay address will appear here once the host starts the server.")
        );
      }
      if (guide.magicDnsAddress) {
        const dnsField = el("div", "field");
        dnsField.append(
          el("span", "field__label", "MagicDNS Address (optional)"),
          makeCopyRow(guide.magicDnsAddress, "MagicDNS server address", "MagicDNS address")
        );
        conn.appendChild(dnsField);
      }
      if (guide.terrariaPasswordNotice) {
        conn.appendChild(el("div", "banner banner--info", guide.terrariaPasswordNotice));
      }
    }

    if (guide.securityNote) {
      const note = el("div", "callout", guide.securityNote);
      note.setAttribute("role", "note");
      conn.appendChild(note);
    }

    mount.appendChild(conn);
  }

  function renderServerOperatorTab(mount, srv) {
    const online = Boolean(srv.host_online);
    const isTerraria =
      srv.game_profile_id === "terraria" || srv.game_profile_id === "tmodloader";

    if (state.operatorState && state.operatorState.message) {
      mount.appendChild(
        el("div", `banner banner--${state.operatorState.tone || "info"}`, state.operatorState.message)
      );
    }

    // Segmented sub-tab navigation keeps Operator Controls focused and scannable.
    const subTabs = el("div", "subtabs");
    subTabs.setAttribute("role", "tablist");
    subTabs.setAttribute("aria-label", "Operator control sections");
    for (const [id, label] of [
      ["properties", isTerraria ? "Terraria Config" : "Server Properties"],
      ["tools", isTerraria ? "World Backups" : "Backups & Whitelist"],
      ["logs", "Live Logs"],
    ]) {
      const btn = el("button", "subtab-btn", label);
      btn.type = "button";
      btn.setAttribute("role", "tab");
      btn.setAttribute("aria-selected", state.operatorSubTab === id ? "true" : "false");
      btn.addEventListener("click", () => {
        state.operatorSubTab = id;
        renderServerDashboard(mount);
      });
      subTabs.appendChild(btn);
    }
    mount.appendChild(subTabs);

    if (state.operatorSubTab === "tools") {
      // World backup + game-specific access controls
      const bkpCard = el("section", "card");
      bkpCard.setAttribute("aria-label", "World backups");
      const bkpHead = el("div", "card__head");
      const bkpBtn = el("button", "btn btn--primary", "Create World Backup");
      bkpBtn.type = "button";
      bkpBtn.disabled = !online;
      bkpBtn.addEventListener("click", () => runOperatorCommand(srv.id, "create_backup", undefined, "World backup"));
      bkpHead.append(el("h2", "h2", "World Backup"), bkpBtn);
      bkpCard.append(
        bkpHead,
        el(
          "p",
          "muted",
          "Creates a bounded local world backup on the host PC. World archives stay on the host PC and are never uploaded."
        )
      );
      mount.appendChild(bkpCard);

      if (isTerraria) {
        const infoCard = el("section", "card");
        infoCard.setAttribute("aria-label", "Terraria access note");
        infoCard.append(
          el("h2", "h2", "Terraria Access Controls"),
          el(
            "p",
            "muted",
            "Terraria uses an optional host-local join password (stored only in the host's encrypted vault) and banlist.txt rather than a Minecraft whitelist. Manage join passwords or banlists directly in GTT Desktop."
          )
        );
        mount.appendChild(infoCard);
        return;
      }

      const wlCard = el("section", "card");
      wlCard.setAttribute("aria-label", "Minecraft whitelist commands");
      wlCard.append(
        el("h2", "h2", "Whitelist"),
        el("p", "muted", "Sends a validated whitelist add or remove command to the running Minecraft server.")
      );
      const wlIn = el("input", "input");
      wlIn.maxLength = 16;
      wlIn.placeholder = "Minecraft username (3-16 chars, A-Z, 0-9, _)";
      const wlField = makeField("op-wl-user", "Minecraft Username", wlIn);
      const wlActions = el("div", "row-actions");
      const addBtn = el("button", "btn btn--primary", "Add to Whitelist");
      addBtn.type = "button";
      addBtn.disabled = !online;
      addBtn.addEventListener("click", () => {
        const name = wlIn.value.trim();
        if (!isValidMinecraftUsername(name)) {
          showBanner("Minecraft usernames must be 3-16 characters (letters, digits, or underscore).", "err");
          return;
        }
        runOperatorCommand(srv.id, "whitelist_add", { username: name }, `Whitelist add ${name}`);
      });
      const rmBtn = el("button", "btn btn--secondary", "Remove from Whitelist");
      rmBtn.type = "button";
      rmBtn.disabled = !online;
      rmBtn.addEventListener("click", () => {
        const name = wlIn.value.trim();
        if (!isValidMinecraftUsername(name)) {
          showBanner("Minecraft usernames must be 3-16 characters (letters, digits, or underscore).", "err");
          return;
        }
        runOperatorCommand(srv.id, "whitelist_remove", { username: name }, `Whitelist remove ${name}`);
      });
      wlActions.append(addBtn, rmBtn);
      wlCard.append(wlField, wlActions);
      mount.appendChild(wlCard);
      return;
    }

    if (state.operatorSubTab === "logs") {
      const logCard = el("section", "card");
      logCard.setAttribute("aria-label", "Redacted server logs");
      const logHead = el("div", "card__head");
      const logBtn = el("button", "btn btn--primary btn--sm", "Fetch Recent Logs");
      logBtn.type = "button";
      logBtn.disabled = !online;
      logBtn.addEventListener("click", () =>
        runOperatorCommand(srv.id, "fetch_logs", { max_lines: 50 }, "Fetch redacted logs")
      );
      logHead.append(el("h2", "h2", "Recent Server Logs (IP-Redacted)"), logBtn);
      logCard.append(
        logHead,
        el(
          "p",
          "caption",
          "Fetched on demand from the host PC into control-plane RAM and cleared immediately after you view them. IP addresses and tokens are redacted."
        )
      );
      const logBox = el("pre", "log-box");
      const lines = state.operatorState && Array.isArray(state.operatorState.logs) ? state.operatorState.logs : [];
      logBox.textContent = lines.length
        ? lines.join("\n")
        : "(No log snapshot fetched yet. Click Fetch Recent Logs above.)";
      logCard.appendChild(logBox);
      mount.appendChild(logCard);
      return;
    }

    if (isTerraria) {
      const currentTerraria = {
        ...DEFAULT_TERRARIA_PROPERTIES,
        max_players: srv.max_players || 8,
        ...((state.operatorState && state.operatorState.terrariaSettings) || {}),
      };
      const tCard = el("section", "card");
      tCard.setAttribute("aria-label", "Terraria server configuration");
      const tHead = el("div", "card__head");
      const tLoadBtn = el("button", "btn btn--secondary btn--sm", "Load Current Config");
      tLoadBtn.type = "button";
      tLoadBtn.disabled = !online;
      tLoadBtn.addEventListener("click", () =>
        runOperatorCommand(srv.id, "fetch_settings", undefined, "Load current serverconfig.txt")
      );
      tHead.append(el("h2", "h2", "Terraria serverconfig.txt"), tLoadBtn);
      tCard.appendChild(tHead);

      const tPresets = el("div", "preset-bar");
      tPresets.appendChild(el("span", "preset-bar__label", "Presets"));
      for (const [key, label] of [
        ["classic_coop", "Classic Co-op"],
        ["expert_coop", "Expert Co-op"],
        ["master", "Master Challenge"],
        ["journey", "Journey Sandbox"],
      ]) {
        const pBtn = el("button", "btn btn--secondary btn--sm", label);
        pBtn.type = "button";
        pBtn.addEventListener("click", () => {
          const prev = state.operatorState || {};
          state.operatorState = {
            ...prev,
            tone: "info",
            message: `Loaded "${label}" preset. Click Apply Terraria Config to save on the host PC.`,
            terrariaSettings: {
              ...TERRARIA_PRESETS[key],
              world_name: currentTerraria.world_name || "GTTWorld",
              seed: currentTerraria.seed || "",
            },
            settingsLoaded: true,
          };
          renderServerDashboard(mount);
        });
        tPresets.appendChild(pBtn);
      }
      tCard.appendChild(tPresets);

      const tForm = el("form");
      const tGrid = el("div", "grid-form");
      const wnIn = el("input", "input");
      wnIn.maxLength = 32;
      wnIn.value = currentTerraria.world_name || "GTTWorld";
      const wsSel = el("select", "select");
      for (const [val, lbl] of [["small", "Small"], ["medium", "Medium"], ["large", "Large"]]) {
        const opt = el("option", null, lbl);
        opt.value = val;
        if (currentTerraria.world_size === val) opt.selected = true;
        wsSel.appendChild(opt);
      }
      const tdSel = el("select", "select");
      for (const [val, lbl] of [
        ["classic", "Classic"],
        ["expert", "Expert"],
        ["master", "Master"],
        ["journey", "Journey"],
      ]) {
        const opt = el("option", null, lbl);
        opt.value = val;
        if (currentTerraria.difficulty === val) opt.selected = true;
        tdSel.appendChild(opt);
      }
      const tMaxIn = el("input", "input");
      tMaxIn.type = "number";
      tMaxIn.min = "1";
      tMaxIn.max = "255";
      tMaxIn.value = String(currentTerraria.max_players || 8);
      const tMotdIn = el("input", "input");
      tMotdIn.maxLength = 128;
      tMotdIn.value = currentTerraria.motd || "";
      const tSeedIn = el("input", "input");
      tSeedIn.maxLength = 128;
      tSeedIn.placeholder = "Optional seed for new worlds";
      tSeedIn.value = currentTerraria.seed || "";
      const tLangSel = el("select", "select");
      for (const [val, lbl] of [
        ["en-US", "English (en-US)"],
        ["de-DE", "German (de-DE)"],
        ["es-ES", "Spanish (es-ES)"],
        ["fr-FR", "French (fr-FR)"],
        ["it-IT", "Italian (it-IT)"],
        ["pl-PL", "Polish (pl-PL)"],
        ["pt-BR", "Portuguese (pt-BR)"],
        ["ru-RU", "Russian (ru-RU)"],
        ["zh-Hans", "Chinese (zh-Hans)"],
      ]) {
        const opt = el("option", null, lbl);
        opt.value = val;
        if (currentTerraria.language === val) opt.selected = true;
        tLangSel.appendChild(opt);
      }
      const tNpcIn = el("input", "input");
      tNpcIn.type = "number";
      tNpcIn.min = "0";
      tNpcIn.max = "60";
      tNpcIn.value = String(currentTerraria.npc_stream ?? 60);

      tGrid.append(
        makeField("op-ter-world", "World Name (1-32 safe chars)", wnIn),
        makeField("op-ter-size", "Auto-Create World Size", wsSel),
        makeField("op-ter-diff", "Difficulty", tdSel),
        makeField("op-ter-max", "Max Players (1-255)", tMaxIn),
        makeField("op-ter-motd", "MOTD", tMotdIn),
        makeField("op-ter-seed", "World Seed", tSeedIn),
        makeField("op-ter-lang", "Language", tLangSel),
        makeField("op-ter-npc", "NPC Stream Reduction (0-60)", tNpcIn)
      );

      const tToggles = el("div", "checkbox-row");
      const secLbl = el("label", "checkbox-label");
      const secCb = el("input");
      secCb.type = "checkbox";
      secCb.id = "op-ter-secure";
      secCb.checked = currentTerraria.secure !== false;
      secLbl.append(secCb, doc.createTextNode("Cheat Protection (secure=1)"));

      const liqLbl = el("label", "checkbox-label");
      const liqCb = el("input");
      liqCb.type = "checkbox";
      liqCb.id = "op-ter-slowliquids";
      liqCb.checked = Boolean(currentTerraria.slow_liquids);
      liqLbl.append(liqCb, doc.createTextNode("Slow Liquid Settling (slowliquids=1)"));
      tToggles.append(secLbl, liqLbl);

      const tFoot = el("div", "card__foot");
      const tSaveBtn = el("button", "btn btn--primary", "Apply Terraria Config");
      tSaveBtn.type = "submit";
      tSaveBtn.disabled = !online;
      tFoot.append(
        el(
          "p",
          "caption",
          "Protected keys (ip=127.0.0.1, port, upnp=0, worldpath, banlist, password) stay locked on the host PC. Restart after changing world or difficulty."
        ),
        tSaveBtn
      );

      tForm.append(tGrid, tToggles, tFoot);
      tForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const worldName = wnIn.value.trim();
        if (!isValidTerrariaWorldName(worldName)) {
          showBanner("World name must be 1-32 ASCII letters, digits, spaces, underscores, or hyphens.", "err");
          return;
        }
        const terraria_settings = {
          world_name: worldName,
          world_size: wsSel.value,
          difficulty: tdSel.value,
          max_players: Number(tMaxIn.value || 8),
          motd: tMotdIn.value.trim(),
          seed: tSeedIn.value.trim(),
          language: tLangSel.value,
          npc_stream: Number(tNpcIn.value || 60),
          secure: secCb.checked,
          slow_liquids: liqCb.checked,
        };
        const prev = state.operatorState || {};
        state.operatorState = { ...prev, terrariaSettings: terraria_settings, settingsLoaded: true };
        await runOperatorCommand(
          srv.id,
          "update_settings",
          { terraria_settings },
          "Update Terraria serverconfig.txt"
        );
      });
      tCard.appendChild(tForm);
      mount.appendChild(tCard);
      return;
    }

    // Default sub-tab: Categorized Allow-Listed Minecraft server.properties (27 properties + live read-back)
    const currentProps = {
      ...DEFAULT_MINECRAFT_PROPERTIES,
      max_players: srv.max_players || 20,
      ...((state.operatorState && state.operatorState.settings) || {}),
    };
    const setCard = el("section", "card");
    setCard.setAttribute("aria-label", "Minecraft server properties");
    const setHead = el("div", "card__head");
    const loadBtn = el("button", "btn btn--secondary btn--sm", "Load Current Properties");
    loadBtn.type = "button";
    loadBtn.disabled = !online;
    loadBtn.addEventListener("click", () =>
      runOperatorCommand(srv.id, "fetch_settings", undefined, "Load current server.properties")
    );
    setHead.append(el("h2", "h2", "Minecraft Server Properties"), loadBtn);
    setCard.appendChild(setHead);

    const presetBar = el("div", "preset-bar");
    presetBar.appendChild(el("span", "preset-bar__label", "Presets"));
    for (const [key, label] of [
      ["smp", "Survival SMP"],
      ["creative", "Peaceful Creative"],
      ["hardcore", "Hardcore Challenge"],
      ["defaults", "Reset to Defaults"],
    ]) {
      const pBtn = el("button", "btn btn--secondary btn--sm", label);
      pBtn.type = "button";
      pBtn.addEventListener("click", () => {
        const prev = state.operatorState || {};
        state.operatorState = {
          ...prev,
          tone: "info",
          message: `Loaded "${label}" preset. Click Apply Server Properties to save on the host PC.`,
          settings: { ...MINECRAFT_PRESETS[key], level_seed: currentProps.level_seed || "" },
          settingsLoaded: true,
        };
        renderServerDashboard(mount);
      });
      presetBar.appendChild(pBtn);
    }
    setCard.appendChild(presetBar);

    const form = el("form");
    const makeGroup = (title, metaText, openByDefault) => {
      const details = el("details", "prop-group");
      if (openByDefault) details.open = true;
      const summary = el("summary", "prop-group__summary");
      summary.append(el("span", null, title), el("span", "prop-group__meta", metaText));
      const body = el("div", "prop-group__body");
      details.append(summary, body);
      return { details, body };
    };
    const makeToggle = (id, labelText, checked) => {
      const lbl = el("label", "checkbox-label");
      const cb = el("input");
      cb.type = "checkbox";
      cb.id = id;
      cb.checked = Boolean(checked);
      lbl.append(cb, doc.createTextNode(labelText));
      return { lbl, cb };
    };
    const makeNum = (min, max, val) => {
      const input = el("input", "input");
      input.type = "number";
      input.min = String(min);
      input.max = String(max);
      input.value = String(val);
      return input;
    };
    const makeSelect = (options, selected) => {
      const sel = el("select", "select");
      for (const [val, label] of options) {
        const opt = el("option", null, label);
        opt.value = val;
        if (selected === val) opt.selected = true;
        sel.appendChild(opt);
      }
      return sel;
    };

    // Group A: Gameplay & Rules
    const grpGame = makeGroup("Gameplay & Rules", "10 properties", true);
    const gameGrid = el("div", "grid-form");
    const motdIn = el("input", "input");
    motdIn.maxLength = 59;
    motdIn.value = currentProps.motd || "";
    const maxIn = makeNum(1, 100, currentProps.max_players);
    const diffSel = makeSelect(
      [
        ["peaceful", "Peaceful"],
        ["easy", "Easy"],
        ["normal", "Normal"],
        ["hard", "Hard"],
      ],
      currentProps.difficulty
    );
    const modeSel = makeSelect(
      [
        ["survival", "Survival"],
        ["creative", "Creative"],
        ["adventure", "Adventure"],
        ["spectator", "Spectator"],
      ],
      currentProps.gamemode
    );
    const spawnProtIn = makeNum(0, 64, currentProps.spawn_protection);
    gameGrid.append(
      makeField("op-motd", "MOTD", motdIn),
      makeField("op-max-players", "Max Players (1-100)", maxIn),
      makeField("op-difficulty", "Difficulty", diffSel),
      makeField("op-gamemode", "Gamemode", modeSel),
      makeField("op-spawn-prot", "Spawn Protection (0-64)", spawnProtIn)
    );
    const gameToggles = el("div", "checkbox-row");
    const hardcoreT = makeToggle("op-hardcore", "Hardcore", currentProps.hardcore);
    const forceModeT = makeToggle("op-force-mode", "Force Gamemode", currentProps.force_gamemode);
    const pvpT = makeToggle("op-pvp", "PvP", currentProps.pvp);
    const flightT = makeToggle("op-flight", "Allow Flight", currentProps.allow_flight);
    const cmdBlockT = makeToggle("op-cmd-block", "Command Blocks", currentProps.enable_command_block);
    gameToggles.append(pvpT.lbl, hardcoreT.lbl, forceModeT.lbl, flightT.lbl, cmdBlockT.lbl);
    grpGame.body.append(gameGrid, gameToggles);

    // Group B: World & Spawning
    const grpWorld = makeGroup("World & Spawning", "7 properties", false);
    const worldGrid = el("div", "grid-form");
    const seedIn = el("input", "input");
    seedIn.maxLength = 128;
    seedIn.placeholder = "Leave blank for random seed";
    seedIn.value = currentProps.level_seed || "";
    const levelTypeSel = makeSelect(
      [
        ["minecraft:normal", "Default (normal)"],
        ["minecraft:flat", "Superflat"],
        ["minecraft:large_biomes", "Large Biomes"],
        ["minecraft:amplified", "Amplified"],
        ["minecraft:single_biome_surface", "Single Biome"],
      ],
      currentProps.level_type
    );
    worldGrid.append(
      makeField("op-level-seed", "World Seed", seedIn),
      makeField("op-level-type", "World Type", levelTypeSel)
    );
    const worldToggles = el("div", "checkbox-row");
    const structT = makeToggle("op-structures", "Generate Structures", currentProps.generate_structures);
    const netherT = makeToggle("op-nether", "Allow Nether", currentProps.allow_nether);
    const animalsT = makeToggle("op-animals", "Spawn Animals", currentProps.spawn_animals);
    const monstersT = makeToggle("op-monsters", "Spawn Monsters", currentProps.spawn_monsters);
    const npcsT = makeToggle("op-npcs", "Spawn Villagers/NPCs", currentProps.spawn_npcs);
    worldToggles.append(structT.lbl, netherT.lbl, animalsT.lbl, monstersT.lbl, npcsT.lbl);
    grpWorld.body.append(worldGrid, worldToggles);

    // Group C: Performance & Limits
    const grpPerf = makeGroup("Performance & Limits", "4 properties", false);
    const perfGrid = el("div", "grid-form");
    const viewDistIn = makeNum(2, 32, currentProps.view_distance);
    const simDistIn = makeNum(3, 32, currentProps.simulation_distance);
    const entityRangeIn = makeNum(10, 1000, currentProps.entity_broadcast_range_percentage);
    const idleKickIn = makeNum(0, 1440, currentProps.player_idle_timeout);
    perfGrid.append(
      makeField("op-view-dist", "View Distance (2-32 chunks)", viewDistIn),
      makeField("op-sim-dist", "Simulation Distance (3-32 chunks)", simDistIn),
      makeField("op-entity-range", "Entity Broadcast Range % (10-1000)", entityRangeIn),
      makeField("op-player-idle", "Player Idle Kick (min, 0=off)", idleKickIn)
    );
    grpPerf.body.appendChild(perfGrid);

    // Group D: Access & Resource Pack
    const grpAccess = makeGroup("Access & Resource Pack", "6 properties", false);
    const accessToggles = el("div", "checkbox-row");
    const wlT = makeToggle("op-wl", "Whitelist", currentProps.white_list);
    const ewlT = makeToggle("op-ewl", "Enforce Whitelist", currentProps.enforce_whitelist);
    const onlineT = makeToggle("op-online", "Online Mode (Mojang auth)", currentProps.online_mode);
    const reqRpT = makeToggle("op-req-rp", "Require Resource Pack", currentProps.require_resource_pack);
    accessToggles.append(wlT.lbl, ewlT.lbl, onlineT.lbl, reqRpT.lbl);
    const rpGrid = el("div", "grid-form");
    const rpUrlIn = el("input", "input");
    rpUrlIn.type = "url";
    rpUrlIn.maxLength = 256;
    rpUrlIn.placeholder = "https://example.com/pack.zip (optional)";
    rpUrlIn.value = currentProps.resource_pack || "";
    const rpSha1In = el("input", "input");
    rpSha1In.maxLength = 40;
    rpSha1In.placeholder = "40-character SHA-1 hex (optional)";
    rpSha1In.value = currentProps.resource_pack_sha1 || "";
    rpGrid.append(
      makeField("op-rp-url", "Resource Pack URL (HTTPS only)", rpUrlIn),
      makeField("op-rp-sha1", "Resource Pack SHA-1", rpSha1In)
    );
    const warn = el(
      "div",
      "callout",
      "Warning (SRV-013): Disabling online-mode disables Mojang account verification. Minecraft Usage Guidelines require limiting access to genuine paid-for copies."
    );
    warn.hidden = onlineT.cb.checked;
    onlineT.cb.addEventListener("change", () => {
      warn.hidden = onlineT.cb.checked;
    });
    grpAccess.body.append(accessToggles, rpGrid, warn);

    const foot = el("div", "card__foot");
    const saveBtn = el("button", "btn btn--primary", "Apply Server Properties");
    saveBtn.type = "submit";
    saveBtn.disabled = !online;
    foot.append(
      el(
        "p",
        "caption",
        "Protected keys (server-ip=127.0.0.1, server-port, enable-rcon, enable-query, eula.txt) stay locked. Restart for world, seed, or distance changes."
      ),
      saveBtn
    );

    form.append(grpGame.details, grpWorld.details, grpPerf.details, grpAccess.details, foot);
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const settings = {
        motd: motdIn.value.trim(),
        max_players: Number(maxIn.value || 20),
        difficulty: diffSel.value,
        gamemode: modeSel.value,
        hardcore: hardcoreT.cb.checked,
        force_gamemode: forceModeT.cb.checked,
        pvp: pvpT.cb.checked,
        allow_flight: flightT.cb.checked,
        enable_command_block: cmdBlockT.cb.checked,
        spawn_protection: Number(spawnProtIn.value || 0),
        level_seed: seedIn.value.trim(),
        level_type: levelTypeSel.value,
        generate_structures: structT.cb.checked,
        allow_nether: netherT.cb.checked,
        spawn_animals: animalsT.cb.checked,
        spawn_monsters: monstersT.cb.checked,
        spawn_npcs: npcsT.cb.checked,
        view_distance: Number(viewDistIn.value || 10),
        simulation_distance: Number(simDistIn.value || 10),
        entity_broadcast_range_percentage: Number(entityRangeIn.value || 100),
        player_idle_timeout: Number(idleKickIn.value || 0),
        white_list: wlT.cb.checked,
        enforce_whitelist: ewlT.cb.checked,
        online_mode: onlineT.cb.checked,
        require_resource_pack: reqRpT.cb.checked,
        resource_pack: rpUrlIn.value.trim(),
        resource_pack_sha1: rpSha1In.value.trim(),
      };
      const prev = state.operatorState || {};
      state.operatorState = { ...prev, settings, settingsLoaded: true };
      await runOperatorCommand(srv.id, "update_settings", { settings }, "Update server.properties");
    });
    setCard.appendChild(form);
    mount.appendChild(setCard);
  }

  function renderServerSettingsTab(mount, srv) {
    // 1. Server settings patch form
    const cfgCard = el("section", "card");
    cfgCard.appendChild(el("h2", "h2", "Server Settings"));
    const form = el("form");
    const grid = el("div", "grid-form");

    const nameIn = el("input", "input");
    nameIn.required = true;
    nameIn.maxLength = 64;
    nameIn.value = srv.display_name;

    const trSel = el("select", "select");
    for (const [val, text] of [
      ["tailscale", "Tailscale Node Sharing"],
      ["radmin", "Radmin VPN (Windows Manual)"],
      ["none", "None"],
    ]) {
      const opt = el("option", null, text);
      opt.value = val;
      if (srv.connect && srv.connect.transport_mode === val) opt.selected = true;
      trSel.appendChild(opt);
    }

    const appSel = el("select", "select");
    for (const [val, text] of [
      ["host_approval_required", "Require host approval"],
      ["auto_for_starters", "Auto-start for Starters"],
    ]) {
      const opt = el("option", null, text);
      opt.value = val;
      if (srv.approval_mode === val) opt.selected = true;
      appSel.appendChild(opt);
    }

    const radIn = el("input", "input");
    radIn.maxLength = 64;
    radIn.value = (srv.connect && srv.connect.radmin_network_name) || "";
    radIn.placeholder = "Room name only, never a password";

    const maxIn = el("input", "input");
    maxIn.type = "number";
    maxIn.min = "1";
    maxIn.max = "100";
    maxIn.value = String(srv.max_players);

    const idleIn = el("input", "input");
    idleIn.type = "number";
    idleIn.min = "1";
    idleIn.max = "240";
    idleIn.value = String(srv.idle_shutdown_minutes);

    grid.append(
      makeField("edit-name", "Display name", nameIn),
      makeField("edit-transport", "Overlay transport", trSel),
      makeField("edit-approval", "Approval mode", appSel),
      makeField("edit-radmin", "Radmin network name", radIn),
      makeField("edit-max", "Max players", maxIn),
      makeField("edit-idle", "Idle auto-stop (minutes)", idleIn)
    );
    const saveBtn = el("button", "btn btn--primary", "Save Settings");
    saveBtn.type = "submit";
    form.append(grid, saveBtn);

    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      saveBtn.disabled = true;
      try {
        const patch = {
          display_name: nameIn.value.trim(),
          transport_mode: trSel.value,
          approval_mode: appSel.value,
          max_players: Number(maxIn.value || 20),
          idle_shutdown_minutes: Number(idleIn.value || 15),
        };
        if (radIn.value.trim()) {
          patch.radmin_network_name = radIn.value.trim();
        }
        state.currentServer = await api.updateServer(srv.id, patch);
        showBanner("Server settings updated.", "ok");
        renderServerDashboard(mount);
      } catch (err) {
        if (!handleAuthError(err)) showBanner(err.message, "err");
      } finally {
        saveBtn.disabled = false;
      }
    });
    cfgCard.append(form, el("p", "caption", "For Minecraft server.properties, versions, and console logs, open Shared Hosting in GTT Desktop."));
    mount.appendChild(cfgCard);

    // 2. Pending command approval by ID (host convenience; desktop app polls automatically)
    const cmdCard = el("section", "card");
    cmdCard.append(
      el("h2", "h2", "Approve or Deny a Start Request"),
      el("p", "muted", "Pending friend start requests also appear in Shared Hosting in GTT Desktop. You can also enter a command ID below.")
    );
    const cmdForm = el("form", "copy-row");
    const cmdIdIn = el("input", "input mono");
    cmdIdIn.placeholder = "Pending command UUID";
    cmdIdIn.setAttribute("aria-label", "Pending command UUID");
    const okBtn = el("button", "btn btn--primary btn--sm", "Approve");
    okBtn.type = "button";
    okBtn.addEventListener("click", () => {
      if (cmdIdIn.value.trim()) decidePowerCommand(srv.id, cmdIdIn.value.trim(), true);
    });
    const noBtn = el("button", "btn btn--secondary btn--sm", "Deny");
    noBtn.type = "button";
    noBtn.addEventListener("click", () => {
      if (cmdIdIn.value.trim()) decidePowerCommand(srv.id, cmdIdIn.value.trim(), false);
    });
    cmdForm.append(cmdIdIn, okBtn, noBtn);
    cmdCard.appendChild(cmdForm);
    mount.appendChild(cmdCard);

    // 3. Invites
    const invCard = el("section", "card");
    invCard.appendChild(el("h2", "h2", "Create Panel Invite"));
    if (state.createdServerInvite) {
      const box = el("div", "secret-box");
      box.append(
        el(
          "strong",
          null,
          `Invite created (${state.createdServerInvite.granted_role}, max ${state.createdServerInvite.max_claims} claims). Shown once:`
        ),
        makeCopyRow(state.createdServerInvite.secret, "Server invite code", "invite code"),
        el("p", "caption", `Expires: ${formatTimestamp(state.createdServerInvite.expires_at)}`)
      );
      const row = el("div", "row-actions");
      const revBtn = el("button", "btn btn--danger btn--sm", "Revoke This Invite");
      revBtn.type = "button";
      revBtn.addEventListener("click", async () => {
        try {
          await api.revokeInvite(srv.id, state.createdServerInvite.id);
          state.createdServerInvite = null;
          showBanner("Invite revoked.", "ok");
          renderServerDashboard(mount);
        } catch (err) {
          if (!handleAuthError(err)) showBanner(err.message, "err");
        }
      });
      const disBtn = el("button", "btn btn--secondary btn--sm", "Dismiss");
      disBtn.type = "button";
      disBtn.addEventListener("click", () => {
        state.createdServerInvite = null;
        renderServerDashboard(mount);
      });
      row.append(revBtn, disBtn);
      box.appendChild(row);
      invCard.appendChild(box);
    }

    const invForm = el("form");
    const invGrid = el("div", "grid-form");
    const roleSel = el("select", "select");
    for (const [val, text] of [
      ["viewer", "Viewer (status & connect only)"],
      ["starter", "Starter (can start/stop)"],
      ["operator", "Operator (trusted friend)"],
    ]) {
      const opt = el("option", null, text);
      opt.value = val;
      if (val === "starter") opt.selected = true;
      roleSel.appendChild(opt);
    }
    const claimsIn = el("input", "input");
    claimsIn.type = "number";
    claimsIn.min = "1";
    claimsIn.max = "50";
    claimsIn.value = "5";
    const ttlSel = el("select", "select");
    for (const [val, text] of [
      ["3600", "1 hour"],
      ["86400", "24 hours"],
      ["604800", "7 days"],
    ]) {
      const opt = el("option", null, text);
      opt.value = val;
      if (val === "86400") opt.selected = true;
      ttlSel.appendChild(opt);
    }
    invGrid.append(
      makeField("inv-role", "Granted role", roleSel),
      makeField("inv-claims", "Max claims", claimsIn),
      makeField("inv-ttl", "Expires after", ttlSel)
    );
    const invBtn = el("button", "btn btn--primary", "Generate Invite Code");
    invBtn.type = "submit";
    invForm.append(invGrid, invBtn);
    invForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      invBtn.disabled = true;
      try {
        state.createdServerInvite = await api.createInvite(srv.id, {
          granted_role: roleSel.value,
          max_claims: Number(claimsIn.value || 5),
          expires_in_seconds: Number(ttlSel.value || 86400),
        });
        showBanner("Invite code generated. Copy and share it once.", "ok");
        renderServerDashboard(mount);
      } catch (err) {
        if (!handleAuthError(err)) showBanner(err.message, "err");
      } finally {
        invBtn.disabled = false;
      }
    });
    invCard.appendChild(invForm);
    mount.appendChild(invCard);

    // 4. Members list + honest revocation notice
    const memCard = el("section", "card");
    memCard.appendChild(el("h2", "h2", "Members"));
    const revNotice = el("div", "callout", REVOCATION_NOTICE);
    revNotice.setAttribute("role", "note");
    memCard.appendChild(revNotice);

    if (!state.currentMembers.length) {
      memCard.appendChild(el("p", "muted", "No invited members yet."));
    } else {
      const wrap = el("div", "table-wrap");
      const table = el("table", "table");
      const thead = el("thead");
      const hr = el("tr");
      hr.append(el("th", null, "Member"), el("th", null, "Role"), el("th", null, "Actions"));
      thead.appendChild(hr);
      const tbody = el("tbody");

      for (const m of state.currentMembers) {
        const tr = el("tr");
        const who = m.display_name || String(m.user_id).slice(0, 8);
        tr.appendChild(el("td", null, who));

        const roleTd = el("td");
        const rSel = el("select", "select select--compact");
        rSel.setAttribute("aria-label", `Role for ${who}`);
        for (const [val, text] of [
          ["viewer", "Viewer"],
          ["starter", "Starter"],
          ["operator", "Operator"],
        ]) {
          const opt = el("option", null, text);
          opt.value = val;
          if (m.role === val) opt.selected = true;
          rSel.appendChild(opt);
        }
        rSel.addEventListener("change", async () => {
          try {
            await api.updateMemberRole(srv.id, m.user_id, rSel.value);
            showBanner(`Updated ${who} to ${rSel.value}.`, "ok");
            await loadMembers(srv.id);
          } catch (err) {
            if (!handleAuthError(err)) showBanner(err.message, "err");
          }
        });
        roleTd.appendChild(rSel);
        tr.appendChild(roleTd);

        const actTd = el("td");
        const rmBtn = el("button", "btn btn--danger btn--sm", "Remove");
        rmBtn.type = "button";
        rmBtn.addEventListener("click", async () => {
          if (!root.confirm(`Remove ${who} from this panel? ${REVOCATION_NOTICE}`)) return;
          try {
            await api.revokeMember(srv.id, m.user_id);
            showBanner(`Removed ${who} from panel access.`, "ok");
            await loadMembers(srv.id);
            renderServerDashboard(mount);
          } catch (err) {
            if (!handleAuthError(err)) showBanner(err.message, "err");
          }
        });
        actTd.appendChild(rmBtn);
        tr.appendChild(actTd);
        tbody.appendChild(tr);
      }

      table.append(thead, tbody);
      wrap.appendChild(table);
      memCard.appendChild(wrap);
    }
    mount.appendChild(memCard);

    // 5. Danger zone
    const dz = el("section", "card");
    dz.append(
      el("h2", "h3", "Remove Server From Panel"),
      el("p", "muted", "Unlists this server from the shared web panel. Your local Minecraft world files on your PC are not deleted.")
    );
    const delBtn = el("button", "btn btn--danger", "Delete Server");
    delBtn.type = "button";
    delBtn.addEventListener("click", async () => {
      if (!root.confirm(`Remove "${srv.display_name}" from the shared panel?`)) return;
      try {
        await api.deleteServer(srv.id);
        showBanner("Server removed from panel.", "ok");
        root.location.hash = "#/servers";
      } catch (err) {
        if (!handleAuthError(err)) showBanner(err.message, "err");
      }
    });
    dz.appendChild(delBtn);
    mount.appendChild(dz);
  }

  // --- Data loaders & actions ---

  async function loadServers(silent) {
    try {
      const list = await api.listServers();
      state.servers = Array.isArray(list) ? list : [];
      const mount = doc.getElementById("panel-root");
      if (mount && state.routeKey === "servers") {
        renderServers(mount);
      }
    } catch (err) {
      if (!handleAuthError(err) && !silent) showBanner(err.message, "err");
    }
  }

  async function loadServer(id, silent) {
    try {
      const srv = await api.getServer(id);
      state.currentServer = srv;
      if (state.activePowerCmd && state.activePowerCmd.server_id === id) {
        const s = state.activePowerCmd.status;
        if (s === "pending_approval" || s === "queued" || s === "dispatched") {
          try {
            state.activePowerCmd = await api.getCommand(id, state.activePowerCmd.id);
          } catch (_) {
            // Keep existing command snapshot on transient poll errors.
          }
        }
      }
      const mount = doc.getElementById("panel-root");
      if (mount && state.routeKey === `server:${id}` && state.activeTab === "overview") {
        renderServerDashboard(mount);
      }
    } catch (err) {
      if (handleAuthError(err)) return;
      if (err.status === 404) {
        state.currentServer = null;
        stopPolling();
        const mount = doc.getElementById("panel-root");
        if (mount) renderServerDashboard(mount);
      } else if (!silent) {
        showBanner(err.message, "err");
      }
    }
  }

  async function loadMembers(id) {
    try {
      const list = await api.listMembers(id);
      state.currentMembers = Array.isArray(list) ? list : [];
    } catch (err) {
      if (!handleAuthError(err)) showBanner(err.message, "err");
    }
  }

  async function triggerPowerCommand(serverId, kind) {
    try {
      const cmd = await api.createCommand(serverId, kind);
      state.activePowerCmd = cmd;
      if (cmd.status === "pending_approval") {
        showBanner(`Start request submitted (ID: ${cmd.id}). Waiting for host approval.`, "info");
      } else {
        showBanner(kind === "start_server" ? "Start command queued." : "Stop command queued.", "ok");
      }
      const mount = doc.getElementById("panel-root");
      if (mount) renderServerDashboard(mount);
    } catch (err) {
      if (!handleAuthError(err)) showBanner(err.message, "err");
    }
  }

  async function decidePowerCommand(serverId, cmdId, approve) {
    try {
      const updated = await api.decideCommand(serverId, cmdId, approve);
      state.activePowerCmd = updated;
      showBanner(approve ? "Start request approved." : "Start request denied.", "ok");
      const mount = doc.getElementById("panel-root");
      if (mount) renderServerDashboard(mount);
    } catch (err) {
      if (!handleAuthError(err)) showBanner(err.message, "err");
    }
  }

  async function runOperatorCommand(serverId, kind, payload, label) {
    const mount = doc.getElementById("panel-root");
    const prev = state.operatorState || {};
    const prevLogs = Array.isArray(prev.logs) ? prev.logs : [];
    state.operatorState = {
      ...prev,
      tone: "info",
      message: `${label}: queued for host PC…`,
      logs: prevLogs,
    };
    if (mount && state.routeKey === `server:${serverId}`) renderServerDashboard(mount);

    try {
      const cmd = await api.createCommand(serverId, kind, payload);
      for (let attempt = 0; attempt < 20; attempt += 1) {
        if (state.routeKey !== `server:${serverId}`) return;
        const cur = attempt === 0 && (cmd.status === "succeeded" || cmd.status === "failed")
          ? await api.getCommand(serverId, cmd.id)
          : (await new Promise((r) => root.setTimeout(r, 1200)), await api.getCommand(serverId, cmd.id));
        if (cur.status === "succeeded") {
          const logs = Array.isArray(cur.ephemeral_log_lines) ? cur.ephemeral_log_lines : prevLogs;
          const settings = cur.ephemeral_settings || (state.operatorState && state.operatorState.settings) || null;
          const terrariaSettings =
            cur.ephemeral_terraria_settings || (state.operatorState && state.operatorState.terrariaSettings) || null;
          const summary = cur.ephemeral_summary || cur.result_code || "completed";
          state.operatorState = {
            ...(state.operatorState || {}),
            tone: "ok",
            message: `${label}: ${summary}`,
            logs,
            settings,
            terrariaSettings,
            settingsLoaded: Boolean(
              settings || terrariaSettings || (state.operatorState && state.operatorState.settingsLoaded)
            ),
          };
          if (mount && state.routeKey === `server:${serverId}`) renderServerDashboard(mount);
          return;
        }
        if (cur.status === "failed" || cur.status === "rejected" || cur.status === "expired") {
          const reason = cur.ephemeral_summary || cur.result_code || cur.status;
          state.operatorState = {
            ...(state.operatorState || {}),
            tone: "warn",
            message: `${label} failed (${reason}).`,
            logs: prevLogs,
          };
          if (mount && state.routeKey === `server:${serverId}`) renderServerDashboard(mount);
          return;
        }
      }
      state.operatorState = {
        ...(state.operatorState || {}),
        tone: "warn",
        message: `${label}: timed out waiting for host PC. Confirm GTT Desktop is running.`,
        logs: prevLogs,
      };
      if (mount && state.routeKey === `server:${serverId}`) renderServerDashboard(mount);
    } catch (err) {
      if (!handleAuthError(err)) {
        state.operatorState = {
          ...(state.operatorState || {}),
          tone: "err",
          message: err.message,
          logs: prevLogs,
        };
        if (mount && state.routeKey === `server:${serverId}`) renderServerDashboard(mount);
      }
    }
  }

  async function requestTailscaleInvite(serverId) {
    const mount = doc.getElementById("panel-root");
    state.inviteCmdState = { tone: "info", message: "Requesting a one-time Tailscale share link from the host PC…", url: null };
    if (mount) renderServerDashboard(mount);

    try {
      const cmd = await api.createCommand(serverId, "mint_tailscale_invite");
      for (let attempt = 0; attempt < 20; attempt += 1) {
        if (state.routeKey !== `server:${serverId}`) return;
        await new Promise((r) => root.setTimeout(r, 1500));
        const cur = await api.getCommand(serverId, cmd.id);
        if (cur.status === "succeeded") {
          if (isSafeTailscaleInviteUrl(cur.ephemeral_tailscale_invite_url)) {
            state.inviteCmdState = { tone: "ok", message: null, url: cur.ephemeral_tailscale_invite_url };
          } else {
            state.inviteCmdState = {
              tone: "warn",
              message: "The invite link already expired or was already viewed. Request a new link if needed.",
              url: null,
            };
          }
          if (mount && state.routeKey === `server:${serverId}`) renderServerDashboard(mount);
          return;
        }
        if (cur.status === "failed" || cur.status === "rejected" || cur.status === "expired") {
          const msg =
            cur.result_code === "manual_invite_required"
              ? TAILSCALE_MANUAL_INVITE_NOTICE
              : `Could not mint Tailscale share link (${cur.result_code || cur.status}). Ask the host to share this PC manually.`;
          state.inviteCmdState = { tone: "warn", message: msg, url: null };
          if (mount && state.routeKey === `server:${serverId}`) renderServerDashboard(mount);
          return;
        }
      }
      state.inviteCmdState = {
        tone: "warn",
        message: "Timed out waiting for the host PC to reply. Check that the host is online and try again.",
        url: null,
      };
      if (mount && state.routeKey === `server:${serverId}`) renderServerDashboard(mount);
    } catch (err) {
      if (!handleAuthError(err)) {
        state.inviteCmdState = { tone: "err", message: err.message, url: null };
        if (mount && state.routeKey === `server:${serverId}`) renderServerDashboard(mount);
      }
    }
  }

  async function navigate() {
    stopPolling();
    const mount = doc.getElementById("panel-root");
    if (!mount) return;

    // Clear one-time displayed secrets and ephemeral logs on route transitions.
    state.inviteCmdState = null;
    state.operatorState = null;
    state.operatorSubTab = "properties";
    state.showHostSetup = false;
    state.createdServerInvite = null;
    state.createdAgentSecret = null;

    const route = parseRoute(root.location.hash);
    const hasSession = Boolean(api.getToken() && state.me);

    if (!hasSession && route.name !== "login") {
      syncChrome("login");
      state.routeKey = "login";
      renderLogin(mount);
      return;
    }

    if (route.name === "login") {
      syncChrome("login");
      state.routeKey = "login";
      renderLogin(mount);
      return;
    }

    if (route.name === "join") {
      syncChrome("join");
      state.routeKey = "join";
      renderJoin(mount);
      return;
    }

    if (route.name === "server" && route.id) {
      syncChrome("servers");
      state.routeKey = `server:${route.id}`;
      const tabParam = route.params.get("tab");
      state.activeTab =
        tabParam === "settings" ? "settings" : tabParam === "operator" ? "operator" : "overview";
      state.activePowerCmd = null;
      state.currentMembers = [];
      await loadServer(route.id, false);
      if (state.currentServer && state.activeTab === "settings" && state.currentServer.caller_role === "host") {
        await loadMembers(route.id);
      }
      renderServerDashboard(mount);
      state.pollTimer = root.setInterval(() => {
        if (!doc.hidden && state.activeTab === "overview" && state.currentServer) {
          loadServer(route.id, true);
        }
      }, 3000);
      return;
    }

    syncChrome("servers");
    state.routeKey = "servers";
    await loadServers(false);
    state.pollTimer = root.setInterval(() => {
      if (!doc.hidden) {
        loadServers(true);
      }
    }, 10000);
  }

  async function boot() {
    initTheme();
    const signOutBtn = doc.getElementById("btn-sign-out");
    if (signOutBtn) {
      signOutBtn.addEventListener("click", async () => {
        try {
          await api.logout();
        } catch (_) {
          // Ignore network error during local sign-out.
        }
        api.setToken(null);
        state.me = null;
        stopPolling();
        showBanner("Signed out.", "info");
        root.location.hash = "#/login";
      });
    }

    try {
      state.config = await api.getConfig();
    } catch (_) {
      state.config = { dev_auth: false, heartbeat_stale_seconds: 30 };
    }

    if (api.getToken()) {
      try {
        state.me = await api.getMe();
      } catch (_) {
        api.setToken(null);
        state.me = null;
      }
    }

    root.addEventListener("hashchange", () => {
      navigate();
    });

    await navigate();
  }

  root.GttPanel = pureExports;
  if (doc.readyState === "loading") {
    doc.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})(typeof window !== "undefined" ? window : globalThis);
