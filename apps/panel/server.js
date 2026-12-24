#!/usr/bin/env node
"use strict";

/**
 * Zero-dependency loopback Shared Web Panel & Local Dev Control Plane (`T-135`, `ADR-024`).
 *
 * Modes:
 * - Default (`node apps/panel/server.js`): serves `apps/panel/` with strict CSP headers,
 *   pre-seeded demo servers for UI preview, AND live `/internal/v1/host-agents/*` endpoints so
 *   `gtt-desktop` can pair against `http://127.0.0.1:4173`.
 * - `--dev-cp [--state path/to/state.json]`: starts a clean, persistent loopback dev control
 *   plane (no seeded mock servers; persists only non-secret metadata + SHA-256 token hashes;
 *   holds Tailscale invite URLs and redacted log snapshots strictly in RAM).
 * - `--no-mock`: static panel asset server only.
 */

const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");

const PANEL_DIR = __dirname;
const TOKENS_CSS_PATH = path.resolve(PANEL_DIR, "..", "desktop", "src", "tokens.css");
const MAX_BODY_BYTES = 64 * 1024;
const HEARTBEAT_STALE_MS = 30 * 1000;
const EPHEMERAL_TTL_MS = 120 * 1000;
const MAX_EPHEMERAL_ENTRIES = 256;
const CSP_HEADER =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'";

const TAILSCALE_NOTE =
  "Tailscale node sharing happens at the OS interface level. The host keeps Minecraft bound to 127.0.0.1; hosts should restrict shared peers to TCP port 25565 in Tailnet ACLs and enable the Minecraft whitelist.";
const RADMIN_NOTE =
  "Radmin VPN creates a flat virtual LAN (26.0.0.0/8) without per-port ACLs. Ask the host directly for the room password (never stored on this server). Hosts should enable Windows Firewall rules and the Minecraft whitelist.";
const TERRARIA_TAILSCALE_NOTE =
  "Tailscale node sharing happens at the OS interface level. The host keeps Terraria bound to 127.0.0.1 with UPnP disabled (upnp=0); hosts should restrict shared peers to TCP port 7777 in Tailnet ACLs and optionally set a vault-stored server password.";
const TERRARIA_RADMIN_NOTE =
  "Radmin VPN creates a flat virtual LAN (26.0.0.0/8) without per-port ACLs. Ask the host directly for the room password and any optional Terraria server password (never stored on this server). UPnP is disabled (upnp=0).";
const TMODLOADER_TAILSCALE_NOTE =
  "Tailscale node sharing happens at the OS interface level. The host keeps tModLoader bound to 127.0.0.1 with UPnP and Steam networking disabled (-noupnp -nosteam); hosts should restrict shared peers to TCP port 7777 in Tailnet ACLs and optionally set a vault-stored server password.";
const TMODLOADER_RADMIN_NOTE =
  "Radmin VPN creates a flat virtual LAN (26.0.0.0/8) without per-port ACLs. Ask the host directly for the room password and any optional tModLoader server password (never stored on this server). UPnP is disabled (upnp=0); tModLoader syncs required mods on join.";
const NONE_NOTE =
  "No overlay transport is active yet. The host can enable Tailscale Node Sharing or Radmin VPN in GTT Desktop.";

const FORBIDDEN_LOCAL_TARGET_KEYS = new Set([
  "local_addr",
  "local_address",
  "local_host",
  "local_ip",
  "local_port",
  "target_addr",
  "target_address",
  "target_host",
  "target_ip",
  "target_port",
  "dest_addr",
  "dest_host",
  "dest_ip",
  "dest_port",
  "destination",
  "bind_addr",
  "bind_host",
  "bind_ip",
  "bind_port",
  "server_ip",
  "server_port",
  "enable_rcon",
  "enable_query",
  "radmin_password",
  "upnp",
  "worldpath",
  "banlist",
]);

const ALLOWED_COMMAND_KINDS = new Set([
  "start_server",
  "stop_server",
  "mint_tailscale_invite",
  "create_backup",
  "update_settings",
  "whitelist_add",
  "whitelist_remove",
  "fetch_logs",
  "fetch_settings",
]);

const OPERATOR_COMMAND_KINDS = new Set([
  "create_backup",
  "update_settings",
  "whitelist_add",
  "whitelist_remove",
  "fetch_logs",
  "fetch_settings",
]);

const ALLOWED_SETTINGS_KEYS = new Set([
  "motd",
  "max_players",
  "difficulty",
  "gamemode",
  "hardcore",
  "force_gamemode",
  "pvp",
  "allow_flight",
  "enable_command_block",
  "spawn_protection",
  "level_seed",
  "level_type",
  "generate_structures",
  "allow_nether",
  "spawn_animals",
  "spawn_monsters",
  "spawn_npcs",
  "view_distance",
  "simulation_distance",
  "entity_broadcast_range_percentage",
  "player_idle_timeout",
  "white_list",
  "enforce_whitelist",
  "online_mode",
  "require_resource_pack",
  "resource_pack",
  "resource_pack_sha1",
]);

const ALLOWED_LEVEL_TYPES = new Set([
  "minecraft:normal",
  "minecraft:flat",
  "minecraft:large_biomes",
  "minecraft:amplified",
  "minecraft:single_biome_surface",
]);

const BOOL_SETTINGS_KEYS = new Set([
  "hardcore",
  "force_gamemode",
  "pvp",
  "allow_flight",
  "enable_command_block",
  "generate_structures",
  "allow_nether",
  "spawn_animals",
  "spawn_monsters",
  "spawn_npcs",
  "white_list",
  "enforce_whitelist",
  "online_mode",
  "require_resource_pack",
]);

const DEFAULT_DEMO_SETTINGS = {
  motd: "Friday Survival SMP",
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
  white_list: true,
  enforce_whitelist: true,
  online_mode: true,
  require_resource_pack: false,
  resource_pack: "",
  resource_pack_sha1: "",
};

function sha256Hex(raw) {
  return crypto.createHash("sha256").update(String(raw), "utf8").digest("hex");
}

function scanLocalTargets(value, depth = 0) {
  if (depth > 16 || value === null || typeof value !== "object") return null;
  if (Array.isArray(value)) {
    for (const item of value) {
      const hit = scanLocalTargets(item, depth + 1);
      if (hit) return hit;
    }
    return null;
  }
  for (const [k, v] of Object.entries(value)) {
    if (FORBIDDEN_LOCAL_TARGET_KEYS.has(k.toLowerCase())) {
      return k;
    }
    const hit = scanLocalTargets(v, depth + 1);
    if (hit) return hit;
  }
  return null;
}

function isValidOverlayHost(mode, host) {
  if (typeof host !== "string") return false;
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  const octets = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : -1));
  if (octets.some((o) => o < 0 || o > 255)) return false;
  if (mode === "tailscale") return octets[0] === 100 && (octets[1] & 0xc0) === 64;
  if (mode === "radmin") return octets[0] === 26;
  return false;
}

function isValidMinecraftUsername(raw) {
  return typeof raw === "string" && /^[A-Za-z0-9_]{3,16}$/.test(raw);
}

function isValidTailscaleInviteUrl(raw) {
  const prefix = "https://login.tailscale.com/admin/invite/";
  return (
    typeof raw === "string" &&
    raw.startsWith(prefix) &&
    raw.length > prefix.length &&
    raw.length <= 256 &&
    !/[\s\x00-\x1f\x7f]/.test(raw)
  );
}

function redactLogLine(line) {
  return String(line || "")
    .replace(/[\r\n]+/g, " ")
    .slice(0, 512)
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b/g, "[REDACTED-IP]")
    .replace(/\b(?:gtt_ha_|gtt_sinv_|gtt_inv_|tskey-api-)[A-Za-z0-9_-]+\b/g, "[REDACTED-TOKEN]")
    .replace(/https:\/\/login\.tailscale\.com\/admin\/invite\/[^\s]+/g, "[REDACTED-TOKEN]");
}

function validateSettingsPatch(settings) {
  if (!settings || typeof settings !== "object" || Array.isArray(settings)) {
    return "payload.settings must be an object";
  }
  const keys = Object.keys(settings);
  if (keys.length === 0) return "payload.settings must not be empty";
  for (const k of keys) {
    if (!ALLOWED_SETTINGS_KEYS.has(k)) return `protected or unknown setting key: ${k}`;
    if (BOOL_SETTINGS_KEYS.has(k) && typeof settings[k] !== "boolean") {
      return `invalid boolean for ${k}`;
    }
  }
  if (settings.motd !== undefined) {
    if (
      typeof settings.motd !== "string" ||
      settings.motd.length > 59 ||
      /[\x00-\x1f\x7f]/.test(settings.motd)
    ) {
      return "invalid motd";
    }
  }
  if (settings.max_players !== undefined) {
    const n = Number(settings.max_players);
    if (!Number.isInteger(n) || n < 1 || n > 100) return "invalid max_players";
  }
  if (
    settings.difficulty !== undefined &&
    !["peaceful", "easy", "normal", "hard"].includes(settings.difficulty)
  ) {
    return "invalid difficulty";
  }
  if (
    settings.gamemode !== undefined &&
    !["survival", "creative", "adventure", "spectator"].includes(settings.gamemode)
  ) {
    return "invalid gamemode";
  }
  if (settings.spawn_protection !== undefined) {
    const n = Number(settings.spawn_protection);
    if (!Number.isInteger(n) || n < 0 || n > 64) return "invalid spawn_protection";
  }
  if (settings.level_seed !== undefined) {
    if (
      typeof settings.level_seed !== "string" ||
      settings.level_seed.length > 128 ||
      /[\x00-\x1f\x7f]/.test(settings.level_seed)
    ) {
      return "invalid level_seed";
    }
  }
  if (settings.level_type !== undefined && !ALLOWED_LEVEL_TYPES.has(settings.level_type)) {
    return "invalid level_type";
  }
  if (settings.view_distance !== undefined) {
    const n = Number(settings.view_distance);
    if (!Number.isInteger(n) || n < 2 || n > 32) return "invalid view_distance";
  }
  if (settings.simulation_distance !== undefined) {
    const n = Number(settings.simulation_distance);
    if (!Number.isInteger(n) || n < 3 || n > 32) return "invalid simulation_distance";
  }
  if (settings.entity_broadcast_range_percentage !== undefined) {
    const n = Number(settings.entity_broadcast_range_percentage);
    if (!Number.isInteger(n) || n < 10 || n > 1000) return "invalid entity_broadcast_range_percentage";
  }
  if (settings.player_idle_timeout !== undefined) {
    const n = Number(settings.player_idle_timeout);
    if (!Number.isInteger(n) || n < 0 || n > 1440) return "invalid player_idle_timeout";
  }
  if (settings.resource_pack !== undefined) {
    const rp = settings.resource_pack;
    if (
      typeof rp !== "string" ||
      (rp.length > 0 &&
        (!rp.startsWith("https://") ||
          rp.length <= "https://".length ||
          rp.length > 256 ||
          /[\s\x00-\x1f\x7f]/.test(rp)))
    ) {
      return "invalid resource_pack (must be empty or https:// URL)";
    }
  }
  if (settings.resource_pack_sha1 !== undefined) {
    const sha1 = settings.resource_pack_sha1;
    if (typeof sha1 !== "string" || (sha1.length > 0 && !/^[0-9a-fA-F]{40}$/.test(sha1))) {
      return "invalid resource_pack_sha1 (must be empty or 40 hex chars)";
    }
  }
  return null;
}

const ALLOWED_TERRARIA_SETTINGS_KEYS = new Set([
  "world_name",
  "world_size",
  "difficulty",
  "max_players",
  "motd",
  "seed",
  "secure",
  "language",
  "npc_stream",
  "slow_liquids",
]);

const ALLOWED_TERRARIA_LANGUAGES = new Set([
  "en-US",
  "de-DE",
  "it-IT",
  "fr-FR",
  "es-ES",
  "ru-RU",
  "zh-Hans",
  "pt-BR",
  "pl-PL",
]);

const DEFAULT_DEMO_TERRARIA_SETTINGS = {
  world_name: "BossRush",
  world_size: "medium",
  difficulty: "expert",
  max_players: 8,
  motd: "Friends Terraria Co-op",
  seed: "",
  secure: true,
  language: "en-US",
  npc_stream: 60,
  slow_liquids: false,
};

function validateTerrariaSettingsPatch(ts) {
  if (!ts || typeof ts !== "object" || Array.isArray(ts)) {
    return "payload.terraria_settings must be an object";
  }
  const keys = Object.keys(ts);
  if (keys.length === 0) return "payload.terraria_settings must not be empty";
  for (const k of keys) {
    if (!ALLOWED_TERRARIA_SETTINGS_KEYS.has(k)) {
      return `protected or unknown Terraria setting key: ${k}`;
    }
  }
  if (ts.world_name !== undefined) {
    const wn = ts.world_name;
    if (
      typeof wn !== "string" ||
      wn.length < 1 ||
      wn.length > 32 ||
      !/^[A-Za-z0-9 _-]+$/.test(wn) ||
      !/[A-Za-z0-9]/.test(wn) ||
      wn.includes("..")
    ) {
      return "invalid Terraria world_name";
    }
  }
  if (ts.world_size !== undefined && !["small", "medium", "large"].includes(ts.world_size)) {
    return "invalid Terraria world_size";
  }
  if (ts.difficulty !== undefined && !["classic", "expert", "master", "journey"].includes(ts.difficulty)) {
    return "invalid Terraria difficulty";
  }
  if (ts.max_players !== undefined) {
    const n = Number(ts.max_players);
    if (!Number.isInteger(n) || n < 1 || n > 255) return "invalid Terraria max_players";
  }
  if (ts.motd !== undefined) {
    if (typeof ts.motd !== "string" || ts.motd.length > 128 || /[\x00-\x1f\x7f]/.test(ts.motd)) {
      return "invalid Terraria motd";
    }
  }
  if (ts.seed !== undefined) {
    if (typeof ts.seed !== "string" || ts.seed.length > 128 || /[\x00-\x1f\x7f]/.test(ts.seed)) {
      return "invalid Terraria seed";
    }
  }
  if (ts.secure !== undefined && typeof ts.secure !== "boolean") {
    return "invalid boolean for secure";
  }
  if (ts.language !== undefined && !ALLOWED_TERRARIA_LANGUAGES.has(ts.language)) {
    return "invalid Terraria language";
  }
  if (ts.npc_stream !== undefined) {
    const n = Number(ts.npc_stream);
    if (!Number.isInteger(n) || n < 0 || n > 60) return "invalid Terraria npc_stream";
  }
  if (ts.slow_liquids !== undefined && typeof ts.slow_liquids !== "boolean") {
    return "invalid boolean for slow_liquids";
  }
  return null;
}

function validateCommandRequest(body, gameProfileId) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return "command body must be an object";
  }
  for (const k of Object.keys(body)) {
    if (k !== "kind" && k !== "payload") return `unknown field: ${k}`;
  }
  const kind = body.kind;
  if (!ALLOWED_COMMAND_KINDS.has(kind)) return "unsupported command kind";
  const payload = body.payload;
  const isTerraria = gameProfileId === "terraria" || gameProfileId === "tmodloader";

  if (
    kind === "start_server" ||
    kind === "stop_server" ||
    kind === "mint_tailscale_invite" ||
    kind === "create_backup" ||
    kind === "fetch_settings"
  ) {
    if (payload !== undefined && payload !== null) {
      return "payload must be omitted for this command kind";
    }
    return null;
  }

  if (kind === "update_settings") {
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      return "payload.settings or payload.terraria_settings is required";
    }
    const keys = Object.keys(payload);
    for (const k of keys) {
      if (k !== "settings" && k !== "terraria_settings") return `unexpected payload key: ${k}`;
    }
    const hasMc = payload.settings !== undefined && payload.settings !== null;
    const hasTer = payload.terraria_settings !== undefined && payload.terraria_settings !== null;
    if (hasMc && hasTer) {
      return "cannot set both settings and terraria_settings in the same command";
    }
    if (isTerraria) {
      if (!hasTer) return "payload.terraria_settings is required for Terraria servers";
      return validateTerrariaSettingsPatch(payload.terraria_settings);
    }
    if (!hasMc) return "payload.settings is required for Minecraft servers";
    return validateSettingsPatch(payload.settings);
  }

  if (kind === "whitelist_add" || kind === "whitelist_remove") {
    if (isTerraria) {
      return "whitelist commands are only supported on Minecraft: Java Edition servers";
    }
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      return "payload.username is required";
    }
    for (const k of Object.keys(payload)) {
      if (k !== "username") return `unexpected payload key: ${k}`;
    }
    if (!isValidMinecraftUsername(payload.username)) {
      return "payload.username must match ^[A-Za-z0-9_]{3,16}$";
    }
    return null;
  }

  if (kind === "fetch_logs") {
    if (payload !== undefined && payload !== null) {
      if (typeof payload !== "object" || Array.isArray(payload)) return "invalid payload";
      for (const k of Object.keys(payload)) {
        if (k !== "max_lines") return `unexpected payload key: ${k}`;
      }
      if (payload.max_lines !== undefined) {
        const n = Number(payload.max_lines);
        if (!Number.isInteger(n) || n < 1 || n > 100) return "max_lines must be 1..=100";
      }
    }
    return null;
  }

  return "invalid command";
}

function securityNoteFor(mode, gameProfileId) {
  if (gameProfileId === "tmodloader") {
    if (mode === "radmin") return TMODLOADER_RADMIN_NOTE;
    if (mode === "tailscale") return TMODLOADER_TAILSCALE_NOTE;
    return NONE_NOTE;
  }
  if (gameProfileId === "terraria") {
    if (mode === "radmin") return TERRARIA_RADMIN_NOTE;
    if (mode === "tailscale") return TERRARIA_TAILSCALE_NOTE;
    return NONE_NOTE;
  }
  if (mode === "radmin") return RADMIN_NOTE;
  if (mode === "tailscale") return TAILSCALE_NOTE;
  return NONE_NOTE;
}

function createState(options) {
  const opts = options || {};
  const seedDemo = !opts.devCp;
  const stateFile = opts.stateFile || null;

  const state = {
    stateFile,
    usersByName: new Map(), // lower(username) -> { id, display_name }
    usersById: new Map(),
    tokens: new Map(), // bearer token -> user
    agents: new Map(), // id -> { id, owner_id, label, os_family, token_hash, last_heartbeat_ms, is_demo, created_at }
    agentsByTokenHash: new Map(), // sha256(token) -> agent
    servers: new Map(), // id -> internal server record
    members: new Map(), // server_id -> Map<user_id, member>
    invites: new Map(), // invite_id -> { id, server_id, token_hash, granted_role, max_claims, claim_count, expires_at, revoked_at }
    commands: new Map(), // cmd_id -> command record
    ephemeral: new Map(), // cmd_id -> { recipient_user_id, invite_url, summary, log_lines, expires_at_ms }
    idempotency: new Map(), // `${user_id}:${key}` -> { digest, status, body }
  };

  if (stateFile && fs.existsSync(stateFile)) {
    try {
      const saved = JSON.parse(fs.readFileSync(stateFile, "utf8"));
      for (const u of saved.users || []) {
        state.usersByName.set(u.display_name.toLowerCase(), u);
        state.usersById.set(u.id, u);
      }
      for (const a of saved.agents || []) {
        state.agents.set(a.id, a);
        if (a.token_hash) state.agentsByTokenHash.set(a.token_hash, a);
      }
      for (const s of saved.servers || []) {
        state.servers.set(s.id, s);
        state.members.set(s.id, new Map());
      }
      for (const m of saved.members || []) {
        if (!state.members.has(m.server_id)) state.members.set(m.server_id, new Map());
        state.members.get(m.server_id).set(m.user_id, m);
      }
      for (const inv of saved.invites || []) {
        state.invites.set(inv.id, inv);
      }
      return state;
    } catch (_) {
      // Fall through to clean state if state file is unreadable.
    }
  }

  if (seedDemo) {
    const now = new Date().toISOString();
    const hostId = "00000000-0000-4000-8000-000000000001";
    const samId = "00000000-0000-4000-8000-000000000002";
    const agent1 = "00000000-0000-4000-8000-000000000010";
    const agent2 = "00000000-0000-4000-8000-000000000011";

    state.usersById.set(hostId, { id: hostId, display_name: "DemoHost" });
    state.usersById.set(samId, { id: samId, display_name: "Sam" });
    state.demoHostId = hostId;

    state.agents.set(agent1, {
      id: agent1,
      owner_id: hostId,
      label: "Demo Gaming PC",
      os_family: "windows",
      token_hash: null,
      last_heartbeat_ms: Date.now(),
      is_demo: true,
      created_at: now,
    });
    state.agents.set(agent2, {
      id: agent2,
      owner_id: samId,
      label: "Sam Laptop",
      os_family: "windows",
      token_hash: null,
      last_heartbeat_ms: Date.now(),
      is_demo: true,
      created_at: now,
    });

    const s1 = {
      id: "00000000-0000-4000-8000-000000000101",
      owner_id: hostId,
      host_agent_id: agent1,
      slug: "minecraft-java",
      display_name: "Friday Survival SMP",
      game_profile_id: "minecraft-java",
      profile_version: 1,
      server_version: "1.21.11",
      transport_mode: "tailscale",
      approval_mode: "host_approval_required",
      runtime_state: "online",
      overlay_host: "100.64.0.10",
      overlay_dns_name: "demo-pc.tailnet.ts.net",
      overlay_port: 25565,
      radmin_network_name: null,
      player_count: 2,
      max_players: 20,
      idle_shutdown_minutes: 15,
      status_message: null,
      last_status_at: now,
      is_demo: true,
    };
    const s2 = {
      id: "00000000-0000-4000-8000-000000000102",
      owner_id: samId,
      host_agent_id: agent2,
      slug: "creative-build",
      display_name: "Weekend Creative (Radmin)",
      game_profile_id: "minecraft-java",
      profile_version: 1,
      server_version: "1.21.11",
      transport_mode: "radmin",
      approval_mode: "host_approval_required",
      runtime_state: "offline",
      overlay_host: "26.10.20.30",
      overlay_dns_name: null,
      overlay_port: 25565,
      radmin_network_name: "sam-mc-weekend",
      player_count: 0,
      max_players: 10,
      idle_shutdown_minutes: 20,
      status_message: "Stopped after 20 minutes idle.",
      last_status_at: now,
      is_demo: true,
    };
    state.servers.set(s1.id, s1);
    state.servers.set(s2.id, s2);
    state.members.set(
      s1.id,
      new Map([
        [
          samId,
          {
            id: crypto.randomUUID(),
            server_id: s1.id,
            user_id: samId,
            display_name: "Sam",
            role: "starter",
            created_at: now,
          },
        ],
      ])
    );
    state.members.set(
      s2.id,
      new Map([
        [
          hostId,
          {
            id: crypto.randomUUID(),
            server_id: s2.id,
            user_id: hostId,
            display_name: "DemoHost",
            role: "starter",
            created_at: now,
          },
        ],
      ])
    );
  }

  return state;
}

function persistState(state) {
  if (!state.stateFile) return;
  const members = [];
  for (const map of state.members.values()) {
    for (const m of map.values()) members.push(m);
  }
  const snapshot = {
    users: Array.from(state.usersById.values()),
    agents: Array.from(state.agents.values()).map((a) => ({
      id: a.id,
      owner_id: a.owner_id,
      label: a.label,
      os_family: a.os_family,
      token_hash: a.token_hash,
      last_heartbeat_ms: a.last_heartbeat_ms || null,
      is_demo: Boolean(a.is_demo),
      created_at: a.created_at,
    })),
    servers: Array.from(state.servers.values()),
    members,
    invites: Array.from(state.invites.values()),
  };
  const dir = path.dirname(state.stateFile);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = `${state.stateFile}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(snapshot, null, 2), "utf8");
  fs.renameSync(tmp, state.stateFile);
}

function isAgentOnline(agent) {
  if (!agent) return false;
  if (agent.is_demo) return true;
  if (!agent.last_heartbeat_ms) return false;
  return Date.now() - agent.last_heartbeat_ms <= HEARTBEAT_STALE_MS;
}

function getCallerRole(state, srv, userId) {
  if (srv.owner_id === userId) return "host";
  const map = state.members.get(srv.id);
  const member = map ? map.get(userId) : null;
  return member ? member.role : null;
}

function serverToDto(state, srv, callerRole) {
  const agent = state.agents.get(srv.host_agent_id);
  const hostOnline = isAgentOnline(agent);
  const effectiveState = hostOnline ? srv.runtime_state || "offline" : "host_offline";
  const displayAddress =
    srv.overlay_host && srv.overlay_port ? `${srv.overlay_host}:${srv.overlay_port}` : null;
  const canPower = callerRole === "host" || callerRole === "starter" || callerRole === "operator";
  const canOperate = callerRole === "host" || callerRole === "operator";

  return {
    id: srv.id,
    owner_id: srv.owner_id,
    host_agent_id: srv.host_agent_id,
    host_label: agent ? agent.label : "Host PC",
    host_os_family: agent ? agent.os_family : "windows",
    caller_role: callerRole,
    can_control_power: canPower,
    can_operate: canOperate,
    slug: srv.slug,
    display_name: srv.display_name,
    game_profile_id: srv.game_profile_id,
    profile_version: srv.profile_version || 1,
    server_version: srv.server_version || null,
    approval_mode: srv.approval_mode || "host_approval_required",
    host_online: hostOnline,
    runtime_state: srv.runtime_state || "offline",
    effective_state: effectiveState,
    player_count: Number(srv.player_count || 0),
    max_players: Number(srv.max_players || 20),
    idle_shutdown_minutes: Number(srv.idle_shutdown_minutes || 15),
    status_message: srv.status_message || null,
    last_status_at: srv.last_status_at || null,
    connect: {
      transport_mode: srv.transport_mode || "none",
      overlay_host: srv.overlay_host || null,
      overlay_dns_name: srv.overlay_dns_name || null,
      overlay_port: srv.overlay_port || null,
      radmin_network_name: srv.radmin_network_name || null,
      display_address: displayAddress,
      security_note: securityNoteFor(srv.transport_mode || "none", srv.game_profile_id),
    },
  };
}

function storeEphemeral(state, cmdId, recipientUserId, data) {
  const now = Date.now();
  for (const [k, v] of state.ephemeral.entries()) {
    if (v.expires_at_ms <= now) state.ephemeral.delete(k);
  }
  if (state.ephemeral.size >= MAX_EPHEMERAL_ENTRIES && !state.ephemeral.has(cmdId)) return;
  state.ephemeral.set(cmdId, {
    recipient_user_id: recipientUserId,
    invite_url: data.invite_url || null,
    summary: data.summary || null,
    log_lines: data.log_lines || null,
    settings: data.settings || null,
    terraria_settings: data.terraria_settings || null,
    expires_at_ms: now + EPHEMERAL_TTL_MS,
  });
}

function takeEphemeralOnce(state, cmdId, callerUserId) {
  const entry = state.ephemeral.get(cmdId);
  if (!entry) return null;
  if (entry.expires_at_ms <= Date.now()) {
    state.ephemeral.delete(cmdId);
    return null;
  }
  if (entry.recipient_user_id !== callerUserId) return null;
  state.ephemeral.delete(cmdId);
  return entry;
}

function commandToDto(cmd, ephemeral) {
  const out = {
    id: cmd.id,
    server_id: cmd.server_id,
    server_slug: cmd.server_slug,
    requested_by: cmd.requested_by,
    kind: cmd.kind,
    status: cmd.status,
    result_code: cmd.result_code || null,
    created_at: cmd.created_at,
    updated_at: cmd.updated_at,
    expires_at: cmd.expires_at,
  };
  if (cmd.payload) out.payload = cmd.payload;
  if (ephemeral && ephemeral.invite_url) out.ephemeral_tailscale_invite_url = ephemeral.invite_url;
  if (ephemeral && ephemeral.summary) out.ephemeral_summary = ephemeral.summary;
  if (ephemeral && ephemeral.log_lines) out.ephemeral_log_lines = ephemeral.log_lines;
  if (ephemeral && ephemeral.settings) out.ephemeral_settings = ephemeral.settings;
  if (ephemeral && ephemeral.terraria_settings) {
    out.ephemeral_terraria_settings = ephemeral.terraria_settings;
  }
  return out;
}

function sendJson(res, status, payload) {
  const body = status === 204 ? Buffer.alloc(0) : Buffer.from(JSON.stringify(payload), "utf8");
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": body.length,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": CSP_HEADER,
  });
  res.end(body);
}

function sendError(res, status, code, message) {
  return sendJson(res, status, { error: { code, message } });
}

function sendFile(res, filePath, contentType) {
  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not Found");
      return;
    }
    res.writeHead(200, {
      "Content-Type": contentType,
      "Content-Length": data.length,
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy": CSP_HEADER,
    });
    res.end(data);
  });
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(new Error("payload too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!chunks.length) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch (e) {
        reject(e);
      }
    });
    req.on("error", reject);
  });
}

function extractBearer(req) {
  const auth = req.headers.authorization || "";
  if (!auth.startsWith("Bearer ")) return null;
  const tok = auth.slice(7).trim();
  return tok || null;
}

function createServer(options) {
  const opts = options || {};
  const apiEnabled = opts.mock !== false || Boolean(opts.devCp);
  const state = createState(opts);

  return http.createServer(async (req, res) => {
    const url = new URL(req.url || "/", "http://127.0.0.1");
    const p = url.pathname;
    const m = req.method || "GET";

    if (m === "GET" && (p === "/" || p === "/index.html")) {
      return sendFile(res, path.join(PANEL_DIR, "index.html"), "text/html; charset=utf-8");
    }
    if (m === "GET" && p === "/src/tokens.css") {
      return sendFile(res, TOKENS_CSS_PATH, "text/css; charset=utf-8");
    }
    if (m === "GET" && p === "/src/panel.css") {
      return sendFile(res, path.join(PANEL_DIR, "src", "panel.css"), "text/css; charset=utf-8");
    }
    if (m === "GET" && p === "/src/api.js") {
      return sendFile(res, path.join(PANEL_DIR, "src", "api.js"), "application/javascript; charset=utf-8");
    }
    if (m === "GET" && p === "/src/panel.js") {
      return sendFile(res, path.join(PANEL_DIR, "src", "panel.js"), "application/javascript; charset=utf-8");
    }

    if (!apiEnabled) {
      return sendError(res, 404, "not_found", "not found");
    }

    try {
      if (m === "GET" && p === "/healthz") {
        return sendJson(res, 200, { status: "ok", mode: opts.devCp ? "dev-cp" : "mock-preview" });
      }
      if (m === "GET" && p === "/v1/config") {
        return sendJson(res, 200, { dev_auth: true, heartbeat_stale_seconds: 30 });
      }
      if (m === "POST" && p === "/v1/auth/dev-login") {
        const body = await readJsonBody(req);
        const name = String(body.username || "").trim();
        if (!name || name.length > 64) {
          return sendError(res, 400, "validation_failed", "username required (1-64 chars)");
        }
        const key = name.toLowerCase();
        let user;
        if (state.demoHostId && !opts.devCp && state.usersByName.size === 0) {
          user = { id: state.demoHostId, display_name: name };
          state.usersByName.set(key, user);
          state.usersById.set(user.id, user);
        } else if (state.usersByName.has(key)) {
          user = state.usersByName.get(key);
        } else {
          user = { id: crypto.randomUUID(), display_name: name };
          state.usersByName.set(key, user);
          state.usersById.set(user.id, user);
          persistState(state);
        }
        const token = `dev_${crypto.randomBytes(18).toString("base64url")}`;
        state.tokens.set(token, user);
        return sendJson(res, 200, { access_token: token, token_type: "Bearer", expires_in: 3600, user });
      }

      // --- Outbound Host-Agent internal routes (`gtt_ha_...` bearer token) ---
      if (p.startsWith("/internal/v1/host-agents/")) {
        const bearer = extractBearer(req);
        if (!bearer || !bearer.startsWith("gtt_ha_")) {
          return sendError(res, 401, "unauthenticated", "host agent token required");
        }
        const agent = state.agentsByTokenHash.get(sha256Hex(bearer));
        if (!agent) {
          return sendError(res, 401, "unauthenticated", "invalid host agent token");
        }

        if (m === "POST" && p === "/internal/v1/host-agents/heartbeat") {
          const body = await readJsonBody(req);
          const forbidden = scanLocalTargets(body);
          if (forbidden) {
            return sendError(res, 400, "validation_failed", `INV-1 forbidden field: ${forbidden}`);
          }
          const reports = Array.isArray(body.servers) ? body.servers.slice(0, 32) : [];
          const nowMs = Date.now();
          const nowIso = new Date(nowMs).toISOString();
          agent.last_heartbeat_ms = nowMs;
          let updated = 0;

          for (const rep of reports) {
            if (!rep || typeof rep.server_id !== "string") continue;
            const srv = state.servers.get(rep.server_id);
            if (!srv || srv.host_agent_id !== agent.id) continue;
            const mode = rep.transport_mode || srv.transport_mode || "none";
            if (rep.overlay_host && !isValidOverlayHost(mode, rep.overlay_host)) {
              return sendError(
                res,
                400,
                "validation_failed",
                "overlay_host must be in 100.64.0.0/10 (tailscale) or 26.0.0.0/8 (radmin)"
              );
            }
            srv.runtime_state = rep.runtime_state || srv.runtime_state;
            srv.transport_mode = mode;
            if (rep.server_version !== undefined) srv.server_version = rep.server_version;
            if (rep.overlay_host !== undefined) srv.overlay_host = rep.overlay_host;
            if (rep.overlay_dns_name !== undefined) srv.overlay_dns_name = rep.overlay_dns_name;
            if (rep.overlay_port !== undefined) srv.overlay_port = rep.overlay_port;
            if (rep.radmin_network_name) srv.radmin_network_name = rep.radmin_network_name;
            if (typeof rep.player_count === "number") srv.player_count = rep.player_count;
            if (typeof rep.max_players === "number") srv.max_players = rep.max_players;
            if (rep.status_message !== undefined) srv.status_message = rep.status_message;
            srv.last_status_at = nowIso;
            updated += 1;
          }
          persistState(state);
          return sendJson(res, 200, { recorded_at: nowIso, updated_servers: updated });
        }

        if (m === "GET" && p === "/internal/v1/host-agents/commands/next") {
          const nowMs = Date.now();
          const nowIso = new Date(nowMs).toISOString();
          const out = [];
          for (const cmd of state.commands.values()) {
            const srv = state.servers.get(cmd.server_id);
            if (!srv || srv.host_agent_id !== agent.id) continue;
            if (
              (cmd.status === "pending_approval" || cmd.status === "queued" || cmd.status === "dispatched") &&
              Date.parse(cmd.expires_at) <= nowMs
            ) {
              cmd.status = "expired";
              cmd.updated_at = nowIso;
              continue;
            }
            if (cmd.status === "queued" && out.length < 8) {
              cmd.status = "dispatched";
              cmd.updated_at = nowIso;
              out.push(commandToDto(cmd, null));
            } else if (cmd.status === "pending_approval" && out.length < 24) {
              out.push(commandToDto(cmd, null));
            }
          }
          return sendJson(res, 200, { commands: out });
        }

        const compMatch = /^\/internal\/v1\/host-agents\/commands\/([^/]+)\/complete$/.exec(p);
        if (m === "POST" && compMatch) {
          const cmd = state.commands.get(compMatch[1]);
          if (!cmd) return sendError(res, 404, "not_found", "command not found");
          const srv = state.servers.get(cmd.server_id);
          if (!srv || srv.host_agent_id !== agent.id) {
            return sendError(res, 404, "not_found", "command not found");
          }
          if (!["pending_approval", "queued", "dispatched"].includes(cmd.status)) {
            return sendError(res, 404, "not_found", "command already completed");
          }
          const body = await readJsonBody(req);
          const forbidden = scanLocalTargets(body);
          if (forbidden) {
            return sendError(res, 400, "validation_failed", `INV-1 forbidden field: ${forbidden}`);
          }
          const succeeded = Boolean(body.succeeded);
          const resultCode = body.result_code ? String(body.result_code) : null;
          cmd.status = succeeded
            ? "succeeded"
            : resultCode === "rejected_by_host"
            ? "rejected"
            : "failed";
          cmd.result_code = resultCode;
          cmd.updated_at = new Date().toISOString();

          const ephem = {};
          if (succeeded && cmd.kind === "mint_tailscale_invite" && body.invite_url) {
            if (!isValidTailscaleInviteUrl(body.invite_url)) {
              return sendError(res, 400, "validation_failed", "invalid Tailscale invite_url");
            }
            ephem.invite_url = body.invite_url;
          }
          if (body.result_summary) {
            ephem.summary = redactLogLine(body.result_summary).slice(0, 256);
          }
          if (Array.isArray(body.log_lines)) {
            ephem.log_lines = body.log_lines.slice(0, 100).map(redactLogLine);
          }
          if (body.settings && typeof body.settings === "object") {
            const setErr = validateSettingsPatch(body.settings);
            if (setErr) {
              return sendError(res, 400, "validation_failed", setErr);
            }
            ephem.settings = body.settings;
          }
          if (body.terraria_settings && typeof body.terraria_settings === "object") {
            const terErr = validateTerrariaSettingsPatch(body.terraria_settings);
            if (terErr) {
              return sendError(res, 400, "validation_failed", terErr);
            }
            ephem.terraria_settings = body.terraria_settings;
          }
          if (
            ephem.invite_url ||
            ephem.summary ||
            ephem.log_lines ||
            ephem.settings ||
            ephem.terraria_settings
          ) {
            storeEphemeral(state, cmd.id, cmd.requested_by, ephem);
          }
          return sendJson(res, 200, commandToDto(cmd, null));
        }

        return sendError(res, 404, "not_found", "not found");
      }

      // --- User-facing API routes ---
      const bearer = extractBearer(req);
      const user = bearer ? state.tokens.get(bearer) || null : null;
      if (!user) return sendError(res, 401, "unauthenticated", "authentication required");

      if (m === "GET" && p === "/v1/me") return sendJson(res, 200, { user });
      if (m === "POST" && p === "/v1/auth/logout") {
        state.tokens.delete(bearer);
        return sendJson(res, 204, null);
      }

      if (m === "POST" && p === "/v1/host-agents") {
        const body = await readJsonBody(req);
        const forbidden = scanLocalTargets(body);
        if (forbidden) return sendError(res, 400, "validation_failed", `INV-1 forbidden field: ${forbidden}`);
        const label = String(body.label || "").trim();
        if (!label || label.length > 64) {
          return sendError(res, 400, "validation_failed", "label must be 1-64 chars");
        }
        const osFamily = ["windows", "linux", "macos"].includes(body.os_family)
          ? body.os_family
          : "windows";
        const id = crypto.randomUUID();
        const agentToken = `gtt_ha_${crypto.randomBytes(24).toString("base64url")}`;
        const tokenHash = sha256Hex(agentToken);
        const createdAt = new Date().toISOString();
        const agent = {
          id,
          owner_id: user.id,
          label,
          os_family: osFamily,
          token_hash: tokenHash,
          last_heartbeat_ms: null,
          is_demo: false,
          created_at: createdAt,
        };
        state.agents.set(id, agent);
        state.agentsByTokenHash.set(tokenHash, agent);
        persistState(state);
        return sendJson(res, 201, {
          id,
          label,
          os_family: osFamily,
          agent_token: agentToken,
          created_at: createdAt,
        });
      }

      if (m === "GET" && p === "/v1/servers") {
        const list = [];
        for (const srv of state.servers.values()) {
          const role = getCallerRole(state, srv, user.id);
          if (role) list.push(serverToDto(state, srv, role));
        }
        return sendJson(res, 200, list);
      }

      if (m === "POST" && p === "/v1/servers") {
        const body = await readJsonBody(req);
        const forbidden = scanLocalTargets(body);
        if (forbidden) return sendError(res, 400, "validation_failed", `INV-1 forbidden field: ${forbidden}`);
        const agent = state.agents.get(body.host_agent_id);
        if (!agent || agent.owner_id !== user.id) {
          return sendError(res, 404, "not_found", "host agent not found");
        }
        const slug = String(body.slug || "minecraft-java");
        if (!/^[a-z][a-z0-9-]{0,31}$/.test(slug)) {
          return sendError(res, 400, "validation_failed", "invalid server slug");
        }
        const id = crypto.randomUUID();
        const srv = {
          id,
          owner_id: user.id,
          host_agent_id: agent.id,
          slug,
          display_name: String(body.display_name || "New Server").trim().slice(0, 64),
          game_profile_id: String(body.game_profile_id || "minecraft-java"),
          profile_version: 1,
          server_version: null,
          transport_mode: body.transport_mode || "tailscale",
          approval_mode: body.approval_mode || "host_approval_required",
          runtime_state: "offline",
          overlay_host: null,
          overlay_dns_name: null,
          overlay_port: null,
          radmin_network_name: body.radmin_network_name || null,
          player_count: 0,
          max_players: Number(body.max_players || 20),
          idle_shutdown_minutes: Number(body.idle_shutdown_minutes || 15),
          status_message: "Waiting for first heartbeat from GTT Desktop.",
          last_status_at: null,
          is_demo: Boolean(agent.is_demo),
        };
        state.servers.set(id, srv);
        state.members.set(id, new Map());
        persistState(state);
        return sendJson(res, 201, serverToDto(state, srv, "host"));
      }

      if (m === "POST" && p === "/v1/server-invites/claim") {
        const body = await readJsonBody(req);
        const secret = String(body.secret || "").trim();
        if (!secret.startsWith("gtt_sinv_")) {
          return sendError(res, 422, "invitation_invalid", "invitation is invalid, expired, or exhausted");
        }
        const hash = sha256Hex(secret);
        let found = null;
        for (const inv of state.invites.values()) {
          if (inv.token_hash === hash) {
            found = inv;
            break;
          }
        }
        if (
          !found ||
          found.revoked_at ||
          Date.parse(found.expires_at) <= Date.now() ||
          found.claim_count >= found.max_claims
        ) {
          return sendError(res, 422, "invitation_invalid", "invitation is invalid, expired, or exhausted");
        }
        const srv = state.servers.get(found.server_id);
        if (!srv) {
          return sendError(res, 422, "invitation_invalid", "invitation is invalid, expired, or exhausted");
        }
        found.claim_count += 1;
        if (srv.owner_id !== user.id) {
          if (!state.members.has(srv.id)) state.members.set(srv.id, new Map());
          const memMap = state.members.get(srv.id);
          if (!memMap.has(user.id)) {
            memMap.set(user.id, {
              id: crypto.randomUUID(),
              server_id: srv.id,
              user_id: user.id,
              display_name: user.display_name,
              role: found.granted_role,
              created_at: new Date().toISOString(),
            });
          }
        }
        persistState(state);
        return sendJson(res, 200, serverToDto(state, srv, getCallerRole(state, srv, user.id) || found.granted_role));
      }

      const srvMatch = /^\/v1\/servers\/([^/]+)$/.exec(p);
      if (srvMatch) {
        const srv = state.servers.get(srvMatch[1]);
        const role = srv ? getCallerRole(state, srv, user.id) : null;
        if (!srv || !role) return sendError(res, 404, "not_found", "not found");
        if (m === "GET") return sendJson(res, 200, serverToDto(state, srv, role));
        if (role !== "host") return sendError(res, 403, "forbidden", "owner required");
        if (m === "PATCH") {
          const body = await readJsonBody(req);
          const forbidden = scanLocalTargets(body);
          if (forbidden) return sendError(res, 400, "validation_failed", `INV-1 forbidden field: ${forbidden}`);
          if (body.display_name) srv.display_name = String(body.display_name).trim().slice(0, 64);
          if (body.approval_mode) srv.approval_mode = body.approval_mode;
          if (body.max_players) srv.max_players = Number(body.max_players);
          if (body.idle_shutdown_minutes) srv.idle_shutdown_minutes = Number(body.idle_shutdown_minutes);
          if (body.transport_mode) srv.transport_mode = body.transport_mode;
          if (body.radmin_network_name !== undefined) srv.radmin_network_name = body.radmin_network_name;
          persistState(state);
          return sendJson(res, 200, serverToDto(state, srv, "host"));
        }
        if (m === "DELETE") {
          state.servers.delete(srv.id);
          state.members.delete(srv.id);
          persistState(state);
          return sendJson(res, 204, null);
        }
      }

      const memMatch = /^\/v1\/servers\/([^/]+)\/members$/.exec(p);
      if (memMatch && m === "GET") {
        const srv = state.servers.get(memMatch[1]);
        const role = srv ? getCallerRole(state, srv, user.id) : null;
        if (!srv || !role) return sendError(res, 404, "not_found", "not found");
        if (role !== "host") return sendError(res, 403, "forbidden", "owner required");
        return sendJson(res, 200, Array.from((state.members.get(srv.id) || new Map()).values()));
      }

      const memItem = /^\/v1\/servers\/([^/]+)\/members\/([^/]+)$/.exec(p);
      if (memItem) {
        const srv = state.servers.get(memItem[1]);
        const role = srv ? getCallerRole(state, srv, user.id) : null;
        if (!srv || !role) return sendError(res, 404, "not_found", "not found");
        if (role !== "host") return sendError(res, 403, "forbidden", "owner required");
        const memMap = state.members.get(srv.id) || new Map();
        const target = memMap.get(memItem[2]);
        if (!target) return sendError(res, 404, "not_found", "member not found");
        if (m === "PATCH") {
          const body = await readJsonBody(req);
          if (!["viewer", "starter", "operator"].includes(body.role)) {
            return sendError(res, 400, "validation_failed", "invalid member role");
          }
          target.role = body.role;
          persistState(state);
          return sendJson(res, 200, target);
        }
        if (m === "DELETE") {
          memMap.delete(memItem[2]);
          persistState(state);
          return sendJson(res, 204, null);
        }
      }

      const invMatch = /^\/v1\/servers\/([^/]+)\/invites$/.exec(p);
      if (invMatch && m === "POST") {
        const srv = state.servers.get(invMatch[1]);
        const role = srv ? getCallerRole(state, srv, user.id) : null;
        if (!srv || !role) return sendError(res, 404, "not_found", "not found");
        if (role !== "host") return sendError(res, 403, "forbidden", "owner required");
        const body = await readJsonBody(req);
        const secret = `gtt_sinv_${crypto.randomBytes(18).toString("base64url")}`;
        const grantedRole = ["viewer", "starter", "operator"].includes(body.granted_role)
          ? body.granted_role
          : "starter";
        const inv = {
          id: crypto.randomUUID(),
          server_id: srv.id,
          token_hash: sha256Hex(secret),
          granted_role: grantedRole,
          max_claims: Math.max(1, Math.min(50, Number(body.max_claims || 5))),
          claim_count: 0,
          expires_at: new Date(
            Date.now() + Math.max(60, Math.min(604800, Number(body.expires_in_seconds || 86400))) * 1000
          ).toISOString(),
          revoked_at: null,
        };
        state.invites.set(inv.id, inv);
        persistState(state);
        return sendJson(res, 201, {
          id: inv.id,
          server_id: inv.server_id,
          secret,
          granted_role: inv.granted_role,
          max_claims: inv.max_claims,
          expires_at: inv.expires_at,
        });
      }

      const invDel = /^\/v1\/servers\/([^/]+)\/invites\/([^/]+)$/.exec(p);
      if (invDel && m === "DELETE") {
        const srv = state.servers.get(invDel[1]);
        const role = srv ? getCallerRole(state, srv, user.id) : null;
        if (!srv || !role) return sendError(res, 404, "not_found", "not found");
        if (role !== "host") return sendError(res, 403, "forbidden", "owner required");
        const inv = state.invites.get(invDel[2]);
        if (!inv || inv.server_id !== srv.id) return sendError(res, 404, "not_found", "invite not found");
        inv.revoked_at = new Date().toISOString();
        persistState(state);
        return sendJson(res, 204, null);
      }

      const cmdCreate = /^\/v1\/servers\/([^/]+)\/commands$/.exec(p);
      if (cmdCreate && m === "POST") {
        const srv = state.servers.get(cmdCreate[1]);
        const role = srv ? getCallerRole(state, srv, user.id) : null;
        if (!srv || !role) return sendError(res, 404, "not_found", "not found");
        const body = await readJsonBody(req);
        const forbidden = scanLocalTargets(body);
        if (forbidden) return sendError(res, 400, "validation_failed", `INV-1 forbidden field: ${forbidden}`);
        const validationErr = validateCommandRequest(body, srv.game_profile_id);
        if (validationErr) return sendError(res, 400, "validation_failed", validationErr);

        const kind = body.kind;
        if ((kind === "start_server" || kind === "stop_server") && role === "viewer") {
          return sendError(res, 403, "forbidden", "starter, operator, or host role required");
        }
        if (OPERATOR_COMMAND_KINDS.has(kind) && role !== "host" && role !== "operator") {
          return sendError(res, 403, "forbidden", "operator or host role required");
        }

        const idemKey = req.headers["idempotency-key"];
        const digest = sha256Hex(`${srv.id}:${kind}:${JSON.stringify(body.payload || null)}`);
        if (idemKey) {
          const prev = state.idempotency.get(`${user.id}:${idemKey}`);
          if (prev) {
            if (prev.digest !== digest) {
              return sendError(res, 422, "idempotency_mismatch", "Idempotency-Key reused with different payload");
            }
            return sendJson(res, prev.status, prev.body);
          }
        }

        const agent = state.agents.get(srv.host_agent_id);
        if (!isAgentOnline(agent)) {
          return sendError(res, 409, "conflict", "host_offline: the host PC is currently offline");
        }
        if (kind === "mint_tailscale_invite" && srv.transport_mode !== "tailscale") {
          return sendError(res, 409, "conflict", "server is not configured for Tailscale Node Sharing");
        }

        const nowIso = new Date().toISOString();
        const id = crypto.randomUUID();
        const cmd = {
          id,
          server_id: srv.id,
          server_slug: srv.slug,
          requested_by: user.id,
          kind,
          status:
            kind === "start_server" && role !== "host" && srv.approval_mode === "host_approval_required"
              ? "pending_approval"
              : "queued",
          payload: body.payload || null,
          result_code: null,
          created_at: nowIso,
          updated_at: nowIso,
          expires_at: new Date(Date.now() + 300_000).toISOString(),
        };

        // Pre-seeded mock demo servers auto-complete locally when no real host agent backs them.
        if (agent && agent.is_demo && cmd.status === "queued") {
          cmd.status = "succeeded";
          if (kind === "start_server") {
            srv.runtime_state = "online";
            cmd.result_code = "started";
          } else if (kind === "stop_server") {
            srv.runtime_state = "offline";
            cmd.result_code = "stopped";
          } else if (kind === "mint_tailscale_invite") {
            cmd.result_code = "invite_minted";
            storeEphemeral(state, id, user.id, {
              invite_url: `https://login.tailscale.com/admin/invite/mock-${crypto.randomBytes(8).toString("hex")}`,
            });
          } else if (kind === "create_backup") {
            cmd.result_code = "backup_created";
            storeEphemeral(state, id, user.id, { summary: `bkp_demo_${Math.floor(Date.now() / 1000)}` });
          } else if (kind === "update_settings") {
            cmd.result_code = "settings_updated";
            if (srv.game_profile_id === "terraria" || srv.game_profile_id === "tmodloader") {
              srv._demoTerrariaSettings = {
                ...DEFAULT_DEMO_TERRARIA_SETTINGS,
                ...(srv._demoTerrariaSettings || {}),
                ...body.payload.terraria_settings,
              };
            } else {
              srv._demoSettings = { ...DEFAULT_DEMO_SETTINGS, ...(srv._demoSettings || {}), ...body.payload.settings };
            }
            storeEphemeral(state, id, user.id, { summary: "updated allow-listed demo settings" });
          } else if (kind === "fetch_settings") {
            cmd.result_code = "settings_fetched";
            if (srv.game_profile_id === "terraria" || srv.game_profile_id === "tmodloader") {
              const snap = {
                ...DEFAULT_DEMO_TERRARIA_SETTINGS,
                ...(srv._demoTerrariaSettings || {}),
                max_players: srv.max_players,
              };
              storeEphemeral(state, id, user.id, {
                summary: "Loaded current demo Terraria serverconfig.txt.",
                terraria_settings: snap,
              });
            } else {
              const snap = { ...DEFAULT_DEMO_SETTINGS, ...(srv._demoSettings || {}), max_players: srv.max_players };
              storeEphemeral(state, id, user.id, {
                summary: "Loaded current demo server.properties.",
                settings: snap,
              });
            }
          } else if (kind === "whitelist_add" || kind === "whitelist_remove") {
            cmd.result_code = kind === "whitelist_add" ? "whitelist_added" : "whitelist_removed";
            storeEphemeral(state, id, user.id, { summary: `${kind} ${body.payload.username}` });
          } else if (kind === "fetch_logs") {
            cmd.result_code = "logs_fetched";
            storeEphemeral(state, id, user.id, {
              summary: "Fetched 2 redacted demo log line(s).",
              log_lines: [
                "[INFO] Demo server running on 127.0.0.1 (overlay-only)",
                "[INFO] Alex joined from [REDACTED-IP]",
              ],
            });
          }
        }

        state.commands.set(id, cmd);
        const dto = commandToDto(cmd, null);
        if (idemKey) {
          state.idempotency.set(`${user.id}:${idemKey}`, { digest, status: 202, body: dto });
        }
        return sendJson(res, 202, dto);
      }

      const cmdGet = /^\/v1\/servers\/([^/]+)\/commands\/([^/]+)$/.exec(p);
      if (cmdGet && m === "GET") {
        const srv = state.servers.get(cmdGet[1]);
        const role = srv ? getCallerRole(state, srv, user.id) : null;
        if (!srv || !role) return sendError(res, 404, "not_found", "not found");
        const cmd = state.commands.get(cmdGet[2]);
        if (!cmd || cmd.server_id !== srv.id) return sendError(res, 404, "not_found", "not found");
        if (role !== "host" && cmd.requested_by !== user.id) {
          return sendError(res, 404, "not_found", "not found");
        }
        const ephem = cmd.requested_by === user.id ? takeEphemeralOnce(state, cmd.id, user.id) : null;
        return sendJson(res, 200, commandToDto(cmd, ephem));
      }

      const cmdDec = /^\/v1\/servers\/([^/]+)\/commands\/([^/]+)\/decision$/.exec(p);
      if (cmdDec && m === "POST") {
        const srv = state.servers.get(cmdDec[1]);
        const role = srv ? getCallerRole(state, srv, user.id) : null;
        if (!srv || !role) return sendError(res, 404, "not_found", "not found");
        if (role !== "host") return sendError(res, 403, "forbidden", "owner required");
        const cmd = state.commands.get(cmdDec[2]);
        if (!cmd || cmd.server_id !== srv.id || cmd.status !== "pending_approval") {
          return sendError(res, 404, "not_found", "pending command not found");
        }
        const body = await readJsonBody(req);
        cmd.status = body.approve ? "queued" : "rejected";
        cmd.updated_at = new Date().toISOString();
        return sendJson(res, 200, commandToDto(cmd, null));
      }

      return sendError(res, 404, "not_found", "not found");
    } catch (err) {
      return sendError(res, 400, "validation_failed", err.message);
    }
  });
}

if (require.main === module) {
  const args = process.argv.slice(2);
  const devCp = args.includes("--dev-cp");
  const mock = !args.includes("--no-mock") && !devCp;
  const portIdx = args.indexOf("--port");
  const port = portIdx !== -1 ? Number(args[portIdx + 1]) : Number(process.env.PORT || 4173);
  const stateIdx = args.indexOf("--state");
  const stateFile = stateIdx !== -1 ? path.resolve(args[stateIdx + 1]) : null;
  const host = "127.0.0.1";
  const server = createServer({ mock, devCp, stateFile });
  server.listen(port, host, () => {
    console.log(`[INFO] GTT Shared Web Panel listening on http://${host}:${port}`);
    if (devCp) {
      console.log(
        `[INFO] Local Dev Control Plane enabled (state: ${stateFile || "in-memory"}; pairs directly with debug gtt-desktop).`
      );
    } else if (mock) {
      console.log("[INFO] Preview + Host-Agent dev API enabled (pass --dev-cp for clean state or --no-mock for static only).");
    }
  });
}

module.exports = { createServer, createMockState: createState, CSP_HEADER };
