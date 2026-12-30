"use strict";

/**
 * Live end-to-end integration test pairing the compiled `gtt-desktop` binary with
 * `apps/panel/server.js` (`--dev-cp` mode) over loopback `127.0.0.1`.
 *
 * Exercises:
 * - Isolated `LOCALAPPDATA` data root (never touches user's real `%LOCALAPPDATA%\GTT`)
 * - Per-launch `X-GTT-Session` guard on `gtt-desktop`
 * - Multi-user RBAC (`host`, `starter` -> promoted to `operator`, `stranger` -> `404 not_found`)
 * - Zero plaintext secrets in persisted `state.json`
 * - Real background heartbeat from `gtt-desktop` flipping server from `host_offline` -> `offline`
 * - Real remote operator commands (`update_settings`, `create_backup`, `fetch_logs`) executed by
 *   `gtt-desktop` on disk and returned via RAM-only burn-on-first-read ephemeral output.
 */

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");

const { createServer } = require("../server.js");

const REPO_ROOT = path.resolve(__dirname, "..", "..", "..");
const DESKTOP_BIN = path.join(
  REPO_ROOT,
  "target",
  "debug",
  process.platform === "win32" ? "gtt-desktop.exe" : "gtt-desktop"
);

function httpReq(baseUrl, method, reqPath, options) {
  const opts = options || {};
  const url = new URL(reqPath, baseUrl);
  const bodyBuf = opts.body !== undefined ? Buffer.from(JSON.stringify(opts.body), "utf8") : null;
  const headers = { ...(opts.headers || {}) };
  if (bodyBuf) {
    headers["Content-Type"] = "application/json";
    headers["Content-Length"] = bodyBuf.length;
  }
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: url.hostname,
        port: url.port,
        path: url.pathname + url.search,
        method,
        headers,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try {
            json = text ? JSON.parse(text) : null;
          } catch (_) {
            json = null;
          }
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      }
    );
    req.on("error", reject);
    if (bodyBuf) req.write(bodyBuf);
    req.end();
  });
}

async function waitFor(fn, timeoutMs, intervalMs, label) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      const val = await fn();
      if (val) return val;
    } catch (e) {
      lastErr = e;
    }
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(`Timed out waiting for ${label}${lastErr ? `: ${lastErr.message}` : ""}`);
}

async function run() {
  if (!fs.existsSync(DESKTOP_BIN)) {
    throw new Error(`Compiled desktop binary not found at ${DESKTOP_BIN}. Run cargo build --bins first.`);
  }

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "gtt-e2e-"));
  const stateFile = path.join(tmpRoot, "dev-cp-state.json");
  const localAppData = path.join(tmpRoot, "localappdata");
  const worldDir = path.join(localAppData, "GTT", "servers", "minecraft-java", "world");
  fs.mkdirSync(worldDir, { recursive: true });
  fs.writeFileSync(path.join(worldDir, "level.dat"), Buffer.from("mock-nbt-world-data", "utf8"));

  const cpServer = createServer({ devCp: true, stateFile });
  await new Promise((resolve) => cpServer.listen(0, "127.0.0.1", resolve));
  const cpPort = cpServer.address().port;
  const cpUrl = `http://127.0.0.1:${cpPort}`;

  let desktopProc = null;
  try {
    // 1. Spawn real gtt-desktop binary on ephemeral port with isolated LOCALAPPDATA.
    let desktopUrl = null;
    let desktopLogs = "";
    desktopProc = spawn(DESKTOP_BIN, ["--no-open", "--port", "0"], {
      cwd: REPO_ROOT,
      env: { ...process.env, LOCALAPPDATA: localAppData },
      stdio: ["ignore", "pipe", "pipe"],
    });
    desktopProc.stdout.on("data", (d) => {
      const s = d.toString("utf8");
      desktopLogs += s;
      const m = /(?:Engine API URL|Web UI URL):\s*(http:\/\/127\.0\.0\.1:\d+)/.exec(desktopLogs);
      if (m) desktopUrl = m[1];
    });
    desktopProc.stderr.on("data", (d) => {
      desktopLogs += d.toString("utf8");
    });

    await waitFor(() => desktopUrl, 10_000, 100, "gtt-desktop startup URL");

    // 2. Fetch headless JSON root (no HTML) and retrieve per-launch X-GTT-Session token.
    const idx = await httpReq(desktopUrl, "GET", "/");
    assert.equal(idx.status, 200);
    assert.equal(idx.json && idx.json.mode, "headless");

    // Verify browser cross-origin request to /api/session is rejected with 403.
    const badSess = await httpReq(desktopUrl, "GET", "/api/session", {
      headers: { Origin: "https://evil.example" },
    });
    assert.equal(badSess.status, 403, "headless /api/session must reject requests carrying Origin");

    const sess = await httpReq(desktopUrl, "GET", "/api/session");
    assert.equal(sess.status, 200);
    const sessionToken = sess.json && sess.json.session_token;
    assert.ok(
      typeof sessionToken === "string" && sessionToken.length >= 32,
      "gtt-desktop headless /api/session must return per-launch session token"
    );

    // Verify missing X-GTT-Session is rejected with 401.
    const unauthPair = await httpReq(desktopUrl, "POST", "/api/engine/agent/pair", {
      body: { control_plane_url: cpUrl, agent_token: "gtt_ha_fake" },
    });
    assert.equal(unauthPair.status, 401, "desktop bridge must reject missing X-GTT-Session");

    // 3. Sign in Host, Friend, and Stranger on local dev control plane.
    const hostLogin = await httpReq(cpUrl, "POST", "/v1/auth/dev-login", { body: { username: "HostChris" } });
    assert.equal(hostLogin.status, 200);
    const hostHdr = { Authorization: `Bearer ${hostLogin.json.access_token}` };

    const friendLogin = await httpReq(cpUrl, "POST", "/v1/auth/dev-login", { body: { username: "FriendAlex" } });
    assert.equal(friendLogin.status, 200);
    const friendHdr = { Authorization: `Bearer ${friendLogin.json.access_token}` };

    const strangerLogin = await httpReq(cpUrl, "POST", "/v1/auth/dev-login", { body: { username: "StrangerBob" } });
    assert.equal(strangerLogin.status, 200);
    const strangerHdr = { Authorization: `Bearer ${strangerLogin.json.access_token}` };

    // 4. Register Host Agent & create Shared Server (verify INV-1 local_port is rejected).
    const reg = await httpReq(cpUrl, "POST", "/v1/host-agents", {
      headers: hostHdr,
      body: { label: "E2E Host PC", os_family: "windows" },
    });
    assert.equal(reg.status, 201);
    assert.ok(reg.json.agent_token.startsWith("gtt_ha_"));

    const badInv1 = await httpReq(cpUrl, "POST", "/v1/servers", {
      headers: hostHdr,
      body: {
        host_agent_id: reg.json.id,
        slug: "minecraft-java",
        display_name: "Bad",
        game_profile_id: "minecraft-java",
        local_port: 25565,
      },
    });
    assert.equal(badInv1.status, 400);

    const createdSrv = await httpReq(cpUrl, "POST", "/v1/servers", {
      headers: hostHdr,
      body: {
        host_agent_id: reg.json.id,
        slug: "minecraft-java",
        display_name: "Live E2E SMP",
        game_profile_id: "minecraft-java",
        transport_mode: "tailscale",
        approval_mode: "host_approval_required",
      },
    });
    assert.equal(createdSrv.status, 201);
    assert.equal(createdSrv.json.effective_state, "host_offline");
    const serverId = createdSrv.json.id;

    // Stranger gets 404 not_found (SEC-009).
    const strangerGet = await httpReq(cpUrl, "GET", `/v1/servers/${serverId}`, { headers: strangerHdr });
    assert.equal(strangerGet.status, 404);

    // Host invites Friend as starter; Friend claims.
    const inv = await httpReq(cpUrl, "POST", `/v1/servers/${serverId}/invites`, {
      headers: hostHdr,
      body: { granted_role: "starter", max_claims: 1, expires_in_seconds: 3600 },
    });
    assert.equal(inv.status, 201);
    assert.ok(inv.json.secret.startsWith("gtt_sinv_"));

    const claim = await httpReq(cpUrl, "POST", "/v1/server-invites/claim", {
      headers: friendHdr,
      body: { secret: inv.json.secret },
    });
    assert.equal(claim.status, 200);
    assert.equal(claim.json.caller_role, "starter");
    assert.equal(claim.json.can_operate, false);

    // Persisted dev-cp state.json must NEVER store plaintext agent_token or invite secret.
    const persistedText = fs.readFileSync(stateFile, "utf8");
    assert.ok(!persistedText.includes(reg.json.agent_token), "state.json leaked plaintext agent_token");
    assert.ok(!persistedText.includes(inv.json.secret), "state.json leaked plaintext invite secret");

    // 5. Pair live gtt-desktop.exe with dev control plane via /api/engine/agent/pair.
    const pairRes = await httpReq(desktopUrl, "POST", "/api/engine/agent/pair", {
      headers: { "X-GTT-Session": sessionToken },
      body: {
        control_plane_url: cpUrl,
        agent_token: reg.json.agent_token,
        server_id: serverId,
      },
    });
    assert.equal(pairRes.status, 200, `pair failed: ${pairRes.text}`);

    // 6. Wait for live heartbeat from gtt-desktop -> dev control plane!
    const onlineSrv = await waitFor(
      async () => {
        const r = await httpReq(cpUrl, "GET", `/v1/servers/${serverId}`, { headers: hostHdr });
        return r.status === 200 && r.json.host_online ? r.json : null;
      },
      12_000,
      300,
      "first live heartbeat from gtt-desktop"
    );
    assert.equal(onlineSrv.host_online, true);
    assert.equal(onlineSrv.effective_state, "offline");

    // 7. Starter is denied operator command (403 forbidden).
    const deniedOp = await httpReq(cpUrl, "POST", `/v1/servers/${serverId}/commands`, {
      headers: { ...friendHdr, "Idempotency-Key": "e2e-deny-op-1" },
      body: { kind: "create_backup" },
    });
    assert.equal(deniedOp.status, 403);

    // Host promotes Friend -> operator.
    const promoted = await httpReq(
      cpUrl,
      "PATCH",
      `/v1/servers/${serverId}/members/${friendLogin.json.user.id}`,
      { headers: hostHdr, body: { role: "operator" } }
    );
    assert.equal(promoted.status, 200);
    assert.equal(promoted.json.role, "operator");

    // Protected setting (enable_rcon) and invalid username are rejected with 400.
    const badRcon = await httpReq(cpUrl, "POST", `/v1/servers/${serverId}/commands`, {
      headers: { ...friendHdr, "Idempotency-Key": "e2e-bad-rcon" },
      body: { kind: "update_settings", payload: { settings: { enable_rcon: true } } },
    });
    assert.equal(badRcon.status, 400);

    // 8. Operator runs live `update_settings` with categorized properties -> gtt-desktop writes server.properties!
    const setCmd = await httpReq(cpUrl, "POST", `/v1/servers/${serverId}/commands`, {
      headers: { ...friendHdr, "Idempotency-Key": "e2e-set-1" },
      body: {
        kind: "update_settings",
        payload: {
          settings: {
            motd: "Live E2E SMP",
            max_players: 14,
            difficulty: "hard",
            hardcore: true,
            allow_flight: true,
            spawn_protection: 8,
            level_seed: "77742",
            level_type: "minecraft:amplified",
            view_distance: 12,
            simulation_distance: 8,
            entity_broadcast_range_percentage: 125,
            player_idle_timeout: 30,
            white_list: true,
            resource_pack: "https://packs.example.com/smp.zip",
            resource_pack_sha1: "0123456789abcdef0123456789abcdef01234567",
          },
        },
      },
    });
    assert.equal(setCmd.status, 202);

    const setDone = await waitFor(
      async () => {
        const r = await httpReq(cpUrl, "GET", `/v1/servers/${serverId}/commands/${setCmd.json.id}`, {
          headers: friendHdr,
        });
        return r.status === 200 && r.json.status === "succeeded" ? r.json : null;
      },
      12_000,
      300,
      "live update_settings completion"
    );
    assert.equal(setDone.result_code, "settings_updated");
    const propsPath = path.join(localAppData, "GTT", "servers", "minecraft-java", "server.properties");
    const propsText = fs.readFileSync(propsPath, "utf8");
    assert.ok(propsText.includes("motd=Live E2E SMP"), "server.properties missing updated MOTD");
    assert.ok(propsText.includes("max-players=14"), "server.properties missing updated max-players");
    assert.ok(propsText.includes("difficulty=hard"), "server.properties missing updated difficulty");
    assert.ok(propsText.includes("hardcore=true"), "server.properties missing hardcore=true");
    assert.ok(propsText.includes("view-distance=12"), "server.properties missing view-distance=12");
    assert.ok(propsText.includes("level-type=minecraft:amplified"), "server.properties missing level-type");
    assert.ok(propsText.includes("white-list=true"), "server.properties missing updated white-list");
    assert.ok(propsText.includes("server-ip=127.0.0.1"), "protected server-ip must stay 127.0.0.1");
    assert.ok(propsText.includes("enable-rcon=false"), "protected enable-rcon must stay false");

    // 8b. Operator runs live `fetch_settings` -> reads back all 27 properties once & burns!
    const fetchSetCmd = await httpReq(cpUrl, "POST", `/v1/servers/${serverId}/commands`, {
      headers: { ...friendHdr, "Idempotency-Key": "e2e-fetch-set-1" },
      body: { kind: "fetch_settings" },
    });
    assert.equal(fetchSetCmd.status, 202);
    const fetchSetDone = await waitFor(
      async () => {
        const r = await httpReq(cpUrl, "GET", `/v1/servers/${serverId}/commands/${fetchSetCmd.json.id}`, {
          headers: friendHdr,
        });
        return r.status === 200 && r.json.status === "succeeded" ? r.json : null;
      },
      12_000,
      300,
      "live fetch_settings completion"
    );
    assert.equal(fetchSetDone.result_code, "settings_fetched");
    assert.ok(fetchSetDone.ephemeral_settings, "expected ephemeral_settings on first read");
    assert.equal(fetchSetDone.ephemeral_settings.motd, "Live E2E SMP");
    assert.equal(fetchSetDone.ephemeral_settings.hardcore, true);
    assert.equal(fetchSetDone.ephemeral_settings.view_distance, 12);
    assert.equal(fetchSetDone.ephemeral_settings.level_type, "minecraft:amplified");
    assert.equal(fetchSetDone.ephemeral_settings.resource_pack, "https://packs.example.com/smp.zip");
    const fetchSetSecond = await httpReq(
      cpUrl,
      "GET",
      `/v1/servers/${serverId}/commands/${fetchSetCmd.json.id}`,
      { headers: friendHdr }
    );
    assert.equal(fetchSetSecond.json.ephemeral_settings, undefined);

    // 9. Operator runs live `create_backup` -> gtt-desktop copies world/ to backups/bkp_*!
    const bkpCmd = await httpReq(cpUrl, "POST", `/v1/servers/${serverId}/commands`, {
      headers: { ...friendHdr, "Idempotency-Key": "e2e-bkp-1" },
      body: { kind: "create_backup" },
    });
    assert.equal(bkpCmd.status, 202);

    const bkpDone = await waitFor(
      async () => {
        const r = await httpReq(cpUrl, "GET", `/v1/servers/${serverId}/commands/${bkpCmd.json.id}`, {
          headers: friendHdr,
        });
        return r.status === 200 && r.json.status === "succeeded" ? r.json : null;
      },
      12_000,
      300,
      "live create_backup completion"
    );
    assert.equal(bkpDone.result_code, "backup_created");
    const backupsDir = path.join(localAppData, "GTT", "servers", "minecraft-java", "backups");
    const backupFolders = fs.readdirSync(backupsDir);
    assert.ok(backupFolders.length >= 1, "expected at least one backup folder created on host PC");

    // 10. Operator runs live `fetch_logs` -> redacted log lines delivered once & burned!
    const logCmd = await httpReq(cpUrl, "POST", `/v1/servers/${serverId}/commands`, {
      headers: { ...friendHdr, "Idempotency-Key": "e2e-logs-1" },
      body: { kind: "fetch_logs", payload: { max_lines: 25 } },
    });
    assert.equal(logCmd.status, 202);

    const logDone = await waitFor(
      async () => {
        const r = await httpReq(cpUrl, "GET", `/v1/servers/${serverId}/commands/${logCmd.json.id}`, {
          headers: friendHdr,
        });
        return r.status === 200 && r.json.status === "succeeded" ? r.json : null;
      },
      12_000,
      300,
      "live fetch_logs completion"
    );
    assert.equal(logDone.result_code, "logs_fetched");
    assert.ok(Array.isArray(logDone.ephemeral_log_lines), "expected ephemeral_log_lines on first read");
    assert.ok(
      logDone.ephemeral_log_lines.some((l) => l.includes("Created world backup")),
      `expected backup log line, got: ${JSON.stringify(logDone.ephemeral_log_lines)}`
    );

    // Second read gets no ephemeral_log_lines (burned on first read).
    const logSecond = await httpReq(cpUrl, "GET", `/v1/servers/${serverId}/commands/${logCmd.json.id}`, {
      headers: friendHdr,
    });
    assert.equal(logSecond.status, 200);
    assert.equal(logSecond.json.ephemeral_log_lines, undefined);

    // 11. Terraria multi-game E2E: create local Terraria server + shared panel card, reject whitelist_add,
    //     apply remote `update_settings` with `terraria_settings`, and read back `ephemeral_terraria_settings` once!
    const localTer = await httpReq(desktopUrl, "POST", "/api/engine/servers", {
      headers: { "X-GTT-Session": sessionToken },
      body: {
        display_name: "E2E Terraria World",
        slug: "e2e-terraria",
        game_profile_id: "terraria",
        preset: "classic-coop",
        world_name: "E2EWorld",
        world_size: "small",
        max_players: 6,
      },
    });
    assert.equal(localTer.status, 200, `local Terraria create failed: ${localTer.text}`);
    assert.equal(localTer.json.server.local_port, 7777);

    const sharedTer = await httpReq(cpUrl, "POST", "/v1/servers", {
      headers: hostHdr,
      body: {
        host_agent_id: reg.json.id,
        slug: "e2e-terraria",
        display_name: "E2E Terraria Shared",
        game_profile_id: "terraria",
        transport_mode: "tailscale",
        approval_mode: "auto_for_starters",
        max_players: 8,
      },
    });
    assert.equal(sharedTer.status, 201);
    assert.ok(sharedTer.json.connect.security_note.includes("upnp=0"));
    const terServerId = sharedTer.json.id;

    // Re-point desktop host-agent to the Terraria server.
    const cfgTer = await httpReq(desktopUrl, "POST", "/api/engine/agent/config", {
      headers: { "X-GTT-Session": sessionToken },
      body: { server_id: terServerId, server_slug: "e2e-terraria" },
    });
    assert.equal(cfgTer.status, 200);

    // Minecraft whitelist command is rejected on Terraria servers with 400.
    const badWlOnTer = await httpReq(cpUrl, "POST", `/v1/servers/${terServerId}/commands`, {
      headers: { ...hostHdr, "Idempotency-Key": "e2e-ter-bad-wl" },
      body: { kind: "whitelist_add", payload: { username: "Alex" } },
    });
    assert.equal(badWlOnTer.status, 400);

    // Protected Terraria upnp key is rejected with 400.
    const badUpnp = await httpReq(cpUrl, "POST", `/v1/servers/${terServerId}/commands`, {
      headers: { ...hostHdr, "Idempotency-Key": "e2e-ter-bad-upnp" },
      body: { kind: "update_settings", payload: { terraria_settings: { upnp: true } } },
    });
    assert.equal(badUpnp.status, 400);

    // Remote Terraria `update_settings` updates serverconfig.txt on disk while preserving ip=127.0.0.1 and upnp=0.
    const terSetCmd = await httpReq(cpUrl, "POST", `/v1/servers/${terServerId}/commands`, {
      headers: { ...hostHdr, "Idempotency-Key": "e2e-ter-set-1" },
      body: {
        kind: "update_settings",
        payload: {
          terraria_settings: {
            world_name: "BossRushE2E",
            world_size: "large",
            difficulty: "master",
            max_players: 10,
            motd: "Terraria Live E2E",
            secure: true,
            slow_liquids: true,
          },
        },
      },
    });
    assert.equal(terSetCmd.status, 202);
    const terSetDone = await waitFor(
      async () => {
        const r = await httpReq(cpUrl, "GET", `/v1/servers/${terServerId}/commands/${terSetCmd.json.id}`, {
          headers: hostHdr,
        });
        return r.status === 200 && r.json.status === "succeeded" ? r.json : null;
      },
      12_000,
      300,
      "live Terraria update_settings completion"
    );
    assert.equal(terSetDone.result_code, "settings_updated");
    const terCfgText = fs.readFileSync(
      path.join(localAppData, "GTT", "servers", "e2e-terraria", "serverconfig.txt"),
      "utf8"
    );
    assert.ok(terCfgText.includes("worldname=BossRushE2E"));
    assert.ok(terCfgText.includes("difficulty=2"));
    assert.ok(terCfgText.includes("maxplayers=10"));
    assert.ok(terCfgText.includes("ip=127.0.0.1"));
    assert.ok(terCfgText.includes("upnp=0"));

    // Remote Terraria `fetch_settings` returns `ephemeral_terraria_settings` once and burns on second read.
    const terFetchCmd = await httpReq(cpUrl, "POST", `/v1/servers/${terServerId}/commands`, {
      headers: { ...hostHdr, "Idempotency-Key": "e2e-ter-fetch-1" },
      body: { kind: "fetch_settings" },
    });
    assert.equal(terFetchCmd.status, 202);
    const terFetchDone = await waitFor(
      async () => {
        const r = await httpReq(cpUrl, "GET", `/v1/servers/${terServerId}/commands/${terFetchCmd.json.id}`, {
          headers: hostHdr,
        });
        return r.status === 200 && r.json.status === "succeeded" ? r.json : null;
      },
      12_000,
      300,
      "live Terraria fetch_settings completion"
    );
    assert.equal(terFetchDone.result_code, "settings_fetched");
    assert.ok(terFetchDone.ephemeral_terraria_settings, "expected ephemeral_terraria_settings on first read");
    assert.equal(terFetchDone.ephemeral_terraria_settings.world_name, "BossRushE2E");
    assert.equal(terFetchDone.ephemeral_terraria_settings.difficulty, "master");
    assert.equal(terFetchDone.ephemeral_terraria_settings.slow_liquids, true);

    const terFetchSecond = await httpReq(
      cpUrl,
      "GET",
      `/v1/servers/${terServerId}/commands/${terFetchCmd.json.id}`,
      { headers: hostHdr }
    );
    assert.equal(terFetchSecond.json.ephemeral_terraria_settings, undefined);

    console.log("e2e_desktop_panel_test.js PASSED (live gtt-desktop <-> apps/panel pairing, heartbeat, Minecraft + Terraria settings, backup, logs)");
  } finally {
    if (desktopProc && !desktopProc.killed) {
      desktopProc.kill();
      await new Promise((r) => setTimeout(r, 300));
    }
    await new Promise((resolve) => cpServer.close(resolve));
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
