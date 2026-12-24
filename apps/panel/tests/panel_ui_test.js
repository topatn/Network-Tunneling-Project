"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const vm = require("node:vm");

const panelDir = path.resolve(__dirname, "..");
const indexHtml = fs.readFileSync(path.join(panelDir, "index.html"), "utf8");
const panelCss = fs.readFileSync(path.join(panelDir, "src", "panel.css"), "utf8");
const apiJs = fs.readFileSync(path.join(panelDir, "src", "api.js"), "utf8");
const panelJs = fs.readFileSync(path.join(panelDir, "src", "panel.js"), "utf8");
const serverJs = fs.readFileSync(path.join(panelDir, "server.js"), "utf8");

// 1. Syntax checks.
new vm.Script(apiJs, { filename: "api.js" });
new vm.Script(panelJs, { filename: "panel.js" });
new vm.Script(serverJs.replace(/^#!.*\n/, ""), { filename: "server.js" });

// 2. HTML policy, accessibility, and strict-CSP checks.
const SRV_012 = "NOT AN OFFICIAL MINECRAFT PRODUCT. NOT APPROVED BY OR ASSOCIATED WITH MOJANG OR MICROSOFT";
assert.ok(indexHtml.includes(SRV_012), "index.html must include verbatim SRV-012 disclaimer");
assert.ok(indexHtml.includes('class="skip-link"'), "index.html must include a skip link");
assert.ok(indexHtml.includes('aria-live="polite"'), "index.html must include an ARIA live region");
assert.ok(indexHtml.includes('name="referrer" content="no-referrer"'), "index.html must set no-referrer");
assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(indexHtml), "index.html must not contain inline <script>");
assert.ok(!/\sstyle\s*=/i.test(indexHtml), "index.html must not contain inline style= attributes");
assert.ok(!/\son[a-z]+\s*=/i.test(indexHtml), "index.html must not contain inline event handlers");
assert.ok(indexHtml.includes('./src/tokens.css'), "index.html must load shared tokens.css");

// 3. CSS token reuse, contrast safety, and motion/focus rules.
assert.ok(panelCss.includes("var(--"), "panel.css must reuse tokens.css CSS variables");
assert.ok(panelCss.includes(":focus-visible"), "panel.css must define :focus-visible outline");
assert.ok(panelCss.includes("prefers-reduced-motion"), "panel.css must honor prefers-reduced-motion");
const rawHex = panelCss.match(/#[0-9a-fA-F]{3,8}\b/g) || [];
assert.deepEqual(rawHex, [], `panel.css must not embed raw hex colors: ${rawHex.join(", ")}`);

// 4. Static XSS & secret-storage invariants across JS files.
for (const [name, src] of [["api.js", apiJs], ["panel.js", panelJs]]) {
  assert.ok(!src.includes("localStorage"), `${name} must not use localStorage`);
  assert.ok(!src.includes("innerHTML"), `${name} must not use innerHTML (XSS guard)`);
  assert.ok(!src.includes("outerHTML"), `${name} must not use outerHTML`);
  assert.ok(!src.includes("insertAdjacentHTML"), `${name} must not use insertAdjacentHTML`);
  assert.ok(!src.includes("document.write"), `${name} must not use document.write`);
  assert.ok(!/\beval\s*\(/.test(src), `${name} must not use eval()`);
  assert.ok(!/\bnew\s+Function\b/.test(src), `${name} must not use new Function()`);
}
assert.ok(apiJs.includes("sessionStorage"), "api.js must store access token in sessionStorage");
assert.ok(apiJs.includes("Idempotency-Key"), "api.js must send Idempotency-Key on commands");

// 5. Pure panel logic tests.
const panel = require("../src/panel.js");
const api = require("../src/api.js");

assert.deepEqual(panel.parseRoute("#/login").name, "login");
assert.deepEqual(panel.parseRoute("#/join").name, "join");
assert.deepEqual(panel.parseRoute("#/servers").name, "servers");
const srvRoute = panel.parseRoute("#/server/abc-123?tab=settings");
assert.equal(srvRoute.name, "server");
assert.equal(srvRoute.id, "abc-123");
assert.equal(srvRoute.params.get("tab"), "settings");

// All 6 honest effective states have distinct icon + non-empty label.
for (const st of ["host_offline", "offline", "starting", "online", "stopping", "failed"]) {
  const d = panel.describeState(st);
  assert.ok(d.label.length > 0 && d.icon.length > 0 && d.tone.length > 0, `invalid state spec for ${st}`);
}
assert.equal(panel.describeState("host_offline").label, "Host PC offline");

// Primary action gating matrix.
const baseServer = {
  host_online: true,
  effective_state: "offline",
  caller_role: "starter",
  can_control_power: true,
  approval_mode: "host_approval_required",
};
assert.equal(
  panel.describePrimaryAction({ ...baseServer, host_online: false, effective_state: "host_offline" }).label,
  "Host PC offline"
);
assert.equal(panel.describePrimaryAction(baseServer).label, "Request Start");
assert.equal(
  panel.describePrimaryAction({ ...baseServer, approval_mode: "auto_for_starters" }).label,
  "Start Server"
);
assert.equal(
  panel.describePrimaryAction({ ...baseServer, caller_role: "host" }).label,
  "Start Server"
);
assert.equal(
  panel.describePrimaryAction({ ...baseServer, effective_state: "online" }).label,
  "Stop Server"
);
assert.equal(
  panel.describePrimaryAction({ ...baseServer, caller_role: "viewer", can_control_power: false }).kind,
  "none"
);
const pendingStarter = panel.describePrimaryAction(baseServer, {
  id: "cmd-1",
  kind: "start_server",
  status: "pending_approval",
});
assert.equal(pendingStarter.kind, "pending_approval");
assert.equal(pendingStarter.canDecide, false);
const pendingHost = panel.describePrimaryAction({ ...baseServer, caller_role: "host" }, {
  id: "cmd-1",
  kind: "start_server",
  status: "pending_approval",
});
assert.equal(pendingHost.canDecide, true);

// Connect cards: Tailscale vs Radmin.
const tsGuide = panel.describeConnectSteps({
  connect: {
    transport_mode: "tailscale",
    overlay_host: "100.64.0.5",
    overlay_dns_name: "pc.tail.ts.net",
    overlay_port: 25565,
    display_address: "100.64.0.5:25565",
    security_note: "Tailnet ACL note",
  },
});
assert.equal(tsGuide.displayAddress, "100.64.0.5:25565");
assert.equal(tsGuide.magicDnsAddress, "pc.tail.ts.net:25565");
assert.equal(tsGuide.includesPasswordField, false);

const radGuide = panel.describeConnectSteps({
  connect: {
    transport_mode: "radmin",
    overlay_host: "26.1.2.3",
    overlay_port: 25565,
    radmin_network_name: "my-room",
    display_address: "26.1.2.3:25565",
    security_note: "flat virtual LAN (26.0.0.0/8)",
  },
});
assert.equal(radGuide.radminNetworkName, "my-room");
assert.equal(radGuide.includesPasswordField, false);
assert.ok(radGuide.passwordNotice.includes("never stored on this server"));
assert.ok(radGuide.securityNote.includes("flat virtual LAN"));

// Honest revocation & manual Tailscale invite disclosures.
assert.ok(panel.REVOCATION_NOTICE.includes("Tailscale share"));
assert.ok(panel.REVOCATION_NOTICE.includes("Radmin room password"));
assert.ok(panel.REVOCATION_NOTICE.includes("Minecraft whitelist"));
assert.ok(panel.TAILSCALE_MANUAL_INVITE_NOTICE.includes("Tailscale Admin Console"));

// Safe Tailscale invite URL check.
assert.equal(panel.isSafeTailscaleInviteUrl("https://login.tailscale.com/admin/invite/abc123"), true);
assert.equal(panel.isSafeTailscaleInviteUrl("javascript:alert(1)"), false);
assert.equal(panel.isSafeTailscaleInviteUrl("http://login.tailscale.com/admin/invite/abc123"), false);
assert.equal(panel.isSafeTailscaleInviteUrl("https://evil.example/admin/invite/abc123"), false);
assert.equal(panel.isSafeTailscaleInviteUrl("https://login.tailscale.com/admin/invite/"), false);

// Operator role gating & Minecraft username validation.
assert.equal(panel.canOperateServer({ caller_role: "host" }), true);
assert.equal(panel.canOperateServer({ caller_role: "operator" }), true);
assert.equal(panel.canOperateServer({ caller_role: "starter", can_operate: false }), false);
assert.equal(panel.canOperateServer({ caller_role: "viewer", can_operate: false }), false);
assert.equal(panel.isValidMinecraftUsername("Alex_2026"), true);
assert.equal(panel.isValidMinecraftUsername("ab"), false);
assert.equal(panel.isValidMinecraftUsername("Alex; op Steve"), false);
assert.ok(panelJs.includes("Operator Controls"), "panel.js must include Operator Controls tab");
assert.ok(panelJs.includes("SRV-013"), "panel.js must include SRV-013 online-mode warning");
assert.ok(panelJs.includes("fetch_settings"), "panel.js must support live fetch_settings read-back");
assert.equal(Object.keys(panel.DEFAULT_MINECRAFT_PROPERTIES).length, 27);
assert.equal(panel.MINECRAFT_PRESETS.hardcore.hardcore, true);
assert.equal(panel.MINECRAFT_PRESETS.creative.level_type, "minecraft:flat");

// Terraria connect cards, presets, primary action, and world name validation (ADR-025).
const terTsGuide = panel.describeConnectSteps({
  game_profile_id: "terraria",
  connect: {
    transport_mode: "tailscale",
    overlay_host: "100.64.0.9",
    overlay_port: 7777,
    display_address: "100.64.0.9:7777",
    security_note: "UPnP disabled (upnp=0)",
  },
});
assert.equal(terTsGuide.isTerraria, true);
assert.equal(terTsGuide.overlayHost, "100.64.0.9");
assert.equal(terTsGuide.overlayPort, 7777);
assert.equal(terTsGuide.includesPasswordField, false);
assert.ok(terTsGuide.terrariaPasswordNotice.includes("never stored on this server"));
assert.ok(terTsGuide.steps.some((s) => s.includes("Join via IP")));
assert.ok(
  panel.describePrimaryAction({ ...baseServer, caller_role: "host", game_profile_id: "terraria" }).hint.includes("Terraria")
);
assert.equal(panel.DEFAULT_TERRARIA_PROPERTIES.difficulty, "classic");
assert.equal(panel.TERRARIA_PRESETS.master.world_size, "large");
assert.equal(panel.isValidTerrariaWorldName("BossRush_1"), true);
assert.equal(panel.isValidTerrariaWorldName("../evil"), false);
assert.ok(panel.REVOCATION_NOTICE.includes("Terraria server password"));

// 6. API client request wrapper & mock dev server smoke test.
async function runAsync() {
  const captured = [];
  const fakeFetch = async (url, init) => {
    captured.push({ url, init });
    return {
      ok: true,
      status: 202,
      json: async () => ({ id: "cmd-9", status: "queued" }),
    };
  };
  await api.request("POST", "/v1/servers/s1/commands", {
    body: { kind: "start_server" },
    idempotent: true,
    fetchImpl: fakeFetch,
  });
  assert.equal(captured.length, 1);
  assert.ok(captured[0].init.headers["Idempotency-Key"].length > 8);
  assert.equal(captured[0].init.referrerPolicy, "no-referrer");

  // Loopback dev server test on ephemeral port 0.
  const { createServer } = require("../server.js");
  const srv = createServer({ mock: true });
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const { port } = srv.address();
  const get = (reqPath) =>
    new Promise((resolve, reject) => {
      http
        .get({ host: "127.0.0.1", port, path: reqPath }, (res) => {
          const chunks = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString("utf8") }));
        })
        .on("error", reject);
    });
  try {
    const idx = await get("/");
    assert.equal(idx.status, 200);
    assert.ok(idx.headers["content-security-policy"].includes("script-src 'self'"));
    assert.equal(idx.headers["referrer-policy"], "no-referrer");
    assert.equal(idx.headers["x-frame-options"], "DENY");
    assert.ok(idx.body.includes(SRV_012));

    const tok = await get("/src/tokens.css");
    assert.equal(tok.status, 200);
    assert.ok(tok.body.includes("--gtt-color-bg"));

    const cfg = await get("/v1/config");
    assert.equal(cfg.status, 200);
    assert.equal(JSON.parse(cfg.body).dev_auth, true);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }

  // tModLoader connect guidance & action labels (ADR-026).
  const tmlGuide = panel.describeConnectSteps({
    game_profile_id: "tmodloader",
    connect: {
      transport_mode: "tailscale",
      overlay_host: "100.64.0.9",
      overlay_port: 7777,
    },
  });
  assert.equal(tmlGuide.isTerraria, true);
  assert.ok(tmlGuide.steps.some((s) => s.includes("tModLoader") && s.includes("mods sync automatically")));
  assert.ok(tmlGuide.terrariaPasswordNotice && tmlGuide.terrariaPasswordNotice.includes("never stored"));

  console.log("panel_ui_test.js PASSED");
}

runAsync().catch((err) => {
  console.error(err);
  process.exit(1);
});
