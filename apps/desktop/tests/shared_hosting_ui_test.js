"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const desktopDir = path.resolve(__dirname, "..");
const indexHtml = fs.readFileSync(path.join(desktopDir, "index.html"), "utf8");
const appJs = fs.readFileSync(path.join(desktopDir, "src", "app.js"), "utf8");
const panelExtJs = fs.readFileSync(path.join(desktopDir, "src", "panel-ext.js"), "utf8");

// 1. Parse check: panel-ext.js must compile cleanly under strict/VM Script.
new vm.Script(panelExtJs, { filename: "panel-ext.js" });

// 2. index.html exposes the Shared Hosting nav target and loads src/panel-ext.js before app.js.
assert.ok(indexHtml.includes('data-target="shared-hosting"'), "missing shared-hosting nav item");
assert.ok(indexHtml.includes('data-target="my-servers"'), "missing my-servers nav item");
const extIdx = indexHtml.indexOf('src="src/panel-ext.js"');
const appIdx = indexHtml.indexOf('src="src/app.js"');
assert.ok(extIdx !== -1, "index.html must include src/panel-ext.js");
assert.ok(appIdx !== -1 && extIdx < appIdx, "panel-ext.js must load before app.js");

// 3. app.js sends X-GTT-Session on EngineClient calls and mounts GttPanelExt on shared-hosting.
assert.ok(appJs.includes("X-GTT-Session"), "app.js must attach X-GTT-Session header");
assert.ok(appJs.includes("GttPanelExt"), "app.js must mount window.GttPanelExt");

// 4. panel-ext.js includes required security/policy disclosures and uses X-GTT-Session.
assert.ok(panelExtJs.includes("X-GTT-Session"), "panel-ext.js must attach X-GTT-Session header");
assert.ok(panelExtJs.includes("SRV-013"), "panel-ext.js must include SRV-013 online-mode warning");
assert.ok(panelExtJs.includes("NEVER uploaded"), "panel-ext.js must note Radmin password is never uploaded");
assert.ok(panelExtJs.includes("Tailnet ACL snippet"), "panel-ext.js must include Tailnet ACL snippet control");
assert.ok(panelExtJs.includes("server-ip=127.0.0.1"), "panel-ext.js must disclose locked loopback binding");
assert.ok(panelExtJs.includes("enable-rcon"), "panel-ext.js must disclose locked RCON key");
assert.ok(panelExtJs.includes("/api/engine/server/whitelist"), "panel-ext.js must fetch whitelist entries");
assert.ok(panelExtJs.includes("view-distance"), "panel-ext.js must include categorized performance properties");
assert.ok(panelExtJs.includes("resource-pack-sha1"), "panel-ext.js must include resource pack properties");
assert.ok(panelExtJs.includes("ext-preset-smp"), "panel-ext.js must include quick settings presets");
assert.ok(panelExtJs.includes("ext-ts-port"), "panel-ext.js must include separate Tailscale listen port input");
assert.ok(panelExtJs.includes("ext-rad-port"), "panel-ext.js must include separate Radmin listen port input");
assert.ok(panelExtJs.includes("/api/engine/tailscale/stop"), "panel-ext.js must allow stopping Tailscale independently");
assert.ok(panelExtJs.includes("/api/engine/radmin/stop"), "panel-ext.js must allow stopping Radmin independently");
assert.ok(panelExtJs.includes("mountServersHub"), "panel-ext.js must expose mountServersHub for multi-server management");
assert.ok(panelExtJs.includes("/api/engine/servers"), "panel-ext.js must call multi-server REST API");
assert.ok(panelExtJs.includes("mc-create-form"), "panel-ext.js must include server creation form");
assert.ok(panelExtJs.includes("GTT Relay"), "panel-ext.js must list the GTT Relay connectivity mode");
assert.ok(panelExtJs.includes("mc-new-game"), "panel-ext.js must include game selector for Minecraft & Terraria");
assert.ok(panelExtJs.includes("/api/engine/terraria/sources"), "panel-ext.js must query Terraria binary sources");
assert.ok(panelExtJs.includes("/terraria/install"), "panel-ext.js must wire Terraria hybrid binary install");
assert.ok(panelExtJs.includes("/terraria/password"), "panel-ext.js must wire vault-only Terraria join password");
assert.ok(panelExtJs.includes("/expose"), "panel-ext.js must wire per-server overlay expose route");
assert.ok(panelExtJs.includes("upnp=0"), "panel-ext.js must disclose locked Terraria upnp=0 policy");
assert.ok(panelExtJs.includes("mountTerrariaProperties"), "panel-ext.js must expose Terraria serverconfig.txt editor");
assert.ok(panelExtJs.includes("/api/engine/terraria/worlds"), "panel-ext.js must auto-detect local Terraria .wld worlds");
assert.ok(panelExtJs.includes("/api/engine/tmodloader/sources"), "panel-ext.js must query tModLoader runtime & mod sources");
assert.ok(panelExtJs.includes("/api/engine/tmodloader/worlds"), "panel-ext.js must auto-detect local tModLoader .wld worlds");
assert.ok(panelExtJs.includes("/tmodloader/install"), "panel-ext.js must wire tModLoader hybrid runtime setup");
assert.ok(panelExtJs.includes("/tmodloader/mods/import-pack"), "panel-ext.js must wire 1-click ModPack import");
assert.ok(panelExtJs.includes("/tmodloader/mods/toggle"), "panel-ext.js must wire enabled.json mod toggling");
assert.ok(panelExtJs.includes("mountTModLoaderModsTab"), "panel-ext.js must expose mountTModLoaderModsTab");
assert.ok(panelExtJs.includes("modpath"), "panel-ext.js must disclose locked tModLoader modpath policy");
assert.ok(panelExtJs.includes("/terraria/world/import"), "panel-ext.js must wire Terraria world import");
assert.ok(panelExtJs.includes("/terraria/world/sync"), "panel-ext.js must wire two-way Terraria world sync");
assert.ok(panelExtJs.includes("/backups/policy"), "panel-ext.js must wire automatic daily backup policy");
assert.ok(panelExtJs.includes("scheduleListPoll"), "panel-ext.js must use non-rerendering scheduleListPoll while starting");
assert.ok(panelExtJs.includes("scheduleConsolePoll"), "panel-ext.js must live-poll console logs while server is running");
assert.ok(panelExtJs.includes("renderConsoleText"), "panel-ext.js must update and auto-scroll console logs via renderConsoleText");
assert.ok(panelExtJs.includes("withBusyButton"), "panel-ext.js must guard async actions with withBusyButton");
assert.ok(panelExtJs.includes("armTwoStepConfirm"), "panel-ext.js must use non-blocking inline two-step confirmation");
assert.ok(panelExtJs.includes("ter-linked-box"), "panel-ext.js must render linked Terraria save inside .ter-linked-box");
assert.ok(panelExtJs.includes('aria-live="polite"'), "panel-ext.js must expose polite live status announcements");
assert.ok(!panelExtJs.includes("window.confirm"), "panel-ext.js must not rely on blocking browser window.confirm dialogs");
assert.ok(!panelExtJs.includes("style="), "panel-ext.js must not use inline style= attributes");
assert.ok(!panelExtJs.includes("localStorage"), "panel-ext.js must not store session/API secrets in localStorage");

// 5. package.json includes shared_hosting_ui_test.js in its test script.
const pkgJson = JSON.parse(fs.readFileSync(path.join(desktopDir, "package.json"), "utf8"));
assert.ok(
  pkgJson.scripts && typeof pkgJson.scripts.test === "string" && pkgJson.scripts.test.includes("shared_hosting_ui_test.js"),
  "apps/desktop/package.json test script must run shared_hosting_ui_test.js"
);

// 6. No raw hardcoded hex colors in panel-ext.js (must use tokens.css CSS variables).
const hexMatches = panelExtJs.match(/#[0-9a-fA-F]{3,6}\b/g) || [];
const nonEntityHex = hexMatches.filter((m) => m !== "#39");
assert.deepEqual(nonEntityHex, [], `unexpected raw hex color literals in panel-ext.js: ${nonEntityHex.join(", ")}`);

console.log("shared_hosting_ui_test.js PASSED");
