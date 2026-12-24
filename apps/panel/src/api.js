/**
 * Zero-dependency API client for the GTT Shared Web Panel (T-135, contracts.md sections 5.15 to 5.19).
 * Stores bearer tokens only in sessionStorage so they clear on tab close.
 */
(function (root) {
  "use strict";

  const TOKEN_KEY = "gtt_panel_access_token";

  function getStorage() {
    try {
      return root.sessionStorage || null;
    } catch (_) {
      return null;
    }
  }

  function getToken() {
    const s = getStorage();
    return s ? s.getItem(TOKEN_KEY) : null;
  }

  function setToken(token) {
    const s = getStorage();
    if (!s) return;
    if (token) {
      s.setItem(TOKEN_KEY, token);
    } else {
      s.removeItem(TOKEN_KEY);
    }
  }

  function newIdempotencyKey() {
    if (root.crypto && typeof root.crypto.randomUUID === "function") {
      return root.crypto.randomUUID();
    }
    return `idem-${Date.now()}-${Math.random().toString(16).slice(2, 14)}`;
  }

  async function request(method, path, options) {
    const opts = options || {};
    const headers = { Accept: "application/json" };
    if (opts.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (opts.idempotent) {
      headers["Idempotency-Key"] = opts.idempotencyKey || newIdempotencyKey();
    }
    if (!opts.anonymous) {
      const token = getToken();
      if (token) {
        headers.Authorization = `Bearer ${token}`;
      }
    }

    const fetchFn = opts.fetchImpl || root.fetch.bind(root);
    const res = await fetchFn(path, {
      method,
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      credentials: "same-origin",
      referrerPolicy: "no-referrer",
    });

    if (res.status === 204) {
      return null;
    }

    const data = await res.json().catch(() => null);
    if (!res.ok) {
      const errObj = data && data.error ? data.error : data;
      const message =
        (errObj && (errObj.message || errObj.code)) ||
        (typeof errObj === "string" ? errObj : null) ||
        `Request failed (HTTP ${res.status})`;
      const err = new Error(message);
      err.status = res.status;
      err.code = errObj && errObj.code ? errObj.code : null;
      err.details = errObj && errObj.details ? errObj.details : null;
      throw err;
    }
    return data;
  }

  const api = {
    TOKEN_KEY,
    getToken,
    setToken,
    newIdempotencyKey,
    request,

    getConfig: () => request("GET", "/v1/config", { anonymous: true }),
    devLogin: (username) =>
      request("POST", "/v1/auth/dev-login", { anonymous: true, body: { username } }),
    exchangeOidc: (payload) =>
      request("POST", "/v1/auth/exchange", { anonymous: true, body: payload }),
    logout: () => request("POST", "/v1/auth/logout"),
    getMe: () => request("GET", "/v1/me"),

    registerHostAgent: (label, osFamily) =>
      request("POST", "/v1/host-agents", { body: { label, os_family: osFamily } }),

    listServers: () => request("GET", "/v1/servers"),
    getServer: (id) => request("GET", `/v1/servers/${encodeURIComponent(id)}`),
    createServer: (payload) => request("POST", "/v1/servers", { body: payload }),
    updateServer: (id, payload) =>
      request("PATCH", `/v1/servers/${encodeURIComponent(id)}`, { body: payload }),
    deleteServer: (id) => request("DELETE", `/v1/servers/${encodeURIComponent(id)}`),

    createInvite: (serverId, payload) =>
      request("POST", `/v1/servers/${encodeURIComponent(serverId)}/invites`, { body: payload }),
    revokeInvite: (serverId, inviteId) =>
      request(
        "DELETE",
        `/v1/servers/${encodeURIComponent(serverId)}/invites/${encodeURIComponent(inviteId)}`
      ),
    claimInvite: (secret) =>
      request("POST", "/v1/server-invites/claim", { body: { secret } }),

    listMembers: (serverId) =>
      request("GET", `/v1/servers/${encodeURIComponent(serverId)}/members`),
    updateMemberRole: (serverId, userId, role) =>
      request(
        "PATCH",
        `/v1/servers/${encodeURIComponent(serverId)}/members/${encodeURIComponent(userId)}`,
        { body: { role } }
      ),
    revokeMember: (serverId, userId) =>
      request(
        "DELETE",
        `/v1/servers/${encodeURIComponent(serverId)}/members/${encodeURIComponent(userId)}`
      ),

    createCommand: (serverId, kind, payload) => {
      const body = payload !== undefined ? { kind, payload } : { kind };
      return request("POST", `/v1/servers/${encodeURIComponent(serverId)}/commands`, {
        body,
        idempotent: true,
      });
    },
    getCommand: (serverId, cmdId) =>
      request(
        "GET",
        `/v1/servers/${encodeURIComponent(serverId)}/commands/${encodeURIComponent(cmdId)}`
      ),
    decideCommand: (serverId, cmdId, approve) =>
      request(
        "POST",
        `/v1/servers/${encodeURIComponent(serverId)}/commands/${encodeURIComponent(cmdId)}/decision`,
        { body: { approve } }
      ),
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    root.GttPanelApi = api;
  }
})(typeof window !== "undefined" ? window : globalThis);
