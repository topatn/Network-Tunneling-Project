# api.md — API Route Inventory

**Status:** DRAFT. Inventory only. Request/response definitions, errors, and rules are in `contracts.md`; they are not repeated here, so they cannot drift.

**Note 2026-10-17:** this file previously also pointed at schemas in `docs/contracts/`. That directory **does not exist in this repository**, so for now `contracts.md` is the only wire-format source of truth. See `contracts.md`'s status paragraph.

Legend — Auth: **user** = access token; **none** = unauthenticated; **relay** = relay credential; **admin** = separate admin identity, WebAuthn, short session, step-up before destructive actions (ADR-019, `contracts.md` §9.1). Idem = supports `Idempotency-Key`.

## User routes (`/v1`)

| # | Method | Path | Auth | Permission check | Idem | Request schema | Success | Contract |
|---|---|---|---|---|---|---|---|---|
| 1 | POST | `/v1/auth/exchange` | none | redirect URI allow-list, PKCE verifier (`S256` only, ADR-018) | no | provisional (provider-dependent) | 200 | §5.1 |
| 2 | POST | `/v1/auth/refresh` | refresh token | token valid, not reused | no | `{refresh_token}` | 200 | §5.2 |
| 3 | POST | `/v1/auth/logout` | user | own session | no | none | 204 | §5.3 |
| 4 | GET | `/v1/me` | user | self | no | none | 200 | §5.4 |
| 5 | GET | `/v1/profiles` | user | any user | no | none | 200 | §5.5 |
| 6 | POST | `/v1/tunnels` | user | active account, quota | yes | `create-tunnel-request` | 201 `tunnel` | §5.6 |
| 7 | GET | `/v1/tunnels` | user | own only | no | none | 200 | §5.7 |
| 8 | GET | `/v1/tunnels/{id}` | user | owner | no | none | 200 `tunnel` | §5.7 |
| 9 | POST | `/v1/tunnels/{id}/start` | user | owner, relay capacity, quota | yes | none | 200 `start-tunnel-response` | §5.8 |
| 10 | POST | `/v1/tunnels/{id}/token` | user | owner, live allocation | no | none | 200 | §5.9 |
| 11 | POST | `/v1/tunnels/{id}/stop` | user | owner | natural | none | 200 `tunnel` | §5.10 |
| 12 | POST | `/v1/tunnels/{id}/invitations` | user | owner, quota | yes | `create-invitation-request` | 201 `create-invitation-response` | §5.11 |
| 13 | GET | `/v1/tunnels/{id}/invitations` | user | owner | no | none | 200 | §5.12 |
| 14 | DELETE | `/v1/invitations/{id}` | user | owner of the tunnel | natural | none | 204 | §5.12 |
| 15 | GET | `/v1/tunnels/{id}/admissions` | user | owner | no | none | 200 | §5.13 |
| 16 | DELETE | `/v1/admissions/{id}` | user | owner of the tunnel | natural | none | 204 | §5.13 |
| 17 | GET | `/v1/tunnels/{id}/usage` | user | owner | no | none | 200 | §5.14 |
| 30 | POST | `/v1/host-agents` | user | active account | no | `{label, os_family}` | 201 | §5.15 |
| 31 | POST | `/v1/servers` | user | active account, owns agent | no | `create-shared-server-request` | 201 | §5.16 |
| 32 | GET | `/v1/servers` | user | owned or member | no | none | 200 | §5.16 |
| 33 | GET | `/v1/servers/{id}` | user | owner or member (`not_found` else) | no | none | 200 | §5.16 |
| 34 | PATCH | `/v1/servers/{id}` | user | owner | no | `{display_name?, transport_mode?, approval_mode?, radmin_network_name?, max_players?, idle_shutdown_minutes?}` | 200 | §5.16 |
| 35 | DELETE | `/v1/servers/{id}` | user | owner | natural | none | 204 | §5.16 |
| 36 | POST | `/v1/servers/{id}/invites` | user | owner | no | `{granted_role, max_claims, expires_in_seconds}` | 201 | §5.17 |
| 37 | DELETE | `/v1/servers/{id}/invites/{invite_id}` | user | owner | natural | none | 204 | §5.17 |
| 38 | POST | `/v1/server-invites/claim` | user | valid unexpired unrevoked secret | no | `{secret}` | 200 | §5.17 |
| 39 | GET | `/v1/servers/{id}/members` | user | owner | no | none | 200 | §5.18 |
| 40 | PATCH | `/v1/servers/{id}/members/{user_id}` | user | owner | no | `{role}` | 200 | §5.18 |
| 41 | DELETE | `/v1/servers/{id}/members/{user_id}` | user | owner | natural | none | 204 | §5.18 |
| 42 | POST | `/v1/servers/{id}/commands` | user | owner or permitted member | yes | `create-server-command-request` | 202 | §5.19 |
| 43 | POST | `/v1/servers/{id}/commands/{cmd_id}/decision` | user | owner | no | `{approve}` | 200 | §5.19 |
| 44 | GET | `/v1/servers/{id}/commands/{cmd_id}` | user | requester or owner | no | none | 200 | §5.19 |

## Guest route

| # | Method | Path | Auth | Permission check | Request schema | Success | Contract |
|---|---|---|---|---|---|---|---|
| 18 | POST | `/v1/invitations/claim` | none | valid, unexpired, unrevoked, unexhausted secret; strict rate limit | `claim-invitation-request` | 200 `claim-invitation-response` | §6 |

Rows 15, 16, and 18 depend on guest source-IP admission (experiment E-13).

## Internal routes (`/internal/v1`)

| # | Method | Path | Auth | Permission check | Contract |
|---|---|---|---|---|---|
| 19 | GET | `/internal/v1/relays/{relay_id}/state` | relay | relay may access only its own id | §7 |
| 20 | POST | `/internal/v1/relays/{relay_id}/report` | relay | relay may access only its own id | §7 |
| 45 | POST | `/internal/v1/host-agents/heartbeat` | host_agent | own registered agent only | §7 |
| 46 | GET | `/internal/v1/host-agents/commands/next` | host_agent | own registered agent only | §7 |
| 47 | POST | `/internal/v1/host-agents/commands/{id}/complete` | host_agent | own registered agent only | §7 |

## Admin routes (`/admin/v1`)

| # | Method | Path | Auth | Permission check | Idem | Request schema | Success | Contract |
|---|---|---|---|---|---|---|---|---|
| 21 | POST | `/admin/v1/auth/challenge` | none | valid admin identity | no | `admin-challenge-request` | 200 | §9.3 |
| 22 | POST | `/admin/v1/auth/login` | none | active challenge, valid passkey assertion | no | `admin-login-request` | 200 | §9.4 |
| 23 | POST | `/admin/v1/auth/step-up` | admin | active admin session, valid passkey assertion | no | `admin-step-up-request` | 200 | §9.5 |
| 24 | POST | `/admin/v1/auth/recovery` | none | valid unexhausted recovery code | no | `admin-recovery-request` | 200 | §9.6 |
| 25 | POST | `/admin/v1/users/{id}/suspend` | admin | active step-up re-authentication | natural | `admin-suspend-user-request` | 200 | §9.7 |
| 26 | POST | `/admin/v1/users/{id}/unsuspend` | admin | active step-up re-authentication | natural | none | 200 | §9.8 |
| 27 | POST | `/admin/v1/tunnels/{id}/terminate` | admin | active step-up re-authentication | natural | `admin-terminate-tunnel-request` | 200 | §9.9 |
| 28 | POST | `/admin/v1/relays/{id}/drain` | admin | active step-up re-authentication | natural | none | 200 | §9.10 |
| 29 | GET | `/admin/v1/audit-events` | admin | active admin session | no | none | 200 | §9.11 |

## Non-HTTP contracts

| Contract | Where |
|---|---|
| Engine ↔ relay tunnel protocol and message schemas | `contracts.md` §10, `contracts/tunnel-*.schema.json` |
| TCP stream and UDP datagram framing | `contracts.md` §11 |
| State machines | `contracts.md` §12 |
| Engine ↔ UI interface | `contracts.md` §13 |
