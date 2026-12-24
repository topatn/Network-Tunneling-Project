-- 20261218120000_shared_web_panel
-- Shared host-local web panel tables (ADR-024, PNL-001..PNL-008).
-- Preserves NG-1 (host-local servers only), INV-1 (no host-local target address/port fields),
-- and AGENTS.md §7 (no plaintext secrets: agent/invite tokens are hashed, Tailscale API tokens
-- and Radmin room passwords stay in the host's encrypted local vault, and Tailscale invite URLs
-- live only in the control plane's ephemeral in-memory rendezvous store).

CREATE TABLE host_agents (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id          uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    label             text NOT NULL,
    agent_token_hash  bytea NOT NULL,
    os_family         text NOT NULL,
    last_heartbeat_at timestamptz,
    created_at        timestamptz NOT NULL DEFAULT now(),
    revoked_at        timestamptz,
    CONSTRAINT host_agents_token_uniq UNIQUE (agent_token_hash),
    CONSTRAINT host_agents_label_len_chk CHECK (char_length(label) BETWEEN 1 AND 64),
    CONSTRAINT host_agents_os_chk CHECK (os_family IN ('windows', 'linux', 'macos'))
);
CREATE INDEX host_agents_owner_active_idx ON host_agents (owner_id) WHERE revoked_at IS NULL;

-- NOTE: overlay_host holds only an overlay network address (100.64.0.0/10 or 26.0.0.0/8),
-- never a host-local loopback address or port (INV-1, ADR-003, ADR-024).
CREATE TABLE shared_servers (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id              uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    host_agent_id         uuid NOT NULL REFERENCES host_agents (id) ON DELETE CASCADE,
    slug                  text NOT NULL,
    display_name          text NOT NULL,
    game_profile_id       text NOT NULL,
    profile_version       integer NOT NULL DEFAULT 1,
    server_version        text,
    transport_mode        text NOT NULL DEFAULT 'tailscale',
    approval_mode         text NOT NULL DEFAULT 'host_approval_required',
    runtime_state         text NOT NULL DEFAULT 'offline',
    overlay_host          text,
    overlay_dns_name      text,
    overlay_port          integer,
    radmin_network_name   text,
    player_count          integer NOT NULL DEFAULT 0,
    max_players           integer NOT NULL DEFAULT 20,
    idle_shutdown_minutes integer NOT NULL DEFAULT 15,
    status_message        text,
    last_status_at        timestamptz,
    created_at            timestamptz NOT NULL DEFAULT now(),
    deleted_at            timestamptz,
    CONSTRAINT shared_servers_owner_slug_uniq UNIQUE (owner_id, slug),
    CONSTRAINT shared_servers_slug_chk CHECK (slug ~ '^[a-z][a-z0-9-]{0,31}$'),
    CONSTRAINT shared_servers_name_len_chk CHECK (char_length(display_name) BETWEEN 1 AND 64),
    CONSTRAINT shared_servers_profile_version_chk CHECK (profile_version >= 1),
    CONSTRAINT shared_servers_transport_chk CHECK (transport_mode IN ('tailscale', 'radmin', 'none')),
    CONSTRAINT shared_servers_approval_chk CHECK (approval_mode IN ('host_approval_required', 'auto_for_starters')),
    CONSTRAINT shared_servers_state_chk CHECK (runtime_state IN ('offline', 'starting', 'online', 'stopping', 'failed')),
    CONSTRAINT shared_servers_port_chk CHECK (overlay_port IS NULL OR overlay_port BETWEEN 1024 AND 65535),
    CONSTRAINT shared_servers_players_chk CHECK (player_count >= 0 AND max_players BETWEEN 1 AND 100),
    CONSTRAINT shared_servers_idle_chk CHECK (idle_shutdown_minutes BETWEEN 1 AND 240),
    CONSTRAINT shared_servers_radmin_name_chk CHECK (radmin_network_name IS NULL OR char_length(radmin_network_name) BETWEEN 1 AND 64)
);
CREATE INDEX shared_servers_agent_idx ON shared_servers (host_agent_id) WHERE deleted_at IS NULL;

CREATE TABLE server_memberships (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    server_id   uuid NOT NULL REFERENCES shared_servers (id) ON DELETE CASCADE,
    user_id     uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role        text NOT NULL,
    invited_by  uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at  timestamptz NOT NULL DEFAULT now(),
    revoked_at  timestamptz,
    CONSTRAINT server_memberships_role_chk CHECK (role IN ('viewer', 'starter', 'operator'))
);
CREATE UNIQUE INDEX server_memberships_active_uniq
    ON server_memberships (server_id, user_id) WHERE revoked_at IS NULL;
CREATE INDEX server_memberships_user_idx
    ON server_memberships (user_id) WHERE revoked_at IS NULL;

CREATE TABLE server_invites (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    server_id    uuid NOT NULL REFERENCES shared_servers (id) ON DELETE CASCADE,
    created_by   uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash   bytea NOT NULL,
    granted_role text NOT NULL DEFAULT 'starter',
    max_claims   integer NOT NULL DEFAULT 10,
    claim_count  integer NOT NULL DEFAULT 0,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    revoked_at   timestamptz,
    CONSTRAINT server_invites_token_uniq UNIQUE (token_hash),
    CONSTRAINT server_invites_role_chk CHECK (granted_role IN ('viewer', 'starter', 'operator')),
    CONSTRAINT server_invites_claims_chk CHECK (max_claims BETWEEN 1 AND 50 AND claim_count BETWEEN 0 AND max_claims),
    CONSTRAINT server_invites_expiry_chk CHECK (expires_at > created_at)
);
CREATE INDEX server_invites_server_idx ON server_invites (server_id);

CREATE TABLE server_commands (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    server_id    uuid NOT NULL REFERENCES shared_servers (id) ON DELETE CASCADE,
    requested_by uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind         text NOT NULL,
    status       text NOT NULL,
    payload_json jsonb,
    approved_by  uuid REFERENCES users (id) ON DELETE SET NULL,
    result_code  text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    CONSTRAINT server_commands_kind_chk CHECK (kind IN ('start_server', 'stop_server', 'mint_tailscale_invite', 'create_backup', 'update_settings', 'whitelist_add', 'whitelist_remove', 'fetch_logs', 'fetch_settings')),
    CONSTRAINT server_commands_status_chk CHECK (status IN ('pending_approval', 'queued', 'dispatched', 'succeeded', 'rejected', 'failed', 'expired')),
    CONSTRAINT server_commands_payload_chk CHECK (payload_json IS NULL OR pg_column_size(payload_json) <= 4096),
    CONSTRAINT server_commands_expiry_chk CHECK (expires_at > created_at)
);
CREATE INDEX server_commands_pending_idx
    ON server_commands (server_id, created_at) WHERE status IN ('pending_approval', 'queued');

ALTER TABLE audit_events DROP CONSTRAINT audit_events_actor_type_chk;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_actor_type_chk
    CHECK (actor_type IN ('user', 'admin', 'system', 'relay', 'host_agent'));
