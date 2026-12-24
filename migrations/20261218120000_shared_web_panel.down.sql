-- Rollback for 20261218120000_shared_web_panel (compensating forward migration required in prod).
ALTER TABLE audit_events DROP CONSTRAINT IF EXISTS audit_events_actor_type_chk;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_actor_type_chk
    CHECK (actor_type IN ('user', 'admin', 'system', 'relay'));

DROP TABLE IF EXISTS server_commands;
DROP TABLE IF EXISTS server_invites;
DROP TABLE IF EXISTS server_memberships;
DROP TABLE IF EXISTS shared_servers;
DROP TABLE IF EXISTS host_agents;
