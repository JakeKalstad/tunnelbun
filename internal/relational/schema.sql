CREATE TABLE networks (
 id TEXT PRIMARY KEY NOT NULL,
 name TEXT NOT NULL,
 description TEXT NOT NULL,
 prefix TEXT NOT NULL UNIQUE,
 prefix6 TEXT NOT NULL UNIQUE, position INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE devices (
 id TEXT PRIMARY KEY NOT NULL,
 network_id TEXT NOT NULL REFERENCES networks(id),
 name TEXT NOT NULL,
 public_key TEXT NOT NULL,
 endpoint TEXT NOT NULL,
 ip TEXT NOT NULL,
 ip6 TEXT NOT NULL,
 token_hash TEXT NOT NULL,
 owner TEXT NOT NULL,
 created TEXT NOT NULL,
 revoked BOOLEAN NOT NULL DEFAULT FALSE,
 static BOOLEAN NOT NULL DEFAULT FALSE,
 UNIQUE(network_id,id), UNIQUE(network_id,ip), UNIQUE(network_id,ip6), UNIQUE(network_id,public_key)
);
CREATE INDEX devices_network_idx ON devices(network_id,revoked);
CREATE TABLE users (
 id TEXT PRIMARY KEY NOT NULL,
 username TEXT NOT NULL UNIQUE,
 name TEXT NOT NULL,
 email TEXT NOT NULL,
 password_hash TEXT NOT NULL,
 source TEXT NOT NULL,
 disabled BOOLEAN NOT NULL DEFAULT FALSE,
 version BIGINT NOT NULL CHECK(version>0)
);
CREATE TABLE groups (name TEXT PRIMARY KEY NOT NULL, description TEXT NOT NULL);
CREATE TABLE group_memberships (
 user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 group_name TEXT NOT NULL REFERENCES groups(name) ON DELETE CASCADE,
 PRIMARY KEY(user_id,group_name)
);
CREATE TABLE mfa_credentials (
 user_id TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 secret TEXT NOT NULL,
 last_step BIGINT NOT NULL CHECK(last_step>=0)
);
CREATE TABLE recovery_codes (
 user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 code_hash TEXT NOT NULL,
 PRIMARY KEY(user_id,code_hash)
);
CREATE TABLE oidc_clients (
 id TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL, redirect_uri TEXT NOT NULL,
 secret_hash TEXT NOT NULL, public BOOLEAN NOT NULL, version BIGINT NOT NULL CHECK(version>0)
);
CREATE TABLE execution_hosts (
 id TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL, token_hash TEXT NOT NULL,
 revoked BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE TABLE IF NOT EXISTS ai_workspace_watches (
 host_id TEXT NOT NULL REFERENCES execution_hosts(id) ON DELETE CASCADE,
 namespace TEXT NOT NULL, PRIMARY KEY(host_id,namespace)
);
CREATE TABLE IF NOT EXISTS cluster_setup_jobs (
 host_id TEXT PRIMARY KEY REFERENCES execution_hosts(id) ON DELETE CASCADE,
 phase TEXT NOT NULL, status TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ai_launch_plans (
 host_id TEXT NOT NULL REFERENCES execution_hosts(id) ON DELETE CASCADE,
 namespace TEXT NOT NULL, plan_json TEXT NOT NULL, PRIMARY KEY(host_id,namespace)
);
CREATE TABLE execution_workloads (
 host_id TEXT NOT NULL REFERENCES execution_hosts(id) ON DELETE CASCADE,
 name TEXT NOT NULL, deployment_id TEXT NOT NULL, runtime TEXT NOT NULL,
 desired_state TEXT NOT NULL CHECK(desired_state IN ('','running','stopped')),
 revision BIGINT NOT NULL CHECK(revision>=0),
 CHECK((desired_state='' AND revision=0) OR (desired_state<>'' AND revision>0)),
 PRIMARY KEY(host_id,name)
);
CREATE TABLE audit_events (
 id BIGINT NOT NULL UNIQUE, source TEXT NOT NULL, sequence BIGINT NOT NULL CHECK(sequence>0),
 at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
 PRIMARY KEY(source,sequence)
);
CREATE TABLE retired_networks (id TEXT PRIMARY KEY NOT NULL);
CREATE TABLE network_gateways (
 network_id TEXT PRIMARY KEY NOT NULL REFERENCES networks(id),
 node_id TEXT NOT NULL,
 subnet TEXT NOT NULL, subnet6 TEXT NOT NULL,
 dns BOOLEAN NOT NULL, discovery BOOLEAN NOT NULL,
 FOREIGN KEY(network_id,node_id) REFERENCES devices(network_id,id)
);
CREATE TABLE network_invites (
 token_hash TEXT PRIMARY KEY NOT NULL,
 network_id TEXT NOT NULL REFERENCES networks(id),
 owner TEXT NOT NULL, expires TEXT NOT NULL
);
CREATE TABLE dns_rules (
 network_id TEXT NOT NULL REFERENCES networks(id),
 kind TEXT NOT NULL CHECK(kind IN ('allow','block')),
 domain TEXT NOT NULL, position INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(network_id,kind,domain)
);
CREATE TABLE access_policies (
 network_id TEXT PRIMARY KEY NOT NULL REFERENCES networks(id),
 restricted BOOLEAN NOT NULL
);
CREATE TABLE access_rules (
 network_id TEXT NOT NULL REFERENCES access_policies(network_id),
 source TEXT NOT NULL, destination TEXT NOT NULL,
 protocol TEXT NOT NULL CHECK(protocol IN ('tcp','udp')),
 port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535), position INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(network_id,source,destination,protocol,port),
 CHECK(source<>destination),
 FOREIGN KEY(network_id,source) REFERENCES devices(network_id,id),
 FOREIGN KEY(network_id,destination) REFERENCES devices(network_id,id)
);
CREATE TABLE automation_keys (
 token_hash TEXT PRIMARY KEY NOT NULL, id TEXT NOT NULL UNIQUE,
 name TEXT NOT NULL, owner TEXT NOT NULL,
 network_id TEXT NOT NULL REFERENCES networks(id),
 scope TEXT NOT NULL CHECK(scope IN ('read','devices','network','controller-read','controller')),
 expires TEXT NOT NULL, identity_version BIGINT NOT NULL,
 service BOOLEAN NOT NULL,
 CHECK(NOT service OR scope='read'),
 CHECK(service OR identity_version>0)
);
CREATE TABLE identity_policy (
 id INTEGER PRIMARY KEY CHECK(id=1), mfa_required BOOLEAN NOT NULL
);
CREATE TABLE signing_keys (
 id TEXT PRIMARY KEY NOT NULL, key_bytes BYTEA NOT NULL,
 active BOOLEAN NOT NULL, expires TEXT NOT NULL
);
CREATE UNIQUE INDEX one_active_signing_key ON signing_keys(active) WHERE active=true;
CREATE TABLE identity_invites (
 token_hash TEXT PRIMARY KEY NOT NULL, id TEXT NOT NULL UNIQUE,
 network_id TEXT NOT NULL,
 issuer TEXT NOT NULL, recipient TEXT NOT NULL,
 created TEXT NOT NULL, expires TEXT NOT NULL, used_by TEXT NOT NULL,
 revoked BOOLEAN NOT NULL
);
CREATE TABLE identity_repository_state (id INTEGER PRIMARY KEY CHECK(id=1));

CREATE UNIQUE INDEX active_host_token ON execution_hosts(token_hash) WHERE revoked=false;
CREATE TABLE retired_devices (
 id TEXT PRIMARY KEY NOT NULL, network_id TEXT NOT NULL REFERENCES retired_networks(id),
 name TEXT NOT NULL, public_key TEXT NOT NULL UNIQUE, endpoint TEXT NOT NULL,
 ip TEXT NOT NULL, owner TEXT NOT NULL, created TEXT NOT NULL, static BOOLEAN NOT NULL
);
CREATE TABLE dns_policies (network_id TEXT PRIMARY KEY NOT NULL REFERENCES networks(id));
CREATE TABLE network_repository_state (id INTEGER PRIMARY KEY CHECK(id=1));

CREATE TABLE controller_installation (id INTEGER PRIMARY KEY CHECK(id=1), instance TEXT NOT NULL, owner TEXT NOT NULL DEFAULT '');
CREATE TABLE audit_cursor (id INTEGER PRIMARY KEY CHECK(id=1), last_id BIGINT NOT NULL);
INSERT INTO audit_cursor(id,last_id) VALUES(1,0);
