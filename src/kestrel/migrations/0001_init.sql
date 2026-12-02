CREATE TABLE events (
    id          BIGSERIAL PRIMARY KEY,
    source      TEXT NOT NULL,
    event_id    TEXT NOT NULL,
    ts          TIMESTAMPTZ NOT NULL,
    kind        TEXT NOT NULL,
    actor       TEXT,
    src_ip      INET,
    dst_ip      INET,
    action      TEXT NOT NULL,
    outcome     TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'unknown')),
    resource    TEXT,
    region      TEXT,
    attrs       JSONB NOT NULL DEFAULT '{}'::jsonb,
    raw         JSONB NOT NULL,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source, event_id)
);
CREATE INDEX events_ts_idx ON events (ts);
CREATE INDEX events_kind_ts_idx ON events (kind, ts);
CREATE INDEX events_actor_ts_idx ON events (actor, ts) WHERE actor IS NOT NULL;
CREATE INDEX events_src_ip_ts_idx ON events (src_ip, ts) WHERE src_ip IS NOT NULL;
CREATE INDEX events_resource_ts_idx ON events (resource, ts) WHERE resource IS NOT NULL;

CREATE TABLE ingest_rejects (
    id          BIGSERIAL PRIMARY KEY,
    source      TEXT NOT NULL,
    reason      TEXT NOT NULL,
    sample      TEXT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ingest_rejects_received_idx ON ingest_rejects (received_at);

CREATE TABLE assets (
    resource    TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    kind        TEXT NOT NULL,
    owner       TEXT,
    sensitivity TEXT NOT NULL DEFAULT 'low' CHECK (sensitivity IN ('low', 'moderate', 'high')),
    tags        JSONB NOT NULL DEFAULT '{}'::jsonb,
    notes       TEXT NOT NULL DEFAULT ''
);

CREATE TABLE alerts (
    id             BIGSERIAL PRIMARY KEY,
    rule_id        TEXT NOT NULL,
    dedupe_key     TEXT NOT NULL UNIQUE,
    title          TEXT NOT NULL,
    severity       TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status         TEXT NOT NULL DEFAULT 'new'
                   CHECK (status IN ('new', 'triaged', 'approved', 'rejected')),
    triage_state   TEXT NOT NULL DEFAULT 'pending'
                   CHECK (triage_state IN ('pending', 'running', 'done', 'failed')),
    entities       JSONB NOT NULL,
    context        JSONB NOT NULL DEFAULT '{}'::jsonb,
    first_event_ts TIMESTAMPTZ NOT NULL,
    last_event_ts  TIMESTAMPTZ NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX alerts_status_idx ON alerts (status, id DESC);
CREATE INDEX alerts_rule_idx ON alerts (rule_id, created_at);
CREATE INDEX alerts_last_event_idx ON alerts (last_event_ts);

CREATE TABLE alert_events (
    alert_id BIGINT NOT NULL REFERENCES alerts (id) ON DELETE CASCADE,
    event_pk BIGINT NOT NULL REFERENCES events (id),
    PRIMARY KEY (alert_id, event_pk)
);
CREATE INDEX alert_events_event_idx ON alert_events (event_pk);

CREATE TABLE verdicts (
    alert_id           BIGINT PRIMARY KEY REFERENCES alerts (id) ON DELETE CASCADE,
    verdict            TEXT NOT NULL CHECK (verdict IN ('true_positive', 'false_positive', 'needs_review')),
    severity           TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    confidence         REAL NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
    summary            TEXT NOT NULL,
    reasons            JSONB NOT NULL DEFAULT '[]'::jsonb,
    evidence_event_ids BIGINT[] NOT NULL DEFAULT '{}',
    provider           TEXT NOT NULL,
    model              TEXT NOT NULL DEFAULT '',
    fallback_reason    TEXT,
    steps              INTEGER NOT NULL DEFAULT 0,
    duration_ms        INTEGER NOT NULL DEFAULT 0,
    injection_markers  JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE actions (
    id            BIGSERIAL PRIMARY KEY,
    alert_id      BIGINT NOT NULL UNIQUE REFERENCES alerts (id) ON DELETE CASCADE,
    kind          TEXT NOT NULL,
    target_type   TEXT,
    target        TEXT,
    params        JSONB NOT NULL DEFAULT '{}'::jsonb,
    state         TEXT NOT NULL DEFAULT 'proposed'
                  CHECK (state IN ('proposed', 'approved', 'rejected', 'executed', 'failed')),
    decided_by    TEXT,
    decided_at    TIMESTAMPTZ,
    decision_note TEXT NOT NULL DEFAULT '',
    result        JSONB,
    executed_at   TIMESTAMPTZ
);

CREATE TABLE jobs (
    id           BIGSERIAL PRIMARY KEY,
    kind         TEXT NOT NULL,
    dedupe_key   TEXT NOT NULL,
    payload      JSONB NOT NULL DEFAULT '{}'::jsonb,
    state        TEXT NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'running', 'done', 'dead')),
    attempts     INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    run_after    TIMESTAMPTZ NOT NULL DEFAULT now(),
    locked_by    TEXT,
    locked_until TIMESTAMPTZ,
    last_error   TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at  TIMESTAMPTZ,
    UNIQUE (kind, dedupe_key)
);
CREATE INDEX jobs_claim_idx ON jobs (state, run_after);

CREATE TABLE detector_state (
    name          TEXT PRIMARY KEY,
    last_event_id BIGINT NOT NULL DEFAULT 0,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE changes (
    seq     BIGSERIAL PRIMARY KEY,
    ts      TIMESTAMPTZ NOT NULL DEFAULT now(),
    topic   TEXT NOT NULL,
    payload JSONB NOT NULL
);
CREATE INDEX changes_ts_idx ON changes (ts);

CREATE TABLE audit_log (
    seq       BIGSERIAL PRIMARY KEY,
    ts        TIMESTAMPTZ NOT NULL,
    actor     TEXT NOT NULL,
    action    TEXT NOT NULL,
    subject   TEXT NOT NULL,
    details   TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash      TEXT NOT NULL UNIQUE
);
CREATE INDEX audit_log_subject_idx ON audit_log (subject, seq);

CREATE FUNCTION audit_log_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only';
END
$$;
CREATE TRIGGER audit_log_no_change BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();

CREATE TABLE enforcement_state (
    target_type TEXT NOT NULL,
    target      TEXT NOT NULL,
    state       TEXT NOT NULL,
    action_id   BIGINT NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (target_type, target, state)
);

CREATE TABLE users (
    id            BIGSERIAL PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE CHECK (username = lower(username) AND length(username) BETWEEN 3 AND 64),
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('analyst', 'admin')),
    disabled      BOOLEAN NOT NULL DEFAULT false,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    csrf       TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX sessions_expires_idx ON sessions (expires_at);

CREATE TABLE login_attempts (
    id           BIGSERIAL PRIMARY KEY,
    username_key TEXT NOT NULL,
    ip           TEXT NOT NULL,
    ts           TIMESTAMPTZ NOT NULL DEFAULT now(),
    success      BOOLEAN NOT NULL
);
CREATE INDEX login_attempts_user_idx ON login_attempts (username_key, ts);
CREATE INDEX login_attempts_ip_idx ON login_attempts (ip, ts);

CREATE TABLE ingest_keys (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    key_hash   TEXT NOT NULL UNIQUE,
    revoked    BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used  TIMESTAMPTZ
);
