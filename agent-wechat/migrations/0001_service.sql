CREATE TABLE accounts (
    id uuid PRIMARY KEY,
    username text NOT NULL UNIQUE,
    credentials bytea NOT NULL,
    generation bigint NOT NULL DEFAULT 1,
    status text NOT NULL CHECK (status IN (
        'active', 'renew_pending', 'renewing', 'login_required'
    )),
    -- next attempt, or the recovery deadline while a renewal is in progress.
    renew_at timestamptz,
    renew_failures smallint NOT NULL DEFAULT 0
);
CREATE INDEX renewal_due ON accounts (renew_at) WHERE renew_at IS NOT NULL;

CREATE TABLE logins (
    id uuid PRIMARY KEY,
    status text NOT NULL CHECK (status IN (
        'pending', 'scanned', 'completing', 'completed', 'cancelled',
        'expired', 'rejected', 'failed', 'unknown'
    )),
    attempt bytea,
    account_id uuid REFERENCES accounts,
    next_poll timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX login_due ON logins (next_poll)
    WHERE status IN ('pending', 'scanned', 'completing');

CREATE TABLE media (
    id uuid PRIMARY KEY,
    size integer NOT NULL,
    status text NOT NULL CHECK (status IN ('uploading', 'ready', 'failed')),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE messages (
    id uuid PRIMARY KEY,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    account_id uuid NOT NULL REFERENCES accounts,
    request_key text NOT NULL,
    payload bytea NOT NULL,
    status text NOT NULL CHECK (status IN (
        'queued', 'sending', 'accepted', 'rejected', 'failed', 'unknown'
    )),
    is_head boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    server_id text,
    reason text,
    UNIQUE (account_id, request_key),
    -- only queued messages may sit either at the head or behind it.
    CHECK (status = 'queued' OR is_head = (status = 'sending'))
);

CREATE UNIQUE INDEX single_head ON messages (account_id) WHERE is_head;
CREATE INDEX ready ON messages (seq) WHERE is_head AND status = 'queued';
CREATE INDEX upcoming ON messages (account_id, seq) WHERE status = 'queued';

-- log state changes atomically without copying any request or credential bytes.
CREATE TABLE events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    resource text NOT NULL,
    resource_id uuid NOT NULL,
    status text NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX resource_events ON events (resource_id, id);

CREATE FUNCTION record_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' OR OLD.status IS DISTINCT FROM NEW.status THEN
        INSERT INTO events (resource, resource_id, status)
        VALUES (TG_TABLE_NAME, NEW.id, NEW.status);
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER account_event AFTER INSERT OR UPDATE OF status ON accounts
    FOR EACH ROW EXECUTE FUNCTION record_event();
CREATE TRIGGER login_event AFTER INSERT OR UPDATE OF status ON logins
    FOR EACH ROW EXECUTE FUNCTION record_event();
CREATE TRIGGER media_event AFTER INSERT OR UPDATE OF status ON media
    FOR EACH ROW EXECUTE FUNCTION record_event();
CREATE TRIGGER message_event AFTER INSERT OR UPDATE OF status ON messages
    FOR EACH ROW EXECUTE FUNCTION record_event();

-- a misconfigured replica must fail startup before claiming encrypted work.
CREATE TABLE vault_check (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    sealed bytea NOT NULL
);
