CREATE TABLE org_identity_deletions (
    operation_id TEXT PRIMARY KEY NOT NULL,
    identity_id  TEXT NOT NULL,
    next_check_at TEXT NOT NULL
);

CREATE INDEX idx_org_identity_deletions_identity ON org_identity_deletions (identity_id);
CREATE INDEX idx_org_identity_deletions_next_check ON org_identity_deletions (next_check_at, operation_id);
