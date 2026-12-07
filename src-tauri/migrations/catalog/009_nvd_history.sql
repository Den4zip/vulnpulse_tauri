ALTER TABLE nvd_runs ADD COLUMN mode TEXT NOT NULL DEFAULT 'incremental'
    CHECK (mode IN ('incremental', 'history'));

CREATE TABLE nvd_history (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    started_from TEXT NOT NULL,
    next_from TEXT NOT NULL,
    target_until TEXT NOT NULL,
    completed_windows INTEGER NOT NULL CHECK (completed_windows >= 0),
    total_windows INTEGER NOT NULL CHECK (total_windows >= completed_windows),
    received INTEGER NOT NULL CHECK (received >= 0),
    applied INTEGER NOT NULL CHECK (applied BETWEEN 0 AND received),
    updated_at TEXT NOT NULL,
    completed_at TEXT,
    CHECK (started_from <= next_from AND next_from <= target_until)
) STRICT;
