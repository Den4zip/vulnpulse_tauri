CREATE TABLE cisa_kev_snapshots (
    id INTEGER PRIMARY KEY,
    version TEXT NOT NULL,
    released_at TEXT NOT NULL,
    record_count INTEGER NOT NULL CHECK (record_count > 0),
    digest TEXT NOT NULL UNIQUE,
    payload TEXT NOT NULL
) STRICT;

CREATE TABLE cisa_kev_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    snapshot_id INTEGER NOT NULL REFERENCES cisa_kev_snapshots(id),
    checked_at TEXT NOT NULL,
    etag TEXT
) STRICT;
