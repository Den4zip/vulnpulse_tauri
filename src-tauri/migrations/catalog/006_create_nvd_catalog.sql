CREATE TABLE nvd_runs (
    id INTEGER PRIMARY KEY,
    covered_from TEXT NOT NULL,
    covered_until TEXT NOT NULL,
    checked_at TEXT NOT NULL,
    received INTEGER NOT NULL CHECK (received >= 0),
    applied INTEGER NOT NULL CHECK (applied BETWEEN 0 AND received),
    CHECK (covered_from < covered_until)
) STRICT;

CREATE TABLE nvd_revisions (
    cve_id TEXT NOT NULL REFERENCES catalog_entries(id),
    modified_at TEXT NOT NULL,
    run_id INTEGER NOT NULL REFERENCES nvd_runs(id),
    payload TEXT NOT NULL,
    PRIMARY KEY (cve_id, modified_at)
) STRICT;
