CREATE TABLE catalog_entries (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity INTEGER NOT NULL CHECK (severity BETWEEN 0 AND 5),
    published_at TEXT,
    updated_at TEXT
) STRICT;

CREATE TABLE catalog_source_records (
    entry_id TEXT NOT NULL REFERENCES catalog_entries(id),
    kind TEXT NOT NULL CHECK (kind IN ('nvd', 'osv', 'cisa_kev', 'fstec')),
    reference TEXT NOT NULL,
    retrieved_at TEXT NOT NULL,
    cvss INTEGER CHECK (cvss BETWEEN 0 AND 100),
    PRIMARY KEY (entry_id, kind, reference),
    UNIQUE (kind, reference)
) STRICT;

CREATE INDEX catalog_by_updated ON catalog_entries (updated_at DESC, id);
