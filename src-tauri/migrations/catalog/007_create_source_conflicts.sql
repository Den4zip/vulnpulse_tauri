ALTER TABLE catalog_entries ADD COLUMN primary_kind TEXT
    CHECK (primary_kind IS NULL OR primary_kind IN ('nvd', 'osv', 'cisa_kev', 'fstec'));

ALTER TABLE catalog_source_records ADD COLUMN severity INTEGER NOT NULL DEFAULT 0
    CHECK (severity BETWEEN 0 AND 5);
ALTER TABLE catalog_source_records ADD COLUMN cvss_version TEXT;
ALTER TABLE catalog_source_records ADD COLUMN cvss_vector TEXT;

UPDATE catalog_source_records
SET severity = COALESCE(
    (SELECT e.severity FROM catalog_entries e WHERE e.id = entry_id),
    0
);

UPDATE catalog_entries
SET primary_kind = (
    SELECT s.kind
    FROM catalog_source_records s
    WHERE s.entry_id = catalog_entries.id
    ORDER BY CASE s.kind
        WHEN 'fstec' THEN 4
        WHEN 'osv' THEN 3
        WHEN 'nvd' THEN 2
        ELSE 1
    END DESC, s.reference
    LIMIT 1
);

CREATE INDEX catalog_alias_lookup ON catalog_aliases (alias, entry_id);

CREATE TABLE catalog_alias_origins (
    entry_id TEXT NOT NULL REFERENCES catalog_entries(id),
    alias TEXT NOT NULL,
    source_kind TEXT NOT NULL,
    source_reference TEXT NOT NULL,
    PRIMARY KEY (entry_id, alias, source_kind, source_reference)
) STRICT;

INSERT OR IGNORE INTO catalog_alias_origins (entry_id, alias, source_kind, source_reference)
SELECT a.entry_id, a.alias, s.kind, s.reference
FROM catalog_aliases a
JOIN catalog_source_records s
    ON s.entry_id = a.entry_id AND s.kind IN ('osv', 'fstec');

CREATE TABLE catalog_source_conflicts (
    entry_id TEXT NOT NULL REFERENCES catalog_entries(id),
    field TEXT NOT NULL CHECK (field IN ('title', 'description', 'published_at', 'withdrawn_at')),
    primary_kind TEXT NOT NULL,
    primary_value TEXT,
    incoming_kind TEXT NOT NULL,
    incoming_reference TEXT NOT NULL,
    incoming_value TEXT,
    observed_at TEXT NOT NULL,
    PRIMARY KEY (entry_id, field, incoming_kind, incoming_reference)
) STRICT;
