ALTER TABLE catalog_entries ADD COLUMN withdrawn_at TEXT;

CREATE TABLE catalog_aliases (
    entry_id TEXT NOT NULL REFERENCES catalog_entries(id),
    alias TEXT NOT NULL,
    PRIMARY KEY (entry_id, alias)
) STRICT;
