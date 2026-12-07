CREATE TABLE fstec_imports (
    id INTEGER PRIMARY KEY,
    imported_at TEXT NOT NULL,
    processed INTEGER NOT NULL CHECK (processed > 0),
    applied INTEGER NOT NULL CHECK (applied BETWEEN 0 AND processed),
    conflicts INTEGER NOT NULL CHECK (conflicts BETWEEN 0 AND processed - applied)
) STRICT;

CREATE TABLE fstec_revisions (
    source_id TEXT NOT NULL REFERENCES catalog_entries(id),
    revision_date TEXT,
    import_id INTEGER NOT NULL REFERENCES fstec_imports(id),
    payload TEXT NOT NULL,
    PRIMARY KEY (source_id, import_id)
) STRICT;
