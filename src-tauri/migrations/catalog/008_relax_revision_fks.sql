ALTER TABLE osv_revisions RENAME TO osv_revisions_previous;

CREATE TABLE osv_revisions (
    source_id TEXT NOT NULL,
    modified_at TEXT NOT NULL,
    import_id INTEGER NOT NULL REFERENCES osv_imports(id),
    payload TEXT NOT NULL,
    PRIMARY KEY (source_id, modified_at)
) STRICT;

INSERT INTO osv_revisions (source_id, modified_at, import_id, payload)
SELECT source_id, modified_at, import_id, payload FROM osv_revisions_previous;

DROP TABLE osv_revisions_previous;

ALTER TABLE fstec_revisions RENAME TO fstec_revisions_previous;

CREATE TABLE fstec_revisions (
    source_id TEXT NOT NULL,
    revision_date TEXT,
    import_id INTEGER NOT NULL REFERENCES fstec_imports(id),
    payload TEXT NOT NULL,
    PRIMARY KEY (source_id, import_id)
) STRICT;

INSERT INTO fstec_revisions (source_id, revision_date, import_id, payload)
SELECT source_id, revision_date, import_id, payload FROM fstec_revisions_previous;

DROP TABLE fstec_revisions_previous;

ALTER TABLE nvd_revisions RENAME TO nvd_revisions_previous;

CREATE TABLE nvd_revisions (
    cve_id TEXT NOT NULL,
    modified_at TEXT NOT NULL,
    run_id INTEGER NOT NULL REFERENCES nvd_runs(id),
    payload TEXT NOT NULL,
    PRIMARY KEY (cve_id, modified_at)
) STRICT;

INSERT INTO nvd_revisions (cve_id, modified_at, run_id, payload)
SELECT cve_id, modified_at, run_id, payload FROM nvd_revisions_previous;

DROP TABLE nvd_revisions_previous;
