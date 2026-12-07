use std::collections::BTreeSet;

use rusqlite::{params, Connection, OptionalExtension};

use crate::domain::{Severity, SourceKind};

pub(crate) struct Observation<'a> {
    pub kind: SourceKind,
    pub reference: &'a str,
    pub aliases: &'a [String],
    pub title: &'a str,
    pub description: &'a str,
    pub published_at: Option<&'a str>,
    pub modified_at: Option<&'a str>,
    pub withdrawn_at: Option<&'a str>,
    pub retrieved_at: &'a str,
    pub severity: Severity,
    pub cvss: Option<u32>,
    pub cvss_version: Option<&'a str>,
    pub cvss_vector: Option<&'a str>,
}

pub(crate) fn resolve_entry(
    connection: &Connection,
    reference: &str,
    aliases: &[String],
) -> rusqlite::Result<Option<String>> {
    let exact = connection
        .prepare_cached("SELECT id FROM catalog_entries WHERE id = ?1")?
        .query_row([reference], |row| row.get::<_, String>(0))
        .optional()?;
    if exact.is_some() {
        return Ok(exact);
    }
    let mut seen = BTreeSet::new();
    for candidate in std::iter::once(reference).chain(aliases.iter().map(String::as_str)) {
        if !seen.insert(candidate) {
            continue;
        }
        let entry = connection
            .prepare_cached(
                "SELECT entry_id FROM catalog_aliases WHERE alias = ?1 ORDER BY entry_id LIMIT 1",
            )?
            .query_row([candidate], |row| row.get::<_, String>(0))
            .optional()?;
        if entry.is_some() {
            return Ok(entry);
        }
    }
    Ok(None)
}

pub(crate) fn resolve_alias(connection: &Connection, id: &str) -> rusqlite::Result<Option<String>> {
    connection
        .prepare_cached(
            "SELECT entry_id FROM catalog_aliases WHERE alias = ?1 ORDER BY entry_id LIMIT 1",
        )?
        .query_row([id], |row| row.get::<_, String>(0))
        .optional()
}

pub(crate) fn save_observation(
    connection: &Connection,
    observation: Observation<'_>,
) -> rusqlite::Result<String> {
    let previous_entry = connection
        .prepare_cached(
            "SELECT entry_id FROM catalog_source_records WHERE kind = ?1 AND reference = ?2",
        )?
        .query_row(
            params![observation.kind.key(), observation.reference],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    let entry_id = resolve_entry(connection, observation.reference, observation.aliases)?
        .or(previous_entry)
        .unwrap_or_else(|| observation.reference.to_owned());

    connection.execute(
        "DELETE FROM catalog_source_conflicts WHERE incoming_kind = ?1 AND incoming_reference = ?2",
        params![observation.kind.key(), observation.reference],
    )?;

    let existing = connection
        .prepare_cached(
            "SELECT primary_kind,title,description,published_at,updated_at,withdrawn_at
             FROM catalog_entries WHERE id = ?1",
        )?
        .query_row([&entry_id], |row| {
            Ok(ExistingEntry {
                primary_kind: row.get(0)?,
                title: row.get(1)?,
                description: row.get(2)?,
                published_at: row.get(3)?,
                updated_at: row.get(4)?,
                withdrawn_at: row.get(5)?,
            })
        })
        .optional()?;

    match existing {
        None => {
            connection
                .prepare_cached(
                    "INSERT INTO catalog_entries
                     (id,title,description,severity,published_at,updated_at,withdrawn_at,primary_kind)
                     VALUES (?1,?2,?3,0,?4,?5,?6,?7)",
                )?
                .execute(params![
                    entry_id,
                    observation.title,
                    observation.description,
                    observation.published_at,
                    observation.modified_at,
                    observation.withdrawn_at,
                    observation.kind.key(),
                ])?;
        }
        Some(existing) => {
            let existing_primary = existing
                .primary_kind
                .as_deref()
                .and_then(SourceKind::from_key);
            let existing_priority = existing_primary.map_or(0, priority);
            let incoming_priority = priority(observation.kind);
            let same_source = existing_primary == Some(observation.kind);
            let incoming_wins = same_source || incoming_priority >= existing_priority;

            if !same_source {
                if let Some(primary) = existing_primary {
                    for (field, primary_value, incoming_value) in [
                        (
                            "title",
                            Some(existing.title.as_str()),
                            Some(observation.title),
                        ),
                        (
                            "description",
                            Some(existing.description.as_str()),
                            Some(observation.description),
                        ),
                        (
                            "published_at",
                            existing.published_at.as_deref(),
                            observation.published_at,
                        ),
                        (
                            "withdrawn_at",
                            existing.withdrawn_at.as_deref(),
                            observation.withdrawn_at,
                        ),
                    ] {
                        if differing(primary_value, incoming_value) {
                            connection
                                .prepare_cached(
                                    "INSERT INTO catalog_source_conflicts
                                     (entry_id,field,primary_kind,primary_value,incoming_kind,
                                      incoming_reference,incoming_value,observed_at)
                                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
                                     ON CONFLICT(entry_id,field,incoming_kind,incoming_reference)
                                     DO UPDATE SET primary_kind=excluded.primary_kind,
                                       primary_value=excluded.primary_value,
                                       incoming_value=excluded.incoming_value,
                                       observed_at=excluded.observed_at",
                                )?
                                .execute(params![
                                    entry_id,
                                    field,
                                    primary.key(),
                                    primary_value,
                                    observation.kind.key(),
                                    observation.reference,
                                    incoming_value,
                                    observation.retrieved_at,
                                ])?;
                        }
                    }
                }
            }

            let latest_update = max_text(existing.updated_at.as_deref(), observation.modified_at);
            if incoming_wins {
                let title = if observation.title.trim().is_empty() {
                    existing.title.as_str()
                } else {
                    observation.title
                };
                let description = if observation.description.trim().is_empty() {
                    existing.description.as_str()
                } else {
                    observation.description
                };
                let published_at = if same_source {
                    observation.published_at
                } else {
                    observation
                        .published_at
                        .or(existing.published_at.as_deref())
                };
                let withdrawn_at = if same_source {
                    observation.withdrawn_at
                } else {
                    observation
                        .withdrawn_at
                        .or(existing.withdrawn_at.as_deref())
                };
                connection
                    .prepare_cached(
                        "UPDATE catalog_entries
                         SET title=?2, description=?3, published_at=?4, updated_at=?5,
                             withdrawn_at=?6, primary_kind=?7
                         WHERE id=?1",
                    )?
                    .execute(params![
                        entry_id,
                        title,
                        description,
                        published_at,
                        latest_update,
                        withdrawn_at,
                        observation.kind.key(),
                    ])?;
            } else {
                connection
                    .prepare_cached("UPDATE catalog_entries SET updated_at=?2 WHERE id=?1")?
                    .execute(params![entry_id, latest_update])?;
            }
        }
    }

    connection
        .prepare_cached(
            "INSERT INTO catalog_source_records
             (entry_id,kind,reference,retrieved_at,cvss,severity,cvss_version,cvss_vector)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
             ON CONFLICT(kind,reference) DO UPDATE SET
               entry_id=excluded.entry_id, retrieved_at=excluded.retrieved_at,
               cvss=excluded.cvss, severity=excluded.severity,
               cvss_version=excluded.cvss_version, cvss_vector=excluded.cvss_vector",
        )?
        .execute(params![
            entry_id,
            observation.kind.key(),
            observation.reference,
            observation.retrieved_at,
            observation.cvss,
            observation.severity as u32,
            observation.cvss_version,
            observation.cvss_vector,
        ])?;
    connection
        .prepare_cached(
            "UPDATE catalog_entries
             SET severity = COALESCE(
                 (SELECT max(severity) FROM catalog_source_records WHERE entry_id = ?1), 0)
             WHERE id = ?1",
        )?
        .execute([&entry_id])?;

    save_aliases(
        connection,
        &entry_id,
        observation.kind,
        observation.reference,
        observation.aliases,
    )?;
    Ok(entry_id)
}

pub(crate) fn cleanup_entry_if_empty(
    connection: &Connection,
    entry_id: &str,
) -> rusqlite::Result<()> {
    let remaining: bool = connection
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM catalog_source_records WHERE entry_id = ?1)")?
        .query_row([entry_id], |row| row.get(0))?;
    if remaining {
        return Ok(());
    }
    connection.execute(
        "DELETE FROM catalog_source_conflicts WHERE entry_id = ?1",
        [entry_id],
    )?;
    connection.execute(
        "DELETE FROM catalog_alias_origins WHERE entry_id = ?1",
        [entry_id],
    )?;
    connection.execute(
        "DELETE FROM catalog_aliases WHERE entry_id = ?1",
        [entry_id],
    )?;
    connection.execute("DELETE FROM catalog_entries WHERE id = ?1", [entry_id])?;
    Ok(())
}

pub(crate) fn remove_source_record(
    connection: &Connection,
    kind: SourceKind,
    reference: &str,
) -> rusqlite::Result<()> {
    let entry_id = connection
        .prepare_cached(
            "SELECT entry_id FROM catalog_source_records WHERE kind = ?1 AND reference = ?2",
        )?
        .query_row(params![kind.key(), reference], |row| {
            row.get::<_, String>(0)
        })
        .optional()?;
    connection.execute(
        "DELETE FROM catalog_source_records WHERE kind = ?1 AND reference = ?2",
        params![kind.key(), reference],
    )?;
    connection.execute(
        "DELETE FROM catalog_source_conflicts
         WHERE incoming_kind = ?1 AND incoming_reference = ?2",
        params![kind.key(), reference],
    )?;
    let affected = connection
        .prepare_cached(
            "SELECT DISTINCT entry_id FROM catalog_alias_origins
             WHERE source_kind = ?1 AND source_reference = ?2",
        )?
        .query_map(params![kind.key(), reference], |row| {
            row.get::<_, String>(0)
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    connection.execute(
        "DELETE FROM catalog_alias_origins
         WHERE source_kind = ?1 AND source_reference = ?2",
        params![kind.key(), reference],
    )?;
    for entry_id in affected {
        connection.execute(
            "DELETE FROM catalog_aliases WHERE entry_id = ?1",
            [&entry_id],
        )?;
        connection.execute(
            "INSERT INTO catalog_aliases (entry_id,alias)
             SELECT DISTINCT entry_id, alias FROM catalog_alias_origins
             WHERE entry_id = ?1 AND alias <> entry_id",
            [&entry_id],
        )?;
    }
    if let Some(entry_id) = entry_id {
        cleanup_entry_if_empty(connection, &entry_id)?;
    }
    Ok(())
}

fn save_aliases(
    connection: &Connection,
    entry_id: &str,
    kind: SourceKind,
    reference: &str,
    aliases: &[String],
) -> rusqlite::Result<()> {
    let mut affected = connection
        .prepare_cached(
            "SELECT DISTINCT entry_id FROM catalog_alias_origins
             WHERE source_kind = ?1 AND source_reference = ?2",
        )?
        .query_map(params![kind.key(), reference], |row| {
            row.get::<_, String>(0)
        })?
        .collect::<rusqlite::Result<BTreeSet<_>>>()?;
    affected.insert(entry_id.to_owned());
    connection.execute(
        "DELETE FROM catalog_alias_origins WHERE source_kind = ?1 AND source_reference = ?2",
        params![kind.key(), reference],
    )?;
    let mut insert = connection.prepare_cached(
        "INSERT OR IGNORE INTO catalog_alias_origins
         (entry_id,alias,source_kind,source_reference) VALUES (?1,?2,?3,?4)",
    )?;
    for alias in std::iter::once(reference)
        .chain(aliases.iter().map(String::as_str))
        .filter(|alias| *alias != entry_id && !alias.is_empty())
    {
        insert.execute(params![entry_id, alias, kind.key(), reference])?;
    }
    drop(insert);
    for affected_entry in affected {
        connection.execute(
            "DELETE FROM catalog_aliases WHERE entry_id = ?1",
            [&affected_entry],
        )?;
        connection.execute(
            "INSERT INTO catalog_aliases (entry_id,alias)
             SELECT DISTINCT entry_id, alias FROM catalog_alias_origins
             WHERE entry_id = ?1 AND alias <> entry_id",
            [&affected_entry],
        )?;
        if affected_entry != entry_id {
            cleanup_entry_if_empty(connection, &affected_entry)?;
        }
    }
    Ok(())
}

fn differing(primary: Option<&str>, incoming: Option<&str>) -> bool {
    matches!(
        (primary.filter(|value| !value.trim().is_empty()), incoming.filter(|value| !value.trim().is_empty())),
        (Some(primary), Some(incoming)) if primary != incoming
    )
}

fn max_text<'a>(left: Option<&'a str>, right: Option<&'a str>) -> Option<&'a str> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.max(right)),
        (left, right) => left.or(right),
    }
}

fn priority(kind: SourceKind) -> u8 {
    match kind {
        SourceKind::Fstec => 4,
        SourceKind::Osv => 3,
        SourceKind::Nvd => 2,
        SourceKind::CisaKev => 1,
    }
}

struct ExistingEntry {
    primary_kind: Option<String>,
    title: String,
    description: String,
    published_at: Option<String>,
    updated_at: Option<String>,
    withdrawn_at: Option<String>,
}
