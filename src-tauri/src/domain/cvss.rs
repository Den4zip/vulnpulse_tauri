use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::Severity;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CvssVersion {
    V2,
    V3_0,
    V3_1,
    V4,
}

impl CvssVersion {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::V2 => "2.0",
            Self::V3_0 => "3.0",
            Self::V3_1 => "3.1",
            Self::V4 => "4.0",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "2.0" => Some(Self::V2),
            "3.0" => Some(Self::V3_0),
            "3.1" => Some(Self::V3_1),
            "4.0" => Some(Self::V4),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CvssObservation {
    pub score: Option<u32>,
    pub version: String,
    pub vector: String,
}

pub(crate) fn parse_vector(vector: &str, fallback: CvssVersion) -> Result<CvssObservation, ()> {
    let vector = vector.trim();
    if vector.is_empty()
        || vector.len() > 512
        || !vector.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
    {
        return Err(());
    }
    let (version, metrics) = split_version(vector, fallback)?;
    let metrics = parse_metrics(metrics)?;
    let score = match version {
        CvssVersion::V2 => Some(score_v2(&metrics)?),
        CvssVersion::V3_0 | CvssVersion::V3_1 => Some(score_v3(&metrics)?),
        CvssVersion::V4 => None,
    };
    Ok(CvssObservation {
        score,
        version: version.label().into(),
        vector: vector.to_owned(),
    })
}

pub(crate) fn severity(observation: &CvssObservation) -> Severity {
    let Some(score) = observation.score else {
        return Severity::Unknown;
    };
    let legacy = observation.version == "2.0";
    match score {
        0 if !legacy => Severity::None,
        0..=39 => Severity::Low,
        40..=69 => Severity::Medium,
        90..=100 if !legacy => Severity::Critical,
        _ => Severity::High,
    }
}

fn split_version(vector: &str, fallback: CvssVersion) -> Result<(CvssVersion, &str), ()> {
    let Some((prefix, rest)) = vector.split_once('/') else {
        return Err(());
    };
    if let Some(version) = prefix.strip_prefix("CVSS:") {
        return Ok((CvssVersion::parse(version).ok_or(())?, rest));
    }
    Ok((fallback, vector))
}

fn parse_metrics(vector: &str) -> Result<HashMap<&str, &str>, ()> {
    let mut metrics = HashMap::new();
    for metric in vector.split('/') {
        let (key, value) = metric.split_once(':').ok_or(())?;
        if key.is_empty()
            || value.is_empty()
            || !key.bytes().all(|byte| byte.is_ascii_alphabetic())
            || !value.bytes().all(|byte| byte.is_ascii_uppercase())
        {
            return Err(());
        }
        if metrics.insert(key, value).is_some() {
            return Err(());
        }
    }
    Ok(metrics)
}

fn metric<'a>(metrics: &'a HashMap<&str, &str>, key: &str) -> Result<&'a str, ()> {
    metrics.get(key).copied().ok_or(())
}

fn score_v2(metrics: &HashMap<&str, &str>) -> Result<u32, ()> {
    let av = match metric(metrics, "AV")? {
        "L" => 0.395,
        "A" => 0.646,
        "N" => 1.0,
        _ => return Err(()),
    };
    let ac = match metric(metrics, "AC")? {
        "H" => 0.35,
        "M" => 0.61,
        "L" => 0.71,
        _ => return Err(()),
    };
    let au = match metric(metrics, "Au")? {
        "M" => 0.45,
        "S" => 0.56,
        "N" => 0.704,
        _ => return Err(()),
    };
    let confidentiality = impact_v2(metric(metrics, "C")?)?;
    let integrity = impact_v2(metric(metrics, "I")?)?;
    let availability = impact_v2(metric(metrics, "A")?)?;
    let impact = 10.41 * (1.0 - (1.0 - confidentiality) * (1.0 - integrity) * (1.0 - availability));
    let exploitability = 20.0 * av * ac * au;
    let base = if impact == 0.0 {
        0.0
    } else {
        ((0.6 * impact) + (0.4 * exploitability) - 1.5) * 1.176
    };
    Ok(round_half_up(base))
}

fn impact_v2(value: &str) -> Result<f64, ()> {
    match value {
        "N" => Ok(0.0),
        "P" => Ok(0.275),
        "C" => Ok(0.660),
        _ => Err(()),
    }
}

fn score_v3(metrics: &HashMap<&str, &str>) -> Result<u32, ()> {
    let scope_changed = match metric(metrics, "S")? {
        "U" => false,
        "C" => true,
        _ => return Err(()),
    };
    let av = match metric(metrics, "AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return Err(()),
    };
    let ac = match metric(metrics, "AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return Err(()),
    };
    let pr = match (metric(metrics, "PR")?, scope_changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return Err(()),
    };
    let ui = match metric(metrics, "UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return Err(()),
    };
    let confidentiality = impact_v3(metric(metrics, "C")?)?;
    let integrity = impact_v3(metric(metrics, "I")?)?;
    let availability = impact_v3(metric(metrics, "A")?)?;
    let iss = 1.0 - (1.0 - confidentiality) * (1.0 - integrity) * (1.0 - availability);
    let impact = if scope_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    let exploitability = 8.22 * av * ac * pr * ui;
    let base = if impact <= 0.0 {
        0.0
    } else if scope_changed {
        (1.08 * (impact + exploitability)).min(10.0)
    } else {
        (impact + exploitability).min(10.0)
    };
    Ok(round_up(base))
}

fn impact_v3(value: &str) -> Result<f64, ()> {
    match value {
        "N" => Ok(0.0),
        "L" => Ok(0.22),
        "H" => Ok(0.56),
        _ => Err(()),
    }
}

fn round_up(value: f64) -> u32 {
    ((value * 10.0 - 1e-9).ceil() as u32).min(100)
}

fn round_half_up(value: f64) -> u32 {
    ((value * 10.0 + 0.5).floor() as u32).min(100)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_cvss_v31_base_scores_with_rounding_up() {
        for (vector, expected) in [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 98),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 75),
            ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 99),
            ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0),
        ] {
            let score = parse_vector(vector, CvssVersion::V3_1).unwrap();
            assert_eq!(score.score, Some(expected), "{vector}");
            assert_eq!(score.version, "3.1");
        }
    }

    #[test]
    fn computes_legacy_cvss_v2_scores() {
        for (vector, expected) in [
            ("AV:N/AC:L/Au:N/C:C/I:C/A:C", 100),
            ("AV:N/AC:M/Au:N/C:C/I:C/A:C", 93),
            ("AV:N/AC:M/Au:N/C:N/I:P/A:N", 43),
            ("AV:L/AC:L/Au:N/C:N/I:N/A:N", 0),
        ] {
            let score = parse_vector(vector, CvssVersion::V2).unwrap();
            assert_eq!(score.score, Some(expected), "{vector}");
            assert_eq!(score.version, "2.0");
        }
    }

    #[test]
    fn retains_cvss_v4_vectors_without_inventing_a_score() {
        let score = parse_vector(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            CvssVersion::V3_1,
        )
        .unwrap();
        assert_eq!(score.score, None);
        assert_eq!(score.version, "4.0");
    }

    #[test]
    fn rejects_missing_duplicate_or_invalid_metrics() {
        for vector in [
            "",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
            "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:Q/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:9.9/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/extra",
        ] {
            assert!(parse_vector(vector, CvssVersion::V3_1).is_err(), "{vector}");
        }
    }
}
