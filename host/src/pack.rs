//! Pack mode: many guardian dogs, one flock.
//!
//! Traditional Himalayan sheepdogs do not guard alone — a pack works
//! together, each dog watching its own ground, and the flock is only
//! alarmed when the pack agrees there is a predator. `bhote pack` is
//! that model in code:
//!
//! * **Roles** — each instance is a `scanner`, `trap`, `egress`, or
//!   `heartbeat` dog.
//! * **Territory** — each dog is assigned paths; overlapping territory
//!   is reported so coverage gaps/double-watch are visible.
//! * **Shared event bus** — one append-only NDJSON file every dog
//!   writes findings and heartbeats to.
//! * **Quorum alarm** — a subject only becomes a critical pack alarm
//!   when N distinct dogs report it (one dog barking is noise; the
//!   pack agreeing is a predator).
//! * **Peer stale detection** — a dog whose heartbeat is older than
//!   `stale_after_secs` (or missing) is reported stale: one dog
//!   sleeps, the pack notices.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const CONFIG_SCHEMA: &str = "bhote.pack_config.v1";
pub const EVENT_SCHEMA: &str = "bhote.pack_event.v1";
pub const VERDICT_SCHEMA: &str = "bhote.pack_verdict.v1";
pub const ROLES: [&str; 4] = ["scanner", "trap", "egress", "heartbeat"];

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PackConfig {
    pub schema: String,
    /// Shared NDJSON event bus file (append-only).
    pub bus: PathBuf,
    /// Distinct dogs that must agree on a subject for a critical alarm.
    #[serde(default = "default_quorum")]
    pub quorum: usize,
    /// Seconds without a heartbeat before a peer is stale.
    #[serde(default = "default_stale_after")]
    pub stale_after_secs: u64,
    pub dogs: Vec<Dog>,
}

fn default_quorum() -> usize {
    2
}
fn default_stale_after() -> u64 {
    300
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Dog {
    pub id: String,
    pub role: String,
    #[serde(default)]
    pub territory: Vec<PathBuf>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PackEvent {
    pub schema: String,
    pub ts_unix: u64,
    pub dog: String,
    pub role: String,
    /// `heartbeat` or a finding kind (e.g. `canary_trap_triggered`).
    pub kind: String,
    /// `info` | `warning` | `critical`.
    #[serde(default = "default_severity")]
    pub severity: String,
    #[serde(default)]
    pub subject: String,
}

fn default_severity() -> String {
    "info".to_string()
}

#[derive(Debug, Serialize)]
pub struct PackVerdict {
    pub schema: String,
    pub ok: bool,
    pub quorum: usize,
    pub dogs: usize,
    /// Subjects with quorum agreement: subject -> agreeing dogs.
    pub alarms: BTreeMap<String, Vec<String>>,
    /// Subjects reported below quorum (barking, not yet a predator).
    pub below_quorum: BTreeMap<String, Vec<String>>,
    pub stale_peers: Vec<String>,
    pub territory_overlaps: Vec<String>,
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl PackConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("read pack config {}", path.display()))?;
        let cfg: PackConfig = serde_json::from_str(&text).context("parse pack config")?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != CONFIG_SCHEMA {
            bail!("unsupported pack config schema {:?}", self.schema);
        }
        if self.dogs.is_empty() {
            bail!("pack needs at least one dog");
        }
        if self.quorum == 0 || self.quorum > self.dogs.len() {
            bail!(
                "quorum {} unreachable with {} dogs",
                self.quorum,
                self.dogs.len()
            );
        }
        let mut ids = BTreeSet::new();
        for dog in &self.dogs {
            if !ROLES.contains(&dog.role.as_str()) {
                bail!("dog {} has unknown role {:?}", dog.id, dog.role);
            }
            if !ids.insert(dog.id.clone()) {
                bail!("duplicate dog id {}", dog.id);
            }
        }
        Ok(())
    }

    pub fn dog(&self, id: &str) -> Result<&Dog> {
        self.dogs
            .iter()
            .find(|d| d.id == id)
            .with_context(|| format!("unknown dog {id} (not in pack config)"))
    }

    /// Paths watched by more than one dog.
    pub fn territory_overlaps(&self) -> Vec<String> {
        let mut owners: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for dog in &self.dogs {
            for path in &dog.territory {
                owners
                    .entry(path.display().to_string())
                    .or_default()
                    .push(dog.id.clone());
            }
        }
        owners
            .into_iter()
            .filter(|(_, dogs)| dogs.len() > 1)
            .map(|(path, dogs)| format!("{path}: {}", dogs.join(",")))
            .collect()
    }
}

/// Append one event to the shared bus. Returns the event written.
pub fn emit(
    cfg: &PackConfig,
    dog_id: &str,
    kind: &str,
    severity: &str,
    subject: &str,
    ts_unix: u64,
) -> Result<PackEvent> {
    let dog = cfg.dog(dog_id)?;
    if !["info", "warning", "critical"].contains(&severity) {
        bail!("unknown severity {severity:?}");
    }
    let event = PackEvent {
        schema: EVENT_SCHEMA.to_string(),
        ts_unix,
        dog: dog.id.clone(),
        role: dog.role.clone(),
        kind: kind.to_string(),
        severity: severity.to_string(),
        subject: subject.to_string(),
    };
    if let Some(parent) = cfg.bus.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&cfg.bus)
        .with_context(|| format!("open pack bus {}", cfg.bus.display()))?;
    writeln!(file, "{}", serde_json::to_string(&event)?)?;
    Ok(event)
}

pub fn read_bus(path: &Path) -> Result<Vec<PackEvent>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(path)?;
    let mut events = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let event: PackEvent = serde_json::from_str(line)
            .with_context(|| format!("pack bus line {} is not a pack event", i + 1))?;
        if event.schema != EVENT_SCHEMA {
            bail!("pack bus line {} has schema {:?}", i + 1, event.schema);
        }
        events.push(event);
    }
    Ok(events)
}

/// Evaluate the bus: quorum alarms + stale peers at `now`.
pub fn check(cfg: &PackConfig, events: &[PackEvent], now: u64) -> PackVerdict {
    // Quorum: distinct dogs reporting the same critical subject.
    let mut reports: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for event in events {
        if event.severity == "critical" && !event.subject.is_empty() {
            reports
                .entry(event.subject.clone())
                .or_default()
                .insert(event.dog.clone());
        }
    }
    let mut alarms = BTreeMap::new();
    let mut below_quorum = BTreeMap::new();
    for (subject, dogs) in reports {
        let dogs: Vec<String> = dogs.into_iter().collect();
        if dogs.len() >= cfg.quorum {
            alarms.insert(subject, dogs);
        } else {
            below_quorum.insert(subject, dogs);
        }
    }

    // Stale peers: latest heartbeat per dog older than the leash.
    let mut last_beat: BTreeMap<String, u64> = BTreeMap::new();
    for event in events {
        if event.kind == "heartbeat" {
            let entry = last_beat.entry(event.dog.clone()).or_insert(0);
            *entry = (*entry).max(event.ts_unix);
        }
    }
    let stale_peers: Vec<String> = cfg
        .dogs
        .iter()
        .filter(|dog| match last_beat.get(&dog.id) {
            Some(ts) => now.saturating_sub(*ts) > cfg.stale_after_secs,
            None => true,
        })
        .map(|dog| dog.id.clone())
        .collect();

    PackVerdict {
        schema: VERDICT_SCHEMA.to_string(),
        ok: alarms.is_empty() && stale_peers.is_empty(),
        quorum: cfg.quorum,
        dogs: cfg.dogs.len(),
        alarms,
        below_quorum,
        stale_peers,
        territory_overlaps: cfg.territory_overlaps(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> PackConfig {
        PackConfig {
            schema: CONFIG_SCHEMA.to_string(),
            bus: PathBuf::from("/tmp/bhote-pack-test-bus.ndjson"),
            quorum: 2,
            stale_after_secs: 300,
            dogs: vec![
                Dog {
                    id: "alpha".into(),
                    role: "scanner".into(),
                    territory: vec![PathBuf::from("/srv/app")],
                },
                Dog {
                    id: "bravo".into(),
                    role: "trap".into(),
                    territory: vec![PathBuf::from("/srv/app"), PathBuf::from("/etc")],
                },
                Dog {
                    id: "charlie".into(),
                    role: "heartbeat".into(),
                    territory: vec![],
                },
            ],
        }
    }

    fn ev(dog: &str, kind: &str, severity: &str, subject: &str, ts: u64) -> PackEvent {
        PackEvent {
            schema: EVENT_SCHEMA.into(),
            ts_unix: ts,
            dog: dog.into(),
            role: "scanner".into(),
            kind: kind.into(),
            severity: severity.into(),
            subject: subject.into(),
        }
    }

    #[test]
    fn quorum_needs_distinct_dogs() {
        let c = cfg();
        // One dog barking twice is not quorum.
        let events = vec![
            ev("alpha", "finding", "critical", "blob.bin", 1000),
            ev("alpha", "finding", "critical", "blob.bin", 1001),
            ev("alpha", "heartbeat", "info", "", 1000),
            ev("bravo", "heartbeat", "info", "", 1000),
            ev("charlie", "heartbeat", "info", "", 1000),
        ];
        let v = check(&c, &events, 1100);
        assert!(v.alarms.is_empty());
        assert_eq!(v.below_quorum["blob.bin"], vec!["alpha"]);
        assert!(v.ok);

        // Second dog agreeing raises the pack alarm.
        let mut events = events;
        events.push(ev("bravo", "canary_trap_triggered", "critical", "blob.bin", 1002));
        let v = check(&c, &events, 1100);
        assert_eq!(v.alarms["blob.bin"], vec!["alpha", "bravo"]);
        assert!(!v.ok);
    }

    #[test]
    fn stale_and_missing_peers_reported() {
        let c = cfg();
        let events = vec![
            ev("alpha", "heartbeat", "info", "", 1000),
            ev("bravo", "heartbeat", "info", "", 100),
            // charlie never beats.
        ];
        let v = check(&c, &events, 1100);
        assert_eq!(v.stale_peers, vec!["bravo", "charlie"]);
        assert!(!v.ok);
    }

    #[test]
    fn territory_overlap_visible() {
        assert_eq!(cfg().territory_overlaps(), vec!["/srv/app: alpha,bravo"]);
    }

    #[test]
    fn config_validation_fails_closed() {
        let mut c = cfg();
        c.quorum = 4;
        assert!(c.validate().is_err());
        let mut c = cfg();
        c.dogs[0].role = "wolf".into();
        assert!(c.validate().is_err());
        let mut c = cfg();
        c.dogs[1].id = "alpha".into();
        assert!(c.validate().is_err());
    }

    #[test]
    fn bus_round_trip() {
        let dir = std::env::temp_dir().join(format!("bhote-pack-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut c = cfg();
        c.bus = dir.join("bus.ndjson");
        emit(&c, "alpha", "heartbeat", "info", "", 1000).unwrap();
        emit(&c, "bravo", "finding", "critical", "blob.bin", 1001).unwrap();
        assert!(emit(&c, "wolf", "finding", "critical", "x", 1001).is_err());
        let events = read_bus(&c.bus).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[1].role, "trap");
        let _ = fs::remove_dir_all(&dir);
    }
}
