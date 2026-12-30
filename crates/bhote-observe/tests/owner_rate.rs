//! OBS: CPU% over the poll interval, runtime, the ownership ladder and the rollups, all
//! against on-disk fixture /proc snapshots (no root, no live system, no serde).

use std::collections::BTreeMap;
use std::path::PathBuf;

use bhote_observe::{
    activity_cpu_pct, build_tree_with_stats, display_comm, resolve_owners, rollup_owners,
    AgentSource, CpuSampler, FsProcSource, PaneMap, PaneRecord, ProcSource, RateSnapshot,
    SessionRecord, SessionRegistry, SessionSource, UNOWNED,
};

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn source(rel: &str) -> FsProcSource {
    let root = fixtures().join(rel);
    assert!(root.is_dir(), "fixture dir missing: {}", root.display());
    FsProcSource::new(root)
}

/// Sample t0 then t1 one wall second apart and return both snapshots.
fn two_samples() -> (RateSnapshot, RateSnapshot, bhote_observe::ProcTree) {
    let mut sampler = CpuSampler::with_clock(100, 4);
    let t0 = source("rate/t0");
    let t1 = source("rate/t1");
    let (tree0, _) = build_tree_with_stats(&t0).unwrap();
    let up0 = bhote_observe::parse_uptime_secs(&t0.uptime().unwrap());
    let first = sampler.observe(&tree0, up0, 10_000);
    let (tree1, _) = build_tree_with_stats(&t1).unwrap();
    let up1 = bhote_observe::parse_uptime_secs(&t1.uptime().unwrap());
    let second = sampler.observe(&tree1, up1, 11_000);
    (first, second, tree1)
}

#[test]
fn first_sample_is_warming_up_never_zero() {
    let (first, _, _) = two_samples();
    assert!(first.warming_up());
    assert_eq!(first.interval_ms, None);
    assert!(!first.by_pid.is_empty());
    for (pid, rate) in &first.by_pid {
        assert_eq!(rate.cpu_pct, None, "pid {pid} must warm up, not read 0");
    }
}

#[test]
fn cpu_pct_is_top_style_over_the_wall_interval() {
    let (_, second, _) = two_samples();
    assert_eq!(second.interval_ms, Some(1000));
    assert!(!second.warming_up());
    // +100 ticks / CLK_TCK 100 / 1 s = 100% (one core).
    assert_eq!(second.cpu_pct(10), Some(100.0));
    // An unchanged counter is a real, measured 0%.
    assert_eq!(second.cpu_pct(11), Some(0.0));
    // +2600 ticks in one second is 26 cores' worth: 2600%, not clamped to 100.
    assert_eq!(second.cpu_pct(14), Some(2600.0));
    assert_eq!(second.ncpu, 4);
}

#[test]
fn pid_reuse_never_shows_as_a_spike_or_negative() {
    let (_, second, _) = two_samples();
    // pid 12 changed start time (600 -> 4990) and its tick count went DOWN; it is a new
    // process, so it warms up rather than diffing against the old one.
    assert_eq!(second.cpu_pct(12), None);
    // pid 13 only exists in t1: warming up.
    assert_eq!(second.cpu_pct(13), None);
    // pid 15 only existed in t0: absent now.
    assert!(!second.by_pid.contains_key(&15));
}

#[test]
fn runtime_comes_from_start_time_and_uptime() {
    let (_, second, _) = two_samples();
    // uptime 5001.00 s, start 500 ticks at CLK_TCK 100 = 5.00 s -> 4996 s.
    assert_eq!(second.runtime_secs(10), Some(4996));
    // start 4990 ticks = 49.9 s -> 4951 s.
    assert_eq!(second.runtime_secs(12), Some(4951));
}

#[test]
fn a_non_advancing_clock_never_divides_by_zero() {
    let mut sampler = CpuSampler::with_clock(100, 4);
    let (tree, _) = build_tree_with_stats(&source("rate/t0")).unwrap();
    sampler.observe(&tree, None, 5000);
    let again = sampler.observe(&tree, None, 5000);
    assert_eq!(again.interval_ms, None);
    assert!(again.by_pid.values().all(|r| r.cpu_pct.is_none()));
}

#[test]
fn unreadable_stat_is_counted_as_skipped_not_fatal() {
    let (tree, stats) = build_tree_with_stats(&source("rate/t0")).unwrap();
    assert_eq!(stats.skipped_stat, 1, "pid 16 is listed with no stat file");
    assert!(!tree.processes.contains_key(&16));
    assert_eq!(tree.processes.len(), 5);
}

#[test]
fn activity_cpu_pct_sums_measured_processes_and_keeps_warming_up_as_none() {
    let (first, second, tree) = two_samples();
    let warm = activity_cpu_pct(&tree, &first);
    assert!(warm.values().all(|v| v.is_none()));
    let live = activity_cpu_pct(&tree, &second);
    // All fixture processes share the unknown cgroup: 100 + 0 + 2600 (pids 12/13 unmeasured).
    assert_eq!(live.values().next().copied().flatten(), Some(2700.0));
}

// --- ownership ladder -----------------------------------------------------------------

const TENZO_SESSION: &str = "1de9981c-49ed-4935-937c-1f4c022b9d48";

fn registry() -> SessionRegistry {
    SessionRegistry {
        sessions: vec![
            SessionRecord {
                id: "34162ec8".into(),
                session_id: Some("34162ec8-cc7b-4510-8141-665b97d1cfbe".into()),
                name: "at-VEGA".into(),
                pid: Some(1000),
                intent_commander: None,
                ..Default::default()
            },
            SessionRecord {
                id: "1de9981c".into(),
                session_id: Some(TENZO_SESSION.into()),
                name: "at-TENZO".into(),
                pid: Some(2000),
                intent_commander: None,
                ..Default::default()
            },
            SessionRecord {
                id: "5eac671c".into(),
                session_id: Some("5eac671c-bd51-4d26-8206-df95d1c0a7eb".into()),
                name: "runecell-6-span-arm".into(),
                pid: Some(7000),
                intent_commander: Some("tenzo".into()),
                ..Default::default()
            },
            // A dead session: no pid, so it can never be matched by pid.
            SessionRecord {
                id: "deadbeef".into(),
                session_id: None,
                name: "at-GHOST".into(),
                pid: None,
                intent_commander: None,
                ..Default::default()
            },
        ],
    }
}

fn panes() -> PaneMap {
    PaneMap {
        panes: vec![PaneRecord {
            tmux_session: "at-altair".into(),
            pane_id: "%7".into(),
            pane_pid: 4000,
        }],
    }
}

fn resolved() -> (bhote_observe::ProcTree, bhote_observe::OwnerResolution) {
    let src = source("owners/proc");
    let (tree, _) = build_tree_with_stats(&src).unwrap();
    let res = resolve_owners(&tree, &src, &registry(), &panes());
    (tree, res)
}

#[test]
fn registry_pid_owns_itself() {
    let (_, res) = resolved();
    let o = &res.owners[&1000];
    assert_eq!(o.session_source, Some(SessionSource::Registry));
    assert_eq!(o.session_name.as_deref(), Some("at-VEGA"));
    assert_eq!(o.agent.as_deref(), Some("vega"));
    assert_eq!(o.agent_source, Some(AgentSource::RegistryName));
    assert!(!o.agent_unverified);
}

#[test]
fn parent_chain_reaches_registry_through_bg_pty_host() {
    let (_, res) = resolved();
    let direct = &res.owners[&1001];
    assert_eq!(direct.session_source, Some(SessionSource::ParentChain));
    assert_eq!(direct.agent.as_deref(), Some("vega"));
    // 2002 -> 2001 (bg-pty-host) -> 2000 (registry, at-TENZO)
    let deep = &res.owners[&2002];
    assert_eq!(deep.session_source, Some(SessionSource::ParentChain));
    assert_eq!(deep.session_name.as_deref(), Some("at-TENZO"));
    assert_eq!(deep.agent.as_deref(), Some("tenzo"));
}

#[test]
fn detached_ppid1_child_is_resolved_by_verified_env_not_the_polluted_agent_name() {
    let (_, res) = resolved();
    let o = &res.owners[&3000];
    assert_eq!(o.session_source, Some(SessionSource::EnvVerified));
    assert_eq!(o.session_name.as_deref(), Some("at-TENZO"));
    assert_eq!(o.session_id.as_deref(), Some(TENZO_SESSION));
    // Its env says AGENT_NAME=arisu (inherited); the verified session's name wins.
    assert_eq!(o.agent.as_deref(), Some("tenzo"));
    assert_eq!(o.agent_source, Some(AgentSource::RegistryName));
    assert!(!o.agent_unverified);
}

#[test]
fn polluted_tmux_env_session_is_rejected_and_the_pane_names_the_agent() {
    let (_, res) = resolved();
    let o = &res.owners[&4001];
    // The env carries tenzo's session id but CLAUDE_PID 9999 matches no registry pid.
    assert_eq!(o.session_id, None, "polluted env session must be rejected");
    assert_eq!(o.session_source, None);
    // The tmux pane (session at-altair) is the evidence for the agent, not AGENT_NAME=arisu.
    assert_eq!(o.agent.as_deref(), Some("altair"));
    assert_eq!(o.agent_source, Some(AgentSource::TmuxPane));
    assert!(!o.agent_unverified);
    assert_eq!(o.tmux_session.as_deref(), Some("at-altair"));
    assert_eq!(o.tmux_pane.as_deref(), Some("%7"));
}

#[test]
fn a_live_session_pair_inherited_under_a_tmux_pane_is_never_env_verified() {
    let (_, res) = resolved();
    // 4002 sits under pane 4000 and carries tenzo's session id AND tenzo's LIVE registry pid
    // (2000), exactly what a tmux server started by a live session hands every pane child.
    let o = &res.owners[&4002];
    assert_eq!(o.session_id, None);
    assert_eq!(o.session_source, None);
    assert_eq!(
        o.agent.as_deref(),
        Some("altair"),
        "agent comes from the tmux pane"
    );
    assert_eq!(o.agent_source, Some(AgentSource::TmuxPane));
    assert!(!o.agent_unverified);
}

#[test]
fn a_child_of_the_tmux_server_with_a_live_pair_is_not_env_verified() {
    let (_, res) = resolved();
    // 4101: ppid is the `tmux: server`, no pane in the chain, live pair in its env.
    let o = &res.owners[&4101];
    assert_eq!(o.session_id, None);
    assert_eq!(o.agent, None);
}

/// usagi nit B: tmux detection must not hang on the server's comm or on a working pane map.
/// `owners-tmux` has tenzo's live session at 2000 and NO pane map is passed.
fn resolved_tmux() -> bhote_observe::OwnerResolution {
    let src = source("owners-tmux/proc");
    let (tree, _) = build_tree_with_stats(&src).unwrap();
    let reg = SessionRegistry {
        sessions: vec![SessionRecord {
            id: "1de9981c".into(),
            session_id: Some("1de9981c-49ed-4935-937c-1f4c022b9d48".into()),
            name: "runecell-6-span-arm".into(),
            pid: Some(2000),
            intent_commander: Some("tenzo".into()),
            live: true,
            ..Default::default()
        }],
    };
    resolve_owners(&tree, &src, &reg, &PaneMap::default())
}

#[test]
fn a_renamed_tmux_server_is_found_by_its_executable() {
    let res = resolved_tmux();
    // 4201's parent 4200 has comm `renamed-srv` but exe /usr/bin/tmux.
    let o = &res.owners[&4201];
    assert_eq!(o.session_id, None);
    assert_eq!(o.session_source, None);
}

#[test]
fn a_tmux_env_rejects_the_pair_even_without_a_tmux_ancestor() {
    let res = resolved_tmux();
    // 4300 is detached (ppid 1) with a live pair, but TMUX/TMUX_PANE say it came from tmux.
    let o = &res.owners[&4300];
    assert_eq!(o.session_id, None);
    assert_eq!(o.session_source, None);
}

#[test]
fn a_detached_child_with_no_tmux_signal_is_still_env_verified() {
    let res = resolved_tmux();
    let o = &res.owners[&4400];
    assert_eq!(o.session_source, Some(SessionSource::EnvVerified));
    assert_eq!(o.agent.as_deref(), Some("tenzo"));
    assert_eq!(
        res.env_rejected, 2,
        "4201 (renamed server) and 4300 (TMUX env)"
    );
}

#[test]
fn duplicate_registry_pids_pick_a_live_row_then_the_latest_start() {
    let src = source("owners/proc");
    let (tree, _) = build_tree_with_stats(&src).unwrap();
    let row = |name: &str, live: bool, started: u64| SessionRecord {
        id: name.into(),
        name: name.into(),
        pid: Some(1000),
        live,
        started_at_ms: started,
        ..Default::default()
    };
    let pick = |rows: Vec<SessionRecord>| {
        let reg = SessionRegistry { sessions: rows };
        resolve_owners(&tree, &src, &reg, &PaneMap::default()).owners[&1000]
            .agent
            .clone()
    };
    // A live row beats a newer dead one, in either order.
    assert_eq!(
        pick(vec![row("at-old", true, 1), row("at-new", false, 9)]).as_deref(),
        Some("old")
    );
    assert_eq!(
        pick(vec![row("at-new", false, 9), row("at-old", true, 1)]).as_deref(),
        Some("old")
    );
    // Both live: the latest startedAt wins.
    assert_eq!(
        pick(vec![row("at-a", true, 5), row("at-b", true, 7)]).as_deref(),
        Some("b")
    );
}

#[test]
fn env_agent_name_is_lowercased_like_the_other_sources() {
    let (_, res) = resolved();
    assert_eq!(res.owners[&5000].agent.as_deref(), Some("arisu"));
}

#[test]
fn a_counter_that_goes_backwards_under_the_same_key_is_unknown_not_zero() {
    let src = source("rate/t0");
    let (tree, _) = build_tree_with_stats(&src).unwrap();
    let mut sampler = CpuSampler::with_clock(100, 4);
    sampler.observe(&tree, None, 1_000);
    let mut lower = tree.clone();
    lower.processes.get_mut(&10).unwrap().utime = 0; // same pid + start_time, fewer ticks
    lower.processes.get_mut(&10).unwrap().stime = 0;
    let snap = sampler.observe(&lower, None, 2_000);
    assert_eq!(snap.cpu_pct(10), None);
    // Re-baselined: the next sample measures from the lower value.
    let mut up = lower.clone();
    up.processes.get_mut(&10).unwrap().utime = 100;
    assert_eq!(sampler.observe(&up, None, 3_000).cpu_pct(10), Some(100.0));
}

#[test]
fn env_session_id_naming_another_sessions_pid_is_rejected() {
    let (_, res) = resolved();
    // Session id is tenzo's but CLAUDE_PID=1000 is vega's registry pid: not a verified pair.
    let o = &res.owners[&8000];
    assert_eq!(o.session_id, None);
    assert_eq!(o.agent, None);
    assert_eq!(
        res.env_rejected, 4,
        "4001 and 8000 fail the pid check; 4002 and 4101 sit under tmux"
    );
}

#[test]
fn agent_name_env_alone_is_used_but_flagged_unverified() {
    let (_, res) = resolved();
    let o = &res.owners[&5000];
    assert_eq!(o.agent.as_deref(), Some("arisu"));
    assert_eq!(o.agent_source, Some(AgentSource::Env));
    assert!(o.agent_unverified);
    assert_eq!(o.session_id, None);
}

#[test]
fn job_intent_names_the_agent_when_the_session_name_does_not() {
    let (_, res) = resolved();
    let o = &res.owners[&7000];
    assert_eq!(o.session_name.as_deref(), Some("runecell-6-span-arm"));
    assert_eq!(o.agent.as_deref(), Some("tenzo"));
    assert_eq!(o.agent_source, Some(AgentSource::JobIntent));
    // A child inherits its session's owner.
    let child = &res.owners[&7001];
    assert_eq!(child.agent.as_deref(), Some("tenzo"));
    assert_eq!(child.session_source, Some(SessionSource::ParentChain));
}

#[test]
fn unreadable_environ_is_counted_and_the_process_stays_unowned() {
    let (_, res) = resolved();
    assert_eq!(res.skipped_environ, 1, "only pid 6000 has no environ file");
    let o = &res.owners[&6000];
    assert_eq!(o.agent, None);
    assert_eq!(o.session_id, None);
    assert_eq!(o.tmux_session, None);
}

#[test]
fn a_missing_registry_and_panes_degrades_to_env_evidence_only() {
    let src = source("owners/proc");
    let (tree, _) = build_tree_with_stats(&src).unwrap();
    let res = resolve_owners(
        &tree,
        &src,
        &SessionRegistry::default(),
        &PaneMap::default(),
    );
    // No registry: nothing can be session-verified, even the env pair.
    assert!(res.owners.values().all(|o| o.session_id.is_none()));
    // But the unverified AGENT_NAME evidence survives, honestly flagged.
    assert!(res.owners[&5000].agent_unverified);
}

// --- rollups --------------------------------------------------------------------------

fn manual_rates(tree: &bhote_observe::ProcTree, pcts: &[(u32, f64)]) -> RateSnapshot {
    let mut snap = RateSnapshot {
        interval_ms: Some(1000),
        clk_tck: 100,
        ncpu: 4,
        ..Default::default()
    };
    for pid in tree.processes.keys() {
        snap.by_pid.insert(*pid, Default::default());
    }
    for (pid, pct) in pcts {
        snap.by_pid.get_mut(pid).unwrap().cpu_pct = Some(*pct);
    }
    snap
}

#[test]
fn rollups_group_by_agent_session_and_pane_with_an_explicit_unowned_bucket() {
    let (tree, res) = resolved();
    let rates = manual_rates(
        &tree,
        &[
            (1000, 10.0),
            (1001, 5.0),
            (2000, 20.0),
            (2002, 300.0),
            (3000, 50.0),
            (4001, 7.0),
            (5000, 1.0),
        ],
    );
    let r = rollup_owners(&tree, &rates, &res.owners);

    let find = |rows: &[bhote_observe::OwnerRollup], name: &str| {
        rows.iter()
            .find(|row| row.name == name)
            .unwrap_or_else(|| panic!("missing group {name}: {rows:?}"))
            .clone()
    };

    // tenzo: 2000, 2001, 2002, 3000 (env-verified) + 7000, 7001 (job intent).
    let tenzo = find(&r.by_agent, "tenzo");
    assert_eq!(tenzo.process_count, 6);
    assert_eq!(tenzo.cpu_pct, Some(370.0));
    assert_eq!(
        tenzo.rss_kb_total,
        400000 + 1000 + 30000 + 2000 + 200000 + 1000
    );
    assert!(!tenzo.unowned);
    // vega: 1000 + 1001.
    assert_eq!(find(&r.by_agent, "vega").cpu_pct, Some(15.0));
    // The agent bucket sorts by CPU descending: tenzo first.
    assert_eq!(r.by_agent[0].name, "tenzo");

    // (unowned) is explicit on every axis: init, 8000, 6000 have no agent.
    let unowned = find(&r.by_agent, UNOWNED);
    assert!(unowned.unowned);
    assert_eq!(unowned.process_count, 5); // init, 6000, 8000, tmux server, 4101

    // Unmeasured processes contribute nothing; a group with none measured stays None.
    assert_eq!(unowned.cpu_pct, None);

    // Sessions: 3000 joined at-TENZO through the verified env.
    let session = find(&r.by_session, "at-TENZO");
    assert_eq!(session.process_count, 4);
    assert_eq!(session.cpu_pct, Some(20.0 + 300.0 + 50.0));
    assert!(r.by_session.iter().any(|row| row.unowned));

    // Panes: only 4000 + 4001 are under a tmux pane.
    let pane = find(&r.by_pane, "at-altair %7");
    assert_eq!(pane.process_count, 3); // 4000, 4001, 4002
    assert_eq!(pane.cpu_pct, Some(7.0));

    // Every process lands in exactly one bucket per axis.
    for rows in [&r.by_agent, &r.by_session, &r.by_pane] {
        let total: u64 = rows.iter().map(|row| row.process_count).sum();
        assert_eq!(total as usize, tree.processes.len());
    }
}

#[test]
fn claude_comm_shows_claude_with_the_version_as_detail() {
    let (tree, _) = resolved();
    let info = &tree.processes[&1000];
    let exe = info.identity.executable.as_ref().map(String::as_str);
    let shown = display_comm(&info.comm, exe);
    assert_eq!(info.comm, "2.1.3");
    assert_eq!(shown.name, "claude");
    assert_eq!(shown.detail.as_deref(), Some("2.1.3"));
}

#[test]
fn owner_map_covers_every_process() {
    let (tree, res) = resolved();
    let keys: Vec<u32> = res.owners.keys().copied().collect();
    let pids: Vec<u32> = tree.processes.keys().copied().collect();
    assert_eq!(keys, pids);
    let _: BTreeMap<u32, _> = res.owners;
}
