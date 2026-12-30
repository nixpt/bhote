//! Integration test: `HealthEngine` against on-disk fixtures via `FsProcSource`.

use std::path::PathBuf;

use bhote_observe::{FsProcSource, HealthEngine, Status, Subsystem};

fn fixture_source() -> FsProcSource {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        
        .join("tests/fixtures");
    let proc = root.join("proc");
    let sys = root.join("sys");
    assert!(proc.is_dir(), "fixture dir missing: {}", proc.display());
    assert!(sys.is_dir(), "fixture dir missing: {}", sys.display());
    FsProcSource::new(proc).with_sys(sys)
}

#[test]
fn first_sample_against_fixtures_reads_all_sensors() {
    let source = fixture_source();
    let mut engine = HealthEngine::new();

    let report = engine.sample(&source).unwrap();

    assert_eq!(
        report.subsystem(Subsystem::Cpu).unwrap().status,
        Status::WarmingUp
    );
    let memory = report.subsystem(Subsystem::Memory).unwrap();
    assert_eq!(memory.status, Status::Healthy);
    assert_eq!(memory.detail, "49.2%");

    // fs_usage: TotalKb 1000000, AvailableKb 550000 -> 45% used
    let disk = report.subsystem(Subsystem::Disk).unwrap();
    assert_eq!(disk.status, Status::Healthy);
    assert!(disk.detail.contains("45.0% used"), "{}", disk.detail);

    assert_eq!(
        report.subsystem(Subsystem::Network).unwrap().status,
        Status::WarmingUp
    );

    let temp = report.subsystem(Subsystem::Temperature).unwrap();
    assert_eq!(temp.status, Status::Healthy);
    assert_eq!(temp.detail, "45.0°C");

    let gpu = report.subsystem(Subsystem::Gpu).unwrap();
    assert_eq!(gpu.status, Status::Healthy);
    assert_eq!(gpu.detail, "12% busy");

    assert_eq!(report.aggregate, Status::Healthy);
}

#[test]
fn second_sample_against_unchanged_fixtures_is_zero_percent_cpu() {
    let source = fixture_source();
    let mut engine = HealthEngine::new();
    engine.sample(&source).unwrap();

    let report = engine.sample(&source).unwrap();

    let cpu = report.subsystem(Subsystem::Cpu).unwrap();
    assert_eq!(cpu.status, Status::Healthy);
    assert_eq!(cpu.detail, "0.0%");

    let net = report.subsystem(Subsystem::Network).unwrap();
    assert_eq!(net.status, Status::Healthy);
}

#[test]
fn aggregate_reason_names_the_subsystems_behind_the_status() {
    use bhote_observe::{HealthReport, SubsystemHealth};
    let report = HealthReport {
        subsystems: vec![
            SubsystemHealth {
                subsystem: Subsystem::Cpu,
                status: Status::Critical,
                detail: "96.5%".into(),
            },
            SubsystemHealth {
                subsystem: Subsystem::Memory,
                status: Status::Healthy,
                detail: "40.0%".into(),
            },
            SubsystemHealth {
                subsystem: Subsystem::Gpu,
                status: Status::Unavailable,
                detail: "n/a".into(),
            },
        ],
        aggregate: Status::Critical,
    };
    assert_eq!(report.aggregate_reason(), "CPU 96.5%");

    let healthy = HealthReport {
        aggregate: Status::Healthy,
        ..report.clone()
    };
    assert_eq!(
        healthy.aggregate_reason(),
        "all 1 observable subsystems healthy"
    );

    let warming = HealthReport {
        subsystems: vec![],
        aggregate: Status::WarmingUp,
    };
    assert_eq!(warming.aggregate_reason(), "waiting for a second sample");
}
