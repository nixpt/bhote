//! OBS identity integration coverage against the repository's procfs fixture.

use std::path::PathBuf;

use bhote_observe::{
    build_tree, FsProcSource, IdentityComparison, IdentityField, IdentityFieldKind, ProcessIdentity,
};

fn fixture_source() -> FsProcSource {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        
        .join("tests/fixtures/proc");
    FsProcSource::new(root)
}

#[test]
fn fixture_tree_captures_start_time_uid_and_executable() {
    let tree = build_tree(&fixture_source()).unwrap();
    let identity = &tree.processes[&1].identity;
    assert_eq!(identity.start_time_ticks, IdentityField::Available(12345));
    assert_eq!(identity.uid, IdentityField::Available(0));
    assert_eq!(
        identity.executable,
        IdentityField::Available("/usr/lib/systemd/systemd".into())
    );
}

#[test]
fn complete_identity_comparison_detects_pid_reuse_evidence() {
    let old = ProcessIdentity {
        start_time_ticks: IdentityField::Available(100),
        executable: IdentityField::Available("/usr/bin/old".into()),
        uid: IdentityField::Available(1000),
    };
    let new = ProcessIdentity {
        start_time_ticks: IdentityField::Available(200),
        executable: IdentityField::Available("/usr/bin/new".into()),
        uid: IdentityField::Available(1000),
    };
    assert_eq!(
        old.compare(&new),
        IdentityComparison::Changed {
            changed_fields: vec![IdentityFieldKind::StartTime, IdentityFieldKind::Executable]
        }
    );
}
