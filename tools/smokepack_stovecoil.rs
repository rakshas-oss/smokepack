// Native evidence-only CISA ingestion; no probing or target interaction.
use serde_json::{json, Value};
use std::{fs, path::PathBuf};
use stovecoil_core::{
    apply_cisa_kev_entry, AuthorizationScope, CveRecord, IntelligenceSource, TargetId,
};

fn check(entry: &Value) {
    let id = entry["cveID"].as_str().unwrap();
    let mut record = CveRecord {
        id: id.into(),
        description: None,
        cvss_score: None,
        cvss_vector: None,
        cvss_version: None,
        published: None,
        last_modified: None,
        affected_cpe: vec![],
        references: vec![],
        in_cisa_kev: false,
        kev_required_action: None,
        kev_due_date: None,
        cyber_centre_advisories: vec![],
        sources: vec![],
    };
    apply_cisa_kev_entry(&mut record, entry).unwrap();
    assert!(record.in_cisa_kev);
    assert_eq!(record.kev_required_action.as_deref(), entry["requiredAction"].as_str());
    assert_eq!(record.kev_due_date.as_deref(), entry["dueDate"].as_str());
    assert_eq!(record.sources, vec![IntelligenceSource::CisaKev]);
    let before = record.clone();
    apply_cisa_kev_entry(&mut record, entry).unwrap();
    assert_eq!(record, before);
    let mismatch = if id == "CVE-2099-0001" { "CVE-2099-0002" } else { "CVE-2099-0001" };
    assert!(apply_cisa_kev_entry(&mut record, &json!({"cveID": mismatch})).is_err());
    assert_eq!(record, before);
    assert!(record.affected_cpe.is_empty());
}

#[test]
fn exact_ledger_identity_and_local_scope() {
    let root = PathBuf::from(std::env::var("SMOKEPACK_BUNDLE").unwrap());
    let path = root.join("kev-ledger.json");
    check(&json!({"cveID":"CVE-2099-0001","requiredAction":"Follow vendor guidance","dueDate":"2099-12-31"}));
    if path.exists() {
        assert!(fs::metadata(&path).unwrap().len() <= 16 * 1024 * 1024);
        let ledger: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let rows = ledger["vulnerabilities"].as_array().unwrap();
        assert!((1..=30000).contains(&rows.len()));
        assert_eq!(ledger["count"].as_u64().unwrap(), rows.len() as u64);
        for row in rows {
            check(row);
        }
    }
    let local = TargetId::new("synthetic-fixture").unwrap();
    let outside = TargetId::new("not-registered").unwrap();
    let scope = AuthorizationScope::new([local.clone()], 16).unwrap();
    assert!(scope.contains(&local));
    assert!(!scope.contains(&outside));
    assert_eq!(scope.max_probes(), 16);
    assert!(AuthorizationScope::new([local], 0).is_err());
}
