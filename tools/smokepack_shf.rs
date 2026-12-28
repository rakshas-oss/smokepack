// Executes only reviewed synthetic Smokepack WASM in ephemeral SHF slots.
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::{json, Value};
use std::{fs, path::PathBuf, sync::Arc};
use yukkios::{
    security_hypercompile::{
        patch_digest, PatchError, PatchManifest, PatchProbe, PatchRequest, PatchRevision,
        PatchSlot, PinnedPatchAuthority, PATCH_SCHEMA, PATCH_SIGNATURE_DOMAIN,
    },
    wasm_ingest::XpuHandler,
};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn tensor(row: &Value) -> Vec<u8> {
    let cells = row["tensor_i64"].as_array().unwrap();
    assert!((2..=3).contains(&cells.len()));
    cells
        .iter()
        .flat_map(|v| v.as_i64().unwrap().to_le_bytes())
        .collect()
}

fn status(row: &Value, key: &str) -> i32 {
    i32::from(row[key].as_bool().unwrap())
}

#[test]
fn execute_initial_smokepack_fixtures_in_real_shf() {
    let input = PathBuf::from(std::env::var("SMOKEPACK_INPUT").unwrap());
    let output = PathBuf::from(std::env::var("SMOKEPACK_REPORT").unwrap());
    let compiled: Value =
        serde_json::from_slice(&fs::read(input.join("compile-report.json")).unwrap()).unwrap();
    let fixtures = compiled["fixtures"].as_array().unwrap();
    assert!(fixtures.len() == 4 || fixtures.len() == 16);
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let public_key: [u8; 32] = key.public_key().as_ref().try_into().unwrap();
    let handler: XpuHandler = Arc::new(|_, _| -1);
    let mut results = Vec::new();

    for fixture in fixtures {
        let name = fixture["fixture_id"].as_str().unwrap();
        assert!(["generation-order", "label-consistency", "resource-budget", "value-range",
                 "slice-window", "state-transition", "single-claim", "credential-window",
                 "message-length", "deadline-window", "fuel-budget", "sandbox-permission",
                 "checkpoint-match", "version-floor", "dependency-label", "buffer-capacity"].contains(&name));
        let read_artifact = |variant: &str| {
            let metadata = &fixture["compiled"][variant];
            let filename = format!("{name}-{variant}.wasm");
            assert_eq!(metadata["file"].as_str().unwrap(), filename);
            let bytes = fs::read(input.join(filename)).unwrap();
            assert!(bytes.len() <= 1024);
            assert_eq!(hex(&patch_digest(&bytes)), metadata["wasm_sha256"].as_str().unwrap());
            bytes
        };
        let baseline = read_artifact("baseline");
        let replacement = read_artifact("workaround");
        let baseline_revision = PatchRevision {
            generation: 1,
            sha256: patch_digest(&baseline),
        };
        let mut slot = PatchSlot::open("smokepack-ephemeral", name, &baseline, baseline_revision).unwrap();
        let vectors = fixture["vectors"].as_array().unwrap();
        assert!((3..=5).contains(&vectors.len()));
        let mut rows = Vec::new();
        let mut baseline_pass = 0;
        for row in vectors {
            let observed = slot.run(0, &tensor(row), Arc::clone(&handler)).unwrap();
            assert_eq!(observed, status(row, "archived_baseline"));
            baseline_pass += usize::from(observed == status(row, "expected"));
            rows.push(json!({
                "vector_id": row["vector_id"],
                "args": row["args"],
                "expected": row["expected"],
                "baseline_actual": observed != 0,
            }));
        }
        assert!(baseline_pass < vectors.len());
        let probe_row = vectors.iter().find(|r| status(r, "archived_baseline") != status(r, "expected")).unwrap();
        let probe = tensor(probe_row);
        let expected = status(probe_row, "expected");
        let manifest = PatchManifest {
            schema: PATCH_SCHEMA,
            target: "smokepack-ephemeral".into(),
            component: name.into(),
            advisory: "synthetic-fixture-only".into(),
            generation: 2,
            base_sha256: baseline_revision.sha256,
            replacement_sha256: patch_digest(&replacement),
            issued_at: 1,
            expires_at: 3600,
        };
        let manifest_json = serde_json::to_vec(&manifest).unwrap();
        let mut signed = PATCH_SIGNATURE_DOMAIN.to_vec();
        signed.extend_from_slice(&manifest_json);
        let signature: [u8; 64] = key.sign(&signed).as_ref().try_into().unwrap();
        let authority = PinnedPatchAuthority::new(public_key, patch_digest(&signed));
        let request = |expected_status| PatchRequest {
            manifest_json: &manifest_json,
            signature: &signature,
            artifact: &replacement,
            authority: &authority,
            now: 2,
            probe: PatchProbe { tensor: &probe, expected_status },
        };
        // Negative activation check: a failed smoke probe leaves generation 1 active.
        assert!(matches!(slot.apply(request(1 - expected)), Err(PatchError::Probe)));
        assert_eq!(slot.revision(), baseline_revision);
        assert_eq!(slot.run(0, &probe, Arc::clone(&handler)).unwrap(), status(probe_row, "archived_baseline"));
        let revision = slot.apply(request(expected)).unwrap();
        assert_eq!(revision.generation, 2);
        assert_eq!(revision.sha256, patch_digest(&replacement));
        for (row, evidence) in vectors.iter().zip(rows.iter_mut()) {
            let observed = slot.run(0, &tensor(row), Arc::clone(&handler)).unwrap();
            assert_eq!(observed, status(row, "expected"));
            assert_eq!(observed, status(row, "archived_workaround"));
            evidence["workaround_actual"] = json!(observed != 0);
        }
        assert!(matches!(slot.apply(request(expected)), Err(PatchError::Stale)));
        // Independently reopen the trusted candidate and restore the original toy
        // artifact using a new, signed generation rather than replaying old metadata.
        let mut recovery = PatchSlot::open("smokepack-ephemeral", name, &replacement, revision).unwrap();
        assert_eq!(recovery.run(0, &probe, Arc::clone(&handler)).unwrap(), expected);
        let restore = PatchManifest {
            schema: PATCH_SCHEMA,
            target: "smokepack-ephemeral".into(),
            component: name.into(),
            advisory: "synthetic-restoration-only".into(),
            generation: 3,
            base_sha256: revision.sha256,
            replacement_sha256: baseline_revision.sha256,
            issued_at: 1,
            expires_at: 3600,
        };
        let restore_json = serde_json::to_vec(&restore).unwrap();
        let mut restore_signed = PATCH_SIGNATURE_DOMAIN.to_vec();
        restore_signed.extend_from_slice(&restore_json);
        let restore_signature: [u8; 64] = key.sign(&restore_signed).as_ref().try_into().unwrap();
        let restore_authority = PinnedPatchAuthority::new(public_key, patch_digest(&restore_signed));
        let restored = recovery.apply(PatchRequest {
            manifest_json: &restore_json,
            signature: &restore_signature,
            artifact: &baseline,
            authority: &restore_authority,
            now: 3,
            probe: PatchProbe { tensor: &probe, expected_status: status(probe_row, "archived_baseline") },
        }).unwrap();
        assert_eq!(restored.generation, 3);
        assert_eq!(restored.sha256, baseline_revision.sha256);
        for row in vectors {
            assert_eq!(recovery.run(0, &tensor(row), Arc::clone(&handler)).unwrap(), status(row, "archived_baseline"));
        }
        assert!(matches!(recovery.apply(request(expected)), Err(PatchError::Stale)));
        println!("{name}: baseline {baseline_pass}/{}, candidate {}/{}; rollback-on-failed-probe and replay fencing verified",
                 vectors.len(), vectors.len(), vectors.len());
        results.push(json!({
            "fixture_id": name, "description": fixture["description"],
            "artifact_identity": fixture["compiled"],
            "baseline_passed": baseline_pass, "workaround_passed": vectors.len(),
            "vector_count": vectors.len(), "vectors": rows,
            "failed_probe_preserved_baseline": true, "signed_activation": true,
            "replay_rejected": true, "active_generation": revision.generation,
            "reopen_verified": true, "signed_restoration_verified": true, "restoration_generation": restored.generation
        }));
    }
    fs::write(output, serde_json::to_string_pretty(&json!({
        "schema": 2, "result": "passed", "runtime": "YuKKi-OS Security Hypercompiler Fabric",
        "runtime_release": "v6.34.0", "runtime_revision": "a0483f61f71d86e5b5da58c771e4b99cce834769",
        "fixture_date": compiled["fixture_date"],
        "archive_manifest_sha256": compiled["archive_manifest_sha256"],
        "authorization": "Ephemeral Ed25519 test key and approved manifest; no deployment authorization.",
        "fixtures": results,
    })).unwrap() + "\n").unwrap();
}
