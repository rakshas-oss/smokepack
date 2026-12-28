// Native admission/routing conformance over the reviewed synthetic artifact sizes.
use overhauled_core::{admission::Budget, scheduling::select_domain};
use std::fs;

#[test]
fn bounded_fixture_admission() {
    let data = fs::read_to_string(std::env::var("SMOKEPACK_PLAN").unwrap()).unwrap();
    assert!(data.len() <= 4096);
    let mut lines = data.lines();
    let digest = lines.next().unwrap();
    assert_eq!(digest.len(), 64);
    assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
    let records: Vec<_> = lines
        .map(|line| {
            let (id, size) = line.split_once(' ').unwrap();
            let size: usize = size.parse().unwrap();
            assert!(!id.is_empty() && (1..=2048).contains(&size));
            (id, size)
        })
        .collect();
    assert_eq!(records.len(), 16);
    let budget = Budget::new(2, 4096).unwrap();
    let nodes = [2, 2, 7, 9];
    for (i, (_, size)) in records.iter().enumerate() {
        let first = budget.try_acquire(*size).unwrap();
        assert!(budget.try_acquire(4097 - *size).is_none());
        assert_eq!(budget.outstanding_requests(), 1);
        let second = budget.try_acquire(4096 - *size).unwrap();
        assert!(budget.try_acquire(0).is_none());
        assert_eq!(budget.outstanding_bytes(), 4096);
        drop(first);
        drop(second);
        assert_eq!(budget.outstanding_requests(), 0);
        assert_eq!(budget.outstanding_bytes(), 0);
        let key = i as u64;
        let lane = select_domain(&nodes, key, Some(2)).unwrap();
        assert_eq!(nodes[lane], 2);
        assert_eq!(select_domain(&nodes, key, Some(99)), select_domain(&nodes, key, None));
    }
    assert_eq!(select_domain(&[], 0, None), None);
}
