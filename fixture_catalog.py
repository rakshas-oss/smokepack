"""Reviewed, bounded toy predicates for the coverage matrix. Not product code."""
from datetime import date

# name: (domain, description, argument names, baseline expression, candidate expression, vectors, extra vectors)
CATALOG = {
    "generation-order": ("distributed", "Monotonic generation acceptance", "incoming, current", "incoming >= 0", "incoming >= 0 and incoming > current",
                         [([8, 7], True), ([7, 7], False), ([6, 7], False), ([-1, 7], False)], [([1, 0], True), ([0, 0], False)]),
    "label-consistency": ("identity", "Toy approval label consistency", "requested, approved, enabled", "enabled", "enabled and requested == approved",
                         [(["blue", "blue", True], True), (["blue", "green", True], False), (["blue", "blue", False], False)],
                         [(["green", "green", True], True), (["green", "blue", True], False)]),
    "resource-budget": ("accelerator", "Toy numeric resource admission", "used, added, cap", "used >= 0 and added >= 0", "used >= 0 and added >= 0 and used + added <= cap",
                        [([2, 3, 5], True), ([0, 0, 0], True), ([3, 4, 5], False), ([-1, 1, 5], False)], [([4, 1, 5], True), ([4, 2, 5], False)]),
    "value-range": ("memory", "Closed numeric interval", "value, minimum, maximum", "value >= minimum", "minimum <= value <= maximum",
                    [([5, 0, 10], True), ([10, 0, 10], True), ([11, 0, 10], False), ([-1, 0, 10], False)], [([0, 0, 0], True), ([1, 0, 0], False)]),
    "slice-window": ("memory", "Toy slice-window bounds", "offset, length, capacity", "offset >= 0 and length >= 0", "offset >= 0 and length >= 0 and offset + length <= capacity",
                     [([1, 2, 3], True), ([3, 0, 3], True), ([3, 1, 3], False), ([-1, 1, 3], False)], [([0, 1, 1], True), ([1, 1, 1], False)]),
    "state-transition": ("concurrency", "Toy state-transition prerequisite", "observed, expected, requested", "requested >= 0", "requested >= 0 and observed == expected",
                         [([2, 2, 3], True), ([1, 2, 3], False), ([2, 2, -1], False)], [([0, 0, 1], True), ([3, 2, 4], False)]),
    "single-claim": ("concurrency", "Toy claim ownership consistency", "claim, owner, count", "count >= 0", "count >= 0 and claim == owner",
                     [([1, 1, 1], True), ([2, 1, 1], False), ([1, 1, -1], False)], [([0, 0, 0], True), ([3, 1, 1], False)]),
    "credential-window": ("identity", "Toy credential validity interval", "issued, now, expires", "issued <= now", "issued <= now and now < expires",
                          [([1, 2, 3], True), ([1, 3, 3], False), ([2, 1, 3], False)], [([1, 1, 2], True), ([1, 4, 3], False)]),
    "message-length": ("network", "Toy declared and observed length agreement", "declared, observed, limit", "observed >= 0 and observed <= limit", "observed >= 0 and observed <= limit and declared == observed",
                       [([2, 2, 3], True), ([1, 2, 3], False), ([4, 4, 3], False)], [([0, 0, 0], True), ([1, 0, 0], False)]),
    "deadline-window": ("network", "Toy completion within a time budget", "start, finish, deadline", "start <= finish", "start <= finish and finish <= deadline",
                        [([1, 2, 3], True), ([1, 4, 3], False), ([3, 2, 4], False)], [([0, 0, 0], True), ([0, 1, 0], False)]),
    "fuel-budget": ("wasm", "Toy execution fuel accounting", "used, step, budget", "used >= 0 and step >= 0", "used >= 0 and step >= 0 and used + step <= budget",
                    [([1, 2, 3], True), ([3, 1, 3], False), ([-1, 1, 3], False)], [([0, 0, 0], True), ([2, 2, 3], False)]),
    "sandbox-permission": ("wasm", "Toy declared capability label agreement", "requested, allowed, active", "active > 0", "active > 0 and requested == allowed",
                           [([1, 1, 1], True), ([2, 1, 1], False), ([1, 1, 0], False)], [([0, 0, 1], True), ([1, 0, 1], False)]),
    "checkpoint-match": ("distributed", "Toy checkpoint identity and revision agreement", "stored, supplied, revision", "revision >= 0", "revision >= 0 and stored == supplied",
                         [([2, 2, 1], True), ([1, 2, 1], False), ([2, 2, -1], False)], [([0, 0, 0], True), ([5, 4, 1], False)]),
    "version-floor": ("dependency", "Toy version admission interval", "version, minimum, maximum", "version >= minimum", "minimum <= version <= maximum",
                      [([2, 1, 3], True), ([4, 1, 3], False), ([0, 1, 3], False)], [([1, 1, 1], True), ([2, 1, 1], False)]),
    "dependency-label": ("dependency", "Toy package identity label agreement", "declared, approved, version", "version >= 0", "version >= 0 and declared == approved",
                          [([2, 2, 1], True), ([3, 2, 1], False), ([2, 2, -1], False)], [([0, 0, 0], True), ([4, 1, 1], False)]),
    "buffer-capacity": ("accelerator", "Toy element-count capacity check", "offset, elements, capacity", "offset >= 0 and elements >= 0", "offset >= 0 and elements >= 0 and offset + elements <= capacity",
                        [([1, 1, 2], True), ([2, 1, 2], False), ([-1, 1, 2], False)], [([0, 0, 0], True), ([0, 1, 0], False)]),
}
LEGACY = ("generation-order", "label-consistency", "resource-budget", "value-range")
NAMES = tuple(sorted(CATALOG))
DOMAINS = tuple(sorted({entry[0] for entry in CATALOG.values()}))
DOMAIN = {name: value[0] for name, value in CATALOG.items()}
DESCRIPTIONS = {name: value[1] for name, value in CATALOG.items()}
# Coarse official weakness classifications; unmapped values are explicitly unclassified.
CWE_DOMAINS = {
    "memory": {119, 120, 121, 122, 123, 124, 125, 126, 127, 129, 170, 188, 189, 190, 191, 415, 416, 457, 476, 562, 763, 786, 787, 824, 825, 826},
    "concurrency": {362, 364, 367, 413, 667, 833},
    "identity": {252, 287, 288, 289, 290, 294, 295, 306, 307, 521, 522, 613, 639, 798, 862, 863, 1390},
    "network": {20, 128, 130, 319, 400, 404, 770, 789, 834},
    "wasm": {250, 269, 284, 732},
    "distributed": {345, 346, 354, 662},
    "dependency": {494, 829, 1104, 1329},
    "accelerator": {682, 704, 131, 1284},
}
CWE_MAP = {n: domain for domain, numbers in CWE_DOMAINS.items() for n in numbers}


def source_pair(name):
    _, _, args, old, new, _, _ = CATALOG[name]
    return tuple(f"def evaluate({args}):\n    return {expr}\n" for expr in (old, new))


def legacy_sources():
    return {name: source_pair(name) for name in NAMES}


def coverage_plan(day, sources):
    counts = {domain: 0 for domain in DOMAINS}
    critical_counts = dict(counts)
    severity_counts = {level: 0 for level in ("none", "low", "medium", "high", "critical", "unknown")}
    critical_source_counts = {}
    critical_cves = set()
    unknown = critical_unknown = observed = 0
    for source, item in sorted(sources.items()):
        critical_source_counts[source] = 0
        for record in item.get("records", []):
            observed += 1
            categories = record.get("categories", [])
            severity = record.get("severity", "unknown")
            severity_counts[severity] += 1
            if not categories:
                unknown += 1
            for category in categories:
                counts[category] += 1
            if severity == "critical":
                critical_source_counts[source] += 1
                critical_cves.update(record.get("cves", []))
                if not categories:
                    critical_unknown += 1
                for category in categories:
                    critical_counts[category] += 1
    # All catalog domains run daily; explicitly critical structured signals
    # select extra reviewed vectors. Unclassified records never invent a mapping.
    priority = sorted((d for d in DOMAINS if critical_counts[d]), key=lambda d: (-critical_counts[d], d))
    rotating = DOMAINS[date.fromisoformat(day).toordinal() % len(DOMAINS)]
    enhanced = sorted(set(priority + [rotating]))
    return {"schema": 2, "domains": list(DOMAINS), "catalog_fixtures": list(NAMES),
            "observed_records": observed, "unclassified_records": unknown,
            "category_counts": counts, "priority_domains": priority,
            "severity_counts": severity_counts, "critical_records": severity_counts["critical"],
            "distinct_critical_cves": len(critical_cves), "critical_source_counts": critical_source_counts,
            "critical_unclassified_records": critical_unknown, "critical_category_counts": critical_counts,
            "rotation_domain": rotating, "enhanced_domains": enhanced,
            "classification_scope": "Broad toy coverage prioritization only; not CVE reproduction or remediation."}


def vectors_for(name, day, plan):
    entry = CATALOG[name]
    vectors = list(entry[5])
    if entry[0] in plan["enhanced_domains"]:
        extras = entry[6]
        index = date.fromisoformat(day).toordinal() % len(extras)
        vectors.append(extras[index])
    return vectors


def names_for(report):
    expected = list(LEGACY if report.get("schema") == 1 else NAMES)
    if report.get("schema") not in (1, 2) or report.get("fixtures") != expected:
        raise ValueError("unrecognized fixture catalog")
    return expected
