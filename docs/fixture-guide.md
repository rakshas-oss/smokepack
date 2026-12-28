# Fixture guide

[Project overview](../README.md) · [Latest archived run](https://github.com/rakshas-oss/smokepack/blob/archive/LATEST.md)

A fixture is a deliberately small example of a defensive rule. Each has a stable directory name, an intentionally incomplete baseline, a corrected candidate and test vectors. A vector specifies inputs and the expected result. The baseline is supposed to fail at least one vector; the candidate must pass them all.

| Area | Fixture ID | What the example checks |
| --- | --- | --- |
| Memory bounds | `value-range` | A number lies inside both ends of an allowed interval. |
| Memory bounds | `slice-window` | A requested slice stays inside a fixed capacity. |
| Concurrent operations | `state-transition` | A state change checks its prerequisite. |
| Concurrent operations | `single-claim` | A claim matches its owner label. |
| Identity and authorization | `label-consistency` | The requested label matches the approved one. |
| Identity and authorization | `credential-window` | A credential is within its allowed time period. |
| Network input | `message-length` | Declared and observed lengths agree and are bounded. |
| Network input | `deadline-window` | Completion falls within a time budget. |
| WebAssembly limits | `fuel-budget` | A modeled operation fits its instruction budget. |
| WebAssembly limits | `sandbox-permission` | A requested capability has the approved label. |
| Distributed state | `generation-order` | A state update advances its generation number. |
| Distributed state | `checkpoint-match` | A checkpoint agrees with its stored identity. |
| Dependencies | `version-floor` | A version number falls in the modeled allowed interval. |
| Dependencies | `dependency-label` | A package matches its approved identity label. |
| Accelerator resources | `resource-budget` | A resource request stays within a budget. |
| Accelerator resources | `buffer-capacity` | A modeled element range fits its capacity. |

## What to open in a fixture directory

- `README.md`: plain-language summary and test results (newly generated packages).
- `baseline.py.txt` / `workaround.py.txt`: the two small source examples.
- `candidate.diff`: what changed between them.
- `vectors.json`: test inputs and expected, baseline and candidate outputs.
- `baseline.wasm` / `workaround.wasm`: compiled WebAssembly modules from the narrow fixture compiler.

The examples are fixed, reviewed predicates, not models of particular products or individual CVEs. Their scope excludes live networking, actual thread races, physical accelerator behavior, production sandbox enforcement and real vulnerability remediation.
