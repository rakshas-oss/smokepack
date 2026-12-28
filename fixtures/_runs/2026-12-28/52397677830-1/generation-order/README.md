# Generation order

[Back to the run results](../README.md)

Accept only a state update that advances its generation.

**Test area:** Distributed state.

The deliberately incomplete baseline passed 2/4 regression vectors. The candidate passed 4/4.

## Files

- [Original example](baseline.py.txt)
- [Corrected example](workaround.py.txt)
- [Candidate changes](candidate.diff)
- [Regression vectors](vectors.json)
- [Compiled baseline](baseline.wasm) and [compiled candidate](workaround.wasm)

This is a synthetic example. It does not repair an actual product or prove a real vulnerability.
