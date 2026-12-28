"""Compile the verified, fixed Smokepack toy language into the SHF host-WASM ABI."""
import argparse
import ast
import hashlib
import json
from pathlib import Path

NAMES = ("generation-order", "label-consistency", "resource-budget", "value-range")
LABELS = {"blue": 1, "green": 2}
# The only accepted source text is the original, reviewed toy fixture code.
SOURCE = {
    "generation-order": (
        "def evaluate(incoming, current):\n    return incoming >= 0\n",
        "def evaluate(incoming, current):\n    return incoming >= 0 and incoming > current\n"),
    "label-consistency": (
        "def evaluate(requested, approved, enabled):\n    return enabled\n",
        "def evaluate(requested, approved, enabled):\n    return enabled and requested == approved\n"),
    "resource-budget": (
        "def evaluate(used, added, cap):\n    return used >= 0 and added >= 0\n",
        "def evaluate(used, added, cap):\n    return used >= 0 and added >= 0 and used + added <= cap\n"),
    "value-range": (
        "def evaluate(value, minimum, maximum):\n    return value >= minimum\n",
        "def evaluate(value, minimum, maximum):\n    return minimum <= value <= maximum\n"),
}
DESCRIPTIONS = {
    "generation-order": "Monotonic generation acceptance: reject equal and earlier generations.",
    "label-consistency": "Toy label equality: an enabled request must match its approved label.",
    "resource-budget": "Bounded resource admission: nonnegative increments must fit the declared budget.",
    "value-range": "Closed numeric interval: accept values only between minimum and maximum.",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def uleb(n):
    if n < 0:
        raise ValueError("negative unsigned integer")
    out = bytearray()
    while n >= 128:
        out.append((n & 127) | 128)
        n >>= 7
    return bytes(out + bytes([n]))


def vec(items):
    return uleb(len(items)) + b"".join(items)


def name(s):
    b = s.encode("ascii")
    return uleb(len(b)) + b


def section(kind, b):
    return bytes([kind]) + uleb(len(b)) + b


def module(source):
    f = ast.parse(source).body[0]
    args = [a.arg for a in f.args.args]

    def integer(node):
        if isinstance(node, ast.Name) and node.id in args:
            # parameter 1 is the tensor pointer; load one signed 64-bit cell.
            return b"\x20\x01\x29\x03" + uleb(8 * args.index(node.id))
        if isinstance(node, ast.Constant) and type(node.value) is int and node.value == 0:
            return b"\x42\x00"
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return integer(node.left) + integer(node.right) + b"\x7c"
        raise ValueError("unsupported integer expression")

    def boolean(node):
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
            parts = [boolean(n) for n in node.values]
            return parts[0] + b"".join(p + b"\x71" for p in parts[1:])
        if isinstance(node, ast.Compare):
            codes = {ast.Eq: 0x51, ast.Gt: 0x55, ast.LtE: 0x57, ast.GtE: 0x59}
            left = node.left
            parts = []
            for op, right in zip(node.ops, node.comparators):
                parts.append(integer(left) + integer(right) + bytes([codes[type(op)]]))
                left = right
            return parts[0] + b"".join(p + b"\x71" for p in parts[1:])
        if isinstance(node, ast.Name) and node.id == "enabled":
            return integer(node) + b"\x42\x00\x52"
        raise ValueError("unsupported predicate")

    # Only fixed sources reach this compiler. No imports, loops, calls, stores,
    # filesystem, network or host callbacks. The SHF ABI has 3 i32 params.
    body = b"\x00" + boolean(f.body[0].value) + b"\x0b"
    return (b"\x00asm\x01\x00\x00\x00"
            + section(1, vec([b"\x60\x03\x7f\x7f\x7f\x01\x7f"]))
            + section(3, vec([b"\x00"]))
            + section(5, vec([b"\x00\x01"]))
            + section(7, vec([name("memory") + b"\x02\x00",
                               name("execute_inference_pipeline") + b"\x00\x00"]))
            + section(10, vec([uleb(len(body)) + body])))


def tensor(fixture, args):
    if fixture == "label-consistency":
        if len(args) != 3 or args[0] not in LABELS or args[1] not in LABELS or type(args[2]) is not bool:
            raise ValueError("unsupported label fixture vector")
        return [LABELS[args[0]], LABELS[args[1]], int(args[2])]
    if len(args) != (2 if fixture == "generation-order" else 3):
        raise ValueError("unexpected arity")
    if any(type(x) is not int or not -(2**30) <= x <= 2**30 for x in args):
        raise ValueError("out of toy integer domain")
    return args


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("archive", type=Path)
    parser.add_argument("out", type=Path)
    opts = parser.parse_args()
    opts.out.mkdir(exist_ok=False, parents=True)
    report = json.loads((opts.archive / "report.json").read_text())
    expected = json.loads((opts.archive / "manifest.json").read_text())
    fixtures = []
    for fixture in NAMES:
        path = opts.archive / "fixtures" / fixture
        compiled = {}
        for n, original in zip(("baseline", "workaround"), SOURCE[fixture]):
            source = (path / (n + ".py.txt")).read_bytes()
            assert source.decode() == original, "source is not the reviewed toy fixture"
            assert digest(source) == expected[f"fixtures/{fixture}/{n}.py.txt"], "source digest mismatch"
            binary = module(original)
            target = opts.out / f"{fixture}-{n}.wasm"
            target.write_bytes(binary)
            compiled[n] = {"file": target.name, "source_sha256": digest(source),
                           "wasm_sha256": digest(binary), "wasm_bytes": len(binary)}
        raw = (path / "vectors.json").read_bytes()
        assert digest(raw) == expected[f"fixtures/{fixture}/vectors.json"], "vector digest mismatch"
        vectors = json.loads(raw)
        assert 1 <= len(vectors) <= 16
        rows = []
        for i, row in enumerate(vectors):
            assert all(type(row[k]) is bool for k in ("expected", "baseline", "workaround"))
            rows.append({"vector_id": f"{fixture}-{i+1:02}", "args": row["args"],
                         "tensor_i64": tensor(fixture, row["args"]), "expected": row["expected"],
                         "archived_baseline": row["baseline"], "archived_workaround": row["workaround"]})
        fixtures.append({"fixture_id": fixture, "description": DESCRIPTIONS[fixture],
                         "compiled": compiled, "vectors": rows})
    output = {"schema": 1, "fixture_date": report["date"], "generator_revision": report["revision"],
              "archive_manifest_sha256": digest((opts.archive / "manifest.json").read_bytes()),
              "target": "host-wasm-shf-abi", "fixtures": fixtures,
              "limits": "Four fixed toy fixtures; i64 cells, bounded input domain, two enumerated labels, no imports."}
    (opts.out / "compile-report.json").write_text(json.dumps(output, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
