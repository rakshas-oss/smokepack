import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
const root = process.argv[2];
const report = JSON.parse(fs.readFileSync(path.join(root, 'compile-report.json'), 'utf8'));
const sha = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
for (const item of report.fixtures) {
  const instances = {};
  for (const [kind, meta] of Object.entries(item.compiled)) {
    const bytes = fs.readFileSync(path.join(root, meta.file));
    if (sha(bytes) !== meta.wasm_sha256 || bytes.length !== meta.wasm_bytes) throw Error("digest mismatch");
    const module = new WebAssembly.Module(bytes);
    if (WebAssembly.Module.imports(module).length !== 0) throw Error("unexpected imports");
    instances[kind] = new WebAssembly.Instance(module, {});
  }
  for (const row of item.vectors) {
    for (const [kind, instance] of Object.entries(instances)) {
      const data = new DataView(instance.exports.memory.buffer);
      row.tensor_i64.forEach((value, i) => data.setBigInt64(16 + 8*i, BigInt(value), true));
      const output = instance.exports.execute_inference_pipeline(0, 16, 8*row.tensor_i64.length);
      if (output !== 0 && output !== 1) throw Error("not a boolean");
      row[kind + '_actual'] = Boolean(output);
    }
    if (row.baseline_actual !== row.archived_baseline ||
        row.workaround_actual !== row.archived_workaround ||
        row.workaround_actual !== row.expected) throw Error("regression mismatch");
  }
  item.baseline_passed = item.vectors.filter(x => x.baseline_actual === x.expected).length;
  item.workaround_passed = item.vectors.filter(x => x.workaround_actual === x.expected).length;
  if (item.baseline_passed >= item.vectors.length) throw Error("missing baseline regression");
}
report.execution = {runtime: 'Node.js WebAssembly', version: process.version,
  note: 'Local host-WASM execution; not actual YuKKi-OS SHF activation.',
  result: 'passed', fixture_count: report.fixtures.length,
  vector_count: report.fixtures.reduce((a,x) => a + x.vectors.length, 0),
  baseline_passed: report.fixtures.reduce((a,x) => a + x.baseline_passed, 0),
  workaround_passed: report.fixtures.reduce((a,x) => a + x.workaround_passed, 0)};
fs.writeFileSync(path.join(root,'execution-report.json'), JSON.stringify(report,null,2)+'\n');
console.log(JSON.stringify(report.execution));
for (const f of report.fixtures) console.log(f.fixture_id, f.baseline_passed, f.workaround_passed, f.vectors.length);
