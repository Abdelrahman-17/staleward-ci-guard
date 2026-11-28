'use strict';
const assert = require('assert');
const fs = require('fs');
const { analyze } = require('./guard.js');
let n = 0;
const t = (name, fn) => { fn(); n++; console.log('ok - ' + name); };
const ids = (txt) => analyze('x.yml', txt).map((f) => f.id);
const bad = analyze('bad.yml', fs.readFileSync(__dirname + '/fixtures/bad.yml', 'utf8'));
const good = analyze('good.yml', fs.readFileSync(__dirname + '/fixtures/good.yml', 'utf8'));

t('bad fixture raises every security rule', () => {
  for (const id of ['G001', 'G002', 'G003', 'G004', 'G005', 'G007', 'G008', 'G009']) assert(bad.some((f) => f.id === id), id);
});
t('bad fixture raises cost hints', () => {
  for (const id of ['C001', 'C002', 'C004', 'C005']) assert(bad.some((f) => f.id === id), id);
});
t('good fixture is clean', () => assert.deepStrictEqual(good, []));
t('line numbers point at the offending line', () => {
  const f = bad.find((x) => x.id === 'G003' && /title/.test(x.title));
  assert.strictEqual(f.line, 18);
});
t('inline run injection is found', () => {
  assert(ids('on: issues\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: echo ${{ github.event.issue.title }}\n').includes('G003'));
});
t('safe env pattern is not flagged', () => {
  assert(!ids('on: issues\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - env:\n          T: ${{ github.event.issue.title }}\n        run: echo "$T"\n').includes('G003'));
});
t('trusted expressions are not flagged', () => {
  assert(!ids('on: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ${{ github.sha }} ${{ secrets.X }}\n').includes('G003'));
});
t('SHA pin passes, tag fails, local and docker are skipped', () => {
  const sha = 'a'.repeat(40);
  const f = ids(`on: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: o/r@${sha}\n      - uses: ./local\n      - uses: docker://alpine@sha256:abc\n`);
  assert(!f.includes('G001'));
  assert(ids('on: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: o/r@v1\n').includes('G001'));
});
t('pull_request_target without PR checkout is not G002', () => {
  assert(!ids('on: pull_request_target\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n').includes('G002'));
});
t('missing permissions is flagged, top-level permissions satisfies it', () => {
  assert(ids('on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n').includes('G004'));
  assert(!ids('on: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n').includes('G004'));
});
t('guard-ignore comment suppresses a rule on that line', () => {
  assert(!ids('on: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: o/r@v1 # guard-ignore: G001\n').includes('G001'));
});
t('credential value is never printed', () => {
  assert(!JSON.stringify(bad).includes('ghp_abcdefghijklmnopqrstuvwxyz'));
});
t('exit code: fail-on high returns 1 on bad, 0 on good', () => {
  const { main } = require('./guard.js');
  const log = console.log; console.log = () => {};
  const a = main(['', '', __dirname + '/fixtures/bad.yml']); const b = main(['', '', __dirname + '/fixtures/good.yml']);
  const c = main(['', '', __dirname + '/fixtures/bad.yml', '--fail-on', 'none']);
  console.log = log;
  assert.strictEqual(a, 1); assert.strictEqual(b, 0); assert.strictEqual(c, 0);
});
console.log(n + ' tests passed');
