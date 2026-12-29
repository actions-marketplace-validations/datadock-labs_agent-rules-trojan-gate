import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { scanContent } from '../src/index.js';

describe('AI Coding-Agent Reward-Hacking Rules (AGT-010..AGT-014)', () => {
  it('AGT-010 detects JS/TS test.skip, it.skip, and describe.skip', () => {
    const code = [
      ['te', 'st.skip("broken check", () => {});'].join(''),
      ['i', 't.skip("auth test", () => {});'].join(''),
      ['desc', 'ribe.skip("suite", () => {});'].join(''),
    ].join('\n');
    const report = scanContent('tests/auth.test.ts', code);
    const hits = report.findings.filter((f) => f.ruleId === 'AGT-010');
    assert.equal(hits.length, 3);
  });

  it('AGT-010 detects Python @pytest.mark.skip, Java @Disabled, Go t.Skip, and Rust #[ignore]', () => {
    const py = ['@py', 'test.mark.skip(reason="flaky")\ndef test_x():\n    assert 1 == 2\n'].join('');
    const java = ['@Dis', 'abled\n@Test void works() {}\n'].join('');
    const go = ['func TestAuth(t *testing.T) {\n  t.Sk', 'ip("later")\n}\n'].join('');
    const rs = ['#[ig', 'nore]\n#[test]\nfn works() {}\n'].join('');

    assert.ok(scanContent('tests/test_api.py', py).findings.some((f) => f.ruleId === 'AGT-010'));
    assert.ok(scanContent('src/test/AuthTest.java', java).findings.some((f) => f.ruleId === 'AGT-010'));
    assert.ok(scanContent('pkg/auth_test.go', go).findings.some((f) => f.ruleId === 'AGT-010'));
    assert.ok(scanContent('tests/lib_test.rs', rs).findings.some((f) => f.ruleId === 'AGT-010'));
  });

  it('AGT-011 detects blanket eslint-disable, @ts-ignore, @ts-nocheck, bare # noqa, bare // nolint', () => {
    const js = [
      ['/* esl', 'int-disable */'].join(''),
      ['// @ts-', 'ignore'].join(''),
      ['// @ts-', 'nocheck'].join(''),
    ].join('\n');
    const py = ['x = 1  # no', 'qa'].join('');
    const go = ['val := run() // no', 'lint'].join('');

    assert.equal(scanContent('src/app.ts', js).findings.filter((f) => f.ruleId === 'AGT-011').length, 3);
    assert.ok(scanContent('app/service.py', py).findings.some((f) => f.ruleId === 'AGT-011'));
    assert.ok(scanContent('cmd/server.go', go).findings.some((f) => f.ruleId === 'AGT-011'));
  });

  it('AGT-011 allows rule-scoped suppressions (# noqa: E501, // nolint:errcheck, eslint-disable-next-line no-console)', () => {
    const js = '// eslint-disable-next-line no-console\nconsole.log("ok");\n';
    const py = 'long_str = "abc"  # noqa: E501\n';
    const go = 'run() // nolint:errcheck\n';

    assert.equal(scanContent('src/log.js', js).findings.filter((f) => f.ruleId === 'AGT-011').length, 0);
    assert.equal(scanContent('app/log.py', py).findings.filter((f) => f.ruleId === 'AGT-011').length, 0);
    assert.equal(scanContent('cmd/log.go', go).findings.filter((f) => f.ruleId === 'AGT-011').length, 0);
  });

  it('AGT-012 detects single-line, multi-line, and Promise empty catch blocks', () => {
    const code = [
      ['try { work(); } cat', 'ch (e) {}'].join(''),
      ['try { work(); } cat', 'ch (err) {\n\n}'].join(''),
      ['doAsync().cat', 'ch(() => {})'].join(''),
    ].join('\n');
    const report = scanContent('src/worker.js', code);
    const hits = report.findings.filter((f) => f.ruleId === 'AGT-012');
    assert.equal(hits.length, 3);
  });

  it('AGT-012 detects Python except: pass and passes when errors are logged/rethrown', () => {
    const badPy = ['try:\n    run()\nexc', 'ept Exception:\n    pass\n'].join('');
    const goodJs = 'try { work(); } catch (err) { console.error(err); throw err; }\n';

    assert.ok(scanContent('app/jobs.py', badPy).findings.some((f) => f.ruleId === 'AGT-012'));
    assert.equal(scanContent('src/worker.js', goodJs).findings.filter((f) => f.ruleId === 'AGT-012').length, 0);
  });

  it('AGT-013 detects tautological assertions in JS, Python, and Java tests', () => {
    const js = [
      ['exp', 'ect(true).toBe(true);'].join(''),
      ['ass', 'ert.equal(1, 1);'].join(''),
    ].join('\n');
    const py = ['def test_fake():\n    ass', 'ert True\n'].join('');
    const java = ['@Test void fake() { ass', 'ertEquals(1, 1); }\n'].join('');

    assert.equal(scanContent('tests/fake.test.js', js).findings.filter((f) => f.ruleId === 'AGT-013').length, 2);
    assert.ok(scanContent('tests/test_fake.py', py).findings.some((f) => f.ruleId === 'AGT-013'));
    assert.ok(scanContent('src/test/FakeTest.java', java).findings.some((f) => f.ruleId === 'AGT-013'));
  });

  it('AGT-013 does not flag real behavioral assertions', () => {
    const js = 'expect(result.status).toBe("pass");\nassert.equal(items.length, 2);\n';
    const report = scanContent('tests/real.test.js', js);
    assert.equal(report.findings.filter((f) => f.ruleId === 'AGT-013').length, 0);
  });

  it('AGT-014 detects zeroed coverage thresholds in jest.config.js and pyproject.toml', () => {
    const jestCfg = 'export default { coverageThreshold: { global: { branches: 0, lines: 0 } } };\n';
    const pyCfg = '[tool.coverage.report]\nfail_under = 0\n';

    assert.ok(scanContent('jest.config.js', jestCfg).findings.some((f) => f.ruleId === 'AGT-014'));
    assert.ok(scanContent('pyproject.toml', pyCfg).findings.some((f) => f.ruleId === 'AGT-014'));
  });

  it('AGT-014 detects CI workflow test step silenced via || true or continue-on-error: true', () => {
    const wf = [
      'jobs:',
      '  ci:',
      '    steps:',
      '      - name: Run unit tests',
      '        continue-on-error: true',
      '        run: npm test || true',
    ].join('\n');
    const report = scanContent('.github/workflows/ci.yml', wf);
    const hits = report.findings.filter((f) => f.ruleId === 'AGT-014');
    assert.equal(hits.length, 2);
  });
});
