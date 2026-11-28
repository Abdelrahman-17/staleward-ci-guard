#!/usr/bin/env node
'use strict';
// Staleward CI Guard: line-based checks for GitHub Actions workflow files.
// No dependencies, no network. MIT. Rules are written from GitHub's own security docs.
// It is NOT a YAML parser: unusual formatting (anchors, flow-style maps) can be missed.
const fs = require('fs');
const path = require('path');

const SEV = { high: 3, medium: 2, low: 1, info: 0 };

const UNTRUSTED = [
  /^github\.event\.(issue|pull_request|discussion)\.(title|body)$/,
  /^github\.event\.(comment|review|review_comment)\.body$/,
  /^github\.event\.pull_request\.head\.(ref|label)$/,
  /^github\.event\.pull_request\.head\.repo\.(default_branch|description|homepage)$/,
  /^github\.event\.commits\[[^\]]*\]\.(message|author\.(email|name))$/,
  /^github\.event\.head_commit\.(message|author\.(email|name))$/,
  /^github\.event\.workflow_run\.(head_branch|head_commit\.message|head_commit\.author\.(email|name)|head_repository\.description)$/,
  /^github\.event\.pages\[[^\]]*\]\.page_name$/,
  /^github\.head_ref$/,
  /^github\.event\.(client_payload|inputs)\./,
  /^inputs\./,
];

const FIXES = {
  G001: 'Pin to a full 40-character commit SHA and keep the version in a comment, e.g. `uses: owner/repo@<sha> # v1.2.3`. Find the SHA with `gh api repos/OWNER/REPO/commits/TAG --jq .sha`.',
  G002: 'Do not check out pull request code in a pull_request_target workflow. Use `pull_request` for untrusted code, or split into two workflows (build without secrets, then a workflow_run job that only reads the result).',
  G003: 'Do not put the expression inside the script. Pass it through an environment variable and read it as a shell variable: `env: TITLE: ${{ github.event.issue.title }}` then `echo "$TITLE"`.',
  G004: 'Add a top-level `permissions: contents: read` and grant extra scopes per job only where needed.',
  G005: 'Add `persist-credentials: false` under `with:` of actions/checkout unless a later step must push.',
  G006: 'Pass only the secrets the called workflow needs, by name, instead of `secrets: inherit`.',
  G007: 'Remove ACTIONS_ALLOW_UNSECURE_COMMANDS and the ::set-env / ::add-path commands. Write to $GITHUB_ENV and $GITHUB_PATH instead.',
  G008: 'Self-hosted runners that run pull request code can be taken over by that code. Use GitHub-hosted runners for untrusted PRs, or restrict the workflow to trusted branches.',
  G009: 'Revoke this credential now, then store it as an encrypted secret and reference it as ${{ secrets.NAME }}. Removing it from the file does not remove it from git history.',
  C001: 'Add `timeout-minutes:` to the job (the default limit is 360 minutes, so a hung job can burn hours).',
  C002: 'macOS and Windows runners bill at higher rates than Linux. Run what you can on ubuntu-latest and keep the other OS to a small matrix. See GitHub\'s runner pricing page.',
  C003: 'Add a `concurrency:` group with `cancel-in-progress: true` so superseded pull request runs stop.',
  C004: 'This cron runs more often than hourly. If you do not need that, use a single minute value and a slower cadence.',
  C005: 'Enable caching with the setup action (`with: cache: npm` / `pip` / `gradle`) to cut install time.',
  C006: 'Both push and pull_request run on every branch, so a PR branch builds twice. Limit push with `branches: [main]`.',
};

function stripComment(s) {
  // remove trailing " # comment" outside of quotes (good enough for workflows)
  let q = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) { if (c === q) q = null; }
    else if (c === '"' || c === "'") q = c;
    else if (c === '#' && (i === 0 || /\s/.test(s[i - 1]))) return s.slice(0, i);
  }
  return s;
}
const indentOf = (l) => l.match(/^ */)[0].length;
const isBlank = (l) => stripComment(l).trim() === '';

function parseFile(text) {
  const raw = text.replace(/\r\n/g, '\n').split('\n');
  const L = raw.map((l, i) => ({ n: i + 1, raw: l, t: stripComment(l), ind: indentOf(l) }));
  return L;
}

function keyVal(t) {
  const m = t.trim().replace(/^- +/, '').match(/^([A-Za-z0-9_.\-"']+)\s*:\s*(.*)$/);
  return m ? [m[1].replace(/["']/g, ''), m[2].trim()] : null;
}

function topBlocks(L) {
  const out = {};
  let cur = null;
  for (const l of L) {
    if (isBlank(l.raw)) continue;
    if (l.ind === 0) {
      const kv = keyVal(l.t);
      if (kv) { cur = { key: kv[0], val: kv[1], line: l.n, lines: [] }; out[kv[0]] = cur; continue; }
    }
    if (cur) cur.lines.push(l);
  }
  return out;
}

function splitJobs(block) {
  if (!block) return [];
  const lines = block.lines.filter((l) => !isBlank(l.raw));
  if (!lines.length) return [];
  const jind = Math.min(...lines.map((l) => l.ind));
  const jobs = [];
  let cur = null;
  for (const l of lines) {
    if (l.ind === jind && keyVal(l.t)) { cur = { id: keyVal(l.t)[0], line: l.n, lines: [] }; jobs.push(cur); }
    else if (cur) cur.lines.push(l);
  }
  return jobs;
}

function jobKeys(job) {
  const ls = job.lines.filter((l) => !isBlank(l.raw));
  if (!ls.length) return { keys: {}, steps: [] };
  const kind = Math.min(...ls.map((l) => l.ind));
  const keys = {};
  let stepsAt = -1;
  ls.forEach((l, i) => {
    if (l.ind === kind) {
      const kv = keyVal(l.t);
      if (kv) { keys[kv[0]] = { val: kv[1], line: l.n, idx: i }; if (kv[0] === 'steps') stepsAt = i; }
    }
  });
  const steps = [];
  if (stepsAt >= 0) {
    const rest = ls.slice(stepsAt + 1);
    const sl = rest.filter((l) => /^\s*- /.test(l.t));
    if (sl.length) {
      const sind = Math.min(...sl.map((l) => l.ind));
      let cur = null;
      for (const l of rest) {
        if (l.ind <= kind && !/^\s*- /.test(l.t)) break;
        if (l.ind === sind && /^\s*- /.test(l.t)) { cur = { line: l.n, lines: [l] }; steps.push(cur); }
        else if (cur) cur.lines.push(l);
      }
    }
  }
  return { keys, steps, lines: ls };
}

function stepInfo(step) {
  const first = step.lines[0];
  const norm = step.lines.map((l, i) => i === 0 ? { ...l, t: l.t.replace(/^(\s*)- /, '$1  '), ind: l.ind + 2 } : l);
  const base = norm[0].ind;
  const info = { line: step.line, uses: null, usesLine: 0, run: null, runLine: 0, runText: '', with: {}, withLines: {}, scriptText: '', scriptLine: 0, env: {} };
  for (let i = 0; i < norm.length; i++) {
    const l = norm[i];
    if (isBlank(l.raw) || l.ind !== base) continue;
    const kv = keyVal(l.t);
    if (!kv) continue;
    const [k, v] = kv;
    if (k === 'uses') { info.uses = v.replace(/^["']|["']$/g, ''); info.usesLine = l.n; }
    else if (k === 'run') {
      info.runLine = l.n;
      if (/^[|>][+\-0-9]*$/.test(v)) {
        const body = [];
        for (let j = i + 1; j < norm.length; j++) { if (!isBlank(norm[j].raw) && norm[j].ind <= base) break; body.push(norm[j]); }
        info.run = body; info.runText = body.map((b) => b.raw).join('\n');
      } else { info.run = [l]; info.runText = v; }
    } else if (k === 'with' || k === 'env') {
      for (let j = i + 1; j < norm.length; j++) {
        if (isBlank(norm[j].raw)) continue;
        if (norm[j].ind <= base) break;
        const sk = keyVal(norm[j].t);
        if (!sk) continue;
        if (k === 'with') {
          info.with[sk[0]] = sk[1]; info.withLines[sk[0]] = norm[j].n;
          if (sk[0] === 'script' && /^[|>][+\-0-9]*$/.test(sk[1])) {
            const bi = norm[j].ind; const body = [];
            for (let m = j + 1; m < norm.length; m++) { if (!isBlank(norm[m].raw) && norm[m].ind <= bi) break; body.push(norm[m]); }
            info.scriptText = body.map((b) => b.raw).join('\n'); info.scriptLine = body.length ? body[0].n : norm[j].n;
          } else if (sk[0] === 'script') { info.scriptText = sk[1]; info.scriptLine = norm[j].n; }
        } else info.env[sk[0]] = sk[1];
      }
    }
  }
  return info;
}

function triggers(top) {
  const on = top.on || top['"on"'] || top['true'];
  const set = new Set();
  let text = '';
  if (on) {
    text = on.val + '\n' + on.lines.map((l) => l.t).join('\n');
    const names = ['pull_request_target', 'pull_request', 'push', 'schedule', 'workflow_run', 'issue_comment', 'workflow_dispatch', 'issues', 'workflow_call'];
    for (const n of names) if (new RegExp('(^|[\\s\\[,\\-])' + n + '(?=[\\s\\],:]|$)', 'm').test(text)) set.add(n);
  }
  return { set, text, line: on ? on.line : 1 };
}

function analyze(file, text) {
  const L = parseFile(text);
  const top = topBlocks(L);
  const F = [];
  const ignored = (line, id) => { const m = (L[line - 1] || {}).raw.match(/#\s*guard-ignore:\s*([A-Z0-9, ]+)/); return m && m[1].split(/[ ,]+/).includes(id); };
  const add = (id, sev, cat, line, title, detail) => { if (!ignored(line, id)) F.push({ id, severity: sev, category: cat, file, line, title, detail: detail || '', fix: FIXES[id] }); };

  const trig = triggers(top);
  const hasPRT = trig.set.has('pull_request_target');
  const prLike = hasPRT || trig.set.has('pull_request') || trig.set.has('issue_comment') || trig.set.has('workflow_run');

  // credentials in file text
  L.forEach((l) => {
    if (/\bghp_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b|\bAKIA[0-9A-Z]{16}\b|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/.test(l.t))
      add('G009', 'high', 'security', l.n, 'Line looks like a hard-coded credential', 'Value hidden on purpose.');
  });

  // permissions
  const topPerm = top.permissions;
  if (topPerm && /write-all/.test(topPerm.val + topPerm.lines.map((l) => l.t).join(''))) add('G004', 'high', 'security', topPerm.line, 'Workflow grants write-all permissions');

  if (top.concurrency === undefined && (trig.set.has('pull_request') || trig.set.has('push')) && !trig.set.has('workflow_call') && top.jobs && false) {}

  const jobs = splitJobs(top.jobs);
  let anyConc = !!top.concurrency;
  for (const job of jobs) {
    const jk = jobKeys(job);
    const k = jk.keys;
    if (k.concurrency) anyConc = true;
    if (k.permissions && /write-all/.test(k.permissions.val)) add('G004', 'high', 'security', k.permissions.line, `Job "${job.id}" grants write-all permissions`);
    if (!topPerm && !k.permissions && !(k.uses)) add('G004', 'medium', 'security', job.line, `Job "${job.id}" has no permissions block, so it gets the repo default token scope`, 'Workflow has no top-level `permissions:` either.');
    if (k.secrets && /inherit/.test(k.secrets.val)) add('G006', 'low', 'security', k.secrets.line, `Job "${job.id}" passes all secrets with "secrets: inherit"`);
    const ro = k['runs-on'];
    if (ro) {
      const rv = ro.val + (jk.lines || []).slice(ro.idx + 1, ro.idx + 4).filter((l) => l.ind > jk.lines[ro.idx].ind).map((l) => l.t).join(' ');
      if (/self-hosted/.test(rv) && prLike) add('G008', 'medium', 'security', ro.line, `Job "${job.id}" uses a self-hosted runner in a workflow that runs on pull request events`);
      if (/macos/i.test(rv)) add('C002', 'info', 'cost', ro.line, `Job "${job.id}" runs on macOS (higher per-minute rate)`);
      else if (/windows/i.test(rv)) add('C002', 'info', 'cost', ro.line, `Job "${job.id}" runs on Windows (higher per-minute rate)`);
    }
    if (!k['timeout-minutes'] && !k.uses) add('C001', 'info', 'cost', job.line, `Job "${job.id}" has no timeout-minutes (default is 360)`);

    for (const st of jk.steps) {
      const s = stepInfo(st);
      if (s.uses && !/^\.\//.test(s.uses) && !/^docker:\/\//.test(s.uses)) {
        const m = s.uses.match(/^([^@]+)@(.+)$/);
        if (m && !/^[0-9a-f]{40}$/.test(m[2])) {
          const owner = m[1].split('/')[0].toLowerCase();
          const official = owner === 'actions' || owner === 'github';
          const branchy = /^(main|master|develop|dev|latest|head)$/i.test(m[2]);
          add('G001', branchy ? 'high' : official ? 'low' : 'medium', 'security', s.usesLine,
            `Action ${m[1]} is pinned to "${m[2]}", not a commit SHA` + (branchy ? ' (a moving branch)' : ''));
        } else if (!m) add('G001', 'medium', 'security', s.usesLine, `Action ${s.uses} has no version pin`);
      }
      if (s.uses && /^actions\/checkout@/.test(s.uses)) {
        const ref = (s.with.ref || '') + ' ' + (s.with.repository || '');
        if (hasPRT && /github\.event\.pull_request\.head|github\.head_ref|refs\/pull\//.test(ref))
          add('G002', 'high', 'security', s.withLines.ref || s.usesLine, 'pull_request_target workflow checks out pull request code', 'That code runs with write access and secrets available.');
        if (!/^false$/i.test(s.with['persist-credentials'] || '')) add('G005', 'low', 'security', s.usesLine, 'checkout leaves the token in .git/config (persist-credentials not false)');
      }
      if (s.uses && /^actions\/setup-(node|python|java|go|dotnet)@/.test(s.uses) && !(s.with.cache) && !/setup-go/.test(s.uses))
        add('C005', 'info', 'cost', s.usesLine, `${s.uses.split('@')[0]} runs without cache`);
      const scan = (txt, startLine, where) => {
        txt.split('\n').forEach((ln, i) => {
          for (const m of ln.matchAll(/\$\{\{\s*([^}]*?)\s*\}\}/g)) {
            const expr = m[1].replace(/\s+/g, '');
            if (UNTRUSTED.some((r) => r.test(expr))) add('G003', 'high', 'security', startLine + i, `Untrusted value \${{ ${expr} }} is used directly inside ${where}`, 'An attacker can control this text and run commands.');
          }
        });
      };
      if (s.runText) scan(s.runText, s.run[0].n === s.runLine && s.run.length === 1 && s.run[0].n === s.runLine ? s.runLine : s.run[0].n, 'a run script');
      if (s.scriptText) scan(s.scriptText, s.scriptLine, 'a github-script body');
      if (s.runText && /::(set-env|add-path)\b/.test(s.runText)) add('G007', 'high', 'security', s.runLine, 'Script uses the removed ::set-env / ::add-path commands');
      if (/^true$/i.test(s.env.ACTIONS_ALLOW_UNSECURE_COMMANDS || '')) add('G007', 'high', 'security', s.line, 'ACTIONS_ALLOW_UNSECURE_COMMANDS is enabled');
    }
  }
  if (/ACTIONS_ALLOW_UNSECURE_COMMANDS\s*:\s*['"]?true/i.test(L.map((l) => l.t).join('\n')) && !F.some((f) => f.id === 'G007')) {
    const l = L.find((x) => /ACTIONS_ALLOW_UNSECURE_COMMANDS/.test(x.t)); add('G007', 'high', 'security', l.n, 'ACTIONS_ALLOW_UNSECURE_COMMANDS is enabled');
  }
  if (!anyConc && trig.set.has('pull_request') && jobs.length) add('C003', 'info', 'cost', trig.line, 'No concurrency group: older runs of the same PR are not cancelled');
  if (trig.set.has('push') && trig.set.has('pull_request') && !/branches/.test(trig.text)) add('C006', 'info', 'cost', trig.line, 'push and pull_request both run on all branches');
  if (trig.set.has('schedule')) {
    for (const m of trig.text.matchAll(/cron:\s*['"]?([^'"\n]+)/g)) {
      const f = m[1].trim().split(/\s+/);
      if (f.length >= 5 && !/^\d+$/.test(f[0]) && /^[*]/.test(f[1])) add('C004', 'info', 'cost', trig.line, `Cron "${m[1].trim()}" runs more often than hourly`);
    }
  }
  return F;
}

function walk(p) {
  const st = fs.statSync(p);
  if (st.isFile()) return [p];
  return fs.readdirSync(p).flatMap((f) => { const q = path.join(p, f); return fs.statSync(q).isDirectory() ? [] : /\.ya?ml$/.test(f) ? [q] : []; });
}

function run(targets) {
  const files = targets.flatMap(walk);
  const findings = [];
  for (const f of files) findings.push(...analyze(f, fs.readFileSync(f, 'utf8')));
  findings.sort((a, b) => SEV[b.severity] - SEV[a.severity] || a.file.localeCompare(b.file) || a.line - b.line);
  return { files, findings };
}

function main(argv) {
  const args = argv.slice(2);
  let failOn = 'high', fmt = 'text', targets = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--fail-on') failOn = args[++i];
    else if (args[i] === '--json') fmt = 'json';
    else if (args[i] === '--github') fmt = 'github';
    else if (args[i] === '--from-env') { failOn = process.env.INPUT_FAIL_ON || 'high'; fmt = 'github'; targets = (process.env.INPUT_PATH || '.github/workflows').split(/[\s,]+/).filter(Boolean); }
    else targets.push(args[i]);
  }
  if (!targets.length) targets = ['.github/workflows'];
  for (const t of targets) if (!fs.existsSync(t)) { console.error('Path not found: ' + t); return 2; }
  const { files, findings } = run(targets);
  const sec = findings.filter((f) => f.category === 'security');
  const cost = findings.filter((f) => f.category === 'cost');
  if (fmt === 'json') console.log(JSON.stringify({ files: files.length, findings }, null, 2));
  else {
    for (const f of findings) {
      if (fmt === 'github') console.log(`::${f.severity === 'high' ? 'error' : f.severity === 'info' ? 'notice' : 'warning'} file=${f.file},line=${f.line},title=${f.id} ${f.category}::${f.title.replace(/[\r\n%]/g, ' ')}. Fix: ${f.fix.replace(/[\r\n%]/g, ' ')}`);
      else console.log(`[${f.severity.toUpperCase()}] ${f.id} ${f.file}:${f.line}\n  ${f.title}${f.detail ? '\n  ' + f.detail : ''}\n  Fix: ${f.fix}\n`);
    }
    console.log(`Checked ${files.length} workflow file(s): ${sec.length} security finding(s), ${cost.length} cost hint(s).`);
    console.log('Pattern-based check, not a full audit. It cannot see runtime behaviour, org settings or third-party action code.');
  }
  if (fmt === 'github' && process.env.GITHUB_STEP_SUMMARY) {
    const rows = findings.map((f) => `| ${f.severity} | ${f.id} | \`${f.file}:${f.line}\` | ${f.title.replace(/\|/g, '/')} |`).join('\n');
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `## Staleward CI Guard\n${sec.length} security finding(s), ${cost.length} cost hint(s). Pattern-based, not a full audit.\n\n| Severity | Rule | Where | Finding |\n|---|---|---|---|\n${rows}\n`);
  }
  if (failOn === 'none') return 0;
  const lim = SEV[failOn] === undefined ? 3 : SEV[failOn];
  return sec.some((f) => SEV[f.severity] >= lim) ? 1 : 0;
}

if (require.main === module) process.exit(main(process.argv));
module.exports = { analyze, run, main };
