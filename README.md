# Staleward CI Guard

A small check for GitHub Actions workflow files. It finds common security mistakes and wasteful CI settings and tells you, in plain words, how to fix each one.

- Zero dependencies. Plain Node 18+.
- No network calls. Nothing leaves your machine or runner.
- No LLM. Same input, same output.

Listed on GitHub Marketplace: https://github.com/marketplace/actions/staleward-ci-guard

## Run it

    node guard.js .github/workflows
    node guard.js .github/workflows --json
    node guard.js .github/workflows --fail-on medium

Exit code is 1 when a security finding at or above `--fail-on` (default `high`) exists. Cost hints never fail a run.

## Use it as an Action

Add it to a workflow:

    permissions:
      contents: read
    jobs:
      guard:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@<sha> # v4
            with:
              persist-credentials: false
          - uses: Abdelrahman-17/staleward-ci-guard@<sha>
            with:
              fail-on: high

Findings show as annotations on the files and in the job summary. Pin the action to a commit SHA, as the tool itself advises.

## Rules

Security:

| ID | What it flags |
|---|---|
| G001 | Action not pinned to a commit SHA (higher severity for moving branches like `main`) |
| G002 | `pull_request_target` workflow that checks out pull request code |
| G003 | Untrusted text (PR title, issue body, branch name, comment) inside a `run` script or `github-script` body |
| G004 | No `permissions:` block, or `write-all` |
| G005 | `actions/checkout` without `persist-credentials: false` |
| G006 | `secrets: inherit` |
| G007 | `::set-env` / `::add-path` or `ACTIONS_ALLOW_UNSECURE_COMMANDS` |
| G008 | Self-hosted runner in a workflow that runs on pull request events |
| G009 | A line that looks like a hard-coded token or private key (value never printed) |

Cost hints (informational):

| ID | Hint |
|---|---|
| C001 | Job has no `timeout-minutes` (default limit is 360 minutes) |
| C002 | macOS or Windows runner (billed at a higher rate than Linux, see GitHub's runner pricing page) |
| C003 | Pull request workflow without a `concurrency` group |
| C004 | Cron more often than hourly |
| C005 | `setup-node/python/java/dotnet` without caching |
| C006 | `push` and `pull_request` both run on all branches |

Suppress one finding on a line with a comment: `# guard-ignore: G001`.

## Limits (read these)

- It is line-based, not a full YAML parser. Anchors, flow-style maps and unusual formatting can be missed or misread.
- It only reads workflow files. It cannot see org or repo settings, branch protection, secrets scope, the code inside third-party actions, or what runs at runtime.
- Cost hints are rules of thumb. It does not read your bill and does not compute dollars. C005 will also fire for projects with nothing to cache.
- G003 uses a list of known untrusted fields. Fields not on the list are not checked.
- It is not an audit and not a guarantee. A clean result means "none of these patterns found".
- Tested on the fixtures in `fixtures/`, the unit tests in `test.js` and this repository's own workflows. It has not been tested on many real-world repositories.

Rule ideas come from GitHub's own guidance (secure use of Actions, script injections, `pull_request_target`) and from the public discussion around tools like zizmor. No code was copied from other projects. If you need broader coverage, use zizmor (https://github.com/zizmorcore/zizmor) alongside this.

## Develop

    node test.js

MIT licensed, see LICENSE.

Part of the Staleward family of small free DevOps checks: https://github.com/Abdelrahman-17/staleward
