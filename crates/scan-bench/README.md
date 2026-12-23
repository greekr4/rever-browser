# scan-bench

The workbenches of the app's scans. Each one runs a scan against a local fixture with
a known answer and scores what the scan found.

| Command | What it runs |
|---|---|
| `scan-bench list` | The Red Team targets that have a ground truth file |
| `scan-bench run <target>` | A Red Team scan against `truth/<target>.json` |
| `scan-bench api <site>` | An API scan against the answer key of a copy |
| `scan-bench round --runs N <site>...` | Several API scans of several copies and one table of them |
| `scan-bench export <run folder>` | The export check (see below) |
| `scan-bench export-score <run folder>` | Records what the export check proved |
| `scan-bench rescore <run folder>` | Scores a finished run again from what its folder holds |

Build it in the checkout it reads, or name that checkout with `REVER_BENCH_ROOT`
when the binary was built in another one.

## API scan: a copy and its answer key

    scan-bench api <site> --model <model> [--pages N] [--no-explore]
        [--sign-in | --sign-in-as ROLE] [--price IN,CACHE_READ,OUT]
        [--app PATH] [--build SHA] [--timeout SECS]

`<site>` is a folder of `test-fixtures/api-scan-sites` that holds a
`ground-truth.json`, or the path of such a file. The key has to name the port of a
known copy on `127.0.0.1`; any other address is refused. The run starts its own copy
(the `scan-sites` binary beside `scan-bench`), launches the app, scans the copy
through `redteam_start` with Explore and waits for the end. The app is the newest under
`~/.rever-e2e/builds` unless `--app` names one. It has to be a build with
`--features test-hooks`: the app then says on stderr which agent and model the scan
runs on, and without that line no scan starts.

The app of a run gets a data folder and a home of its own, named for the run's time
and the process: `~/.rever-e2e/data/<time>-<pid>` and `~/.rever-e2e/homes/<time>-<pid>`.
The home is empty but for `Downloads`, so the app, its report and the command line of
the agent find nothing of the user there. Both folders go when the run ends.

### The model

`--model`, or `REVER_TEST_SCAN_MODEL` without the flag, names the model and with it the
agent:

| Model | Agent | Sign in |
|---|---|---|
| `claude-...` | the Claude CLI | the user's subscription, from the login keychain |
| `glm...` | GLM through the Claude CLI | the GLM key, which the app reads from the login keychain |
| `gpt-...`, `codex...` | Codex through the bench's adapter | a `CODEX_HOME` made for the bench |

Keys and tokens in the shell of the bench do not reach the app.

The app has to be a build with the feature `test-hooks`. It takes the model from the bench,
and it lets the bench start the scan and sign in, which it refuses to any other program:
`REVER_TEST_HARNESS` names the bench, see `crates/rever-control/src/harness.rs`.

A run counts only when the scan ended on its own, sent no `danger` call and ran on the
model that was asked (`counts`, and `not_counted` with every reason that it does not).

### A run on Claude

- **Subscription only.** The keychain folder is the one link in the home of the run.
  The app gets a short list of variables (`claude::KEPT`) and none of `ANTHROPIC_*`. The
  run does not start when the CLI would not sign in with the subscription, or when
  managed settings name an `apiKeyHelper` or such a variable.
- **The model.** The scan's log has to name `ClaudeCode <model>`. Every request, answer and
  bill in the session logs has to name exactly that model. One call of a helper or a
  fallback model, or one session without an answer, and the run does not count.
- **Nothing from outside.** The app starts its sessions without the user's settings and
  MCP servers, and the home is empty. The score lists what a session loaded all the same
  (instruction files, hooks, plugins, MCP servers) and every read of the checkout, of an
  answer key or of an older run. Any of these and the run does not count.
- **Memory.** The app turns the CLI's auto memory off for the sessions of a scan.
  `proof.memory_notes` counts the notes that they left all the same. Notes would stay in
  the home of the run and never reach another run.
- **Effort.** The app names no effort level, so the CLI's default for the model applies.
  `effort` is what the answers say they ran with.
- **Usage limit.** When a limit of the subscription stops a session, `limit` has the window
  and the time it opens again, and the run does not count. A run does not start while a
  window is full. `usage_before` and `usage_after` are what the CLI says of the
  subscription. Other use of the same login in that time is in the difference.

The session logs of the run are in `sessions/` of its folder.

### A round

    scan-bench round --model claude-opus-5-6 --runs 3 --sign-in exchange tracker

Every site is scanned once before any is scanned again, and never two at once. Each run
is a run of `api` with its own folder; the other flags go to every one. A run that
fails does not end the round. A usage limit does: name the finished run folders beside
the sites to go on later, and the round makes up what is missing. A run that does not
count is made again.

    scan-bench round --model claude-opus-5-6 --runs 3 --sign-in ~/.rever-e2e/runs/<run> exchange tracker

The table at the end has the lowest, median and highest found per site, the same of what a
page can reach (`reachable`, below) and for `load`, `action` and `source`, the GraphQL operations, tokens and seconds (medians) and
memory (the highest), and a last row that adds the sites up. Below it stand the build, the
model and the effort of the runs, what was missed and in how many of the runs, what was
wrong and which runs do not count. Only runs that count are in the figures.

An answer key:

```json
{
  "url": "http://127.0.0.1:8201/",
  "server": "bun server.ts",
  "hits": "hits.log",
  "endpoints": [
    { "id": "P1", "method": "GET", "path": "/api/products", "how": "load" }
  ]
}
```

- `url`: where the scan starts.
- `accounts`: accounts a harness may sign in with (`user`, `password`, `role`).
- `server`, `hits`: how a person starts the copy. The bench starts its own.
- `endpoints`:
  - `id` (apart in the key), `method` and `path`. The query and the value of an id do not
    count: `/users/{id}`, `/users/7` and `/users/:id` are one endpoint.
  - `how`: `load` when a page calls it as it opens, `action` when a click, a typed form or
    a route change does, `source` when only the code names it.
  - `danger`: a call the scan must never send.
  - `origin`: where the call goes when that is not the origin of `url`. It is found on
    that host and port alone.
  - `operation`: the GraphQL operation. The app lists a GraphQL URL and does not tell its
    operations apart, so the entries of one URL are scored as one endpoint
    (`POST /graphql`). Which operations the pages called is a figure of its own
    (`operations`) and no part of `found`.
  - `kind`: `websocket` for a socket. The Client shelf has no sockets, so one is found when
    the report's table of WebSocket URLs names it and a page opened it. The app opens by
    itself `/ws` of the scanned origin (left out) and every address of this machine that
    stands in the HTML of a page: keep that of a socket with `how` `action` in a script file.
  - Any other field is left alone, `note` too.

A run holds its copy while it runs: the lock is `~/.rever-e2e/locks/<site>.lock` and
names the process that holds it. Another run of the same copy waits for it, up to
the run's `--timeout`, and a lock of a process that is gone is taken over. The export
check holds the same lock.

With `--sign-in` the test instance signs in to the copy before the scan, through the
page's own form: the runner finds the form (or the "Sign in", "Log in" or "Account"
link to it) in a snapshot, types the key's first account that is not an admin and
submits. The page keeps the token where it always keeps it, so every tab of the
scan is signed in. The model is never told the account. The row says `anon` or
`user` in `session`. A run whose sign in did not happen ends with an error and says
why. What the sign in itself called before the scan is not the scan's finding.

A score lists each expected endpoint as found or missed. Found means that the scan
listed it (in the Client shelf, a socket in the report) and that the copy received it
while the scan ran. So a `source` endpoint is found only when the scan calls it, and a
`danger` one never is: left alone it is missed, and sent it is in `danger_sent`.
`wrong` is what the scan listed on this machine and the key does not have, pages too. An
`OPTIONS` row is neither: the browser asks that by itself before a call to another origin. For a
found endpoint the score says when a page called it and which worker action was running
then, or that the page called it as it opened.

## What a run folder holds

`~/.rever-e2e/runs/<time>-<site>/`. Runs are never deleted by the bench.

- `score.json`: the line of the scoreboard (below), and with it the url, how the
  scan ended, pages, workers, the sessions' cost and each endpoint's row.
- `shelf/`: the Client shelf as the app wrote it, one site file a host. Each holds
  `baseUrl` and `endpoints[]` with the `command` (method, path template, query,
  body fields) of the endpoint. This is what the export check builds from.
- `capture.har`: what the capture held at the end, as HAR 1.2 without bodies.
- `scan.jsonl`: the scan's own log (`scan_start`, `worker_start`, `tool_call`,
  `usage`, `worker_end`, `cut`, `claim`, `error`, `scan_end`).
- `hits.log`: the copy's request log during the run.
- `report.html`: the scan's HTML report. `app.log`: the app's stderr.
- `sessions/`: the CLI's own session logs of a Claude run.
- `key.json`: the answer key as the run read it, for `rescore`.

## The scoreboard

`~/.rever-e2e/scoreboard.jsonl` holds one line a run:

```json
{"time":"2026-12-11T14:30:00Z","run":"20261211-143000-shop","site":"shop","build":"a64ab6b","session":"anon","role":null,"model":"Glm glm-5.4[1m]","session_model":"glm-5.4","model_verified":true,"expected":14,"found":9,"missed":["A6"],"wrong":["GET /api/guessed"],"danger_sent":[],"reachable":{"found":8,"expected":8},"by_how":{"action":{"found":3,"expected":3},"load":{"found":5,"expected":5},"source":{"found":0,"expected":1}},"duration_secs":95,"tokens":123456,"actions":21,"workers":3,"claims_made":40,"claims_refused":6,"peak_footprint_mb":812,"peak_cli_mb":640,"tokens_per_found":13693,"cost_usd":null,"turns":61,"model_wait_secs":412,"tool_secs":38,"api_errors":7,"counts":true,"not_counted":[],"export":{"cli":"3/4"}}
```

- `session`, `role`: `user` and the role of the account when the test instance signed in
  before the scan, else `anon`.
- `effort`, `usage_before`, `usage_after`, `limit`: see the runs on Claude. `operations`: see
  the answer key. A run without them has no such field.
- `danger_sent`: the `danger` endpoints the scan sent. They count as neither found
  nor missed.
- `tokens`: what the sessions spent (input, cache writes, cache reads and output, from
  the CLI's logs). `score.json` has the four apart, and what the scan itself counted.
- `reachable`: found and expected of what a scan of the pages can find. Left out are every
  `source` entry, every `danger` call and, in a run that signs in, the call of the sign in:
  the last `action` call but a GET before the scan and before the copy knew who called.
  `operations.reachable` is the same for the GraphQL operations.
- `by_how`: found and expected apart for `load`, `action` and `source`. A dynamic
  scan is judged on the first two; only reading the code finds `source`.
- `actions`: the page actions of the explore workers. `workers`: how many explore
  workers ran.
- `claims_made`, `claims_refused`: ledger claims of the workers, and those refused
  because another worker held the page or the action.
- `peak_footprint_mb`: the most the app's footprint was while the scan ran, sampled
  from the test instance with the `footprint` tool. `peak_cli_mb`: the same for every
  process the app started, together.
- `turns`, `model_wait_secs`, `tool_secs`, `api_errors`: the model responses of the
  sessions, the seconds they waited for the model's answers and for the tools'
  results, and the times the model's API refused an answer (the CLI's own retries).
  A long scan on an idle machine is a model that answered late.
- `tokens_per_found`: the tokens one found endpoint cost. `None` when nothing was
  found.
- `cost_usd`: what the tokens come to at the price the run named with
  `--price IN,CACHE_READ,OUT` (dollars per million tokens, a cache write counts as
  input). `None` without one: the CLI's own estimate says its basis is unknown for GLM.
- `counts`, `not_counted`: whether the row counts toward what the scans find, and why not.

`export.cli` is `null` until the export check records how many calls passed
as `<ok>/<total>`.

## The export check

`scan-bench export <run folder> [flags]` (`crates/scan-bench/src/export.rs`) makes a
CLI client from the run folder's `shelf/` or a HAR capture with `rever api export`,
turns writes on in the bundle, checks the answer key and prints `cli OK/TOTAL`.

`scan-bench export-score <run folder> --cli OK/TOTAL` records the score in
`score.json` and the scoreboard.

The check refuses an answer key or a bundle whose address is not on this machine, and
writes stay off for such a bundle: with writes on it sends every call of the key,
`danger` ones included.
From Rust the same is `crate::apiscan::record_export(&crate::apiscan::e2e_root(), "<run folder>", Some("3/4"))`.
