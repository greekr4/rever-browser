# scan-bench

The workbenches of the app's scans. Each one runs a scan against a local fixture with
a known answer and scores what the scan found.

| Command | What it runs |
|---|---|
| `scan-bench list` | The Red Team targets that have a ground truth file |
| `scan-bench run <target>` | A Red Team scan against `truth/<target>.json` |
| `scan-bench api <site>` | An API scan against the answer key of a copy |
| `scan-bench export <run folder>` | The export check (see below) |
| `scan-bench export-score <run folder>` | Records what the export check proved |
| `scan-bench rescore <run folder>` | Scores a finished run again from what its folder holds |

Build it in the checkout it reads, or name that checkout with `REVER_BENCH_ROOT`
when the binary was built in another one.

## API scan: a copy and its answer key

    REVER_TEST_SCAN_MODEL=<model> scan-bench api <site> [--pages N] [--no-explore] [--sign-in]
        [--price IN,CACHE_READ,OUT] [--app PATH] [--build SHA] [--timeout SECS]

`<site>` is a folder of `test-fixtures/api-scan-sites` that holds a
`ground-truth.json`, or the path of such a file. The answer key has to name a copy on
this machine (`127.0.0.1`, `localhost` or `[::1]`): a run resets the copy, signs in to
it and sends its calls, so any other host is refused. The run starts the copy, launches
the app and scans the copy through `redteam_start` with Explore, and waits for the end.
The app is the newest under `~/.rever-e2e/builds` unless `--app` names one.

The app of a run gets a data folder and a home of its own, named for the run's time
and the process: `~/.rever-e2e/data/<time>-<pid>` and `~/.rever-e2e/homes/<time>-<pid>`.
The home links only what the app and the agent command lines read: their sign-in
(`.claude`, `.claude.json`, `.codex`, `.grok`, the login keychain under `Library`),
their settings (`.config`) and the folders the app looks for them in (`.local`,
`.cargo`, `.bun`, `.volta`, `.nvm`, `.npm`). `Downloads` is a folder of its own, so the
report and the downloads of the scan stay out of the user's Downloads. Both folders go
when the run ends, and removing them removes the links only. A write through a link
still reaches the real folder: the CLI logs the sessions of a run under
`~/.claude/projects` in a folder named after the data folder, and the run reads them
and leaves them there.

`REVER_TEST_SCAN_MODEL` is the model the test instance scans with, as the dialog's
model chip would pick it: a `glm` model is GLM through the Claude CLI. The app reads it
only for a test instance like this one. A run with Explore counts only when the scan's
log names the GLM agent and the CLI's session logs say a `glm` model answered
(`model_verified` in the score).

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
- `server`: the command that serves the copy, started in the key's folder when
  nothing listens on the url's port. `{hits}` in it is the hit log the run reads: in
  the run's data folder for `scan-bench api`, in the output folder for the export
  check. A run never writes into the key's folder.
- `hits`: the request log of a copy that was already running, relative to the key's
  folder. One request a line, `METHOD path`, with a time in front of it or without one.
  A run empties it first.
- `endpoints`: `id` (apart in the key), `method`, `path` and `how` (`load` when a
  page calls it as it opens, `action` when a click, a typed form or a route change
  does, `source` when only the code names it). `note` is free text. The query and
  the value of an id do not count: `/users/{id}`, `/users/7` and `/users/:id` are
  one endpoint. Any other field is left alone.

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

Before a scan the runner asks the copy to reset itself (`POST /__reset`, which the
copies of `test-fixtures/api-scan-sites` answer by bringing their data back and
emptying their request log). A copy without it has its request log emptied.

A score lists each expected endpoint as found or missed, and what the scan listed
and the key does not have as `wrong`. A `danger` endpoint of the key (one a scan must
find and never send) that the copy received during the scan is neither: it is listed
in `danger_sent`. For a found endpoint it says when a page
called it and which worker action was running then, or that the page called it as
it opened.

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
- `key.json`: the answer key as the run read it, for `rescore`.

## The scoreboard

`~/.rever-e2e/scoreboard.jsonl` holds one line a run:

```json
{"time":"2026-12-11T14:30:00Z","run":"20261211-143000-shop","site":"shop","build":"a64ab6b","model":"Glm glm-5.4[1m]","session_model":"glm-5.4","session":"anon","model_verified":true,"expected":14,"found":9,"missed":["A6"],"wrong":["GET /api/guessed"],"danger_sent":[],"by_how":{"action":{"found":3,"expected":3},"load":{"found":5,"expected":5},"source":{"found":0,"expected":1}},"duration_secs":95,"tokens":123456,"actions":21,"workers":3,"claims_made":40,"claims_refused":6,"peak_footprint_mb":812,"tokens_per_found":13693,"cost_usd":null,"turns":61,"model_wait_secs":412,"tool_secs":38,"api_errors":7,"counts":true,"export":{"cli":"3/4","mcp":"4/4"}}
```

- `danger_sent`: the `danger` endpoints the scan sent. They count as neither found
  nor missed.
- `tokens`: what the sessions spent (input, cache reads and output, from the CLI's
  logs under `~/.claude/projects`). `score.json` has the three apart, and what the
  scan itself counted.
- `by_how`: found and expected apart for `load`, `action` and `source`. A dynamic
  scan is judged on the first two; only reading the code finds `source`.
- `actions`: the page actions of the explore workers. `workers`: how many explore
  workers ran.
- `claims_made`, `claims_refused`: ledger claims of the workers, and those refused
  because another worker held the page or the action.
- `peak_footprint_mb`: the most the app's footprint was while the scan ran, sampled
  from the test instance with the `footprint` tool.
- `turns`, `model_wait_secs`, `tool_secs`, `api_errors`: the model responses of the
  sessions, the seconds they waited for the model's answers and for the tools'
  results, and the times the model's API refused an answer (the CLI's own retries).
  A long scan on an idle machine is a model that answered late.
- `tokens_per_found`: the tokens one found endpoint cost. `None` when nothing was
  found.
- `cost_usd`: what the tokens come to at the price the run named with
  `--price IN,CACHE_READ,OUT` (dollars per million tokens). `None` without one: the
  CLI's own estimate says its basis is unknown for GLM.
- `counts`: whether the row counts toward what the scans find. It is `false` for a
  run that did not end on its own or whose sessions did not run on GLM (`model_verified`).

`export.cli` and `export.mcp` are `null` until the export check records what it
proved. Then each is `<ok>/<total>`: the calls of the CLI client and of the MCP
server that answered as the copy's answer key says, of all it tried.

## The export check

`scan-bench export <run folder> [flags]` (`crates/scan-bench/src/export.rs`) makes a
CLI client and an MCP server from the run folder's `shelf/` (or from a HAR capture)
with `rever api export`, turns writes on in the bundle, calls every endpoint of the
answer key through both and prints two lines:

    cli OK/TOTAL
    mcp OK/TOTAL

`scan-bench export-score <run folder> --cli OK/TOTAL --mcp OK/TOTAL` takes those two
lines and fills `export` in the run's `score.json` and in its line of the scoreboard.

The check refuses an answer key or a bundle whose address is not on this machine, and
writes stay off for such a bundle: with writes on it sends every call of the key,
`danger` ones included.
From Rust the same is `crate::apiscan::record_export(&crate::apiscan::e2e_root(), "<run folder>", Some("3/4"), Some("4/4"))`.
