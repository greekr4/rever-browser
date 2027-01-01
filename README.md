<div align="center">

<img src="./docs/media/logo.png" alt="Rever Browser logo" width="720" />

# Rever Browser

**An agent browser built in Rust, with the Servo engine tuned for reverse engineering web APIs.**

Sign in to your sites once and leave Rever open.<br />
Your coding agent browses them through `revb` and reads the API calls behind each page.

<sub>[한국어](./README.ko.md) · [简体中文](./README.zh-CN.md)</sub>

<br />

<img src="./docs/media/readme/hero.png" alt="Rever showing Airbnb search results for Seoul with three filters on, above the API Map where POST /api/v3/StaysSearch was called three times." width="1000" />

<sub>One Airbnb search made 107 calls, and 59 of them went to a single tracking endpoint. The listings come from StaysSearch.</sub>

</div>

## What it does

Rever is a desktop browser that records every request its tabs make. It has two scans.

- **API Scan** drives the site for you and maps every API it reaches, including calls that only fire when you click or type. On a site you do not own, requests to that site with a writing method such as POST or DELETE, and GET requests whose address reads like a deletion or a sign-out, are recorded but not sent. When it ends, a report opens and the APIs it found can be exported as a CLI.
- **Red Team** checks the site for security holes and writes a findings report. Aggressive probes only run against loopback and lab hosts. On a host you have verified you own, the app asks before each scan and runs them only if you say yes. A button on each finding copies it as a repair task for your coding agent.

The API Map shows every endpoint a site calls. In the Repeater you edit and send a request and read the response.

Rever's own agent chat runs Claude Code, and Codex or any other agent that speaks ACP (Agent Client Protocol). Coding agents outside Rever drive it through `revb`, a CLI that ships inside the app.

## Getting started

1. Download the dmg from the [latest release](https://github.com/greekr4/rever-browser/releases/latest), open it and drag the app to Applications.
2. The app is signed with a Developer ID but not notarized yet, so macOS blocks the first launch. Open the app once and click **Done**. Then go to **System Settings > Privacy & Security**, click **Open Anyway** next to the message about Rever Browser and confirm with your password.
3. Install the CLI and the skill:

   ```bash
   "/Applications/Rever Browser.app/Contents/MacOS/revb" install
   ```

   This links `~/.local/bin/revb` to the app's CLI and writes the `rever` skill to `~/.claude/skills`, and to `~/.codex/skills` when Codex is installed. A skill folder revb did not write is moved to `skills-backup/rever-<date>` first. `revb uninstall` removes only what `revb install` wrote.
4. Sign in to your sites inside Rever, then ask your agent to use Rever.

If Rever is not running, `revb` starts it. Run `revb upgrade` yourself when a new release is out. The scans run Claude Code workers, so they need `claude` on your PATH.

## Examples

### What does API Scan find on Wikipedia?

<a href="./docs/media/readme/api-scan.png"><img src="./docs/media/readme/api-scan.gif" alt="Rever's API Scan on Wikipedia with five agents exploring pages side by side, an activity log of their clicks, and the page and endpoint counters in the header." width="800" /></a>

Five agents walked through Wikipedia and found `GET /w/api.php` and `GET /w/rest.php/v1/search/title`, and page previews came from `GET /api/rest_v1/page/summary/<title>`. The safety fence was on, so requests with a writing method were recorded but not sent.

### What do I get when the scan ends?

<img src="./docs/media/readme/report.png" alt="Rever's API Scan report for en.wikipedia.org with the overview counts and an API map of seven endpoints." width="800" />

Rever opens an HTML report in a new tab. It counts reads and writes apart and shows an API map grouped by host and path, with each endpoint's method and status.

### Can I call those APIs right away?

<img src="./docs/media/readme/export.png" alt="The CLI export part of the Rever report: one generated command per Wikipedia endpoint with its flags." width="800" />

<img src="./docs/media/readme/export-run.png" alt="A terminal listing the exported Wikipedia CLI and running its title search command, which returns three matching articles." width="800" />

**Export CLI** in the Scan panel saves `api.json` with one command per endpoint, and `rever`, the binary inside the app, runs them. Or ask your AI agent to build one from `api.json`. It also saves `openapi.json`, the same API in the OpenAPI 3.1 format.

```bash
alias rever='"/Applications/Rever Browser.app/Contents/MacOS/rever"'
rever api call api.json get-w-restphp-v1-search-title --q Rust --limit 3
```

You do not need a scan for this. Save the requests in Chrome's network panel as a HAR file, and one command turns it into the same kind of CLI:

```bash
rever api export capture.har
```

`rever api check api.json` calls the commands that only read and tells you which of them no longer answer the way they did. `rever api diff <old> <new>` shows what changed between two exports. `rever api diff openapi.json api.json` lists the calls of an export that are not in the site's OpenAPI file.

### What does Google Translate send when you translate a sentence?

<img src="./docs/media/readme/case-1.png" alt="Rever showing Google Translate turning &quot;Where is the nearest subway station?&quot; into Korean, above the API Map with POST /_/TranslateWebserverUi/data/batchexecute." width="800" />

It sends `POST /_/TranslateWebserverUi/data/batchexecute?rpcids=MkEWBc` with one form field, `f.req`, which holds a JSON array packed inside a string. The reply starts with `)]}'` and keeps the translation deep inside nested arrays.

### What API does Wikipedia's search box call while you type?

<img src="./docs/media/readme/case-2.png" alt="Rever showing the Wikipedia suggestion list for &quot;Rust programming&quot; above the API Map, where GET /w/rest.php/v1/search/title was called three times." width="800" />

Each pause in typing calls `GET /w/rest.php/v1/search/title?q=<text>&limit=10`, three times here. The JSON reply holds the suggestions in `pages`.

### How does Twitch load a category page?

<img src="./docs/media/readme/case-3.png" alt="Rever showing the Twitch Just Chatting category page above the API Map, where POST /gql on gql.twitch.tv is the busiest endpoint." width="800" />

Almost everything goes through `POST https://gql.twitch.tv/gql`, as JSON arrays that batch several named operations. Each operation sends a persisted query hash instead of GraphQL text, and the channel list comes from `DirectoryPage_Game`.

## How it works

1. In your terminal or in Rever's chat, ask your coding agent which API a site's search calls.
2. The agent opens its own tab through `revb` and clicks and types on the site with your session.
3. Rever records every request the page makes and collects the endpoints in the API Map.
4. The agent reads the requests behind the feature and answers you, or writes a client from them.

## What agents can do through revb

- Open pages, click, type and scroll
- Read the page and the captured traffic
- Read cookies and web storage
- Send a request or replay a captured one

Several agents can work at once. Tabs an agent opens are marked, and no agent can close your tabs or drive another agent's tab.

Some things are blocked or left to you.

- Running a script of the agent's choosing in a page or probing a site is refused, and `revb` exits with status 3.
- Signing in is yours. Password, one-time code and card fields refuse an agent's keys. When a page needs you, the agent hands you the tab and you press **Continue** when you are done.
- Uploading a file or clearing one site's cookies and storage waits until you press **Allow** in Rever, every time.

## Self-run benchmarks

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/media/readme/benchmarks-dark.svg" />
  <img src="./docs/media/readme/benchmarks-light.svg" alt="Three bar charts. Memory usage with 5 browsers running: Rever Browser 3.8 GB, Chrome 5.7 GB, Playwright MCP 6.6 GB, Chrome DevTools MCP 7.8 GB. Startup time from launch to local page load: 0.29 s, 0.41 s, 0.57 s and 0.69 s. Token usage per Wikipedia task: Rever Browser about 24,000, Playwright MCP about 350,000, Chrome DevTools MCP about 400,000." width="560" />
</picture>

## Build from source

If Rever is open, quit it first. Otherwise the open window takes the address and your build does not start.

Paste this into Claude Code or any coding agent that can run a shell:

```text
Clone https://github.com/greekr4/rever-browser, run ./scripts/apply-rust-patches.sh,
then cargo build -p revb && cargo run -p rever -- https://example.com and tell me when the window is up.
```

To do it yourself (stable Rust):

```bash
git clone https://github.com/greekr4/rever-browser && cd rever-browser
./scripts/apply-rust-patches.sh   # download and patch the Servo crates (first run only)
cargo build -p revb
cargo run -p rever -- <url>       # the first build compiles Servo and takes a while
```

`revb install` works from the app bundle only, so use the release app for the agent setup. How to report bugs and send PRs is in [CONTRIBUTING.md](./CONTRIBUTING.md).

## Status

Releases are macOS only (Apple Silicon). On Windows, [build it from source](#build-from-source).

## License

[MIT](./LICENSE). Attribution is in [NOTICE](./NOTICE). The Servo and Stylo patches under `patches/` modify MPL-2.0 files and stay under MPL-2.0, not MIT. Third-party licenses for the shipped binary are in [THIRD_PARTY_LICENSES.html](./THIRD_PARTY_LICENSES.html).

## Responsible use

Use rever-browser only for **authorized** security research, API debugging and integration work, on systems you own or have permission to test. Probing APIs without permission can break a site's terms and the law. You are responsible for how you use it.
