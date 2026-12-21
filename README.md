<div align="center">

<img src="./docs/media/logo.png" alt="Rever Browser logo" width="720" />

# Rever Browser

**An agent browser built in Rust, with the Servo engine tuned for reverse engineering web APIs.**

Sign in to your sites once and leave Rever open.<br />
Your coding agent browses them through `revb` and reads the API calls behind each page.

<sub>[한국어](./README.ko.md)</sub>

<br />

<img src="./docs/media/readme/hero.png" alt="Rever showing Airbnb search results for Seoul with three filters on, above the API Map where POST /api/v3/StaysSearch was called three times." width="1000" />

<sub>One Airbnb search made 107 calls, and 59 of them went to a single tracking endpoint. The listings come from StaysSearch.</sub>

</div>

## What it does

Rever is a desktop browser that records every request its tabs make. Two scans are at its heart.

- **API Scan** drives the site for you and maps every API it reaches, including calls that only fire when you click or type. On a site you do not own, requests that would change data are recorded but never sent. The scan ends with a report, and the APIs it found can be saved as a CLI.
- **Red Team** checks the site for security holes and writes a findings report. Aggressive probes only run against loopback, lab hosts and hosts you have verified you own.

You can also work by hand. The API Map shows every endpoint a site calls, and in the Repeater you edit a request, send it and read the response.

Rever has its own agent chat, so you can work with an agent without leaving the browser. It runs Claude Code, and Codex or any other agent that speaks ACP (Agent Client Protocol). Coding agents outside Rever drive it through `revb`, a CLI that ships inside the app.

## Getting started

1. Download the dmg from the [latest release](https://github.com/greekr4/rever-browser/releases/latest), open it and drag the app to Applications.
2. The app is signed with a Developer ID but not notarized yet, so macOS blocks the first launch. Open the app once and click **Done**. Then go to **System Settings > Privacy & Security**, click **Open Anyway** next to the message about Rever Browser and confirm with your password.
3. Install the CLI and the skill:

   ```bash
   "/Applications/Rever Browser.app/Contents/MacOS/revb" install
   ```

   This links `~/.local/bin/revb` to the app's CLI and writes the `rever` skill to `~/.claude/skills`, and to `~/.codex/skills` when Codex is installed. A skill folder revb did not write is moved to `skills-backup/rever-<date>` first. `revb uninstall` removes only what `revb install` wrote.
4. Sign in to your sites inside Rever. Then ask your agent to use Rever.

If Rever is not running, `revb` starts it. Run `revb upgrade` yourself when a new release is out. The scans run Claude Code workers, so they need `claude` on your PATH.

## Cases

Each case starts with one question.

### What does API Scan find on Wikipedia?

<img src="./docs/media/readme/api-scan.png" alt="Rever's API Scan on Wikipedia with five agents exploring pages side by side, an activity log of their clicks, and the page and endpoint counters in the header." width="800" />

Five agents clicked through Wikipedia and found `GET /w/api.php` and `GET /w/rest.php/v1/search/title`, and page previews came from `GET /api/rest_v1/page/summary/<title>`. The safety fence was on, so requests that would change data were recorded but not sent.

### What do I get when the scan ends?

<img src="./docs/media/readme/report.png" alt="Rever's API Scan report for en.wikipedia.org with the overview counts and an API map of seven endpoints." width="800" />

Rever opens an HTML report in a new tab. It counts reads and writes apart and draws an API map from each host through its paths to every endpoint, with its method and status.

### Can I call those APIs right away?

<img src="./docs/media/readme/export.png" alt="The CLI export part of the Rever report: one generated command per Wikipedia endpoint with its flags." width="800" />

<img src="./docs/media/readme/export-run.png" alt="A terminal listing the exported Wikipedia CLI and running its title search command, which returns three matching articles." width="800" />

Yes. **Export CLI** in the Scan panel saves `api.json` with one command per endpoint, and `rever`, the app's own binary in `Contents/MacOS`, runs them:

```bash
rever api call api.json get-w-restphp-v1-search-title --q Rust --limit 3
```

### What does Google Translate send when you translate a sentence?

<img src="./docs/media/readme/case-1.png" alt="Rever showing Google Translate turning &quot;Where is the nearest subway station?&quot; into Korean, above the API Map with POST /_/TranslateWebserverUi/data/batchexecute." width="800" />

It sends `POST /_/TranslateWebserverUi/data/batchexecute?rpcids=MkEWBc` with one form field, `f.req`, which holds a JSON array packed inside a string. The reply starts with `)]}'` and keeps the translation deep inside nested arrays.

### What API does Wikipedia's search box call while you type?

<img src="./docs/media/readme/case-2.png" alt="Rever showing the Wikipedia suggestion list for &quot;Rust programming&quot; above the API Map, where GET /w/rest.php/v1/search/title was called three times." width="800" />

Each pause in typing calls `GET /w/rest.php/v1/search/title?q=<text>&limit=10`, three times here. The JSON reply holds the suggestions in `pages`.

### How does Twitch load a category page?

<img src="./docs/media/readme/case-3.png" alt="Rever showing the Twitch Just Chatting category page above the API Map, where POST /gql on gql.twitch.tv is the busiest endpoint." width="800" />

Almost everything goes through one endpoint, `POST https://gql.twitch.tv/gql`, as JSON arrays that batch several named operations. Each operation sends a persisted query hash instead of GraphQL text, and the channel list comes from `DirectoryPage_Game`.

## How it works

1. **You ask.** Ask your coding agent about a site in your terminal or in Rever's chat, for example which API its search calls.
2. **The agent drives Rever through revb.** It opens the site in its own tab with your session, then clicks, types and scrolls the way a person would.
3. **Rever captures the traffic.** Every request the page makes is recorded, and its endpoints show up in the API Map.
4. **The agent reads the evidence.** It reads the requests behind the feature and answers you, or writes a client from them.

## What agents can do through revb

An agent outside Rever can:

- open pages, click, type and scroll
- read the page and the captured traffic
- read cookies and web storage
- send a request or replay a captured one

Several agents can work at once. Each one's tabs are marked as its own, and no agent can close your tabs or drive another agent's tab.

Some things stay closed or stay with you, for safety.

- Running script of the agent's choosing in a page and probing a site are refused. `revb` then exits with status 3.
- Signing in is yours. Password, one-time code and card fields refuse an agent's keys. When a page needs you, the agent hands you the tab and you press **Continue** when you are done.
- Uploading a file or clearing one site's cookies and storage waits until you press **Allow** in Rever, every time.

## Build from source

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

`revb install` works from the app bundle only, so use the release app for the agent setup. Bug reports and PRs are welcome. See [CONTRIBUTING.md](./CONTRIBUTING.md).

## Status

Releases are macOS only (Apple Silicon). On Windows, [build it from source](#build-from-source).

## License

[MIT](./LICENSE). Attribution is in [NOTICE](./NOTICE). The Servo and Stylo patches under `patches/` modify MPL-2.0 files and stay under MPL-2.0, not MIT. Third-party licenses for the shipped binary are in [THIRD_PARTY_LICENSES.html](./THIRD_PARTY_LICENSES.html).

## Responsible use

Use rever-browser only for **authorized** security research, API debugging and integration work, on systems you own or have permission to test. Probing APIs without permission can break a site's terms and the law. You are responsible for how you use it.
