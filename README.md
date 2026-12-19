<div align="center">

### A browser for reverse-engineering web APIs with your coding agent

[한국어](./README.ko.md)

<img src="./docs/media/demo.gif" alt="You ask in the chat. The agent searches Wikipedia in the real tab, opens the results page and explains the search APIs. The API Map and Repeater show the requests." width="860" />

</div>

> **macOS only (Apple Silicon).**

## What it is

Rever is a desktop browser you keep installed and signed in. Coding agents such as Claude Code and Codex use it through `revb`, a command line tool that ships inside the app. You sign in to sites yourself. The agent then browses with your session and reads the requests those pages make.

Rever is written in Rust. A [GPUI](https://github.com/zed-industries/gpui) window hosts the [Servo](https://servo.org) engine. We picked them to keep memory low, so many tabs and several agents can run at the same time.

## Set up

1. Download the dmg from the [latest release](https://github.com/greekr4/rever-browser/releases/latest), open it and drag the app to Applications. The app is signed but not notarized yet, so macOS blocks the first start. Allow it in System Settings under Privacy & Security with **Open Anyway**.
2. Install the CLI and the skill:

   ```bash
   "/Applications/Rever Browser.app/Contents/MacOS/revb" install
   ```

   This links `~/.local/bin/revb` to the app's CLI and writes the `rever` skill to `~/.claude/skills`, and to `~/.codex/skills` when Codex is installed. A skill folder revb did not write is moved to `skills-backup/rever-<date>` first. `revb uninstall` removes only what `revb install` wrote.
3. Sign in to the sites you need inside Rever. Then ask your agent to use Rever.

If Rever is not running, `revb` starts it in the background. Run `revb upgrade` yourself when a new release is out.

## What an agent may do

An agent outside Rever may:

- open pages and switch tabs
- click and type
- scroll and choose options
- wait for a page, an element or a request
- read the page and the traffic Rever captured, with credential headers and tokens masked

It may not:

- read cookies or storage
- run script of its choosing
- send or replay requests
- probe a site

A refused call says so, and `revb` exits with status 3.

Two actions go through you every time. Uploading a file and clearing one site's cookies and storage both wait until you press Allow on the tab in Rever.

An outside agent cannot type into password, one-time code or card fields. Signing in is your step.

## Handing a tab to you

When a page needs a person, such as a sign in or a CAPTCHA, the agent hands the tab to you. A pill on that tab shows why, with **Continue** and **Stop**. Do the step and press Continue, and the agent picks up from there. Stop ends its work on that site.

While you hold the tab the agent cannot read it or drive it. When it gets the tab back, it does not see what was sent while you had it.

## Several agents at once

Tabs an agent opens are marked as its own. An agent cannot close your tabs, and it cannot drive a tab another agent is using. Rever tells agents apart by the process that runs `revb`, so there is nothing to set up.

## In the app

- **Live capture.** The engine's network layer records every request and WebSocket message.
- **API Map.** Every endpoint the site calls shows up on one map. List requests and compare them.
- **Code analysis.** Search and deobfuscate JavaScript bundles. Recover source maps and decompile WASM. Hook Web Crypto to catch keys and signatures as they are used.
- **Replay and edit.** Resend a captured request with the tab's own cookies and TLS, and change it until it works on its own.
- **Automation.** Save a working flow as a macro, or export a request as a CLI command or Python code.
- **API Scan.** Visits a site's pages and maps the API they call into a report.
- **Red Team scan.** Pick a target you may test. It signs up and logs in, then checks pages in parallel and writes a findings report. Requests that change data only go to loopback and lab hosts, or to hosts you have proven you own.
- **Profiles.** Each profile keeps its own cookies. You can bring a signed-in session over from Chrome and other Chromium browsers.

The scans run their own agent workers, so they need `claude` (Claude Code) on your PATH. Install `webcrack` if you want JavaScript deobfuscation.

## Build from source

Paste this into Claude Code or any coding agent that can run a shell:

```text
Clone https://github.com/greekr4/rever-browser, run ./scripts/apply-rust-patches.sh,
then cargo build -p revb && cargo run -p rever -- https://example.com and tell me when the window is up.
```

To do it yourself (macOS, stable Rust):

```bash
git clone https://github.com/greekr4/rever-browser && cd rever-browser
./scripts/apply-rust-patches.sh   # download and patch the Servo crates (first run only)
cargo build -p revb
cargo run -p rever -- <url>       # the first build compiles Servo and takes a while
```

`revb install` works from the app bundle only, so use the release app for the agent setup above.

## Status

macOS only (Apple Silicon). The old Electron app is in the git history. Bug reports and PRs are welcome. See [CONTRIBUTING.md](./CONTRIBUTING.md).

## License

[MIT](./LICENSE). Attribution is in [NOTICE](./NOTICE). The Servo and Stylo patches under `patches/` modify MPL-2.0 files and stay under MPL-2.0, not MIT. Third-party licenses for the shipped binary are in [THIRD_PARTY_LICENSES.html](./THIRD_PARTY_LICENSES.html).

## Responsible use

Use rever-browser only for **authorized** security research, API debugging and integration work, on systems you own or have permission to test. Probing APIs without permission can break a site's terms and the law. You are responsible for how you use it.
