<div align="center">

<img src="./docs/media/logo.png" alt="rever-browser" width="720" />

### A browser for reverse-engineering web APIs with your coding agent

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Rust CI](https://github.com/greekr4/rever-browser/actions/workflows/rust-ci.yml/badge.svg)](./.github/workflows/rust-ci.yml)

[한국어](./README.ko.md)

<img src="./docs/media/demo.gif" alt="You ask in the chat. The agent searches Wikipedia in the real tab, opens the results page and explains the search APIs. The API Map and Repeater show the requests." width="860" />

</div>

> **macOS only (Apple Silicon).** On November 19, 2026 a Rust rewrite (GPUI and Servo) replaced the Electron app. Download the signed app below, or build it from source.

## What it does

rever is a desktop browser written in Rust. A [GPUI](https://github.com/zed-industries/gpui) window hosts the [Servo](https://servo.org) engine. You browse a site in a normal tab, and the agent works on the requests that tab makes.

- **One shared browser.** You see every step the agent takes in the real tab.
- **Live capture.** The engine's network layer records every request and WebSocket message.
- **API Map.** List and compare requests. Every endpoint the site calls shows up on one map.
- **Code analysis.** Search and deobfuscate JavaScript bundles. Recover source maps and decompile WASM. Hook Web Crypto to catch keys and signatures as they are used.
- **Replay and edit.** Resend a captured request with the tab's own cookies and TLS, and change it until it works on its own.
- **Automation.** Save a working flow as a macro, or export a request as a CLI command or Python code.
- **Red Team mode.** Pick a target and it signs up, logs in, checks pages in parallel and writes a findings report. Requests that change data only go to your own machine and the lab targets you list.
- **Profiles.** Each profile keeps its own cookies. You can import logged-in sessions from Chromium browsers, Firefox and Safari.

## Install (macOS)

Download `rever-browser-0.3.0-arm64.dmg` from the [v0.3.0 release](https://github.com/greekr4/rever-browser/releases/tag/v0.3.0), open it and drag the app to Applications. Apple Silicon only.

The app is signed with a Developer ID but not notarized yet, so macOS blocks the first launch. Open the app once and click **Done**. Then go to **System Settings > Privacy & Security**, click **Open Anyway** next to the message about Rever Browser and confirm with your password. After that it opens normally.

The built-in agent needs `claude` (Claude Code) on your PATH. Install `webcrack` if you want JavaScript deobfuscation.

Prefer to build it yourself? See the quick start below.

## Use it from Claude Code or Codex

```bash
"/Applications/Rever Browser.app/Contents/MacOS/revb" install
```

This links `~/.local/bin/revb` to the app's CLI and writes the `rever` skill to `~/.claude/skills` (and `~/.codex/skills` when Codex is installed). A skill folder it did not write is moved to `skills-backup/rever-<date>` beside the skills folder. Sign in to sites inside Rever, then ask your agent to use Rever. Outside agents can read pages and captured traffic with credential headers masked, and drive the tabs (navigate, click, type, scroll, switch tabs). Typing into a password field, running script, replaying or sending requests, and cookie or storage reads are refused. Rever's own agents keep full access: the app tells them apart by process, not by a key. `revb uninstall` removes what `revb install` wrote.

## Quick start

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

The built-in agent needs `claude` (Claude Code) on your PATH. Install `webcrack` if you want JavaScript deobfuscation.

## Status

macOS only (Apple Silicon). The old Electron app is in the git history. Bug reports and PRs are welcome. See [CONTRIBUTING.md](./CONTRIBUTING.md).

## License

[MIT](./LICENSE). Attribution is in [NOTICE](./NOTICE). The Servo and Stylo patches under `patches/` modify MPL-2.0 files and stay under MPL-2.0, not MIT. Third-party licenses for the shipped binary are in [THIRD_PARTY_LICENSES.html](./THIRD_PARTY_LICENSES.html).

## Responsible use

Use rever-browser only for **authorized** security research, API debugging and integration work, on systems you own or have permission to test. Probing APIs without permission can break a site's terms and the law. You are responsible for how you use it.
