<div align="center">

<img src="./docs/media/logo.png" alt="rever-browser" width="720" />

### A browser for reverse-engineering web APIs with your coding agent

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Rust CI](https://github.com/greekr4/rever-browser/actions/workflows/rust-ci.yml/badge.svg)](./.github/workflows/rust-ci.yml)

[한국어](./README.ko.md)

<img src="./docs/media/demo.gif" alt="You ask in the chat. The agent searches Wikipedia in the real tab, opens the results page and explains the search APIs. The API Map and Repeater show the requests." width="860" />

</div>

> **Work in progress.** On November 19, 2026 a Rust rewrite (GPUI and Servo) replaced the Electron app. There is no installer yet, so you build it from source. macOS only.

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

## Quick start

Paste this into Claude Code or any coding agent that can run a shell:

```text
Clone https://github.com/greekr4/rever-browser, run ./scripts/apply-rust-patches.sh,
then cargo run -p rever -- https://example.com and tell me when the window is up.
```

To do it yourself (macOS, stable Rust):

```bash
git clone https://github.com/greekr4/rever-browser && cd rever-browser
./scripts/apply-rust-patches.sh   # download and patch the Servo crates (first run only)
cargo run -p rever -- <url>       # the first build compiles Servo and takes a while
```

The built-in agent needs `claude` (Claude Code) on your PATH. Install `webcrack` if you want JavaScript deobfuscation.

## Status

Still in progress. macOS only, built from source, no installer yet. The old Electron app is in the git history. Bug reports and PRs are welcome. See [CONTRIBUTING.md](./CONTRIBUTING.md).

## License

[MIT](./LICENSE). Attribution is in [NOTICE](./NOTICE).

## Responsible use

Use rever-browser only for **authorized** security research, API debugging and integration work, on systems you own or have permission to test. Probing APIs without permission can break a site's terms and the law. You are responsible for how you use it.
