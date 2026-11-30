<div align="center">

<img src="./docs/media/logo.png" alt="rever-browser" width="720" />

### A browser your coding agent drives to reverse-engineer web APIs.

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Rust CI](https://github.com/greekr4/rever-browser/actions/workflows/rust-ci.yml/badge.svg)](./.github/workflows/rust-ci.yml)

[한국어](./README.ko.md)

<video src="https://github.com/greekr4/rever-browser/raw/50ee4386b48ca3fea8600ba6d95a1708ee5aafe2/docs/media/hero.mp4" controls muted autoplay loop playsinline width="860">
  <img src="./docs/media/hero.gif" alt="You ask in the chat panel, the agent opens the Perth article and drives the real browser, then the API Map shows the summary request it called and the chat answers what it returns" width="860" />
</video>

*You type in the chat. The agent opens the page, drives the real browser tab, and reads the traffic it captured. The chat answers what the page's summary API returns, and the API Map shows that request. ([GIF fallback](./docs/media/hero.gif) if the video does not play.)*

</div>

> **Work in progress.** A Rust rewrite (GPUI + Servo) replaced the Electron app on 2026-11-19. It builds from source and has no installer yet; macOS only.

## What it does

A desktop browser written in Rust: a [GPUI](https://github.com/zed-industries/gpui) shell around the [Servo](https://servo.org) engine. You browse the target in a real tab, and an agent works on the traffic it makes, in the tab you are already looking at.

- **You and the agent share one browser.** You watch every step in the real tab.
- **Live capture.** A tap in the engine's network stack records every request and WebSocket frame.
- **Reads the traffic.** Lists and diffs requests, and shows every endpoint the site called as an API Map.
- **Digs into the code.** Greps and deobfuscates JavaScript bundles, recovers source maps, decompiles WASM, and hooks Web Crypto to catch keys and signatures as they are used.
- **Replays and tampers.** Resends a captured request through the tab's own cookies and TLS and mutates it until it works standalone.
- **Automates.** Freezes a working sequence into a macro, or exports a request to a CLI command or a Python client.
- **Red Team mode.** Points at a target, registers and logs in, scans the pages in parallel, and writes a findings report, with a fence that keeps state-changing requests off anything but loopback and lab targets you name.
- **Profiles.** Isolated cookie jars, with logged-in sessions imported from Chrome, Edge, Brave, Arc, Firefox, or Safari.

## Quick start

Paste this into Claude Code (or any coding agent with a shell):

```text
Clone https://github.com/greekr4/rever-browser, run ./scripts/apply-rust-patches.sh,
then cargo run -p rever -- https://example.com and tell me when the window is up.
```

Or by hand (macOS, stable Rust):

```bash
git clone https://github.com/greekr4/rever-browser && cd rever-browser
./scripts/apply-rust-patches.sh   # fetch and patch the vendored Servo crates (first run)
cargo run -p rever -- <url>       # the first build compiles Servo and takes a while
```

You also need `claude` (Claude Code) on your PATH for the built-in agent. `webcrack` is optional and enables JavaScript deobfuscation.

## Status

Work in progress. macOS only, built from source; there is no installer yet. The Electron app this replaced lives in the git history. Bug reports and PRs are welcome; see [CONTRIBUTING.md](./CONTRIBUTING.md).

## License

[MIT](./LICENSE). See [NOTICE](./NOTICE) for attribution.

## Responsible use

rever-browser is for **authorized** security research, API debugging, and interoperability work: systems you own or have explicit permission to test. Probing an API you are not authorized to touch may violate a site's terms and the law. You are responsible for how you use it.
