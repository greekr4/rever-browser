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

## What it is

A desktop browser written in Rust: a [GPUI](https://github.com/zed-industries/gpui) shell around the [Servo](https://servo.org) engine. You browse the target in a real tab. A tap inside the engine's network stack records every request and WebSocket frame, and an agent works on that traffic with **178 tools**: it greps and deobfuscates bundles, hooks Web Crypto, decompiles WASM, replays requests through the tab's own cookies and TLS, and drives the page itself. You watch every step in the tab you are already looking at.

The agent reaches those tools through `revb`, a dependency-free Node CLI that talks to the app over a Unix socket, so any agent (or you, from a shell) drives the same surface.

| Phase | What the agent does | Example tools |
|---|---|---|
| **Capture** | Reads every request the tab made | `list_requests`, `get_request`, `browser_navigate` |
| **Analyze** | Finds the code behind a request | `grep_scripts`, `crypto_trace_start`, `wasm_decompile` |
| **Reproduce** | Replays and tampers with it in the browser context | `repeater_send`, `intruder_run` |
| **Automate** | Freezes the working flow into a macro or a client | `create_macro`, `export_python_client` |

## Features

**Live traffic capture.** Every request the tab makes lands in a live list the agent can read, then filter, open, and diff. WebSocket connections and frames are captured too.

<div align="center"><img src="./docs/media/traffic.gif" alt="Browse Wikipedia; every request lands in the Traffic list, filter to the summary API and open one" width="820" /></div>

**API Map.** Every endpoint the site called, drawn as a flow or a tree, color-coded by method and sized by call count. Click one to open the request.

<div align="center"><img src="./docs/media/apimap.gif" alt="The API Map shows every endpoint the page called as a flow and a tree" width="820" /></div>

**Repeater.** Edit a captured request and replay it through the tab's own context (its cookies, TLS, HTTP/2), tampering until it works standalone.

<div align="center"><img src="./docs/media/repeater.gif" alt="Edit a captured request in the Repeater and send it through the browser's own context" width="820" /></div>

**Console.** Run JavaScript against the live page and read the result straight back.

<div align="center"><img src="./docs/media/console.gif" alt="Run JavaScript against the live page from the Console panel" width="820" /></div>

**More.**

- **Bundle, script & WASM analysis.** Grep, extract, detect the bundler, and deobfuscate captured JavaScript (no re-download); recover original TS/JS from source maps; flag anti-bot "VM" bundles; and decompile `.wasm` to WAT or C, so request signing compiled into WebAssembly stops being a blind spot.
- **Crypto & signatures.** Hook Web Crypto live to catch keys and signatures at the moment they are used; compute HMAC/hash; decode base64/hex/JWT chains and protobuf/gRPC-web bodies.
- **Red Team mode.** One target in: it registers a throwaway account, logs in, opens the site's pages as a grid of tabs it scans in parallel, and writes a findings report. A network fence lets state-changing requests reach only loopback and lab targets you name; anywhere else they get a synthetic `204`, so auto-approve cannot break a live service.
- **Macros & workflows.** Turn a working sequence of tool calls into a named macro that replays deterministically with no LLM in the loop, or export any captured request to a CLI command or a Python client.
- **Profiles & cookie import.** Named persistent or incognito profiles, each an isolated cookie/storage jar; pull a logged-in session from Chrome, Edge, Brave, Arc, Chromium, Vivaldi, Firefox, or Safari.

## How it works

One Rust workspace. The `rever` crate is the app (a GPUI window hosting Servo tabs), and every concern lives in its own crate (`rever-core`, `rever-control-server`, `rever-tools-*`, `rever-ui-*`, …).

- **Engine tap.** Servo is vendored with a patch (`patches/servo-net@0.8.0.patch`): every request, response body, and WebSocket frame flows to the embedder in-process, into a `TrafficStore` ring buffer that both the panels and the tools read.
- **Control server.** `rever-control-server` serves the tool registry over a Unix socket (its path, token and pid are published to `control-endpoint.json`), so the agent and any outside client drive the same tools.
- **Agent loop.** The `claude` CLI runs over stream-json; it is told every tool is a `revb` shell command. Permission requests are auto-approved only for a `revb` call that names no risky tool, with the capture-not-send fence as the safety net.

## Measured

An agent-driven browser is only useful if the work fits in a context window. rever's tools hand back the slice the agent needs (a grep match instead of a whole bundle, a captured signature instead of the code that computes it), so cost stays flat as the target grows.

<div align="center"><img src="./docs/media/token-savings.svg" alt="Measured token cost: Playwright MCP vs rever-browser" width="820" /></div>

| Task (measured, same agent flow) | Playwright MCP | rever-browser | |
|---|--:|--:|:--|
| Reproduce one signed request (shop demo) | 6,365 | 2,355 | **2.7× less** |
| Find signing code in a real 422 KB bundle | 178,244 | 819 | **218× less** |

Playwright MCP has no script-body grep, crypto hooks, or Repeater, so analyzing JavaScript forces the whole bundle into context. Counted with tiktoken (`cl100k`) on real captured traffic.

## Use it from Claude Code (the `/rever` skill)

rever ships a Claude Code skill so any `claude` session can drive a running app and use its tools. It lives in [greekr4/rever-browser-skill](https://github.com/greekr4/rever-browser-skill):

```bash
npx skills add greekr4/rever-browser-skill --global --agent claude-code
```

Launch the app (it publishes a control socket on startup), then type `/rever` in any `claude` session. macOS only for now.

## Status

Work in progress. macOS only, built from source; there is no installer yet. The Electron app this replaced lives in the git history.

## License

[MIT](./LICENSE). See [NOTICE](./NOTICE) for attribution. Every package in the dependency tree uses a permissive license (MIT, Apache-2.0, ISC, or BSD). [webcrack](https://www.npmjs.com/package/webcrack) (MIT) is invoked as a separate process, not bundled.

## Responsible use

rever-browser is for **authorized** security research, API debugging, and interoperability work: systems you own or have explicit permission to test. Reproducing, tampering with, or probing an API you are not authorized to touch may violate a site's terms and the law. You are responsible for how you use it.

## Contributing

Bug reports, feature suggestions, and PRs are welcome. See [CONTRIBUTING.md](./CONTRIBUTING.md).
