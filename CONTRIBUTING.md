# Contributing to rever-browser

Thanks for taking the time to contribute.

## Getting set up

```bash
./scripts/apply-rust-patches.sh   # fetch + patch the vendored crates (first run)
cargo build -p revb
cargo run -p rever -- <url>       # build and launch the app
```

By default `mozjs_sys` downloads a prebuilt SpiderMonkey static library from the `servo/mozjs` GitHub releases. To compile the JS engine from source instead, set `MOZJS_FROM_SOURCE=1` for every build (the first build takes much longer):

```bash
MOZJS_FROM_SOURCE=1 cargo build -p rever
```

`apply-rust-patches.sh` checks every crate it downloads against the sha256 in `patches/SHA256SUMS`. The Python packages SpiderMonkey's configure step installs are pinned in `scripts/mozjs-python-constraints.txt`. pip and uv split `PIP_CONSTRAINT` and `UV_CONSTRAINT` on spaces, so the checkout path must not contain a space, or the pin is silently dropped.

`rust-toolchain.toml` pins Rust 1.100.0. Run `rustup toolchain install` in the repo once to install it.

See `CLAUDE.md` for the architecture overview (crates, engine tap, control socket) before touching `crates/rever/` or the `crates/rever-tools-*` crates.

### Faster local builds (optional)

The debug build compiles vendored Servo once and relinks a ~250 MB `rever` binary on every change, so link time dominates the common "touch one line, rebuild" loop.

- **Linker:** on macOS this is already handled. Xcode 16+/Command Line Tools ship Apple's modern `ld` (reports `PROJECT:ld-1230.x` or newer) as the default linker, and it links the binary in parallel. No config needed; there is nothing to install. On older toolchains, update Command Line Tools rather than wiring up a third-party linker.
- **sccache (recommended):** caches compiled crates (including all of Servo) and reuses them across worktrees and branches, so a clean build after `cargo clean` or in a fresh worktree is a cache hit instead of a from-scratch Servo compile.

  ```bash
  brew install sccache                 # one time
  export RUSTC_WRAPPER=sccache         # add to your shell profile to keep it on
  sccache --show-stats                 # confirm cache hits
  ```

  It is opt-in on purpose: nothing in the repo requires it, so a machine without `sccache` and CI are unaffected. sccache's cache is global (`~/Library/Caches/Mozilla.sccache`), which is what makes the cross-worktree reuse work.

## Before opening a PR

```bash
cargo test --workspace   # every crate's unit tests
cargo build -p rever     # the app itself compiles
```

Both must pass. If your change touches a browser tool (revb commands, the engine tap, snapshot/click/type), see `docs/agent-testing.md` for how to exercise it against `test-fixtures/` — don't rely on unit tests alone for that surface.

### Changing the Red Team scan

`crates/scan-bench` is the workbench for the scan. It runs the app's scan on a fixture with planted weaknesses and scores what the scan found. Run it before and after a change and compare the two tables:

```bash
cargo run -p scan-bench -- list
cargo run -p scan-bench -- run shop-demo --label before   # a real scan: it spends model tokens
cargo run -p scan-bench -- run shop-demo --fake           # the pipeline only, no tokens
```

Each run writes `target/sb/<label>/result.json`. A planted weakness counts as found when a finding's text matches it (`crates/scan-bench/truth/<target>.json`).

## Commit messages

`[TAG] Short description` (≤ ~50 chars), English only. Tags: `[FEAT]` `[MODIFY]` `[FIX]` `[REMOVE]` `[REFACTOR]` `[STYLE]` `[DOCS]` `[TEST]` `[CHORE]`.

Commit messages and PR titles must be English. CI (`commit-lang.yml`) rejects any PR whose commits or title contain Korean (Hangul). Existing Korean history stays as-is.

```
[FIX] Guard webview attach before dom-ready
```

## Pull requests

- Keep PRs scoped to one change; unrelated cleanup makes review harder.
- Describe what changed and why, and how you tested it (commands run, or revb commands for browser-facing changes).
- Link the issue it closes, if any.

## Reporting bugs / requesting features

Use the issue templates under **New Issue**. Include repro steps and environment (OS, app version) for bugs.

## Code style

Match the existing style in the file you're editing. Keep PRs surgical — don't refactor or reformat unrelated code in the same PR.

## License

By contributing, you agree your contributions are licensed under the project's [Apache-2.0](./LICENSE) license.
