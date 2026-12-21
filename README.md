<div align="center">

### An agent browser built in Rust, with the Servo engine tuned for reverse engineering web APIs

[한국어](./README.ko.md)

<!-- demo video -->

</div>

Sign in to your sites once and leave Rever open. Coding agents such as Claude Code and Codex browse those sites through `revb` and read the API calls each page makes.

## Install

1. Download the dmg from the [latest release](https://github.com/greekr4/rever-browser/releases/latest), open it and drag the app to Applications.
2. The app is signed with a Developer ID but not notarized yet, so macOS blocks the first launch. Open the app once and click **Done**. Then go to **System Settings > Privacy & Security**, click **Open Anyway** next to the message about Rever Browser and confirm with your password.
3. Install the CLI and the skill:

   ```bash
   "/Applications/Rever Browser.app/Contents/MacOS/revb" install
   ```

   This links `~/.local/bin/revb` to the app's CLI and writes the `rever` skill to `~/.claude/skills`, and to `~/.codex/skills` when Codex is installed. A skill folder revb did not write is moved to `skills-backup/rever-<date>` first. `revb uninstall` removes only what `revb install` wrote.
4. Sign in to your sites inside Rever. Then ask your agent to use Rever.

If Rever is not running, `revb` starts it. Run `revb upgrade` yourself when a new release is out.

## In Rever

With you at the controls, Rever's own tools do the whole job.

- **Capture.** Every request and WebSocket message a tab makes is recorded.
- **API Map.** Every endpoint a site calls shows up on one map.
- **Code analysis.** Search and deobfuscate JavaScript bundles. Recover source maps and decompile WASM. Hook Web Crypto to catch keys and signatures as they are used.
- **Repeater.** Resend a captured request with the tab's cookies and change it until it works on its own. Export it as a CLI command or Python code.
- **API Scan.** Visits a site's pages and maps the API they call into a report.
- **Red Team scan.** Signs up with a throwaway account when the site has a login wall, then checks pages in parallel and writes a findings report. Requests that change data only go to loopback and lab hosts, or to hosts you have proven you own.
- **Profiles.** Each profile keeps its own cookies. You can bring a signed-in session over from Chrome and other Chromium browsers.

The scans run Claude Code workers, so they need `claude` on your PATH. Install `webcrack` for JavaScript deobfuscation.

## Agents through revb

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
