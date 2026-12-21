<div align="center">

<img src="./docs/media/logo.png" alt="Rever Browser logo" width="720" />

# Rever Browser

**An agent browser built in Rust, with the Servo engine tuned for reverse engineering web APIs.**

Sign in to your sites once and leave Rever open.<br />
Your coding agent browses them through `revb` and reads the API calls behind each page.

<sub>[한국어](./README.ko.md)</sub>

<br />

<img src="./docs/media/readme/hero.png" alt="TODO: hero image description" width="1000" />

<sub>TODO: one line caption for the hero image.</sub>

</div>

## What it does

Rever is a desktop browser that records every request its tabs make. Coding agents such as Claude Code and Codex drive it through `revb`, a CLI that ships inside the app. The agent works in your signed-in session, and its answers come from the requests it saw.

You can do the same work by hand. The API Map shows every endpoint a site calls, and the Repeater resends a request until it works on its own. API Scan maps a site's API into a report. The Red Team scan checks pages for vulnerabilities, and its requests that change data only go to loopback and lab hosts or to hosts you have proven you own.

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

Each case starts with one question to the agent.

### TODO: question 1

<img src="./docs/media/readme/case-1.png" alt="TODO: case 1 image description" width="800" />

TODO: the agent's answer in one or two sentences.

### TODO: question 2

<img src="./docs/media/readme/case-2.png" alt="TODO: case 2 image description" width="800" />

TODO: the agent's answer in one or two sentences.

### TODO: question 3

<img src="./docs/media/readme/case-3.png" alt="TODO: case 3 image description" width="800" />

TODO: the agent's answer in one or two sentences.

## How it works

1. **You ask.** Ask your coding agent about a site, for example which API its search calls.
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
