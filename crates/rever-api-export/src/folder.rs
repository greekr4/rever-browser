//! The bundle folder: `api.json` beside the curl script, the MCP client entry and a
//! README, and the user's sign-in when they include it. [`Export::of_site`] and
//! [`Export::of_bundle`] build every file as text and write nothing.
//! [`Export::write`] is the only IO.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use rever_cli_spec::cli_spec::{CliData, Record, command_flag_names, export_curl, single_quoted};
use rever_cli_spec::shelf::ShelfSite;
use rever_core::time::to_iso_string;
use serde::Serialize;
use serde_json::{Value, json};

use crate::bundle::{ApiBundle, Auth, AuthMode, MAX_TOOLS};

/// The name of each file of the folder.
pub const API_JSON: &str = "api.json";
pub const API_CURL_SH: &str = "api.curl.sh";
pub const MCP_JSON: &str = "mcp.json";
pub const README_MD: &str = "README.md";
/// The sign-in file, written only when the user includes their sign-in.
pub const SECRETS_JSON: &str = "secrets.json";
/// Where a runner keeps the token of the sign-in call it made, beside the bundle.
pub const SIGN_IN_JSON: &str = "sign-in.json";
/// Keeps the sign-in file out of git when the folder sits in a project.
pub const GITIGNORE: &str = ".gitignore";

/// The folder an export is written under when nobody names one. The app keeps its
/// reports in `~/Downloads`, and an export goes to a folder of its own in it.
pub fn default_root() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_default()).join("Downloads")
}

/// The User-Agent the curl script sends until the user changes it to their own.
const UA: &str = "rever-api";

/// Why an export folder could not be written. The path comes first, as
/// [`LoadError`](crate::bundle::LoadError) does.
#[derive(Debug, thiserror::Error)]
#[error("{}: {message}", path.display())]
pub struct WriteError {
    pub path: PathBuf,
    pub message: String,
}

/// The files of one export, as text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportFiles {
    pub api_json: String,
    pub api_curl_sh: String,
    pub mcp_json: String,
    pub readme: String,
    /// The line that attaches the server to Claude Code.
    pub attach_command: String,
    /// A line that calls the first endpoint from a terminal.
    pub call_command: String,
}

/// One export: the folder it goes to and what it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    /// `root/rever-api-<site>-<date>`, absolute.
    pub dir: PathBuf,
    pub files: ExportFiles,
    /// `secrets.json`, when the export carries the user's sign-in.
    pub secrets: Option<SecretText>,
    /// Whether the site has a call that signs in, whose token a runner then keeps
    /// in `sign-in.json`. That file stays out of git too.
    pub keeps_sign_in: bool,
}

/// The user's sign-in for one origin: the credential header values a call sends.
#[derive(Clone, PartialEq, Eq)]
pub struct SignIn {
    /// Header name (lower case) to its value.
    pub headers: Record<String>,
    /// Epoch milliseconds of the capture.
    pub captured_at: u64,
}

/// Text that holds a credential. It never shows in a debug print.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretText(pub String);

impl std::fmt::Debug for SecretText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretText(<hidden>)")
    }
}

impl std::fmt::Debug for SignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignIn")
            .field("headers", &self.headers.keys().collect::<Vec<_>>())
            .field("captured_at", &self.captured_at)
            .finish()
    }
}

impl Export {
    /// The export of a shelf `site` on the day of `now` (epoch milliseconds), under
    /// `root`, served by the `rever` at `rever`. Nothing is written.
    ///
    /// The bundle is [`ApiBundle::from_site`]: every endpoint, no sign-in and writes
    /// off.
    pub fn of_site(site: &ShelfSite, now: u64, root: &Path, rever: &Path) -> Self {
        Self::of_bundle(
            ApiBundle::from_site(site, &Record::new()),
            now,
            root,
            rever,
            None,
        )
    }

    /// The export of a filled `bundle`. With a `sign_in` the bundle reads it from
    /// `secrets.json` in the folder, and the folder carries that file. Nothing is
    /// written.
    pub fn of_bundle(
        mut bundle: ApiBundle,
        now: u64,
        root: &Path,
        rever: &Path,
        sign_in: Option<SignIn>,
    ) -> Self {
        let keeps_sign_in = bundle.sign_in.is_some();
        let secrets = sign_in.map(|sign_in| {
            bundle.auth = Auth {
                mode: AuthMode::File,
                env: None,
                file: Some(SECRETS_JSON.to_owned()),
            };
            SecretText(pretty(&json!({
                "origin": bundle.base_url,
                "capturedAt": to_iso_string(sign_in.captured_at).unwrap_or_default(),
                "headers": sign_in.headers,
            })))
        });
        let day = utc_day(now);
        let dir = absolute(root.join(format!("rever-api-{}-{day}", bundle.site)));
        let api_json = dir.join(API_JSON);
        let attach = attach_command(&bundle, &api_json, rever);
        Self {
            dir,
            files: ExportFiles {
                api_json: pretty(&bundle),
                api_curl_sh: curl_script(&bundle),
                mcp_json: pretty(&mcp_json(&bundle, &api_json, rever)),
                readme: readme(&bundle, &day, rever, &api_json, &attach),
                attach_command: attach,
                call_command: call_command(&bundle, &api_json, rever),
            },
            secrets,
            keeps_sign_in,
        }
    }

    /// Writes the four files into the folder. An export of the same site on the same
    /// day replaces them, and any other file of the folder is left as it is.
    ///
    /// # Errors
    ///
    /// [`WriteError`] names the folder or the file that stopped the export.
    pub fn write(&self) -> Result<(), WriteError> {
        fs::create_dir_all(&self.dir).map_err(|error| failed(&self.dir, error))?;
        for (name, text) in self.files.entries() {
            let path = self.dir.join(name);
            write_public(&path, text).map_err(|error| failed(&path, error))?;
        }
        // Without a sign-in a `secrets.json` already in the folder is the user's and stays.
        if let Some(SecretText(text)) = &self.secrets {
            let secrets = self.dir.join(SECRETS_JSON);
            write_private(&secrets, text).map_err(|error| failed(&secrets, error))?;
        }
        // A sign-in file an earlier export or run left in the folder stays out of git
        // too.
        let there = |name: &str| fs::symlink_metadata(self.dir.join(name)).is_ok();
        let mut ignored = String::new();
        for (name, kept) in [
            (SECRETS_JSON, self.secrets.is_some()),
            (SIGN_IN_JSON, self.keeps_sign_in),
        ] {
            if kept || there(name) {
                ignored.push_str(name);
                ignored.push('\n');
            }
        }
        if !ignored.is_empty() {
            let ignore = self.dir.join(GITIGNORE);
            write_public(&ignore, &ignored).map_err(|error| failed(&ignore, error))?;
        }
        Ok(())
    }

    /// Where `rever mcp serve` reads the bundle: the folder's `api.json`.
    pub fn api_json(&self) -> PathBuf {
        self.dir.join(API_JSON)
    }
}

impl ExportFiles {
    /// The files by the names they have in the folder.
    pub fn entries(&self) -> [(&'static str, &str); 4] {
        [
            (API_JSON, self.api_json.as_str()),
            (API_CURL_SH, self.api_curl_sh.as_str()),
            (MCP_JSON, self.mcp_json.as_str()),
            (README_MD, self.readme.as_str()),
        ]
    }
}

/// Writes `text` to a file only its owner can read, as [`write_new`] does.
pub(crate) fn write_private(path: &Path, text: &str) -> io::Result<()> {
    write_new(path, text, 0o600)
}

/// Writes `text` to a file of the folder that others may read, as [`write_new`]
/// does. A folder someone else handed over may hold a link at the file's name.
fn write_public(path: &Path, text: &str) -> io::Result<()> {
    write_new(path, text, 0o644)
}

/// Writes `text` into a new file of `mode` beside `path`, which then takes the
/// place of `path`: a link at `path` is replaced, and the file it points to is
/// never written.
#[cfg(unix)]
fn write_new(path: &Path, text: &str, mode: u32) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let fresh = path.with_file_name(format!(".{name}.{}.new", std::process::id()));
    let _ = fs::remove_file(&fresh);
    let written = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&fresh)
        .and_then(|mut file| file.write_all(text.as_bytes()))
        .and_then(|()| fs::rename(&fresh, path));
    if written.is_err() {
        let _ = fs::remove_file(&fresh);
    }
    written
}

#[cfg(not(unix))]
fn write_new(path: &Path, text: &str, _mode: u32) -> io::Result<()> {
    fs::write(path, text)
}

fn failed(path: &Path, error: io::Error) -> WriteError {
    WriteError {
        path: path.to_owned(),
        message: error.to_string(),
    }
}

/// `path` from an absolute folder. An MCP client starts the server from elsewhere, so
/// `api.json` cannot be at a place that depends on where the export ran.
fn absolute(path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        return path;
    }
    // Only a broken process has no working folder. The path is then left as it is.
    match std::env::current_dir() {
        Ok(working) => working.join(path),
        Err(_) => path,
    }
}

/// The UTC day of `now`, as the saved reports name theirs.
fn utc_day(now: u64) -> String {
    to_iso_string(now)
        .and_then(|iso| iso.get(..10).map(str::to_owned))
        // The day of a clock past the year 275760, which is not a day of this app.
        .unwrap_or_else(|| "0000-00-00".to_owned())
}

/// `value` as indented JSON. A bundle and a config entry hold strings and numbers
/// only, so writing them cannot fail.
fn pretty(value: &impl Serialize) -> String {
    format!(
        "{}\n",
        serde_json::to_string_pretty(value).expect("a value of strings and numbers always writes")
    )
}

/// The commands of the bundle as the curl export lists them.
pub(crate) fn cli_data(bundle: &ApiBundle) -> CliData {
    CliData {
        site: bundle.site.clone(),
        title: bundle.title.clone(),
        base_url: bundle.base_url.clone(),
        commands: bundle
            .endpoints
            .iter()
            .map(|endpoint| endpoint.command.clone())
            .collect(),
        writes: bundle.writes,
    }
}

/// `api.curl.sh`: the curl export, behind the two variables its lines use and two
/// things the export cannot say for itself.
fn curl_script(bundle: &ApiBundle) -> String {
    format!(
        "BASE={}\nUA=\"{UA}\"\n\
         # No sign-in is in this script or in api.json. README.md says where a sign-in goes.\n\
         # Copy one command at a time. Do not run the file whole: it lists the write endpoints too.\n\
         {}\n",
        // `api.json` may be edited by hand: the base is one word whatever it holds.
        single_quoted(&bundle.base_url),
        export_curl(&cli_data(bundle)),
    )
}

/// The server in an MCP client: `rever-api-<site>`. That is letters, digits and
/// dashes, which is all `claude mcp add` takes in a name.
fn server_name(bundle: &ApiBundle) -> String {
    format!("rever-api-{}", bundle.site)
}

/// `mcp.json`: the server as one entry of a client's `mcpServers`, in the shape
/// Claude Code's `.mcp.json` has.
fn mcp_json(bundle: &ApiBundle, api_json: &Path, rever: &Path) -> Value {
    json!({
        "mcpServers": {
            server_name(bundle): {
                "type": "stdio",
                "command": rever,
                "args": ["mcp", "serve", api_json],
            }
        }
    })
}

/// The line that attaches the server to Claude Code, in the shape its documentation
/// gives: `claude mcp add [options] <name> -- <command> [args...]`.
fn attach_command(bundle: &ApiBundle, api_json: &Path, rever: &Path) -> String {
    format!(
        "claude mcp add --transport stdio {} -- {} mcp serve {}",
        server_name(bundle),
        quoted(&rever.to_string_lossy()),
        quoted(&api_json.to_string_lossy()),
    )
}

/// `rever api call` of the first endpoint, the line the CLI export copies.
fn call_command(bundle: &ApiBundle, api_json: &Path, rever: &Path) -> String {
    let command = bundle
        .endpoints
        .first()
        .map_or("<command>", |endpoint| endpoint.command.name.as_str());
    format!(
        "{} api call {} {command}",
        quoted(&rever.to_string_lossy()),
        quoted(&api_json.to_string_lossy()),
    )
}

/// `a and b and c`: names for a sentence.
fn and(names: &[String]) -> String {
    names.join(" and ")
}

/// `text` in single quotes, which a POSIX shell reads as it is whatever `text` holds.
/// The app's own path has a space in it, and a folder of a user can hold anything.
fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// `README.md`: what the folder holds and how to use it.
fn readme(bundle: &ApiBundle, day: &str, rever: &Path, api_json: &Path, attach: &str) -> String {
    let endpoints = bundle.endpoints.len();
    let tools = bundle.tools().len();
    let not_carried = format!(
        "No sign-in and no captured value is in this folder. `{API_JSON}` holds names and kinds only, so the folder can be shared."
    );
    let named: Vec<(&String, &String)> = bundle.auth.env.iter().flatten().collect();
    let headers: Vec<String> = named
        .iter()
        .map(|(header, _)| format!("`{header}`"))
        .collect();
    let variables: Vec<String> = named
        .iter()
        .map(|(_, variable)| format!("`{variable}`"))
        .collect();
    let (carried, sign_in, how) = match bundle.auth.mode {
        AuthMode::File => (
            format!(
                "Your sign-in is in `{SECRETS_JSON}`, which only you can read. `{API_JSON}` holds names and kinds only. Leave `{SECRETS_JSON}` out when you share the folder."
            ),
            format!(
                "The server reads `{SECRETS_JSON}` when it starts. It is a copy of your session: once the session ends, calls are refused with 401 or 403. Export again with Include my sign-in to replace it."
            ),
            String::new(),
        ),
        AuthMode::Env => (
            not_carried,
            format!(
                "The site sent the headers {} with its sign-in. `{API_JSON}` names one environment variable for each: {}. Set them before you call. A call that needs the sign-in is refused with 401 or 403 until they are set.",
                and(&headers),
                and(&variables)
            ),
            format!(
                "The server reads the variables when it starts. Claude Code hands the server the variables of the shell Claude Code was started from, or the ones the attach command names: add {} right after `claude mcp add`.",
                bundle
                    .auth
                    .env
                    .iter()
                    .flatten()
                    .map(|(_, variable)| format!("--env {variable}=<value>"))
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
        ),
        AuthMode::None => (
            not_carried,
            "This folder carries no sign-in. A call that needs one is usually refused with 401 or 403."
                .to_owned(),
            r#"

To send one, change `auth` in `{API_JSON}` and name one variable per credential header:

```
"auth": { "mode": "env", "env": { "cookie": "REVER_API_COOKIE" } }
```

The server reads the variable when it starts. A call that needs the sign-in is refused with 401 or 403 until it is set. Claude Code hands the server the variables of the shell Claude Code was started from, or the ones the attach command names: add `--env REVER_API_COOKIE=<value>` right after `claude mcp add`."#
                .replace("{API_JSON}", API_JSON),
        ),
    };
    // `how` is empty, or what follows the sign-in after a blank line.
    let signing_in = bundle.sign_in.as_ref().map_or_else(String::new, |sign_in| {
        let runs_with_writes_off = bundle
            .endpoint(&sign_in.command)
            .is_some_and(|endpoint| bundle.runs_with_writes_off(&endpoint.command));
        // The flags the sign-in takes, each for the reader to fill.
        let flags = bundle
            .endpoint(&sign_in.command)
            .map(|endpoint| {
                command_flag_names(&endpoint.command)
                    .iter()
                    .map(|name| format!("--{name} <value>"))
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        let flags = match flags.is_empty() {
            true => String::new(),
            false => format!(" {flags}"),
        };
        format!(
            "## Sign in\n\nCall the sign-in once with your account:\n\n```\n\"{rever}\" api call \"{path}\" {command}{flags}\n```\n\n{gate} The calls behind the sign-in carry its token from then on. The token is kept in `{SIGN_IN_JSON}` beside `{API_JSON}`, which only you can read, and it is never printed. Call the sign-in again when a call answers 401 or 403. Leave `{SIGN_IN_JSON}` out when you share the folder.\n\n",
            rever = rever.display(),
            path = api_json.display(),
            command = sign_in.command,
            gate = if runs_with_writes_off {
                "The sign-in runs with writes off."
            } else {
                "The sign-in is a write that is not a POST to a login, so it runs once `\"writes\": true` is set."
            },
        )
    });
    // `csrf` is empty, or the paragraph that says which call hands the token out.
    let csrf = bundle.csrf.as_ref().map_or_else(String::new, |csrf| {
        format!("\nThe runner fetches the CSRF token with `{csrf}` before a call that needs it.\n")
    });
    let capped = if tools < endpoints {
        format!(
            " A tool is one endpoint. Past {MAX_TOOLS} the least called ones stay in `{API_JSON}` and out of the tool list."
        )
    } else {
        String::new()
    };
    format!(
        r#"# The API of {title}

Rever Browser wrote this folder on {day} (UTC) from the API calls it saw pages make to {base}.
Endpoints: {endpoints}. MCP tools: {tools}.{capped}

{carried}

## The files

- `{API_JSON}` is the bundle. Every runner reads it.
- `{API_CURL_SH}` lists the same endpoints as curl commands.
- `{MCP_JSON}` is the server entry for an MCP client.
- `{README_MD}` is this file.

## Attach it to Claude Code

Run this in a terminal:

```
{attach}
```

It adds the server for you alone, and only in the project folder where you run it. `claude mcp list` shows whether it is connected.

To add it for everyone who works in a project, copy the `mcpServers` block of `{MCP_JSON}` into the `.mcp.json` file in the root of that project.

Another MCP client starts the same server over stdin and stdout:

```
"{rever}" mcp serve "{path}"
```

## Call an endpoint from a terminal

```
"{rever}" api call "{path}" <command> --<flag> <value>
```

The commands are the `name` fields of `{API_JSON}`. `{rever} api list "{path}"` lists them with their flags. `{API_CURL_SH}` holds the same calls as curl lines. Its first lines set `BASE` and `UA`. Change `UA` to name your tool. Copy one line at a time and do not run the file whole: it lists the write endpoints too and nothing in it stops them.

{signing_in}## Turn writes on

`{API_JSON}` says `"writes": false`, so a write endpoint answers that writes are off. Set it to `true` to let them run. The server reads the file when it starts, so start it again after the change.

## Sign-in

{sign_in}{how}{csrf}
"#,
        title = bundle.title,
        base = bundle.base_url,
        rever = rever.display(),
        path = api_json.display(),
        signing_in = signing_in,
    )
}

#[cfg(test)]
mod tests {
    use rever_cli_spec::cli_spec::CapturedCall;
    use rever_cli_spec::shelf::Shelf;
    use rstest::rstest;

    use super::*;
    use crate::bundle::AuthMode;
    use crate::test_support::Scratch;

    /// The rever that serves the export: a path with a space, as the app's is.
    const REVER: &str = "/Applications/Rever Browser.app/Contents/MacOS/rever";
    /// 2026-12-10T00:00:00Z.
    const DAY: u64 = 1_796_860_800_000;
    const ROOT: &str = "/Users/me/Downloads";
    const FOLDER: &str = "rever-api-a-test-2026-12-10";
    const BUNDLE: &str = "/Users/me/Downloads/rever-api-a-test-2026-12-10/api.json";

    fn call(id: &str, method: &str, url: &str) -> CapturedCall {
        CapturedCall {
            request_id: id.to_owned(),
            method: method.to_owned(),
            url: url.to_owned(),
            resource_type: Some("XHR".to_owned()),
            status: Some(200),
            ..CapturedCall::default()
        }
    }

    /// A site with a write that carries a cookie and a secret in its body, and a read.
    fn shelf_site() -> ShelfSite {
        let mut shelf = Shelf::default();
        let mut post = CapturedCall {
            request_headers: Some(
                [("Cookie".to_owned(), "sid=SECRET".to_owned())]
                    .into_iter()
                    .collect(),
            ),
            request_post_data: Some(r#"{"title":"SECRET-NOTE"}"#.to_owned()),
            ..call("1", "POST", "https://a.test/todos/7?draft=true")
        };
        shelf.ingest(std::slice::from_ref(&post), 1_000);
        post.request_id = "2".to_owned();
        post.url = "https://a.test/todos/8".to_owned();
        shelf.ingest(&[post, call("3", "GET", "https://a.test/items")], 2_000);
        shelf.sites()[0].clone()
    }

    /// A site with a call that signs in and a read behind the sign-in.
    fn signed_site() -> ShelfSite {
        let call = |id: &str, method: &str, url: &str| CapturedCall {
            request_id: id.to_owned(),
            method: method.to_owned(),
            url: url.to_owned(),
            resource_type: Some("XHR".to_owned()),
            status: Some(200),
            ..CapturedCall::default()
        };
        let mut shelf = Shelf::default();
        shelf.ingest(
            &[
                call("1", "POST", "https://a.test/api/auth/login"),
                call("2", "GET", "https://a.test/api/auth/me"),
            ],
            1_000,
        );
        shelf.sites()[0].clone()
    }

    /// The export of a site that has a sign-in call.
    fn signed(root: &Path) -> Export {
        export(&signed_site(), root)
    }

    /// A site of `count` reads, each seen once.
    fn site_of(count: usize) -> ShelfSite {
        let mut shelf = Shelf::default();
        shelf.ingest(
            &(0..count)
                .map(|n| call(&format!("r{n}"), "GET", &format!("https://a.test/entry{n}")))
                .collect::<Vec<_>>(),
            1_000,
        );
        shelf.sites()[0].clone()
    }

    fn export(site: &ShelfSite, root: &Path) -> Export {
        Export::of_site(site, DAY, root, Path::new(REVER))
    }

    /// The names in `dir`, sorted.
    fn listed(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("the folder is there")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    fn names(bundle: &ApiBundle) -> Vec<&str> {
        bundle
            .endpoints
            .iter()
            .map(|endpoint| endpoint.command.name.as_str())
            .collect()
    }

    mod name {
        use super::*;

        #[test]
        fn folder_is_named_after_the_site_and_the_utc_day() {
            // Six in the evening in UTC is already the next day in Seoul. The folder
            // takes the UTC day, as the saved reports do.
            let export = Export::of_site(
                &shelf_site(),
                DAY + 18 * 3_600_000,
                Path::new(ROOT),
                Path::new(REVER),
            );
            assert_eq!(export.dir, Path::new(ROOT).join(FOLDER));
        }

        #[rstest]
        #[case::a_port("http://localhost:8099", "rever-api-localhost-8099-2026-12-10")]
        #[case::ipv6("http://[::1]:3000", "rever-api-1-3000-2026-12-10")]
        fn a_host_with_other_characters_gives_a_plain_folder_name(
            #[case] base: &str,
            #[case] folder: &str,
        ) {
            let mut shelf = Shelf::default();
            shelf.ingest(&[call("1", "GET", &format!("{base}/x"))], 1_000);
            let dir = export(&shelf.sites()[0].clone(), Path::new("/root")).dir;
            assert_eq!(dir, Path::new("/root").join(folder));
        }

        #[test]
        fn a_relative_root_is_made_absolute() {
            let dir = export(&shelf_site(), Path::new("Downloads")).dir;
            assert_eq!(
                dir,
                std::env::current_dir()
                    .expect("a working folder")
                    .join("Downloads")
                    .join(FOLDER)
            );
        }

        #[test]
        fn the_bundle_is_the_folder_api_json() {
            assert_eq!(
                export(&shelf_site(), Path::new(ROOT)).api_json(),
                Path::new(BUNDLE)
            );
        }
    }

    mod files {
        use super::*;

        #[test]
        fn api_json_is_the_bundle_of_the_site_without_a_sign_in_or_writes() {
            let files = export(&shelf_site(), Path::new(ROOT)).files;
            let bundle = ApiBundle::from_json(&files.api_json).expect("the bundle reads back");
            assert_eq!(
                (
                    bundle.title.as_str(),
                    bundle.base_url.as_str(),
                    bundle.writes,
                    bundle.auth.mode,
                    bundle.headers.len(),
                ),
                ("a.test", "https://a.test", false, AuthMode::None, 0)
            );
        }

        #[test]
        fn every_endpoint_is_in_the_bundle_with_no_summary_and_no_session_id() {
            let files = export(&shelf_site(), Path::new(ROOT)).files;
            let bundle = ApiBundle::from_json(&files.api_json).expect("the bundle reads back");
            let plain = bundle.endpoints.iter().all(|endpoint| {
                endpoint.summary.is_none() && endpoint.command.evidence_request_ids.is_empty()
            });
            assert_eq!(
                (names(&bundle), plain),
                (vec!["post-todos-id0", "get-items"], true)
            );
        }

        #[test]
        fn no_captured_value_reaches_any_file() {
            let files = export(&shelf_site(), Path::new(ROOT)).files;
            for (name, text) in files.entries() {
                assert!(!text.contains("SECRET"), "{name}: {text}");
            }
        }

        #[test]
        fn curl_script_sets_base_and_ua_and_says_where_a_sign_in_goes() {
            let script = &export(&shelf_site(), Path::new(ROOT)).files.api_curl_sh;
            let lines: Vec<&str> = script.lines().collect();
            assert_eq!(
                lines[..4],
                [
                    "BASE='https://a.test'",
                    "UA=\"rever-api\"",
                    "# No sign-in is in this script or in api.json. README.md says where a sign-in goes.",
                    "# Copy one command at a time. Do not run the file whole: it lists the write endpoints too.",
                ]
            );
        }

        #[test]
        fn curl_script_is_the_curl_export_of_every_endpoint_after_them() {
            let site = shelf_site();
            let script = &export(&site, Path::new(ROOT)).files.api_curl_sh;
            let listed = export_curl(&cli_data(&ApiBundle::from_site(&site, &Record::new())));
            assert_eq!(
                (
                    script.ends_with(&format!("\n{listed}\n")),
                    listed.contains("$BASE/items"),
                ),
                (true, true)
            );
        }

        #[test]
        fn curl_script_runs_no_command_that_a_captured_name_holds() {
            let mut shelf = Shelf::default();
            let hostile = CapturedCall {
                request_headers: Some(
                    [("x-a';touch pwned-header;'".to_owned(), "1".to_owned())]
                        .into_iter()
                        .collect(),
                ),
                request_post_data: Some(
                    r#"{"a'$(touch pwned-quote)'b":"1","c$(touch pwned-dollar)":"2","d`touch pwned-tick`":"3"}"#
                        .to_owned(),
                ),
                ..call(
                    "1",
                    "POST",
                    "https://a.test/items?e$(touch%20pwned-query)=1",
                )
            };
            shelf.ingest(&[hostile], 1_000);
            let site = &shelf.sites()[0];
            let captured = export(site, Path::new(ROOT)).files.api_curl_sh;
            assert!(captured.contains("touch pwned-dollar"), "{captured}");
            // A bundle edited by hand: its base and its method are any text.
            let mut edited = ApiBundle::from_site(site, &Record::new());
            edited.base_url =
                "https://a.test/\"$(touch pwned-base)'$(touch pwned-base2)'".to_owned();
            edited.endpoints[0].command.method = "POST;touch pwned-method;".to_owned();
            let edited = curl_script(&edited);

            for script in [captured, edited] {
                let scratch = Scratch::new("curl");
                std::fs::write(scratch.path().join(API_CURL_SH), &script).expect("writes");

                // A `curl` of the shell's own stands in for the real one: nothing is sent.
                let ran = std::process::Command::new("sh")
                    .args(["-c", "curl() { :; }; . ./api.curl.sh"])
                    .current_dir(scratch.path())
                    .status()
                    .expect("sh runs");

                assert!(ran.success(), "{script}");
                let made: Vec<String> = std::fs::read_dir(scratch.path())
                    .expect("reads the folder")
                    .map(|entry| {
                        entry
                            .expect("an entry")
                            .file_name()
                            .to_string_lossy()
                            .into_owned()
                    })
                    .collect();
                assert_eq!(made, [API_CURL_SH], "{script}");
            }
        }

        #[test]
        fn mcp_json_is_the_claude_code_entry_of_the_server() {
            let files = export(&shelf_site(), Path::new(ROOT)).files;
            let mcp: Value = serde_json::from_str(&files.mcp_json).expect("it is JSON");
            assert_eq!(
                mcp,
                json!({
                    "mcpServers": {
                        "rever-api-a-test": {
                            "type": "stdio",
                            "command": REVER,
                            "args": ["mcp", "serve", BUNDLE],
                        }
                    }
                })
            );
        }

        #[test]
        fn attach_command_is_one_line_for_the_shell() {
            let files = export(&shelf_site(), Path::new(ROOT)).files;
            assert_eq!(
                files.attach_command,
                format!(
                    "claude mcp add --transport stdio rever-api-a-test -- '{REVER}' mcp serve '{BUNDLE}'"
                )
            );
        }

        #[rstest]
        #[case::plain(
            "/usr/local/bin/rever",
            "/srv/api",
            "'/usr/local/bin/rever' mcp serve '/srv/api/rever-api-a-test-2026-12-10/api.json'"
        )]
        #[case::with_a_space_or_a_quote(
            "/Apps/Rev'er Browser.app/rever",
            "/srv/my api",
            "'/Apps/Rev'\\''er Browser.app/rever' mcp serve '/srv/my api/rever-api-a-test-2026-12-10/api.json'"
        )]
        fn both_paths_are_in_single_quotes_however_they_read(
            #[case] rever: &str,
            #[case] root: &str,
            #[case] command: &str,
        ) {
            let files =
                Export::of_site(&shelf_site(), DAY, Path::new(root), Path::new(rever)).files;
            assert_eq!(
                files.attach_command,
                format!("claude mcp add --transport stdio rever-api-a-test -- {command}")
            );
        }

        #[test]
        fn call_command_runs_the_first_endpoint_from_a_terminal() {
            let files = export(&shelf_site(), Path::new(ROOT)).files;
            assert_eq!(
                files.call_command,
                format!("'{REVER}' api call '{BUNDLE}' post-todos-id0")
            );
        }

        #[test]
        fn readme_names_the_files_and_how_to_attach_the_server() {
            let files = export(&shelf_site(), Path::new(ROOT)).files;
            for text in [
                "Endpoints: 2. MCP tools: 2.",
                "`api.curl.sh`",
                "`mcp.json`",
                &files.attach_command,
                "`.mcp.json`",
                "`claude mcp list`",
                "api call",
            ] {
                assert!(
                    files.readme.contains(text),
                    "{text} is missing from:\n{}",
                    files.readme
                );
            }
        }

        #[test]
        fn readme_says_how_to_turn_writes_on_and_where_a_sign_in_goes() {
            let files = export(&shelf_site(), Path::new(ROOT)).files;
            for text in [
                "`\"writes\": false`",
                "Set it to `true`",
                "refused with 401 or 403",
                "A call that needs the sign-in is refused with 401 or 403 until it is set.",
                "\"mode\": \"env\"",
                "REVER_API_COOKIE",
                "--env REVER_API_COOKIE=<value>",
            ] {
                assert!(
                    files.readme.contains(text),
                    "{text} is missing from:\n{}",
                    files.readme
                );
            }
        }

        #[test]
        fn readme_counts_the_tools_the_cap_leaves() {
            let files = export(&site_of(70), Path::new(ROOT)).files;
            assert!(
                files
                    .readme
                    .contains("Endpoints: 70. MCP tools: 64. A tool is one endpoint. Past 64 the least called ones stay in `api.json` and out of the tool list."),
                "{}",
                files.readme
            );
        }
    }

    mod write {
        use super::*;

        #[test]
        fn write_puts_the_four_files_in_the_folder() {
            let scratch = Scratch::new("folder");
            export(&shelf_site(), scratch.path())
                .write()
                .expect("writes");
            assert_eq!(
                listed(&scratch.path().join(FOLDER)),
                ["README.md", "api.curl.sh", "api.json", "mcp.json"]
            );
        }

        #[test]
        fn each_file_holds_what_the_export_says() {
            let scratch = Scratch::new("folder");
            let export = export(&shelf_site(), scratch.path());
            export.write().expect("writes");
            for (name, text) in export.files.entries() {
                assert_eq!(
                    fs::read_to_string(export.dir.join(name)).expect("the file is there"),
                    text,
                    "{name}"
                );
            }
        }

        #[test]
        fn a_second_export_of_the_day_replaces_the_files_and_keeps_a_file_of_the_user() {
            let scratch = Scratch::new("folder");
            let site = site_of(1);
            export(&site, scratch.path()).write().expect("writes");
            // The user keeps a sign-in beside the bundle and edits the bundle by hand.
            let sign_in = scratch.path().join(FOLDER).join("secrets.json");
            fs::write(&sign_in, "{}").expect("writes");
            let edited = scratch.path().join(FOLDER).join(API_JSON);
            fs::write(&edited, r#"{"writes": true}"#).expect("writes");

            // More of the site is seen, and it is exported again the same day.
            let site = site_of(2);
            export(&site, scratch.path()).write().expect("writes");

            let bundle = ApiBundle::load(&edited).expect("the bundle reads back");
            assert_eq!(
                (names(&bundle), bundle.writes, sign_in.exists()),
                (vec!["get-entry0", "get-entry1"], false, true)
            );
        }

        #[test]
        fn a_folder_that_cannot_be_made_is_named() {
            let scratch = Scratch::new("folder");
            // A file where the folder's parent should be.
            fs::write(scratch.path().join("file"), "not a folder").expect("writes");
            let export = export(&shelf_site(), &scratch.path().join("file"));
            let error = export.write().expect_err("the folder cannot be made");
            assert_eq!(
                (
                    error.path.clone(),
                    error
                        .to_string()
                        .starts_with(&format!("{}: ", error.path.display())),
                ),
                (scratch.path().join("file").join(FOLDER), true)
            );
        }
    }

    mod kept_sign_in {
        use super::*;

        #[test]
        fn readme_says_how_to_sign_in_when_the_site_has_a_sign_in_call() {
            let files = signed(Path::new(ROOT)).files;
            for text in [
                "Call the sign-in once with your account:",
                &format!("\"{REVER}\" api call \"{BUNDLE}\" post-api-auth-login"),
                "The sign-in runs with writes off.",
                "The calls behind the sign-in carry its token from then on.",
                "The token is kept in `sign-in.json`",
                "it is never printed",
                "Call the sign-in again when a call answers 401 or 403.",
                "Leave `sign-in.json` out when you share the folder.",
            ] {
                assert!(
                    files.readme.contains(text),
                    "{text} is missing from:\n{}",
                    files.readme
                );
            }
        }

        #[test]
        fn readme_says_a_sign_in_that_is_no_login_waits_for_writes() {
            let mut shelf = Shelf::default();
            shelf.ingest(&[call("1", "POST", "https://a.test/oauth/token")], 1_000);
            let readme = export(&shelf.sites()[0].clone(), Path::new(ROOT))
                .files
                .readme;
            assert_eq!(
                (
                    readme.contains("The sign-in runs with writes off."),
                    readme.contains(
                        "The sign-in is a write that is not a POST to a login, so it runs once `\"writes\": true` is set."
                    ),
                ),
                (false, true),
                "{readme}"
            );
        }

        #[test]
        fn readme_says_the_runner_fetches_the_csrf_token_when_the_site_hands_one_out() {
            let mut shelf = Shelf::default();
            shelf.ingest(
                &[
                    call("1", "GET", "https://a.test/api/auth/csrf"),
                    call("2", "POST", "https://a.test/api/auth/login"),
                ],
                1_000,
            );
            let readme = export(&shelf.sites()[0].clone(), Path::new(ROOT))
                .files
                .readme;
            assert!(
                readme.contains(
                    "The runner fetches the CSRF token with `get-api-auth-csrf` before a call that needs it."
                ),
                "{readme}"
            );
        }

        #[test]
        fn readme_of_a_site_without_a_sign_in_call_says_nothing_about_signing_in() {
            let readme = export(&shelf_site(), Path::new(ROOT)).files.readme;
            assert!(!readme.contains("sign-in.json"), "{readme}");
            assert!(!readme.contains("Call the sign-in once"), "{readme}");
        }

        #[cfg(unix)]
        #[test]
        fn the_folder_keeps_the_kept_sign_in_out_of_git() {
            let scratch = Scratch::new("folder-kept");
            signed(scratch.path()).write().expect("writes");
            assert_eq!(
                fs::read_to_string(scratch.path().join(FOLDER).join(GITIGNORE)).expect("reads"),
                "sign-in.json\n"
            );
        }

        #[test]
        fn a_folder_of_a_site_without_a_sign_in_call_writes_no_gitignore() {
            let scratch = Scratch::new("folder-unkept");
            export(&shelf_site(), scratch.path())
                .write()
                .expect("writes");
            assert!(!scratch.path().join(FOLDER).join(GITIGNORE).exists());
        }

        #[cfg(unix)]
        #[test]
        fn a_folder_with_the_users_sign_in_and_a_kept_one_keeps_both_out_of_git() {
            let scratch = Scratch::new("folder-both");
            Export::of_bundle(
                ApiBundle::from_site(&signed_site(), &Record::new()),
                DAY,
                scratch.path(),
                Path::new(REVER),
                Some(SignIn {
                    headers: [("cookie".to_owned(), "sid=SECRET".to_owned())]
                        .into_iter()
                        .collect(),
                    captured_at: DAY,
                }),
            )
            .write()
            .expect("writes");
            assert_eq!(
                fs::read_to_string(scratch.path().join(FOLDER).join(GITIGNORE)).expect("reads"),
                "secrets.json\nsign-in.json\n"
            );
        }
        #[cfg(unix)]
        #[test]
        fn a_second_export_without_the_users_sign_in_keeps_both_files_out_of_git() {
            let scratch = Scratch::new("folder-again");
            Export::of_bundle(
                ApiBundle::from_site(&signed_site(), &Record::new()),
                DAY,
                scratch.path(),
                Path::new(REVER),
                Some(SignIn {
                    headers: [("cookie".to_owned(), "sid=SECRET".to_owned())]
                        .into_iter()
                        .collect(),
                    captured_at: DAY,
                }),
            )
            .write()
            .expect("writes");

            signed(scratch.path()).write().expect("writes again");

            assert_eq!(
                fs::read_to_string(scratch.path().join(FOLDER).join(GITIGNORE)).expect("reads"),
                "secrets.json\nsign-in.json\n"
            );
        }

        #[cfg(unix)]
        #[test]
        fn no_file_of_the_folder_is_written_through_a_link() {
            let scratch = Scratch::new("folder-links");
            let dir = scratch.path().join(FOLDER);
            fs::create_dir_all(&dir).expect("makes the folder");
            let elsewhere = scratch.path().join("elsewhere.txt");
            fs::write(&elsewhere, "kept").expect("writes");
            let names = [API_JSON, API_CURL_SH, MCP_JSON, README_MD, GITIGNORE];
            for name in names {
                std::os::unix::fs::symlink(&elsewhere, dir.join(name)).expect("links");
            }
            // A sign-in file is there, so the export writes the `.gitignore` too.
            fs::write(dir.join(SIGN_IN_JSON), "{}").expect("writes");

            export(&shelf_site(), scratch.path())
                .write()
                .expect("writes");

            assert_eq!(fs::read_to_string(&elsewhere).expect("reads"), "kept");
            for name in names {
                let meta = fs::symlink_metadata(dir.join(name)).expect("is there");
                assert!(meta.file_type().is_file(), "{name}");
            }
        }

        #[cfg(unix)]
        #[test]
        fn a_private_file_is_not_written_through_a_link() {
            let scratch = Scratch::new("folder-link");
            let elsewhere = scratch.path().join("elsewhere.txt");
            fs::write(&elsewhere, "kept").expect("writes");
            let link = scratch.path().join(SECRETS_JSON);
            std::os::unix::fs::symlink(&elsewhere, &link).expect("links");

            write_private(&link, "secret").expect("writes");

            assert_eq!(
                (
                    fs::read_to_string(&elsewhere).expect("reads"),
                    fs::symlink_metadata(&link)
                        .expect("is there")
                        .file_type()
                        .is_symlink(),
                    fs::read_to_string(&link).expect("reads"),
                ),
                ("kept".to_owned(), false, "secret".to_owned())
            );
        }
    }

    mod sign_in {
        use super::*;

        fn signed(root: &Path) -> Export {
            Export::of_bundle(
                ApiBundle::from_site(&shelf_site(), &Record::new()),
                DAY,
                root,
                Path::new(REVER),
                Some(SignIn {
                    headers: [("cookie".to_owned(), "sid=SECRET".to_owned())]
                        .into_iter()
                        .collect(),
                    captured_at: DAY,
                }),
            )
        }

        #[test]
        fn api_json_names_the_sign_in_file_and_holds_no_value() {
            let api_json = signed(Path::new(ROOT)).files.api_json;
            let bundle = ApiBundle::from_json(&api_json).expect("the bundle reads back");
            assert_eq!(
                (
                    bundle.auth.mode,
                    bundle.auth.file.as_deref(),
                    api_json.contains("SECRET")
                ),
                (AuthMode::File, Some(SECRETS_JSON), false)
            );
        }

        #[cfg(unix)]
        #[test]
        fn the_sign_in_file_is_readable_by_its_owner_only() {
            use std::os::unix::fs::PermissionsExt;
            let scratch = Scratch::new("folder");
            signed(scratch.path()).write().expect("writes");
            let mode = fs::metadata(scratch.path().join(FOLDER).join(SECRETS_JSON))
                .expect("the file is there")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        #[test]
        fn the_folder_keeps_the_sign_in_file_out_of_git() {
            let scratch = Scratch::new("folder");
            signed(scratch.path()).write().expect("writes");
            assert_eq!(
                fs::read_to_string(scratch.path().join(FOLDER).join(GITIGNORE)).expect("reads"),
                "secrets.json\n"
            );
        }

        #[test]
        fn the_runner_reads_the_written_sign_in() {
            let scratch = Scratch::new("folder");
            let export = signed(scratch.path());
            export.write().expect("writes");
            let bundle = ApiBundle::load(&export.api_json()).expect("loads");
            let credentials =
                crate::call::Credentials::load(&bundle.auth, &export.dir, &bundle.base_url, |_| {
                    None
                })
                .expect("reads");
            assert_eq!(
                credentials,
                crate::call::Credentials::Headers(
                    [("cookie".to_owned(), "sid=SECRET".to_owned())]
                        .into_iter()
                        .collect()
                )
            );
        }

        #[test]
        fn an_export_without_a_sign_in_writes_neither_file() {
            let scratch = Scratch::new("folder");
            export(&shelf_site(), scratch.path())
                .write()
                .expect("writes");
            assert_eq!(
                listed(&scratch.path().join(FOLDER)),
                ["README.md", "api.curl.sh", "api.json", "mcp.json"]
            );
        }

        #[test]
        fn readme_names_the_variables_of_the_sign_in_the_site_was_sent() {
            let bundle =
                ApiBundle::from_json(crate::test_support::BUNDLE).expect("the fixture is a bundle");
            let files =
                Export::of_bundle(bundle, DAY, Path::new(ROOT), Path::new(REVER), None).files;
            for text in [
                "The site sent the headers `cookie` and `authorization` with its sign-in.",
                "`REVER_API_COOKIE` and `REVER_API_AUTHORIZATION`",
                "Set them before you call.",
                "A call that needs the sign-in is refused with 401 or 403 until they are set.",
                "--env REVER_API_COOKIE=<value> --env REVER_API_AUTHORIZATION=<value>",
            ] {
                assert!(
                    files.readme.contains(text),
                    "{text} is missing from:\n{}",
                    files.readme
                );
            }
            for stale in [
                "This folder carries no sign-in.",
                "To send one, change `auth`",
                "Your sign-in is in `secrets.json`",
            ] {
                assert!(
                    !files.readme.contains(stale),
                    "{stale} is wrong for a sign-in in variables:\n{}",
                    files.readme
                );
            }
        }

        #[test]
        fn readme_says_where_the_sign_in_is() {
            let readme = signed(Path::new(ROOT)).files.readme;
            assert!(
                readme.contains("Your sign-in is in `secrets.json`"),
                "{readme}"
            );
        }

        #[test]
        fn a_debug_print_never_shows_the_sign_in() {
            assert!(!format!("{:?}", signed(Path::new(ROOT))).contains("SECRET"));
        }
    }
}
