//! The bundle folder holds `api.json`, a curl script, an OpenAPI document, a CLI guide,
//! and optionally a private sign-in file. [`Export::of_site`] and
//! [`Export::of_bundle`] build every file as text and write nothing.
//! [`Export::write`] is the only IO.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use rever_cli_spec::cli_spec::{CliData, Record, command_flag_names, export_curl, single_quoted};
use rever_cli_spec::shelf::{MAX_ENDPOINTS, ShelfSite};
use rever_core::time::to_iso_string;
use serde::Serialize;
use serde_json::{Value, json};

use crate::bundle::{ApiBundle, Auth, AuthMode, SentWith, USER_AGENT, credentials_sent};
use crate::openapi::openapi;

/// The name of each file of the folder.
pub const API_JSON: &str = "api.json";
pub const API_CURL_SH: &str = "api.curl.sh";
pub const OPENAPI_JSON: &str = "openapi.json";
pub const README_MD: &str = "README.md";
/// The `api.json` that was in the folder before an export wrote another one.
pub const API_PREVIOUS_JSON: &str = "api.previous.json";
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
    pub openapi_json: String,
    pub readme: String,
    /// The line that lists the commands and their flags.
    pub list_command: String,
    /// A line that calls the first endpoint from a terminal.
    pub call_command: String,
    /// The line that compares the older `api.json` of the folder with this one.
    pub diff_command: String,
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

/// What an export says of calls whose body Rever released under memory pressure:
/// nothing when there were none.
pub fn released_note(released: usize) -> String {
    if released == 0 {
        return String::new();
    }
    format!(
        "{released} captured call(s) of this site had their response body released when the system ran low on memory, so the answer shape of those calls is not in api.json. Capture them again to add it."
    )
}

/// What an export says of a site whose shelf dropped endpoints to stay within the number
/// the app keeps: nothing when it dropped none.
pub fn dropped_note(dropped: u32) -> String {
    if dropped == 0 {
        return String::new();
    }
    format!(
        "The app keeps {MAX_ENDPOINTS} endpoints of a site. It dropped one {dropped} time(s) to stay within that, so this export does not have every endpoint the app saw."
    )
}

impl Export {
    /// Say in the README that `released` calls of the site lost their body to memory
    /// pressure ([`released_note`]). Nothing changes when there were none.
    pub fn note_released(&mut self, released: usize) {
        let note = released_note(released);
        if !note.is_empty() {
            self.files
                .readme
                .push_str(&format!("\n## Missing answers\n\n{note}\n"));
        }
    }

    /// The export of a shelf `site` on the day of `now` (epoch milliseconds), under
    /// `root`, with CLI examples using `rever`. `generator` signs it (`rever 0.3.9`), so
    /// that `rever api diff` knows what it can say. Nothing is written.
    ///
    /// The bundle is [`ApiBundle::from_site`]: every endpoint, no sign-in and writes
    /// off.
    pub fn of_site(
        site: &ShelfSite,
        generator: String,
        now: u64,
        root: &Path,
        rever: &Path,
    ) -> Self {
        Self::of_bundle(
            ApiBundle {
                generator,
                ..ApiBundle::from_site(site, &Record::new())
            },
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
        // `api.json` names the User-Agent the curl script and a call send.
        if !bundle
            .headers
            .keys()
            .any(|name| name.eq_ignore_ascii_case("user-agent"))
        {
            bundle
                .headers
                .insert("user-agent".to_owned(), USER_AGENT.to_owned());
        }
        // `openapi.json` names the headers of the sign-in, also of one that goes to a file.
        let mut named = bundle.clone();
        if let Some(sign_in) = &sign_in {
            let filed = Auth::from_env(credentials_sent([(None, &sign_in.headers)]));
            let env = named.auth.env.get_or_insert_default();
            env.extend(filed.env.into_iter().flatten());
        }
        let openapi_json = pretty(&openapi(&named));
        let secrets = sign_in.map(|sign_in| {
            bundle.auth = Auth {
                mode: AuthMode::File,
                file: Some(SECRETS_JSON.to_owned()),
                ..Auth::default()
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
        let list_command = format!(
            "{} api list {}",
            single_quoted(&rever.to_string_lossy()),
            single_quoted(&api_json.to_string_lossy())
        );
        let call_command = call_command(&bundle, &api_json, rever);
        let diff_command = format!(
            "{} api diff {} {}",
            single_quoted(&rever.to_string_lossy()),
            single_quoted(&dir.join(API_PREVIOUS_JSON).to_string_lossy()),
            single_quoted(&api_json.to_string_lossy())
        );
        Self {
            dir,
            files: ExportFiles {
                api_json: pretty(&bundle),
                api_curl_sh: curl_script(&bundle),
                openapi_json,
                readme: readme(
                    &bundle,
                    &day,
                    rever,
                    &api_json,
                    &list_command,
                    &call_command,
                ),
                list_command,
                call_command,
                diff_command,
            },
            secrets,
            keeps_sign_in,
        }
    }

    /// Writes the CLI files into the folder. An export of the same site on the same
    /// day replaces them, and any other file of the folder is left as it is. An older
    /// `api.json` that says something else is kept as `api.previous.json`, and the
    /// README then shows how to compare the two.
    ///
    /// # Errors
    ///
    /// [`WriteError`] names the folder or the file that stopped the export.
    pub fn write(&self) -> Result<(), WriteError> {
        fs::create_dir_all(&self.dir).map_err(|error| failed(&self.dir, error))?;
        let older = self.dir.join(API_PREVIOUS_JSON);
        self.keep_older(&older)
            .map_err(|error| failed(&older, error))?;
        let mut files = self.files.clone();
        if is_file(&older) {
            files.readme.push_str(&compare_note(&files.diff_command));
        }
        for (name, text) in files.entries() {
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

    /// Keeps the `api.json` of the folder as `older` when it is not what this export
    /// writes, in place of the one kept before. One that only counts other calls is not
    /// kept: one more click on the site would push out the export from before a release.
    /// It is copied, so an export that fails after this leaves an `api.json` in the
    /// folder. A link is not kept: the export replaces it and not what it points to.
    fn keep_older(&self, older: &Path) -> io::Result<()> {
        let there = self.api_json();
        if !is_file(&there) {
            return Ok(());
        }
        match fs::read(&there) {
            Ok(text) if uncounted(&text) == uncounted(self.files.api_json.as_bytes()) => Ok(()),
            Ok(_) => replace(older, |fresh| fs::copy(&there, fresh).map(|_| ())),
            // A file nobody may read cannot be copied, and it does not stop the export.
            Err(_) => fs::rename(&there, older),
        }
    }

    /// The path to the exported bundle.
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
            (OPENAPI_JSON, self.openapi_json.as_str()),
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

/// Writes `text` into a file of `mode` that takes the place of `path` ([`replace`]).
#[cfg(unix)]
fn write_new(path: &Path, text: &str, mode: u32) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    replace(path, |fresh| {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(fresh)
            .and_then(|mut file| file.write_all(text.as_bytes()))
    })
}

/// What others may not read gets an access list for the user alone.
#[cfg(windows)]
fn write_new(path: &Path, text: &str, mode: u32) -> io::Result<()> {
    use std::io::Write;
    replace(path, |fresh| {
        let file = if mode == 0o600 {
            rever_core::windows_rights::new_private_file(fresh)
        } else {
            fs::File::create_new(fresh)
        };
        file.and_then(|mut file| file.write_all(text.as_bytes()))
    })
}

/// The bundle in `api_json` without what one more call changes: how often each endpoint was
/// called, how many messages went over it, how many endpoints the app dropped, and whether
/// every signed-in call had a header. Nor the version that wrote it. `None` when it is no JSON.
fn uncounted(api_json: &[u8]) -> Option<Value> {
    let mut bundle: Value = serde_json::from_slice(api_json).ok()?;
    if let Some(fields) = bundle.as_object_mut() {
        fields.remove("droppedEndpoints");
        fields.remove("generator");
    }
    if let Some(auth) = bundle.get_mut("auth").and_then(Value::as_object_mut) {
        auth.remove("sent");
    }
    let endpoints = bundle.get_mut("endpoints").and_then(Value::as_array_mut);
    for endpoint in endpoints.into_iter().flatten() {
        let Some(calls) = endpoint.get_mut("calls").map(Value::take) else {
            continue;
        };
        // The description of a command says the number once more.
        if let Some(Value::String(desc)) = endpoint.pointer_mut("/command/desc") {
            *desc = desc.replacen(&format!(" {calls} time(s)"), "", 1);
        }
        for count in ["/command/messages/sent", "/command/messages/received"] {
            if let Some(count) = endpoint.pointer_mut(count) {
                *count = Value::Null;
            }
        }
    }
    Some(bundle)
}

/// Has `make` write a new file beside `path`, which then takes the place of `path`: a
/// link at `path` is replaced, and the file it points to is never written.
fn replace(path: &Path, make: impl FnOnce(&Path) -> io::Result<()>) -> io::Result<()> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let fresh = path.with_file_name(format!(".{name}.{}.new", std::process::id()));
    let _ = fs::remove_file(&fresh);
    let written = make(&fresh).and_then(|()| fs::rename(&fresh, path));
    if written.is_err() {
        let _ = fs::remove_file(&fresh);
    }
    written
}

/// Whether `path` is a file itself, and not a link to one.
fn is_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
}

fn failed(path: &Path, error: io::Error) -> WriteError {
    WriteError {
        path: path.to_owned(),
        message: error.to_string(),
    }
}

/// Copied commands must work outside the export directory.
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
        "BASE={}\nUA={}\n\
         # No sign-in is in this script or in api.json. README.md says where a sign-in goes.\n\
         # Copy one command at a time. Do not run the file whole: it lists the write endpoints too.\n\
         {}\n",
        // `api.json` may be edited by hand: the base is one word whatever it holds.
        single_quoted(&bundle.base_url),
        single_quoted(user_agent(bundle)),
        export_curl(&cli_data(bundle)),
    )
}

/// The User-Agent `bundle` names, or [`USER_AGENT`].
fn user_agent(bundle: &ApiBundle) -> &str {
    bundle
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
        .map_or(USER_AGENT, |(_, value)| value.as_str())
}

/// `rever api call` of the first endpoint it can call, the line the CLI export copies.
fn call_command(bundle: &ApiBundle, api_json: &Path, rever: &Path) -> String {
    let command = bundle
        .endpoints
        .iter()
        .find(|endpoint| endpoint.not_callable().is_none())
        .map_or("<command>", |endpoint| endpoint.command.name.as_str());
    format!(
        "{} api call {} {command}",
        single_quoted(&rever.to_string_lossy()),
        single_quoted(&api_json.to_string_lossy()),
    )
}

/// `a and b and c`: names for a sentence.
fn and(names: &[String]) -> String {
    names.join(" and ")
}

/// What the README says of the headers of the sign-in: which the calls need, as far as the
/// capture tells. All of them are to be set where it does not know it of each, as in a
/// bundle of an older rever.
fn what_is_enough(auth: &Auth) -> String {
    let named = |with: SentWith| -> Vec<String> {
        let headers = auth.sent_with(with).into_iter();
        headers.map(|header| format!("`{header}`")).collect()
    };
    let (every, part) = (named(SentWith::Every), named(SentWith::Part));
    const SET_ALL: &str = "Set them before you call. A call that needs the sign-in is refused with 401 or 403 until they are set.";
    if every.len() + part.len() != auth.env.iter().flatten().count() {
        return format!(" {SET_ALL}");
    }
    if part.is_empty() {
        let had = match every.len() {
            1 => "it",
            _ => "all of them",
        };
        return format!(" Every signed-in call of the capture had {had}. {SET_ALL}");
    }
    let had = match every.is_empty() {
        true => "None of them went with every signed-in call of the capture".to_owned(),
        false => format!(
            "Every signed-in call of the capture had {}, and only some had {}",
            and(&every),
            and(&part)
        ),
    };
    format!(
        " {had}, so a part of them is enough for the other calls. `rever api call` sends the ones that are set and names each one that is not. A call that needs one of those is refused with 401 or 403."
    )
}

/// What the README of a folder with an older `api.json` says of it.
fn compare_note(diff_command: &str) -> String {
    format!(
        "\n## What changed\n\n`{API_PREVIOUS_JSON}` is the `{API_JSON}` this folder had before. Compare the two:\n\n```sh\n{diff_command}\n```\n\nIt lists the endpoints that are new, changed or no longer in the export, and ends with exit code 1 when there are any. The app adds to what it saw before, so a flag that is gone shows only between the exports of two HAR files, and a flag of the app only gains types. The next export that differs in more than how many calls and endpoints the app counted takes the place of `{API_PREVIOUS_JSON}`: copy a file you want to compare with later.\n"
    )
}

/// `README.md`: what the folder holds and how to use it.
fn readme(
    bundle: &ApiBundle,
    day: &str,
    rever: &Path,
    api_json: &Path,
    list: &str,
    call: &str,
) -> String {
    let endpoints = bundle.endpoints.len();
    let dropped = match dropped_note(bundle.dropped_endpoints) {
        note if note.is_empty() => note,
        note => format!(" {note}"),
    };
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
                "The CLI reads `{SECRETS_JSON}` on each call. Export again with Include my sign-in when the session expires."
            ),
            String::new(),
        ),
        AuthMode::Env => (
            not_carried,
            format!(
                "The site sent the headers {} with its sign-in. `{API_JSON}` names one environment variable for each: {}.{}",
                and(&headers),
                and(&variables),
                what_is_enough(&bundle.auth)
            ),
            String::new(),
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

A call that needs the sign-in is refused with 401 or 403 until it is set."#
                .replace("{API_JSON}", API_JSON),
        ),
    };
    // `how` is empty, or what follows the sign-in after a blank line.
    let signing_in = bundle.sign_in.as_ref().map_or_else(String::new, |sign_in| {
        let runs_with_writes_off = bundle
            .endpoint(&sign_in.command)
            .is_some_and(|endpoint| bundle.runs_with_writes_off(&endpoint.command));
        // The flags the sign-in takes, each for the reader to fill. One call sends one body.
        let flags = bundle
            .endpoint(&sign_in.command)
            .map(|endpoint| {
                let mut command = endpoint.command.clone();
                if let Some(body) = &mut command.body
                    && body.json.is_some()
                {
                    body.form = None;
                }
                command_flag_names(&command)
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
            "## Sign in\n\nCall the sign-in once with your account:\n\n```\n{rever} api call {path} {command}{flags}\n```\n\n{gate} The calls behind the sign-in carry its token and its cookies from then on. They are kept in `{SIGN_IN_JSON}` beside `{API_JSON}`, which only you can read, and are never printed. Call the sign-in again when a call answers 401 or 403. Leave `{SIGN_IN_JSON}` out when you share the folder.\n\n",
            rever = single_quoted(&rever.to_string_lossy()),
            path = single_quoted(&api_json.to_string_lossy()),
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
    let listed_only = match bundle.endpoints.iter().any(|e| e.not_callable().is_some()) {
        true => format!(
            "\nSome of the calls are listed only. `rever api call` opens no WebSocket and no event stream that stays open, and it sends no multipart form. `{API_JSON}` says what the capture saw of the messages.\n"
        ),
        false => String::new(),
    };
    format!(
        r#"# The API of {title}

Rever Browser wrote this folder on {day} (UTC) from the API calls it saw pages make to {base}.
Endpoints: {endpoints}.{dropped}

{carried}

## Use the CLI

List commands and flags, then adapt the example to the command you want.

```sh
{list}
{call}
```

A call prints the body of the answer on stdout, so it can go into `jq`, and the status on stderr. Its exit code is 0 for a 2xx or 3xx answer, 1 for a refusal, no answer or a body that was cut or is no text, and 2 for a call that was not sent: a wrong one, or no connection to the site. In front of the command name, `--fields name,price` keeps only these names of a JSON answer and `--limit 10` the first entries of its lists.

`{API_JSON}` describes the commands. `{API_CURL_SH}` shows curl examples.
Review each line individually because the script includes writes.
`{OPENAPI_JSON}` describes the same API as OpenAPI 3.1. Import it into Postman, Insomnia or another API tool.
{listed_only}
## Check it later

```sh
{check}
```

It asks the commands that read, one after the other, and says which of them no longer answer as this export says. It never sends a command that this export marks as a write, and it leaves out what it can recognize as one by a word in the address or an input, such as delete or archive. It cannot recognize all of them. `--only <command>` asks a single command. Reads that are sent with POST and downloads are left out too, and it names them. A command that needs an input takes it from a file of yours: `--values values.json`, with `{{"<command>": {{"<flag>": "<value>"}}}}` in it. That file holds real values, so keep it out of this folder. A timer needs the variables of the sign-in too, if this export names any.

{signing_in}## Turn writes on

`{API_JSON}` defaults to `"writes": false`. Set it to `true` only if you intend to send writes.

## Sign-in

{sign_in}{how}{csrf}
"#,
        title = bundle.title,
        base = bundle.base_url,
        check = format_args!(
            "{} api check {}",
            single_quoted(&rever.to_string_lossy()),
            single_quoted(&api_json.to_string_lossy())
        ),
        signing_in = signing_in,
    )
}

#[cfg(test)]
mod tests {
    use rever_cli_spec::cli_spec::CapturedCall;
    use rever_cli_spec::messages::Messages;
    use rever_cli_spec::shelf::Shelf;
    use rever_core::call_kind::CallKind;
    use rstest::rstest;

    use super::*;
    use crate::bundle::AuthMode;
    use crate::test_support::Scratch;

    /// The app path contains a space.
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

    #[test]
    fn an_open_connection_is_exported_with_its_kind_and_not_as_the_example() {
        let mut socket = call("1", "GET", "https://a.test/live");
        socket.kind = CallKind::WebSocket;
        let mut stream = call("2", "GET", "https://a.test/news");
        (stream.kind, stream.status) = (CallKind::EventStream, None);
        let mut shelf = Shelf::default();
        shelf.ingest(&[socket, stream, call("3", "GET", "https://a.test/v1")], 1);
        let mut messages = Messages {
            sent: 1,
            ..Messages::default()
        };
        messages.read(true, r#"{"join":"north"}"#);
        shelf.note_messages("GET", "wss://a.test/live", Some(101), messages);
        let export = export(&shelf.sites()[0], Path::new(ROOT));
        let files = export.files;
        let api = &files.api_json;
        assert!(api.contains(r#""kind": "webSocket""#), "{api}");
        assert!(api.contains(r#""join": "string""#) && !api.contains("north"));
        assert!(files.readme.contains("stays open"));
        assert!(files.call_command.ends_with(" get-v1"));
        assert!(files.api_curl_sh.contains("curl -sS -N"));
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
        Export::of_site(site, "rever 0.3.9".to_owned(), DAY, root, Path::new(REVER))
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
        #[cfg_attr(windows, ignore = "the folder of the test is on no drive")]
        fn folder_is_named_after_the_site_and_the_utc_day() {
            // Six in the evening in UTC is already the next day in Seoul. The folder
            // takes the UTC day, as the saved reports do.
            let export = Export::of_site(
                &shelf_site(),
                String::new(),
                DAY + 18 * 3_600_000,
                Path::new(ROOT),
                Path::new(REVER),
            );
            assert_eq!(export.dir, Path::new(ROOT).join(FOLDER));
        }

        #[rstest]
        #[case::a_port("http://localhost:8099", "rever-api-localhost-8099-2026-12-10")]
        #[case::ipv6("http://[::1]:3000", "rever-api-1-3000-2026-12-10")]
        #[cfg_attr(windows, ignore = "the folder of the test is on no drive")]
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
        #[cfg_attr(windows, ignore = "the folder of the test is on no drive")]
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
                    bundle.generator.as_str(),
                    bundle.base_url.as_str(),
                    bundle.writes,
                    bundle.auth.mode,
                    bundle.headers.iter().collect::<Vec<_>>(),
                ),
                (
                    "a.test",
                    "rever 0.3.9",
                    "https://a.test",
                    false,
                    AuthMode::None,
                    vec![(&"user-agent".to_owned(), &"rever-api".to_owned())]
                )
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
                    "UA='rever-api'",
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
        #[cfg_attr(windows, ignore = "the folder of the test is on no drive")]
        fn list_command_quotes_paths_for_the_shell() {
            let files = export(&shelf_site(), Path::new(ROOT)).files;
            assert_eq!(files.list_command, format!("'{REVER}' api list '{BUNDLE}'"));
        }

        #[test]
        #[cfg_attr(windows, ignore = "the folder of the test is on no drive")]
        fn call_command_runs_the_first_endpoint_from_a_terminal() {
            let files = export(&shelf_site(), Path::new(ROOT)).files;
            assert_eq!(
                files.call_command,
                format!("'{REVER}' api call '{BUNDLE}' post-todos-id0")
            );
        }

        #[test]
        fn readme_shows_the_cli_commands() {
            let files = export(&shelf_site(), Path::new(ROOT)).files;
            for text in [
                "Endpoints: 2.",
                "`api.curl.sh`",
                "`openapi.json` describes the same API as OpenAPI 3.1. Import it into Postman, Insomnia",
                &files.list_command,
                &files.call_command,
            ] {
                assert!(
                    files.readme.contains(text),
                    "{text} is missing from:\n{}",
                    files.readme
                );
            }
        }

        #[test]
        #[cfg_attr(windows, ignore = "the folder of the test is on no drive")]
        fn readme_says_where_an_answer_goes_and_how_to_check_it_later() {
            let files = export(&shelf_site(), Path::new(ROOT)).files;
            for text in [
                "A call prints the body of the answer on stdout",
                "and the status on stderr",
                &format!("```sh\n'{REVER}' api check '{BUNDLE}'\n```"),
                r#"with `{"<command>": {"<flag>": "<value>"}}` in it"#,
                "keep it out of this folder",
            ] {
                assert!(
                    files.readme.contains(text),
                    "{text} is missing from:\n{}",
                    files.readme
                );
            }
        }

        #[test]
        fn readme_and_api_json_say_that_the_app_dropped_endpoints() {
            let mut shelf = Shelf::default();
            for (now, range) in [(1_000, 0..200), (2_000, 200..203)] {
                let calls: Vec<CapturedCall> = range
                    .map(|n| call(&format!("r{n}"), "GET", &format!("https://a.test/entry{n}")))
                    .collect();
                shelf.ingest(&calls, now);
            }
            let files = export(&shelf.sites()[0], Path::new(ROOT)).files;
            let said = "Endpoints: 200. The app keeps 200 endpoints of a site. It dropped one 3 time(s) to stay within that,";
            assert!(files.readme.contains(said), "{}", files.readme);
            assert!(files.api_json.contains("\"droppedEndpoints\": 3"));

            let files = export(&shelf_site(), Path::new(ROOT)).files;
            assert!(!files.readme.contains("It dropped one"));
            assert!(!files.api_json.contains("droppedEndpoints"));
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
            ] {
                assert!(
                    files.readme.contains(text),
                    "{text} is missing from:\n{}",
                    files.readme
                );
            }
        }
    }

    mod write {
        use super::*;

        #[test]
        fn write_puts_only_the_cli_files_in_the_folder() {
            let scratch = Scratch::new("folder");
            export(&shelf_site(), scratch.path())
                .write()
                .expect("writes");
            assert_eq!(
                listed(&scratch.path().join(FOLDER)),
                ["README.md", "api.curl.sh", "api.json", "openapi.json"]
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
        fn a_second_export_keeps_the_older_api_json() {
            let scratch = Scratch::new("folder-older");
            let dir = scratch.path().join(FOLDER);
            let read = |name: &str| fs::read_to_string(dir.join(name)).expect("reads");
            let [first, second, third] =
                [1, 2, 3].map(|count| export(&site_of(count), scratch.path()));

            first.write().expect("writes");
            assert!(!read(README_MD).contains("api diff"));

            second.write().expect("writes again");
            assert_eq!(
                (read(API_JSON), read(API_PREVIOUS_JSON)),
                (second.files.api_json.clone(), first.files.api_json.clone())
            );
            let compare = format!(
                "'{REVER}' api diff '{}' '{}'",
                dir.join("api.previous.json").display(),
                dir.join("api.json").display()
            );
            assert!(read(README_MD).contains(&compare), "{}", read(README_MD));

            // The same export again has nothing newer to keep, and the older one stays.
            second.write().expect("writes the same");
            assert_eq!(read(API_PREVIOUS_JSON), first.files.api_json);
            assert!(read(README_MD).contains(&compare));

            // Only one older file is kept.
            third.write().expect("writes a third time");
            assert_eq!(read(API_PREVIOUS_JSON), second.files.api_json);
            assert_eq!(
                listed(&dir),
                [
                    "README.md",
                    "api.curl.sh",
                    "api.json",
                    "api.previous.json",
                    "openapi.json"
                ]
            );
        }

        #[test]
        fn one_more_call_does_not_push_out_the_older_api_json() {
            let scratch = Scratch::new("folder-one-more-call");
            let dir = scratch.path().join(FOLDER);
            let read = |name: &str| fs::read_to_string(dir.join(name)).expect("reads");
            let mut shelf = Shelf::default();
            let mut socket = call("1", "GET", "https://a.test/live");
            socket.kind = CallKind::WebSocket;
            shelf.ingest(&[socket], 1_000);
            // One more call of `path`, and as many messages over the socket so far.
            let mut exported = |id: &str, path: &str, sent: usize| {
                shelf.ingest(&[call(id, "GET", &format!("https://a.test{path}"))], 2_000);
                let messages = Messages {
                    sent,
                    ..Messages::default()
                };
                shelf.note_messages("GET", "wss://a.test/live", None, messages);
                export(&shelf.sites()[0], scratch.path())
            };

            let before = exported("2", "/items", 1);
            before.write().expect("writes");
            // Nothing but the counts differs, so there is nothing to compare with yet.
            let clicked = exported("3", "/items", 2);
            assert_ne!(clicked.files.api_json, before.files.api_json);
            clicked.write().expect("writes after a click");
            assert!(!dir.join(API_PREVIOUS_JSON).exists());

            exported("4", "/orders", 2).write().expect("writes a route");
            assert_eq!(read(API_PREVIOUS_JSON), clicked.files.api_json);

            let last = exported("5", "/orders", 9);
            last.write().expect("writes after one more click");
            assert_eq!(
                (read(API_JSON), read(API_PREVIOUS_JSON)),
                (last.files.api_json, clicked.files.api_json)
            );
            assert!(read(README_MD).contains("api diff"));
        }

        #[test]
        fn a_header_some_calls_lack_and_a_dropped_endpoint_do_not_push_out_the_older_api_json() {
            let scratch = Scratch::new("folder-sent-and-dropped");
            let exported = |auth: serde_json::Value, dropped: u32| {
                let mut value: serde_json::Value =
                    serde_json::from_str(crate::test_support::BUNDLE).expect("JSON");
                value["auth"] = auth;
                value["droppedEndpoints"] = json!(dropped);
                let bundle = ApiBundle::from_json(&value.to_string()).expect("a bundle");
                let export = Export::of_bundle(bundle, DAY, scratch.path(), Path::new(REVER), None);
                export.write().expect("writes");
                export
            };
            let cookie = json!({ "cookie": "REVER_API_COOKIE" });
            let kept =
                |export: &Export| fs::read_to_string(export.dir.join(API_PREVIOUS_JSON)).ok();

            // The first one is of an older rever, which wrote neither.
            exported(json!({ "mode": "env", "env": cookie }), 0);
            for with in ["every", "some"] {
                let sent = json!({ "mode": "env", "env": cookie, "sent": { "cookie": with } });
                assert_eq!(kept(&exported(sent.clone(), 0)), None, "{with}");
                assert_eq!(kept(&exported(sent, 3)), None, "{with}");
            }
            let last = fs::read_to_string(
                exported(
                    json!({ "mode": "env", "env": cookie, "sent": { "cookie": "some" } }),
                    4,
                )
                .api_json(),
            )
            .expect("reads");
            // Another header of the sign-in is a difference.
            let two = json!({ "cookie": "REVER_API_COOKIE", "x-jwt": "REVER_API_X_JWT" });
            let other = exported(json!({ "mode": "env", "env": two }), 4);
            assert_eq!(kept(&other), Some(last));
        }

        #[test]
        fn an_edit_beside_another_number_of_calls_is_kept() {
            let scratch = Scratch::new("folder-edit");
            let mut shelf = Shelf::default();
            let mut exported = |id: &str| {
                shelf.ingest(&[call(id, "GET", "https://a.test/items")], 1_000);
                export(&shelf.sites()[0], scratch.path())
            };
            let first = exported("1");
            first.write().expect("writes");
            let edited = first
                .files
                .api_json
                .replace("\"writes\": false", "\"writes\": true");
            assert_ne!(edited, first.files.api_json);
            fs::write(first.api_json(), &edited).expect("edits");
            exported("2").write().expect("writes again");
            assert_eq!(
                fs::read_to_string(first.dir.join(API_PREVIOUS_JSON)).expect("it is kept"),
                edited
            );
        }

        #[cfg(unix)]
        #[test]
        fn an_older_api_json_nobody_may_read_does_not_stop_the_export() {
            use std::os::unix::fs::PermissionsExt;
            let scratch = Scratch::new("folder-unreadable");
            export(&site_of(1), scratch.path()).write().expect("writes");
            let api_json = scratch.path().join(FOLDER).join(API_JSON);
            fs::set_permissions(&api_json, fs::Permissions::from_mode(0o000)).expect("closes it");
            let second = export(&site_of(2), scratch.path());
            second.write().expect("writes again");
            assert_eq!(
                fs::read_to_string(&api_json).expect("the new one reads"),
                second.files.api_json
            );
            assert!(api_json.with_file_name(API_PREVIOUS_JSON).exists());
        }

        #[test]
        fn an_equal_export_keeps_no_copy() {
            let scratch = Scratch::new("folder-equal");
            let export = export(&shelf_site(), scratch.path());
            export.write().expect("writes");
            export.write().expect("writes again");
            assert_eq!(
                listed(&export.dir),
                ["README.md", "api.curl.sh", "api.json", "openapi.json"]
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
        #[cfg_attr(windows, ignore = "the folder of the test is on no drive")]
        fn readme_says_how_to_sign_in_when_the_site_has_a_sign_in_call() {
            let files = signed(Path::new(ROOT)).files;
            for text in [
                "Call the sign-in once with your account:",
                &format!("'{REVER}' api call '{BUNDLE}' post-api-auth-login"),
                "The sign-in runs with writes off.",
                "The calls behind the sign-in carry its token and its cookies from then on.",
                "They are kept in `sign-in.json`",
                "are never printed",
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

        /// On Windows only an administrator makes one, or whoever turned on its developer mode.
        fn link(to: &Path, at: &Path) {
            #[cfg(unix)]
            std::os::unix::fs::symlink(to, at).expect("links");
            #[cfg(windows)]
            std::os::windows::fs::symlink_file(to, at).expect("links");
        }

        #[test]
        fn no_file_of_the_folder_is_written_through_a_link() {
            let scratch = Scratch::new("folder-links");
            let dir = scratch.path().join(FOLDER);
            fs::create_dir_all(&dir).expect("makes the folder");
            let elsewhere = scratch.path().join("elsewhere.txt");
            fs::write(&elsewhere, "kept").expect("writes");
            let names = [
                API_JSON,
                API_CURL_SH,
                OPENAPI_JSON,
                README_MD,
                API_PREVIOUS_JSON,
                GITIGNORE,
            ];
            for name in names {
                link(&elsewhere, &dir.join(name));
            }
            // A sign-in file is there, so the export writes the `.gitignore` too.
            fs::write(dir.join(SIGN_IN_JSON), "{}").expect("writes");

            // A link at `api.json` is no older export, so the first one keeps none. The
            // second one does, where a link still is.
            export(&site_of(1), scratch.path()).write().expect("writes");
            let readme = fs::read_to_string(dir.join(README_MD)).expect("reads");
            assert!(!readme.contains("api diff"), "{readme}");
            export(&site_of(2), scratch.path()).write().expect("writes");

            assert_eq!(fs::read_to_string(&elsewhere).expect("reads"), "kept");
            for name in names {
                let meta = fs::symlink_metadata(dir.join(name)).expect("is there");
                assert!(meta.file_type().is_file(), "{name}");
            }
        }

        #[test]
        fn a_private_file_is_not_written_through_a_link() {
            let scratch = Scratch::new("folder-link");
            let elsewhere = scratch.path().join("elsewhere.txt");
            fs::write(&elsewhere, "kept").expect("writes");
            let secrets = scratch.path().join(SECRETS_JSON);
            link(&elsewhere, &secrets);

            write_private(&secrets, "secret").expect("writes");

            assert_eq!(
                (
                    fs::read_to_string(&elsewhere).expect("reads"),
                    fs::symlink_metadata(&secrets)
                        .expect("is there")
                        .file_type()
                        .is_symlink(),
                    fs::read_to_string(&secrets).expect("reads"),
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

        #[test]
        fn openapi_json_names_the_headers_of_a_sign_in_that_goes_to_a_file() {
            let schemes = |files: &ExportFiles| {
                let document: Value =
                    serde_json::from_str(&files.openapi_json).expect("it is JSON");
                assert!(!files.openapi_json.contains("SECRET"));
                document["components"]["securitySchemes"].clone()
            };
            // The capture of this site names no sign-in: the cookie comes from the tab.
            let files = signed(Path::new(ROOT)).files;
            assert_eq!(schemes(&files)["cookie"]["name"], "cookie");
            // Each credential header of the file is named, and a csrf header is none.
            let mut headers = Record::new();
            for name in ["x-auth-key", "x-csrf-token"] {
                headers.insert(name.to_owned(), "SECRET".to_owned());
            }
            let files = Export::of_bundle(
                ApiBundle::from_site(&shelf_site(), &Record::new()),
                DAY,
                Path::new(ROOT),
                Path::new(REVER),
                Some(SignIn {
                    headers,
                    captured_at: DAY,
                }),
            )
            .files;
            let named = schemes(&files);
            assert_eq!(named["x-auth-key"]["name"], "x-auth-key");
            assert!(named["x-csrf-token"].is_null(), "{named}");
            // Without a sign-in there is nothing to name.
            let files = export(&shelf_site(), Path::new(ROOT)).files;
            assert!(schemes(&files).is_null());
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

        #[cfg(windows)]
        #[test]
        fn the_sign_in_file_is_for_the_user_alone_and_is_refused_when_it_is_not() {
            use rever_core::windows_rights::is_for_user_alone;
            // What is made in here can be read by every user of the computer.
            let public = std::env::var_os("PUBLIC").expect("every Windows has it");
            let public = Path::new(&public).join(format!("rever-export-{}", std::process::id()));
            let export = signed(&public);
            export.write().expect("writes");
            let alone = |name| is_for_user_alone(&export.dir.join(name)).expect("has rights");
            let made = (alone(SECRETS_JSON), alone(API_JSON));
            let bundle = ApiBundle::load(&export.api_json()).expect("loads");
            let read = || {
                let nothing = |_: &str| None;
                crate::call::Credentials::load(&bundle.auth, &export.dir, &bundle.base_url, nothing)
            };
            let before = read().is_ok();
            let text = fs::read(export.dir.join(SECRETS_JSON)).expect("reads");
            fs::remove_file(export.dir.join(SECRETS_JSON)).expect("removes");
            fs::write(export.dir.join(SECRETS_JSON), text).expect("writes");
            let after = read();
            fs::remove_dir_all(public).expect("removes");
            assert_eq!(made, (true, false));
            assert!(before);
            let error = after.expect_err("refused").to_string();
            assert!(error.contains("other users can read it"), "{error}");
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
                ["README.md", "api.curl.sh", "api.json", "openapi.json"]
            );
        }

        #[test]
        fn readme_says_when_a_part_of_the_sign_in_is_enough() {
            let readme = |sent: serde_json::Value| {
                let mut value: serde_json::Value =
                    serde_json::from_str(crate::test_support::BUNDLE).expect("JSON");
                value["auth"]["sent"] = sent;
                let bundle = ApiBundle::from_json(&value.to_string()).expect("a bundle");
                let export =
                    Export::of_bundle(bundle, DAY, Path::new(ROOT), Path::new(REVER), None);
                assert!(ApiBundle::from_json(&export.files.api_json).is_ok());
                export.files.readme
            };
            let all = "Set them before you call.";
            let part = "so a part of them is enough for the other calls.";
            for (sent, says, never) in [
                (
                    json!({ "cookie": "every", "authorization": "some" }),
                    "Every signed-in call of the capture had `cookie`, and only some had `authorization`, so a part",
                    all,
                ),
                (
                    json!({ "cookie": "some", "authorization": "some" }),
                    "None of them went with every signed-in call of the capture, so a part",
                    all,
                ),
                (
                    json!({ "cookie": "every", "authorization": "every" }),
                    "Every signed-in call of the capture had all of them. Set them before you call.",
                    part,
                ),
                // Nothing is known of one of them, or of both as in a bundle of an older rever.
                (
                    json!({ "authorization": "some" }),
                    "`REVER_API_AUTHORIZATION`. Set them before you call.",
                    part,
                ),
                (
                    json!({ "cookie": "every" }),
                    "`REVER_API_AUTHORIZATION`. Set them before you call.",
                    part,
                ),
                (
                    json!({}),
                    "`REVER_API_AUTHORIZATION`. Set them before you call.",
                    part,
                ),
            ] {
                let readme = readme(sent);
                assert!(
                    readme.contains(says) && !readme.contains(never),
                    "{says}\n\n{readme}"
                );
            }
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
