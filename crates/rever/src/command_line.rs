//! What the words after `rever` ask for. They are read before the app touches a file: one
//! that is no option was once taken for an address and cost a user their open tabs.

use std::ffi::OsString;

use rever_core::address::normalize_address;
use url::Url;

use crate::app::{Launch, all_panels};

const USAGE: &str = "\
usage: rever [options] [address]
       rever api list <api.json> | rever api call <api.json> <command> [--flag value ...]
       rever api check <api.json> | rever api, for all of its commands

Opens the browser with the tabs it was left with, and the address in one more tab. A
Rever that runs already comes to the front and opens the address. Exit status 3: it did not.

options:
  --version         print the version and end
  --help            print this text and end
  --panel=NAME      start with a bottom panel open (traffic, console, ...)
  --say=TEXT        put TEXT in the chat composer 2 seconds after the start; the user
                    sends it. A debug build sends it itself (port harness)
  --self-check=DIR  after 8 seconds write DIR/frame.png (the page as handed to the
                    interface) and DIR/state.json, then quit. Used by the port harness
  --ui-shot=DIR     offscreen, write preview PNGs of the chip bar, command palette and
                    decoder in light and dark themes to DIR, then quit";

/// What is said instead of opening a window.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Answer {
    text: String,
    code: i32,
}

impl Answer {
    fn refused(what: String) -> Self {
        Self {
            text: format!("rever: {what}\n\n{USAGE}"),
            code: 2,
        }
    }

    /// Say it and end the process.
    pub(crate) fn give(self) -> ! {
        if self.code == 0 {
            println!("{}", self.text);
        } else {
            eprintln!("{}", self.text);
        }
        std::process::exit(self.code)
    }
}

/// The window the words ask for.
pub(crate) fn read(words: &[OsString]) -> Result<Launch, Answer> {
    let mut launch = Launch::default();
    let mut words = words.iter();
    while let Some(word) = words.next() {
        let Some(word) = word.to_str() else {
            return Err(Answer::refused(format!("not UTF-8: {}", word.display())));
        };
        match word.split_once('=') {
            Some(("--self-check", dir)) => launch.self_check = Some(dir.to_owned()),
            Some(("--ui-shot", dir)) => launch.ui_shot = Some(dir.to_owned()),
            Some(("--say", text)) => launch.say = Some(text.to_owned()),
            // Only known panels: the name is also the chip's element id.
            Some(("--panel", name)) => {
                launch.open_panel = all_panels().find(|panel| *panel == name);
            }
            _ if word == "--version" || word == "--help" => {
                let version = concat!("rever ", env!("CARGO_PKG_VERSION"));
                let text = if word == "--help" { USAGE } else { version };
                return Err(Answer {
                    text: text.to_owned(),
                    code: 0,
                });
            }
            // What macOS and Xcode add for the frameworks of the system, not for the app: the
            // number of the process, and settings with their value behind them.
            _ if word.starts_with("-psn_") => {}
            _ if word.starts_with("-NS") || word.starts_with("-Apple") => {
                words.next();
            }
            _ if word.starts_with('-') => {
                return Err(Answer::refused(format!("unknown option {word}")));
            }
            _ => {
                let url = Url::parse(&normalize_address(word));
                let url = url.map_err(|_| Answer::refused(format!("not an address: {word}")))?;
                launch.url = Some(url);
            }
        }
    }
    Ok(launch)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(words: &[&str]) -> Result<Launch, Answer> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        read(&words)
    }

    // `rever --version` opened https://--version/ in the place of the user's tabs.
    #[test]
    fn a_word_with_a_dash_is_an_option_and_never_an_address() {
        for (words, code, says) in [
            (&["--version"][..], 0, env!("CARGO_PKG_VERSION")),
            (&["--help"], 0, "--self-check=DIR"),
            (&["https://a.test/", "--version"], 0, "rever "),
            (&["--nope"], 2, "unknown option --nope"),
            (&["-v"], 2, "--version "),
            (&["--"], 2, "--help "),
            (&["--panel"], 2, "--panel=NAME"),
            (&["--version=1"], 2, "unknown option --version=1"),
            (&["https://a.test/", "--nope=x"], 2, "--nope=x"),
            (&["http://["], 2, "not an address"),
        ] {
            let answer = asked(words).err().expect("no window");
            assert_eq!(answer.code, code, "{words:?}");
            assert!(answer.text.contains(says), "{words:?}: {}", answer.text);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_word_that_is_no_text_is_refused() {
        use std::os::unix::ffi::OsStringExt as _;
        let word = OsString::from_vec(b"a\xff.test".to_vec());
        assert_eq!(read(&[word]).err().expect("no window").code, 2);
    }

    // `open -a "Rever Browser" --args -AppleLanguages '(ko)'` ended without a window.
    #[test]
    fn the_words_of_the_system_are_passed_over() {
        let words = [
            "-psn_0_12345",
            "-AppleLanguages",
            "(ko)",
            "a.test",
            "-NSDocumentRevisionsDebugMode",
            "YES",
            "--panel=console",
        ];
        let launch = asked(&words).unwrap();
        assert_eq!(launch.url.unwrap().as_str(), "https://a.test/");
        assert_eq!(launch.open_panel, Some("console"));
        // Nothing behind it, and a value that looks like an option.
        assert!(asked(&["-AppleLocale"]).unwrap().url.is_none());
        assert!(asked(&["-NSQuitAlwaysKeepsWindows", "-1"]).is_ok());
        assert_eq!(asked(&["-ns"]).err().unwrap().code, 2);
    }

    #[test]
    fn the_known_options_and_an_address_open_a_window() {
        let words = ["--panel=console", "--say=--version", "a.test/?q=1"];
        let launch = asked(&words).unwrap();
        assert_eq!(launch.open_panel, Some("console"));
        assert_eq!(launch.say.as_deref(), Some("--version"));
        assert_eq!(launch.url.unwrap().as_str(), "https://a.test/?q=1");
        let launch = asked(&["--self-check=/d", "--ui-shot=/e"]).unwrap();
        assert_eq!(launch.self_check.as_deref(), Some("/d"));
        assert_eq!(launch.ui_shot.as_deref(), Some("/e"));
        assert!(asked(&[]).unwrap().url.is_none());
    }
}
