//! `revb install` and `revb uninstall`: put this revb on PATH and the rever
//! skill where Claude Code and Codex look for skills. Never starts the app.

use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// The skill revb writes. The full guide stays in `revb skill`.
const SKILL: &str = include_str!("../../../skills/rever/SKILL.md");
/// Marks a SKILL.md revb wrote, so uninstall and a later install know it.
pub const MARKER: &str = "<!-- written by revb install; revb uninstall removes it -->";

/// One change on disk.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// Point `link` at `target`, replacing an older link into a Rever bundle.
    Link {
        link: PathBuf,
        target: PathBuf,
    },
    /// Move a skill folder revb did not write out of the way.
    Backup {
        from: PathBuf,
        to: PathBuf,
    },
    WriteSkill(PathBuf),
    RemoveLink(PathBuf),
    /// Remove a SKILL.md revb wrote, then its folder if that is left empty.
    RemoveSkill(PathBuf),
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Step::Link { link, target } => {
                write!(f, "link {} -> {}", link.display(), target.display())
            }
            Step::Backup { from, to } => {
                write!(f, "move {} to {}", from.display(), to.display())
            }
            Step::WriteSkill(path) => write!(f, "write {}", path.display()),
            Step::RemoveLink(path) => write!(f, "remove {}", path.display()),
            Step::RemoveSkill(path) => write!(f, "remove {}", path.display()),
        }
    }
}

/// Whether `path` is `<something>.app/Contents/MacOS/revb`.
pub fn in_bundle(path: &Path) -> bool {
    let mut up = path.ancestors();
    path.file_name() == Some(OsStr::new("revb"))
        && up.nth(1).and_then(Path::file_name) == Some(OsStr::new("MacOS"))
        && up.next().and_then(Path::file_name) == Some(OsStr::new("Contents"))
        && up
            .next()
            .is_some_and(|app| app.extension() == Some(OsStr::new("app")))
}

fn link_path(home: &Path) -> PathBuf {
    home.join(".local/bin/revb")
}

/// The skill folders to write: Claude Code always, Codex when it is installed.
fn skill_dirs(home: &Path) -> Vec<PathBuf> {
    let mut dirs = vec![home.join(".claude/skills/rever")];
    if home.join(".codex").is_dir() {
        dirs.push(home.join(".codex/skills/rever"));
    }
    dirs
}

/// Both folders, whether or not Codex is still there, for uninstall.
fn every_skill_dir(home: &Path) -> [PathBuf; 2] {
    [
        home.join(".claude/skills/rever"),
        home.join(".codex/skills/rever"),
    ]
}

fn written_by_revb(skill_md: &Path) -> bool {
    fs::read_to_string(skill_md).is_ok_and(|text| text.lines().any(|line| line == MARKER))
}

/// The SKILL.md text with the marker line right after its front matter.
pub fn skill_text() -> String {
    match SKILL
        .strip_prefix("---\n")
        .and_then(|rest| rest.split_once("\n---\n"))
    {
        Some((front, body)) => format!("---\n{front}\n---\n{MARKER}\n{body}"),
        None => format!("{MARKER}\n{SKILL}"),
    }
}

/// A free `skills-backup/<name>-<stamp>` name next to the `skills` folder that
/// holds `dir`. Outside `skills`, so the agent never loads the old copy as a
/// second skill.
fn backup_path(dir: &Path, stamp: &str) -> PathBuf {
    let name = dir.file_name().unwrap_or_default().to_string_lossy();
    let skills = dir.parent().unwrap_or(dir);
    let backups = skills.with_file_name("skills-backup");
    let mut to = backups.join(format!("{name}-{stamp}"));
    let mut n = 1;
    while to.symlink_metadata().is_ok() {
        to = backups.join(format!("{name}-{stamp}-{n}"));
        n += 1;
    }
    to
}

/// What `revb install` would do, or why it must not touch anything.
pub fn plan_install(home: &Path, exe: &Path, stamp: &str) -> Result<Vec<Step>, String> {
    if !in_bundle(exe) {
        return Err(format!(
            "revb install links the revb inside Rever Browser.app, and this one is at {}. Run {}/Contents/MacOS/revb install.",
            exe.display(),
            crate::launch::DEFAULT_APP
        ));
    }
    let link = link_path(home);
    let mut steps = Vec::new();
    match link.symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("{}: {error}", link.display())),
        Ok(meta) if meta.file_type().is_symlink() => {
            let current = fs::read_link(&link).map_err(|e| format!("{}: {e}", link.display()))?;
            if !in_bundle(&current) {
                return Err(format!(
                    "{} already links to {}, which is not a Rever app. Nothing was changed. Remove it, then run revb install again.",
                    link.display(),
                    current.display()
                ));
            }
        }
        Ok(_) => {
            return Err(format!(
                "{} already exists and is not a link revb made. Nothing was changed. Remove it, then run revb install again.",
                link.display()
            ));
        }
    }
    if fs::read_link(&link).ok().as_deref() != Some(exe) {
        steps.push(Step::Link {
            link,
            target: exe.to_owned(),
        });
    }
    for dir in skill_dirs(home) {
        let ours = written_by_revb(&dir.join("SKILL.md"));
        if dir.symlink_metadata().is_ok() && !ours {
            steps.push(Step::Backup {
                to: backup_path(&dir, stamp),
                from: dir.clone(),
            });
        }
        steps.push(Step::WriteSkill(dir.join("SKILL.md")));
    }
    Ok(steps)
}

/// What `revb uninstall` would remove: only the link and skills revb wrote.
pub fn plan_uninstall(home: &Path) -> (Vec<Step>, Vec<String>) {
    let mut steps = Vec::new();
    let mut kept = Vec::new();
    let link = link_path(home);
    match fs::read_link(&link) {
        Ok(target) if in_bundle(&target) => steps.push(Step::RemoveLink(link)),
        _ if link.symlink_metadata().is_ok() => {
            kept.push(format!("kept {} (revb did not write it)", link.display()));
        }
        _ => {}
    }
    for dir in every_skill_dir(home) {
        let skill = dir.join("SKILL.md");
        if written_by_revb(&skill) {
            steps.push(Step::RemoveSkill(skill));
        } else if dir.symlink_metadata().is_ok() {
            kept.push(format!("kept {} (revb did not write it)", dir.display()));
        }
    }
    (steps, kept)
}

fn create_parent(path: &Path) -> Result<(), String> {
    match path.parent() {
        Some(parent) => {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))
        }
        None => Ok(()),
    }
}

pub fn apply(step: &Step) -> Result<(), String> {
    let fail = |path: &Path, e: io::Error| format!("{}: {e}", path.display());
    match step {
        Step::Link { link, target } => {
            create_parent(link)?;
            // Only a link into a Rever bundle gets here; plan_install checked.
            if link.symlink_metadata().is_ok() {
                fs::remove_file(link).map_err(|e| fail(link, e))?;
            }
            std::os::unix::fs::symlink(target, link).map_err(|e| fail(link, e))
        }
        Step::Backup { from, to } => {
            create_parent(to)?;
            fs::rename(from, to).map_err(|e| fail(from, e))
        }
        Step::WriteSkill(path) => {
            create_parent(path)?;
            fs::write(path, skill_text()).map_err(|e| fail(path, e))
        }
        Step::RemoveLink(path) => fs::remove_file(path).map_err(|e| fail(path, e)),
        Step::RemoveSkill(path) => {
            fs::remove_file(path).map_err(|e| fail(path, e))?;
            // Left alone when the user put other files there.
            if let Some(dir) = path.parent() {
                let _ = fs::remove_dir(dir);
            }
            Ok(())
        }
    }
}

/// A hint when `~/.local/bin` is not on PATH, else nothing.
pub fn path_hint(home: &Path, path_env: Option<&OsStr>) -> Option<String> {
    let bin = home.join(".local/bin");
    let on_path = path_env.is_some_and(|path| std::env::split_paths(path).any(|dir| dir == bin));
    (!on_path).then(|| {
        format!(
            "{} is not on PATH. Add this line to your shell profile (~/.zshrc): export PATH=\"$HOME/.local/bin:$PATH\"",
            bin.display()
        )
    })
}

/// Local time as `yyyymmdd-hhmmss`.
pub fn stamp() -> String {
    // SAFETY: time(NULL) and localtime_r only write into `tm`, which lives on this stack.
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&now, &mut tm);
        format!(
            "{:04}{:02}{:02}-{:02}{:02}{:02}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXE: &str = "/Applications/Rever Browser.app/Contents/MacOS/revb";

    #[test]
    fn knows_a_bundle_revb() {
        assert!(in_bundle(Path::new(EXE)));
        assert!(in_bundle(Path::new(
            "/tmp/x/Rever Dev.app/Contents/MacOS/revb"
        )));
        for path in [
            "/usr/local/bin/revb",
            "/repo/target/debug/revb",
            "/Applications/Rever Browser.app/Contents/MacOS/rever",
            "/Applications/Rever/Contents/MacOS/revb",
            "revb",
        ] {
            assert!(!in_bundle(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn skill_text_has_the_marker_after_the_front_matter() {
        let text = skill_text();
        assert!(text.starts_with("---\nname: rever\n"));
        let after = text.split_once("\n---\n").unwrap().1;
        assert!(after.starts_with(MARKER), "{after}");
        assert!(text.contains("revb skill"));
    }

    #[test]
    fn a_plain_build_refuses_to_install() {
        let home = tempfile::tempdir().unwrap();
        let error =
            plan_install(home.path(), Path::new("/repo/target/debug/revb"), "s").unwrap_err();
        assert!(error.contains("Rever Browser.app"), "{error}");
    }

    #[test]
    fn plans_link_and_skills_and_backs_up_a_foreign_skill() {
        let home = tempfile::tempdir().unwrap();
        let old = home.path().join(".claude/skills/rever");
        fs::create_dir_all(&old).unwrap();
        fs::write(old.join("SKILL.md"), "old").unwrap();
        fs::create_dir_all(home.path().join(".codex")).unwrap();
        let steps = plan_install(home.path(), Path::new(EXE), "20261217-101010").unwrap();
        assert_eq!(
            steps,
            [
                Step::Link {
                    link: home.path().join(".local/bin/revb"),
                    target: EXE.into()
                },
                Step::Backup {
                    from: old.clone(),
                    to: home
                        .path()
                        .join(".claude/skills-backup/rever-20261217-101010")
                },
                Step::WriteSkill(old.join("SKILL.md")),
                Step::WriteSkill(home.path().join(".codex/skills/rever/SKILL.md")),
            ]
        );
    }

    #[test]
    fn stops_before_a_file_or_a_foreign_link() {
        let home = tempfile::tempdir().unwrap();
        let bin = home.path().join(".local/bin");
        fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink("/opt/other/revb", bin.join("revb")).unwrap();
        let error = plan_install(home.path(), Path::new(EXE), "s").unwrap_err();
        assert!(error.contains("/opt/other/revb") && error.contains("Nothing was changed"));
        fs::remove_file(bin.join("revb")).unwrap();
        fs::write(bin.join("revb"), "#!/bin/sh\n").unwrap();
        let error = plan_install(home.path(), Path::new(EXE), "s").unwrap_err();
        assert!(error.contains("not a link revb made"), "{error}");
    }

    #[test]
    fn replaces_a_link_into_another_rever_bundle() {
        let home = tempfile::tempdir().unwrap();
        let bin = home.path().join(".local/bin");
        fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(
            "/old/Rever Browser.app/Contents/MacOS/revb",
            bin.join("revb"),
        )
        .unwrap();
        let steps = plan_install(home.path(), Path::new(EXE), "s").unwrap();
        assert!(matches!(&steps[0], Step::Link { target, .. } if target == Path::new(EXE)));
    }

    #[test]
    fn backup_name_does_not_clobber_an_earlier_backup() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("skills/rever");
        fs::create_dir_all(home.path().join("skills-backup/rever-s")).unwrap();
        assert_eq!(
            backup_path(&dir, "s"),
            home.path().join("skills-backup/rever-s-1")
        );
    }

    #[test]
    fn path_hint_only_when_missing() {
        let home = Path::new("/Users/u");
        assert!(path_hint(home, Some(OsStr::new("/usr/bin:/Users/u/.local/bin"))).is_none());
        let hint = path_hint(home, Some(OsStr::new("/usr/bin"))).unwrap();
        assert!(
            hint.contains("export PATH=\"$HOME/.local/bin:$PATH\""),
            "{hint}"
        );
        assert!(path_hint(home, None).is_some());
    }

    #[test]
    fn stamp_has_the_backup_shape() {
        let stamp = stamp();
        assert_eq!(stamp.len(), 15, "{stamp}");
        assert_eq!(&stamp[8..9], "-");
    }
}
