//! The facts under an approval pill's fixed question. A tool takes them from the
//! values its action then uses and never from page text; the pill words them in the
//! app's language (rever-ui-menus' `handoff_pill`).

/// The longest site the upload pill names. Its line must show the whole site after
/// the widest label the pill puts before it, so a longer site is never asked about.
pub const SITE_LIMIT: usize = 58;

/// The most sites one question about lab targets names: each has a line of the pill.
pub const LAB_SITES: usize = 3;

/// The longest of them. Its line says that the subdomains count too, in 19 characters.
pub const LAB_SITE_LIMIT: usize = 45;

/// The longest origin the clear-site pill names. Its English storage line adds 27
/// characters to the origin. For up to 9,999 shared cookies the shared line adds 37
/// to a parent domain at least 9 characters shorter than the origin. So every line
/// of both languages shows the origin and the host whole.
pub const ORIGIN_LIMIT: usize = 36;

/// What a tool asks the user to allow, with the facts the user decides on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApprovalDetail {
    /// One file for the site of the shown tab. Each text is one plain line.
    UploadFile {
        name: String,
        bytes: u64,
        /// The file's folder, the home folder written as `~`.
        folder: String,
        /// The tab's origin, at most [`SITE_LIMIT`] characters.
        site: String,
    },
    /// Clearing a site's data.
    ClearSiteData {
        origin: String,
        host: String,
        /// The cookies of `host` on every port, when cookies are cleared.
        cookies: Option<usize>,
        /// How many of those cookies a parent domain shares, and the widest such
        /// domain: clearing them signs the user out of all of it.
        shared: Option<(usize, String)>,
        /// The local and the session storage of the exact `origin`.
        local: bool,
        session: bool,
    },
    /// Letting writes through to sites that are not on this computer.
    LabTarget {
        /// At most [`LAB_SITES`] keys the fence keeps, each at most [`LAB_SITE_LIMIT`]
        /// characters. A domain stands for its subdomains too.
        sites: Vec<String>,
    },
    /// Saving a script that runs in every tab, while the user has rules in the Scope editor:
    /// what it sends in a tab of the user counts as the user's.
    PageScript {
        /// The host glob of the script, at most [`SITE_LIMIT`] characters.
        hosts: String,
    },
}
