//! The facts under an approval pill's fixed question. A tool takes them from the
//! values its action then uses and never from page text; the pill words them in the
//! app's language (rever-ui-menus' `handoff_pill`).

/// The longest site the upload pill names. Its line must show the whole site after
/// the widest label the pill puts before it, so a longer site is never asked about.
pub const SITE_LIMIT: usize = 58;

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
}
