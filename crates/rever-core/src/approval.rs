//! The facts under an approval pill's fixed question. A tool takes them from the
//! values its action then uses and never from page text; the pill words them in the
//! app's language (rever-ui-menus' `handoff_pill`).

/// The longest site the upload pill names. Its line must show the whole site after
/// the widest label the pill puts before it, so a longer site is never asked about.
pub const SITE_LIMIT: usize = 58;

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
}
