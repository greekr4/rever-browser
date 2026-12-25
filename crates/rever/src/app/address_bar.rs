//! The address bar is one text field for all tabs. This keeps whose address it shows and
//! what the user did in it, so that no page, agent or closing tab takes their text or
//! moves their caret.

use rever_ui_state::tabs::address_text;
use url::Url;

use super::{Tab, TabId};

/// Whether a page that went from `from` to `to` is on another site now.
fn other_site(from: &str, to: &str) -> bool {
    let origin = |address| Url::parse(address).map(|url| url.origin());
    from != to && !matches!((origin(from), origin(to)), (Ok(from), Ok(to)) if from == to)
}

impl Tab {
    /// The page of the tab is at `url` now. The text its user typed over a page of another
    /// site goes, or the bar would show that text over this one.
    pub(super) fn went_to(&mut self, url: String) {
        if other_site(&self.url, &url) {
            self.typed_address = None;
        }
        self.no_visit &= self.url == url;
        self.url = url;
    }
}

/// What the user did in the bar since it last took an address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Touch {
    #[default]
    Untouched,
    /// They put the caret or a selection in it.
    Caret,
    /// They changed the text and have not sent it.
    Typed,
}

pub(crate) struct AddressBar {
    /// The tab whose address or typed text the bar shows.
    tab: TabId,
    touch: Touch,
    /// The address the page had and the one it went to while the user was in the bar.
    missed: Option<(String, String)>,
}

impl AddressBar {
    pub(super) fn new(tab: TabId) -> Self {
        Self {
            tab,
            touch: Touch::Untouched,
            missed: None,
        }
    }

    pub(crate) fn caret_moved(&mut self) {
        self.touch = self.touch.max(Touch::Caret);
    }

    pub(crate) fn typed(&mut self) {
        self.touch = Touch::Typed;
    }

    /// The text was sent, or replaced for the user: the bar follows its page again.
    pub(crate) fn sent(&mut self) {
        *self = Self::new(self.tab);
    }

    /// The user sends the page back, forward or asks for it again: the bar follows it,
    /// unless they are typing in the bar.
    pub(super) fn page_sent(&mut self, focused: bool) {
        if !(focused && self.touch == Touch::Typed) {
            self.touch = Touch::Untouched;
        }
    }

    /// The page in front was at `was` and reports `url`. Returns the text the bar shows
    /// now, or `None` to leave it as it is: it follows its page only until the user
    /// touches it.
    pub(super) fn page_at(&mut self, was: &str, url: &str, focused: bool) -> Option<String> {
        let keeps = match self.touch {
            Touch::Untouched => false,
            Touch::Caret => focused,
            // Text left in the bar goes when its page goes elsewhere. A page that only
            // woke up reports the address it had.
            Touch::Typed => focused || was == url,
        };
        if keeps {
            let first = self.missed.take().map(|(first, _)| first);
            self.missed = Some((first.unwrap_or_else(|| was.to_owned()), url.to_owned()));
            return None;
        }
        self.sent();
        Some(address_text(url))
    }

    /// Whether the page went to another site while the user was in the bar.
    fn missed_a_site(&self) -> bool {
        let missed = self.missed.as_ref();
        missed.is_some_and(|(was, url)| other_site(was, url))
    }

    /// The bar has no focus. Returns the address to catch up with, if the page went
    /// elsewhere while the user was in the bar. What they typed stays while the page is on
    /// the site they typed it over.
    pub(crate) fn left(&mut self) -> Option<String> {
        if self.touch == Touch::Typed && !self.missed_a_site() {
            return None;
        }
        self.touch = Touch::Untouched;
        self.missed.take().map(|(_, url)| address_text(&url))
    }

    /// `tabs[index]` is in front now and the bar holds `text`. What the user typed stays
    /// with the tab they typed it in and comes back with it. Returns the text the bar
    /// shows now, or `None` when the user is at work in the bar of this tab.
    pub(super) fn show(&mut self, tabs: &mut [Tab], index: usize, text: &str) -> Option<String> {
        let id = tabs[index].id;
        if id == self.tab {
            // The scan view shows its agents' addresses in the bar of its own tab.
            return (self.touch == Touch::Untouched).then(|| address_text(&tabs[index].url));
        }
        if let Some(left) = tabs.iter_mut().find(|tab| tab.id == self.tab) {
            let keeps = self.touch == Touch::Typed && !self.missed_a_site();
            left.typed_address = keeps.then(|| text.to_owned());
        }
        *self = Self::new(id);
        let typed = tabs[index].typed_address.take();
        if typed.is_some() {
            self.typed();
        }
        Some(typed.unwrap_or_else(|| address_text(&tabs[index].url)))
    }
}

#[cfg(test)]
mod tests {
    use super::super::SpaceId;
    use super::*;

    fn tab(id: u32) -> Tab {
        let url = format!("https://{id}.test/");
        Tab::new(TabId(id), SpaceId(1), url, "".into())
    }

    #[test]
    fn typed_text_belongs_to_its_tab_and_comes_back_with_it() {
        let mut tabs = vec![tab(1), tab(2)];
        let mut bar = AddressBar::new(TabId(1));
        bar.typed();
        // A page or an agent opened another tab, and it is in front.
        assert_eq!(
            bar.show(&mut tabs, 1, "rust lang").as_deref(),
            Some("https://2.test/")
        );
        // Nothing was typed there, so nothing is kept for it.
        assert_eq!(
            bar.show(&mut tabs, 0, "https://2.test/").as_deref(),
            Some("rust lang")
        );
        assert_eq!(tabs[1].typed_address, None);
        // It is still unsent text: the page may not take it, and it is kept again.
        assert_eq!(
            bar.page_at("https://1.test/", "https://1.test/next", true),
            None
        );
        bar.show(&mut tabs, 1, "rust lang b");
        assert_eq!(tabs[0].typed_address.as_deref(), Some("rust lang b"));
        // Even an emptied bar is what the user made of it.
        tabs[0].typed_address = Some(String::new());
        assert_eq!(bar.show(&mut tabs, 0, "").as_deref(), Some(""));
    }

    #[test]
    fn a_closing_tab_changes_nothing_in_the_bar_of_the_tab_that_stays() {
        let mut tabs = vec![tab(1), tab(2), tab(3), tab(4)];
        // The second tab is in front, and the first closes: another tab is second now.
        let mut bar = AddressBar::new(TabId(2));
        bar.typed();
        tabs.remove(0);
        assert_eq!(bar.show(&mut tabs, 0, "rust"), None);
        assert!(tabs.iter().all(|tab| tab.typed_address.is_none()));
        assert_eq!(
            bar.page_at("https://2.test/", "https://2.test/next", true),
            None
        );
        // Its own tab closes: the text goes with it and to no other tab.
        tabs.remove(0);
        assert_eq!(
            bar.show(&mut tabs, 0, "rust").as_deref(),
            Some("https://3.test/")
        );
        assert!(tabs.iter().all(|tab| tab.typed_address.is_none()));
    }

    /// A page can wait until it is out of sight and then go to another site.
    #[test]
    fn typed_text_never_stands_over_a_page_of_another_site() {
        let (site, other) = ("https://1.test/", "https://evil.test/");
        let typed = "https://1.test/login";
        let kept = |moves: &[&str]| {
            let mut tabs = vec![tab(1), tab(2)];
            let mut bar = AddressBar::new(TabId(1));
            bar.typed();
            bar.show(&mut tabs, 1, typed);
            for url in moves {
                tabs[0].went_to((*url).to_owned());
            }
            bar.show(&mut tabs, 0, "https://2.test/")
        };
        assert_eq!(kept(&[]).as_deref(), Some(typed));
        assert_eq!(kept(&["https://1.test/next"]).as_deref(), Some(typed));
        assert_eq!(kept(&[other]).as_deref(), Some(other));
        // Another scheme or port is another site, and what went does not come back.
        assert_eq!(kept(&["http://1.test/"]).as_deref(), Some("http://1.test/"));
        assert_eq!(kept(&[other, site]).as_deref(), Some(site));

        // The page goes while the user is in the bar. They leave it for the page.
        let mut bar = AddressBar::new(TabId(1));
        bar.typed();
        assert_eq!(bar.page_at(site, "https://1.test/next", true), None);
        assert_eq!(bar.left(), None);
        assert_eq!(bar.page_at("https://1.test/next", other, true), None);
        assert_eq!(bar.left().as_deref(), Some(other));
        assert_eq!(bar.left(), None);
        // Or for another tab.
        let mut tabs = vec![tab(1), tab(2)];
        bar.typed();
        assert_eq!(bar.page_at(site, other, true), None);
        bar.show(&mut tabs, 1, typed);
        assert_eq!(tabs[0].typed_address, None);
        // A page that came back is where they typed.
        let mut bar = AddressBar::new(TabId(1));
        bar.typed();
        assert_eq!(bar.page_at(site, other, true), None);
        assert_eq!(bar.page_at(other, site, true), None);
        assert_eq!(bar.left(), None);
    }

    #[test]
    fn the_address_follows_its_page_until_the_user_touches_the_bar() {
        let (a, b) = ("https://1.test/a", "https://1.test/b");
        let mut bar = AddressBar::new(TabId(1));
        // A new tab has the focus in the bar before anyone touched it.
        assert_eq!(bar.page_at("", a, true).as_deref(), Some(a));
        bar.caret_moved();
        assert_eq!(bar.page_at(b, a, true), None);
        assert_eq!(bar.page_at(a, b, true), None);
        // The user leaves without typing: the bar catches up, once.
        assert_eq!(bar.left().as_deref(), Some(b));
        assert_eq!(bar.left(), None);
        assert_eq!(bar.page_at(b, a, false).as_deref(), Some(a));
        // They only looked: nothing to catch up with.
        bar.caret_moved();
        assert_eq!(bar.left(), None);
        // They send the page back themselves with the caret still in the bar.
        bar.caret_moved();
        bar.page_sent(true);
        assert_eq!(bar.page_at(a, b, true).as_deref(), Some(b));
    }

    #[test]
    fn sent_text_makes_way_and_text_left_behind_goes_with_the_page() {
        let (was, url) = ("https://1.test/", "https://1.test/a");
        let mut bar = AddressBar::new(TabId(1));
        bar.typed();
        // A caret move after typing is still typing.
        bar.caret_moved();
        assert_eq!(bar.page_at(was, url, true), None);
        // Enter: the focus stays, and the address and its redirects are followed.
        bar.sent();
        assert_eq!(bar.page_at(was, url, true).as_deref(), Some(url));
        assert_eq!(bar.page_at(was, url, true).as_deref(), Some(url));
        bar.typed();
        assert_eq!(bar.left(), None);
        // A page that woke up is where it was. One that went elsewhere takes the bar.
        assert_eq!(bar.page_at(url, url, false), None);
        assert_eq!(bar.page_at(was, url, false).as_deref(), Some(url));
        // A reload gives the address back, but not to someone who is typing.
        bar.typed();
        bar.page_sent(true);
        assert_eq!(bar.page_at(url, url, true), None);
        bar.page_sent(false);
        assert_eq!(bar.page_at(url, url, false).as_deref(), Some(url));
    }

    #[test]
    fn a_tab_picked_again_shows_its_own_address() {
        let mut tabs = vec![tab(1)];
        let mut bar = AddressBar::new(TabId(1));
        // The scan view showed an agent's page in its bar.
        assert_eq!(
            bar.show(&mut tabs, 0, "https://agent.test/").as_deref(),
            Some("https://1.test/")
        );
        bar.caret_moved();
        assert_eq!(bar.show(&mut tabs, 0, "https://1.test/"), None);
    }
}
