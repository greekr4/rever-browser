//! Chrome's keyboard shortcuts, with Cmd on macOS and Ctrl on Windows. Bindings match before
//! the page sees the key, so a page never receives Cmd+W and the like.

use gpui::{
    App, Context, Div, FocusHandle, Focusable, KeyBinding, MouseButton, NavigationDirection,
    Window, actions, prelude::*,
};
use rever_ui_kit::platform::binding;
use rever_ui_kit::text_input::SelectAll;
use rever_ui_markdown::CopySelection;

use crate::app::Browser;
use crate::engine::Engine;

actions!(
    browser,
    [
        NewTab,
        CloseTab,
        ReopenClosedTab,
        NextTab,
        PrevTab,
        Tab1,
        Tab2,
        Tab3,
        Tab4,
        Tab5,
        Tab6,
        Tab7,
        Tab8,
        LastTab,
        FocusAddress,
        FindInPage,
        FindNext,
        FindPrevious,
        ToggleSpaces,
        Reload,
        Back,
        Forward,
        Bookmark,
        ZoomIn,
        ZoomOut,
        ZoomReset,
        Minimize,
        Hide,
        Quit,
        ToggleMemory,
        ToggleBookmarks,
        OpenPalette,
        PaletteUp,
        PaletteDown,
        PaletteClose,
    ]
);

// Not a browser shortcut: it only fires while a chat message holds focus,
// right after a text drag, so the page's and the input's own Cmd-C are
// untouched.

pub fn bind_keys(cx: &mut App) {
    let keys = [
        binding("secondary-t", NewTab, None, cx),
        binding("secondary-c", CopySelection, Some("MarkdownSelection"), cx),
        binding("secondary-w", CloseTab, None, cx),
        binding("secondary-shift-t", ReopenClosedTab, None, cx),
        KeyBinding::new("ctrl-tab", NextTab, None),
        KeyBinding::new("ctrl-shift-tab", PrevTab, None),
        binding("secondary-1", Tab1, None, cx),
        binding("secondary-2", Tab2, None, cx),
        binding("secondary-3", Tab3, None, cx),
        binding("secondary-4", Tab4, None, cx),
        binding("secondary-5", Tab5, None, cx),
        binding("secondary-6", Tab6, None, cx),
        binding("secondary-7", Tab7, None, cx),
        binding("secondary-8", Tab8, None, cx),
        binding("secondary-9", LastTab, None, cx),
        // Option+S, as in ego lite; in the grid view Escape goes back.
        KeyBinding::new("alt-s", ToggleSpaces, None),
        KeyBinding::new("escape", ToggleSpaces, Some("Spaces")),
        binding("secondary-l", FocusAddress, None, cx),
        binding("secondary-f", FindInPage, None, cx),
        binding("secondary-g", FindNext, None, cx),
        binding("secondary-shift-g", FindPrevious, None, cx),
        binding("secondary-r", Reload, None, cx),
        binding("secondary-shift-r", Reload, None, cx),
        KeyBinding::new("f5", Reload, None),
        binding("secondary-d", Bookmark, None, cx),
        binding("secondary-=", ZoomIn, None, cx),
        binding("secondary-+", ZoomIn, None, cx),
        binding("secondary--", ZoomOut, None, cx),
        binding("secondary-0", ZoomReset, None, cx),
        binding("secondary-shift-m", ToggleMemory, None, cx),
        binding("secondary-shift-b", ToggleBookmarks, None, cx),
        // Cmd+K from any focus (the root-focus fallback keeps it alive when nothing
        // else holds focus, as Cmd+Shift+B does).
        binding("secondary-k", OpenPalette, None, cx),
        // Only while the palette is open and focus is inside it (its key context).
        KeyBinding::new("down", PaletteDown, Some("CommandPalette")),
        KeyBinding::new("ctrl-n", PaletteDown, Some("CommandPalette")),
        KeyBinding::new("up", PaletteUp, Some("CommandPalette")),
        KeyBinding::new("ctrl-p", PaletteUp, Some("CommandPalette")),
        KeyBinding::new("escape", PaletteClose, Some("CommandPalette")),
    ];
    cx.bind_keys(keys);
    // Keys that differ from system to system. On Windows a page needs Ctrl+M, H and Q, and
    // Ctrl with Alt is AltGr, which types.
    if cx.platform_info().is_mac() {
        cx.bind_keys([
            KeyBinding::new("cmd-alt-right", NextTab, None),
            KeyBinding::new("cmd-}", NextTab, None),
            KeyBinding::new("cmd-alt-left", PrevTab, None),
            KeyBinding::new("cmd-{", PrevTab, None),
            KeyBinding::new("cmd-[", Back, None),
            KeyBinding::new("cmd-]", Forward, None),
            KeyBinding::new("cmd-m", Minimize, None),
            KeyBinding::new("cmd-h", Hide, None),
            KeyBinding::new("cmd-q", Quit, None),
        ]);
    } else {
        cx.bind_keys([
            KeyBinding::new("alt-left", Back, None),
            KeyBinding::new("alt-right", Forward, None),
        ]);
    }
}

/// Cmd+1..8 pick that tab; Cmd+9 always picks the last one, as in Chrome.
fn tab_index(number: usize, count: usize) -> Option<usize> {
    (number <= count).then(|| number - 1)
}

/// Next or previous tab, wrapping around the ends.
fn cycle(active: usize, count: usize, forward: bool) -> usize {
    if forward {
        (active + 1) % count
    } else {
        (active + count - 1) % count
    }
}

/// A field that goes away with its panel keeps the focus, and from there no key reaches
/// the shortcuts of the root: the root takes it. The page keeps its own, as it comes back.
pub(crate) fn field_gone(
    page: &FocusHandle,
    root: &FocusHandle,
    window: &mut Window,
    cx: &mut App,
) {
    if !page.is_focused(window) {
        window.focus(root, cx);
    }
}

impl Browser {
    fn select_number(&mut self, number: usize, window: &mut Window, cx: &mut Context<Self>) {
        // The numbers count the tabs of the space that is shown.
        let tabs = self.space_tabs();
        if let Some(index) = tab_index(number, tabs.len()) {
            self.select_tab(tabs[index], window, cx);
        }
    }

    /// The next or the previous tab of the space that is shown.
    fn cycle_tab(&mut self, forward: bool, window: &mut Window, cx: &mut Context<Self>) {
        let tabs = self.space_tabs();
        if let Some(at) = tabs.iter().position(|index| *index == self.active) {
            self.select_tab(tabs[cycle(at, tabs.len(), forward)], window, cx);
        }
    }

    /// Hooks every shortcut to the window's root element. The root tracks focus so that
    /// when nothing else holds it (see the fallback in `render`) the shortcuts still
    /// reach these handlers: an action dispatches along the focused node's path, and a
    /// focused root puts them on it.
    pub(super) fn shortcut_handlers(&self, root: Div, cx: &mut Context<Self>) -> Div {
        root.track_focus(&self.root_focus)
            .on_action(cx.listener(|this, _: &NewTab, window, cx| this.new_tab(window, cx)))
            .on_action(
                cx.listener(|this, _: &ToggleSpaces, window, cx| this.toggle_spaces(window, cx)),
            )
            .on_action(
                cx.listener(|this, _: &CloseTab, window, cx| {
                    this.close_tab(this.active, window, cx)
                }),
            )
            .on_action(cx.listener(|this, _: &ReopenClosedTab, window, cx| {
                this.reopen_closed_tab(window, cx)
            }))
            .on_action(
                cx.listener(|this, _: &NextTab, window, cx| this.cycle_tab(true, window, cx)),
            )
            .on_action(
                cx.listener(|this, _: &PrevTab, window, cx| this.cycle_tab(false, window, cx)),
            )
            .on_action(cx.listener(|this, _: &Tab1, w, cx| this.select_number(1, w, cx)))
            .on_action(cx.listener(|this, _: &Tab2, w, cx| this.select_number(2, w, cx)))
            .on_action(cx.listener(|this, _: &Tab3, w, cx| this.select_number(3, w, cx)))
            .on_action(cx.listener(|this, _: &Tab4, w, cx| this.select_number(4, w, cx)))
            .on_action(cx.listener(|this, _: &Tab5, w, cx| this.select_number(5, w, cx)))
            .on_action(cx.listener(|this, _: &Tab6, w, cx| this.select_number(6, w, cx)))
            .on_action(cx.listener(|this, _: &Tab7, w, cx| this.select_number(7, w, cx)))
            .on_action(cx.listener(|this, _: &Tab8, w, cx| this.select_number(8, w, cx)))
            .on_action(cx.listener(|this, _: &LastTab, window, cx| {
                if let Some(last) = this.space_tabs().last() {
                    this.select_tab(*last, window, cx)
                }
            }))
            .on_action(cx.listener(|this, _: &FocusAddress, window, cx| {
                window.focus(&this.views.address.focus_handle(cx), cx);
                window.dispatch_action(Box::new(SelectAll), cx);
            }))
            .on_action(cx.listener(|this, _: &FindInPage, window, cx| this.open_find(window, cx)))
            .on_action(cx.listener(|this, _: &FindNext, _, cx| this.step_find(true, cx)))
            .on_action(cx.listener(|this, _: &FindPrevious, _, cx| this.step_find(false, cx)))
            .on_action(cx.listener(|this, _: &Reload, window, cx| {
                this.step_page(Engine::reload, window, cx)
            }))
            .on_action(
                cx.listener(|this, _: &Back, window, cx| this.step_page(Engine::back, window, cx)),
            )
            .on_action(cx.listener(|this, _: &Forward, window, cx| {
                this.step_page(Engine::forward, window, cx)
            }))
            .on_action(cx.listener(|this, _: &Bookmark, _, cx| this.toggle_bookmark(cx)))
            .on_action(
                cx.listener(|this, _: &ZoomIn, _, _| {
                    this.engine.zoom(this.active_id(), Some(true))
                }),
            )
            .on_action(cx.listener(|this, _: &ZoomOut, _, _| {
                this.engine.zoom(this.active_id(), Some(false))
            }))
            .on_action(
                cx.listener(|this, _: &ZoomReset, _, _| this.engine.zoom(this.active_id(), None)),
            )
            // The mouse's thumb buttons, and a two-finger swipe, anywhere in the window.
            .on_mouse_down(
                MouseButton::Navigate(NavigationDirection::Back),
                cx.listener(|this, _, window, cx| this.step_page(Engine::back, window, cx)),
            )
            .on_mouse_down(
                MouseButton::Navigate(NavigationDirection::Forward),
                cx.listener(|this, _, window, cx| this.step_page(Engine::forward, window, cx)),
            )
            .on_action(cx.listener(|_, _: &Minimize, window, _| window.minimize_window()))
            .on_action(cx.listener(|this, _: &ToggleMemory, _, cx| this.toggle_show_memory(cx)))
            .on_action(
                cx.listener(|this, _: &ToggleBookmarks, _, cx| this.toggle_show_bookmarks(cx)),
            )
            .on_action(cx.listener(|this, _: &OpenPalette, _, cx| this.open_palette(cx)))
            .on_action(cx.listener(|this, _: &PaletteDown, _, cx| this.palette_move(true, cx)))
            .on_action(cx.listener(|this, _: &PaletteUp, _, cx| this.palette_move(false, cx)))
            .on_action(cx.listener(|this, _: &PaletteClose, _, cx| this.close_palette(cx)))
            .on_action(cx.listener(|_, _: &Hide, _, cx| cx.hide()))
    }
}

#[cfg(test)]
mod binding_tests {
    use super::*;
    use gpui::{OperatingSystem, PlatformInfo, PlatformTarget, TestAppContext, div};

    /// What a binding is, for a comparison of two lists.
    fn said(bindings: &[KeyBinding]) -> Vec<String> {
        let mut said: Vec<_> = (bindings.iter())
            .map(|binding| {
                let keys: Vec<_> = (binding.keystrokes().iter())
                    .map(|key| key.inner().unparse(OperatingSystem::Mac))
                    .collect();
                let context = binding.predicate().map(|context| context.to_string());
                format!("{keys:?} {} {context:?}", binding.action().name())
            })
            .collect();
        said.sort();
        said
    }

    /// Every binding of `bind`, as the system `os` has it.
    fn bound(os: OperatingSystem, cx: &mut TestAppContext) -> Vec<KeyBinding> {
        cx.set_platform_info(PlatformInfo {
            os,
            target: PlatformTarget::Native,
        });
        cx.update(|cx| {
            bind_keys(cx);
            cx.key_bindings().borrow().bindings().cloned().collect()
        })
    }

    #[gpui::test]
    fn macos_has_the_shortcuts_it_had_before_windows_got_its_own(cx: &mut TestAppContext) {
        let before = [
            KeyBinding::new("cmd-t", NewTab, None),
            KeyBinding::new("cmd-c", CopySelection, Some("MarkdownSelection")),
            KeyBinding::new("cmd-w", CloseTab, None),
            KeyBinding::new("cmd-shift-t", ReopenClosedTab, None),
            KeyBinding::new("ctrl-tab", NextTab, None),
            KeyBinding::new("cmd-alt-right", NextTab, None),
            KeyBinding::new("cmd-}", NextTab, None),
            KeyBinding::new("ctrl-shift-tab", PrevTab, None),
            KeyBinding::new("cmd-alt-left", PrevTab, None),
            KeyBinding::new("cmd-{", PrevTab, None),
            KeyBinding::new("cmd-1", Tab1, None),
            KeyBinding::new("cmd-2", Tab2, None),
            KeyBinding::new("cmd-3", Tab3, None),
            KeyBinding::new("cmd-4", Tab4, None),
            KeyBinding::new("cmd-5", Tab5, None),
            KeyBinding::new("cmd-6", Tab6, None),
            KeyBinding::new("cmd-7", Tab7, None),
            KeyBinding::new("cmd-8", Tab8, None),
            KeyBinding::new("cmd-9", LastTab, None),
            KeyBinding::new("alt-s", ToggleSpaces, None),
            KeyBinding::new("escape", ToggleSpaces, Some("Spaces")),
            KeyBinding::new("cmd-l", FocusAddress, None),
            KeyBinding::new("cmd-f", FindInPage, None),
            KeyBinding::new("cmd-g", FindNext, None),
            KeyBinding::new("cmd-shift-g", FindPrevious, None),
            KeyBinding::new("cmd-r", Reload, None),
            KeyBinding::new("cmd-shift-r", Reload, None),
            KeyBinding::new("f5", Reload, None),
            KeyBinding::new("cmd-[", Back, None),
            KeyBinding::new("cmd-]", Forward, None),
            KeyBinding::new("cmd-d", Bookmark, None),
            KeyBinding::new("cmd-=", ZoomIn, None),
            KeyBinding::new("cmd-+", ZoomIn, None),
            KeyBinding::new("cmd--", ZoomOut, None),
            KeyBinding::new("cmd-0", ZoomReset, None),
            KeyBinding::new("cmd-m", Minimize, None),
            KeyBinding::new("cmd-shift-m", ToggleMemory, None),
            KeyBinding::new("cmd-shift-b", ToggleBookmarks, None),
            KeyBinding::new("cmd-k", OpenPalette, None),
            KeyBinding::new("down", PaletteDown, Some("CommandPalette")),
            KeyBinding::new("ctrl-n", PaletteDown, Some("CommandPalette")),
            KeyBinding::new("up", PaletteUp, Some("CommandPalette")),
            KeyBinding::new("ctrl-p", PaletteUp, Some("CommandPalette")),
            KeyBinding::new("escape", PaletteClose, Some("CommandPalette")),
            KeyBinding::new("cmd-h", Hide, None),
            KeyBinding::new("cmd-q", Quit, None),
        ];
        assert_eq!(said(&bound(OperatingSystem::Mac, cx)), said(&before));
    }

    #[gpui::test]
    fn windows_shortcuts_leave_the_keys_of_text_and_of_altgr_alone(cx: &mut TestAppContext) {
        for binding in bound(OperatingSystem::Windows, cx) {
            let [key] = binding.keystrokes() else {
                panic!("{binding:?} has more than one key");
            };
            let (key, held) = (key.inner(), key.inner().modifiers);
            assert!(!held.platform, "{key:?} is a key of Windows itself");
            assert!(!(held.control && held.alt), "{key:?} types with AltGr");
            let of_text =
                held.control && matches!(key.key.as_str(), "a" | "c" | "v" | "x" | "z" | "y");
            assert!(
                !of_text || binding.predicate().is_some(),
                "{key:?} is taken from the page"
            );
        }
    }

    #[gpui::test]
    fn ctrl_opens_a_tab_on_windows_and_the_windows_key_does_not(cx: &mut TestAppContext) {
        let keys = said(&bound(OperatingSystem::Windows, cx));
        let opens = |key: &str| keys.contains(&format!("[\"{key}\"] browser::NewTab None"));
        assert!(opens("ctrl-t") && !opens("cmd-t"), "{keys:#?}");
    }

    /// A root that records the view-toggle actions it receives, so a test can
    /// check a keystroke reaches the handler the way the shell wires it up.
    struct Probe {
        focus: FocusHandle,
        memory: bool,
        bookmarks: bool,
    }

    impl Render for Probe {
        fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
            div()
                .track_focus(&self.focus)
                .on_action(cx.listener(|this, _: &ToggleMemory, _, _| this.memory = !this.memory))
                .on_action(
                    cx.listener(|this, _: &ToggleBookmarks, _, _| this.bookmarks = !this.bookmarks),
                )
        }
    }

    #[gpui::test]
    fn cmd_shift_b_toggles_bookmarks_like_cmd_shift_m_toggles_memory(cx: &mut TestAppContext) {
        cx.update(bind_keys);
        let (probe, cx) = cx.add_window_view(|window, cx| {
            let focus = cx.focus_handle();
            window.focus(&focus, cx);
            Probe {
                focus,
                memory: false,
                bookmarks: false,
            }
        });
        cx.run_until_parked();

        cx.simulate_keystrokes("secondary-shift-m");
        cx.simulate_keystrokes("secondary-shift-b");
        cx.run_until_parked();

        probe.read_with(cx, |probe, _| {
            assert!(probe.memory, "Cmd+Shift+M did not reach ToggleMemory");
            assert!(probe.bookmarks, "Cmd+Shift+B did not reach ToggleBookmarks");
        });
    }

    /// Mirrors the shell: the root tracks focus and carries the toggle handler, a focused
    /// page child eats keys with `stop_propagation`, an address child stands in for a text
    /// input, and the root is focused as a fallback when nothing else holds focus.
    struct Shell {
        root_focus: FocusHandle,
        page_focus: FocusHandle,
        address_focus: FocusHandle,
        /// The field of an open panel.
        panel_focus: Option<FocusHandle>,
        bookmarks: bool,
    }

    impl Render for Shell {
        fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
            if window.focused(cx).is_none() {
                window.focus(&self.root_focus, cx);
            }
            let page = div()
                .track_focus(&self.page_focus)
                .on_key_down(cx.listener(|_, _: &gpui::KeyDownEvent, _, cx| cx.stop_propagation()));
            let address = div().track_focus(&self.address_focus);
            let panel = self.panel_focus.as_ref();
            div()
                .track_focus(&self.root_focus)
                .on_action(cx.listener(|this, _: &ToggleBookmarks, _, cx| {
                    this.bookmarks = !this.bookmarks;
                    cx.notify();
                }))
                .child(page)
                .child(address)
                .children(panel.map(|field| div().track_focus(field)))
        }
    }

    /// Dispatch the real Cmd+Shift+B keystroke with focus on `where_focus` ("page",
    /// "address", "none", or the field of a panel that then closes) and return whether the
    /// toggle fired.
    fn toggles_from(cx: &mut TestAppContext, where_focus: &str) -> bool {
        cx.update(bind_keys);
        let (shell, cx) = cx.add_window_view(|window, cx| {
            let (root_focus, page_focus, address_focus) =
                (cx.focus_handle(), cx.focus_handle(), cx.focus_handle());
            let panel_focus = cx.focus_handle();
            cx.on_focus_lost(window, |this: &mut Shell, window, cx| {
                field_gone(&this.page_focus, &this.root_focus, window, cx)
            })
            .detach();
            match where_focus {
                "panel" => window.focus(&panel_focus, cx),
                "page" => window.focus(&page_focus, cx),
                "address" => window.focus(&address_focus, cx),
                _ => window.blur(cx),
            }
            Shell {
                root_focus,
                page_focus,
                address_focus,
                panel_focus: Some(panel_focus),
                bookmarks: false,
            }
        });
        cx.run_until_parked();
        shell.update(cx, |shell, cx| {
            shell.panel_focus = None;
            cx.notify();
        });
        cx.run_until_parked();
        cx.simulate_keystrokes("secondary-shift-b");
        cx.run_until_parked();
        shell.read_with(cx, |shell, _| shell.bookmarks)
    }

    #[gpui::test]
    fn cmd_shift_b_toggles_from_the_page(cx: &mut TestAppContext) {
        assert!(toggles_from(cx, "page"));
    }

    #[gpui::test]
    fn cmd_shift_b_toggles_from_a_text_input(cx: &mut TestAppContext) {
        assert!(toggles_from(cx, "address"));
    }

    #[gpui::test]
    fn cmd_shift_b_toggles_after_the_panel_of_a_field_in_use_closed(cx: &mut TestAppContext) {
        assert!(toggles_from(cx, "panel"));
    }

    #[gpui::test]
    fn the_page_keeps_the_focus_while_it_is_not_drawn(cx: &mut TestAppContext) {
        cx.add_empty_window().update(|window, cx| {
            let (page, root) = (cx.focus_handle(), cx.focus_handle());
            window.focus(&page, cx);
            field_gone(&page, &root, window, cx);
            assert!(page.is_focused(window));
        });
    }

    #[gpui::test]
    fn cmd_shift_b_toggles_when_nothing_holds_focus(cx: &mut TestAppContext) {
        // The render fallback focuses the root so the shortcut still reaches it.
        assert!(toggles_from(cx, "none"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn number_shortcuts_pick_only_existing_tabs_and_9_is_last_tab() {
        assert_eq!(tab_index(1, 3), Some(0));
        assert_eq!(tab_index(3, 3), Some(2));
        assert_eq!(tab_index(4, 3), None);
    }

    #[test]
    fn next_and_previous_tab_wrap_around_at_both_ends() {
        assert_eq!(cycle(2, 3, true), 0);
        assert_eq!(cycle(0, 3, false), 2);
        assert_eq!(cycle(1, 3, true), 2);
    }
}
