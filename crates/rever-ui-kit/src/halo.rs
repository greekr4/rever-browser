//! The halo round a green or amber mark that lives: the ring of an agent's tab, the dot of
//! the hand-off pill.

use std::time::Duration;

use gpui::Animation;

/// `pulse 1.6s ease-out`.
const PULSE: Duration = Duration::from_millis(1600);
/// How often the halo of a mark that waits for the user pulses. Each step of an animation
/// draws the whole window, and the user can be away for hours.
const PULSES: u32 = 5;

/// A halo that pulses as long as it is there.
pub fn endless() -> Animation {
    Animation::new(PULSE).repeat()
}

/// How far the halo has grown at `progress` of one pulse, from 0 to 1, and its opacity.
pub fn pulse(progress: f32) -> (f32, f32) {
    let grown = 1.0 - (1.0 - progress).powi(2);
    (grown, 0.55 * (1.0 - grown))
}

/// The halo of a mark that waits for the user, drawn with [`waiting_pulse`].
pub fn waiting() -> Animation {
    Animation::new(PULSE * PULSES)
}

/// [`pulse`] at `progress` of [`waiting`]. When the pulses are over the halo stands half
/// grown, so the mark still differs from one that waits for nobody.
pub fn waiting_pulse(progress: f32) -> (f32, f32) {
    if progress >= 1.0 {
        return (0.5, 0.275);
    }
    pulse((progress * PULSES as f32).fract())
}

#[cfg(test)]
mod tests {
    use gpui::{AnimationExt, Context, Render, TestAppContext, Window, div, prelude::*};

    use super::*;

    /// A window with one mark, which counts how often it was drawn.
    struct Mark {
        draws: usize,
        animation: fn() -> Animation,
    }

    impl Render for Mark {
        fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
            self.draws += 1;
            div().with_animation("halo", (self.animation)(), |mark, progress| {
                let (_, opacity) = waiting_pulse(progress);
                mark.opacity(opacity)
            })
        }
    }

    /// How often the window is drawn in the hundred frames after `seconds`.
    fn draws_after(seconds: u64, animation: fn() -> Animation, cx: &mut TestAppContext) -> usize {
        let (mark, cx) = cx.add_window_view(|_, _| Mark {
            draws: 0,
            animation,
        });
        cx.run_until_parked();
        cx.executor().advance_clock(Duration::from_secs(seconds));
        let mut frames = |count: usize| {
            for _ in 0..count {
                cx.update(|window, cx| window.simulate_next_frame(cx));
                cx.executor().advance_clock(Duration::from_millis(16));
                cx.run_until_parked();
            }
            mark.read_with(cx, |mark, _| mark.draws)
        };
        let before = frames(1);
        frames(100) - before
    }

    #[gpui::test]
    fn a_mark_that_waits_stops_drawing_the_window_after_its_pulses(cx: &mut TestAppContext) {
        assert_eq!(draws_after(0, endless, cx), 100);
        assert_eq!(draws_after(0, waiting, cx), 100);
        assert_eq!(draws_after(3600, endless, cx), 100);
        assert_eq!(draws_after(3600, waiting, cx), 0);
    }

    #[test]
    fn the_halo_grows_and_fades_at_each_pulse_and_stays_after_the_last() {
        assert_eq!(waiting_pulse(0.0), (0.0, 0.55));
        let (grown, opacity) = waiting_pulse(0.19);
        assert!(grown > 0.99 && opacity < 0.01, "{grown} {opacity}");
        let (grown, _) = waiting_pulse(0.21);
        assert!(grown < 0.2, "{grown}");
        assert_eq!(waiting_pulse(1.0), (0.5, 0.275));
    }
}
