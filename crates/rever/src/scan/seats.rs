//! How many model sessions an API scan runs at once, whatever they are for: the agents on
//! its pages, the analysts and the summaries of its report. The number is the one the user
//! set, and it goes down while the model's API refuses workers.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// The seats of one scan. A session that reads takes one before it starts and leaves it
/// with [`Seat`]'s end. The agents on pages are counted by the scan.
#[derive(Debug, Default)]
pub(crate) struct Seats {
    taken: Mutex<Taken>,
    left: Condvar,
}

#[derive(Debug, Default)]
struct Taken {
    /// `None` for a caller without a scan around it: no limit of its own.
    most: Option<usize>,
    pages: usize,
    readers: usize,
    /// Readers that wait for a seat and have no spare one to leave.
    waiting: usize,
    /// These go before the next page.
    readers_first: bool,
}

impl Taken {
    fn free(&self) -> usize {
        self.most.map_or(usize::MAX, |most| {
            most.saturating_sub(self.pages + self.readers)
        })
    }
}

impl Seats {
    fn taken(&self) -> MutexGuard<'_, Taken> {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The scan runs `most` sessions at once and has `pages` agents on pages.
    /// `readers_first`: more agents start with what the readers read, so these get the next
    /// seats.
    pub(super) fn set(&self, most: usize, pages: usize, readers_first: bool) {
        let mut taken = self.taken();
        (taken.most, taken.pages) = (Some(most), pages);
        taken.readers_first = readers_first;
        drop(taken);
        self.left.notify_all();
    }

    pub(super) fn free(&self) -> usize {
        self.taken().free()
    }

    /// Take a seat for one more agent beside the `pages` on pages. False when none is free,
    /// or a reader goes first.
    pub(super) fn page(&self, pages: usize) -> bool {
        let mut taken = self.taken();
        taken.pages = pages;
        let before = if taken.readers_first {
            taken.waiting
        } else {
            0
        };
        let free = taken.free() > before;
        taken.pages += usize::from(free);
        free
    }

    /// Wait for a seat for a session that only reads, with `spare` more left free for the
    /// agents on pages. `None` once `stop` is on.
    pub(crate) fn reader(&self, spare: usize, stop: &AtomicBool) -> Option<Seat<'_>> {
        let first = usize::from(spare == 0);
        let mut taken = self.taken();
        taken.waiting += first;
        let mut seat = None;
        while !stop.load(Ordering::Relaxed) {
            if taken.free() > spare {
                taken.readers += 1;
                seat = Some(Seat(self));
                break;
            }
            // Nobody wakes it for a stop.
            let wait = self.left.wait_timeout(taken, Duration::from_millis(200));
            taken = wait.unwrap_or_else(PoisonError::into_inner).0;
        }
        taken.waiting -= first;
        seat
    }
}

/// A seat that a reading session has while it runs.
#[derive(Debug)]
pub(crate) struct Seat<'a>(&'a Seats);

impl Drop for Seat<'_> {
    fn drop(&mut self) {
        self.0.taken().readers -= 1;
        self.0.left.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_and_readers_share_the_seats_of_a_scan() {
        let (seats, stop) = (Seats::default(), AtomicBool::new(false));
        seats.set(3, 0, false);
        assert!(seats.page(0) && seats.page(1));
        let reader = seats.reader(0, &stop);
        assert!(reader.is_some() && !seats.page(2) && seats.free() == 0);
        // One that waits gets the seat of the first.
        std::thread::scope(|scope| {
            let next = scope.spawn(|| seats.reader(0, &stop).is_some());
            drop(reader);
            assert!(next.join().unwrap());
        });
        assert!(seats.page(2) && !seats.page(3));
    }

    #[test]
    fn a_reader_leaves_seats_free_when_it_is_asked_to_and_ends_with_the_scan() {
        let (seats, stop) = (Seats::default(), AtomicBool::new(false));
        seats.set(2, 0, false);
        let first = seats.reader(1, &stop);
        assert!(first.is_some());
        std::thread::scope(|scope| {
            let second = scope.spawn(|| seats.reader(1, &stop).is_some());
            std::thread::sleep(Duration::from_millis(20));
            assert_eq!(seats.free(), 1);
            stop.store(true, Ordering::Relaxed);
            assert!(!second.join().unwrap());
        });
    }

    #[test]
    fn a_reader_that_waits_goes_before_the_next_page() {
        let (seats, stop) = (Seats::default(), AtomicBool::new(false));
        seats.set(1, 1, true);
        std::thread::scope(|scope| {
            let reader = scope.spawn(|| seats.reader(0, &stop).map(std::mem::forget));
            while seats.taken().waiting == 0 {
                std::thread::yield_now();
            }
            // The page that ended leaves its seat, and the scan has another one to start.
            seats.taken().pages = 0;
            assert!(!seats.page(0));
            seats.set(1, 0, true);
            assert!(reader.join().unwrap().is_some());
        });
        assert!(!seats.page(0));
    }

    #[test]
    fn a_step_without_a_scan_has_no_limit_here() {
        let (seats, stop) = (Seats::default(), AtomicBool::new(false));
        let all: Vec<_> = (0..50).map(|_| seats.reader(1, &stop)).collect();
        assert!(all.iter().all(Option::is_some));
    }
}
