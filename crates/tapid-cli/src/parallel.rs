//! Bounded parallel work whose results are used in input order.
//!
//! Only the work itself runs on worker threads. Results, and therefore receipts,
//! reports and the error that is returned, do not depend on which item finishes first.
use std::collections::BTreeMap;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError, mpsc};

/// Simultaneous items, about as many connections as npm opens to one registry.
pub(crate) const WORKERS: usize = 16;

/// How far work may run ahead of the next item to consume. Results can hold open files
/// and unpacked trees, so one slow item must not let all later results pile up.
const WINDOW: usize = 4 * WORKERS;

#[derive(Default)]
struct Progress {
    next: usize,
    consumed: usize,
    stopped: bool,
}

/// Hands out indices in order, at most [`WINDOW`] ahead of what was consumed.
#[derive(Default)]
struct Queue {
    progress: Mutex<Progress>,
    changed: Condvar,
}

impl Queue {
    fn lock(&self) -> MutexGuard<'_, Progress> {
        self.progress.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The next index to work on, or `None` when there is nothing left to start.
    fn claim(&self, total: usize) -> Option<usize> {
        let mut progress = self
            .changed
            .wait_while(self.lock(), |progress| {
                !progress.stopped
                    && progress.next < total
                    && progress.next >= progress.consumed + WINDOW
            })
            .unwrap_or_else(PoisonError::into_inner);
        if progress.stopped || progress.next >= total {
            return None;
        }
        progress.next += 1;
        Some(progress.next - 1)
    }

    fn consumed(&self, count: usize) {
        self.lock().consumed = count;
        self.changed.notify_all();
    }

    fn stop(&self) {
        self.lock().stopped = true;
        self.changed.notify_all();
    }
}

/// Stops new work when the caller leaves, by success, error or panic. Without it a
/// waiting worker would keep the thread scope open forever.
struct StopOnDrop<'a>(&'a Queue);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// Runs `work` for each item on up to [`WORKERS`] threads and passes each success to
/// `consume` on the calling thread, in input order. Returns the first error in input
/// order; items that have not started by then are skipped, running ones finish first.
pub(crate) fn in_order<T: Sync, R: Send, E: Send>(
    items: &[T],
    work: impl Fn(&T) -> Result<R, E> + Sync,
    mut consume: impl FnMut(usize, R) -> Result<(), E>,
) -> Result<(), E> {
    let queue = Queue::default();
    std::thread::scope(|scope| {
        let (results, finished) = mpsc::channel();
        for _ in 0..WORKERS.min(items.len()) {
            let results = results.clone();
            let (queue, work) = (&queue, &work);
            scope.spawn(move || {
                while let Some(index) = queue.claim(items.len()) {
                    // A panic leaves a gap that is never consumed: release the workers
                    // that wait for it.
                    let on_panic = StopOnDrop(queue);
                    let result = work(&items[index]);
                    std::mem::forget(on_panic);
                    if results.send((index, result)).is_err() {
                        return;
                    }
                }
            });
        }
        drop(results);
        let _stop = StopOnDrop(&queue);
        let mut early = BTreeMap::new();
        let mut wanted = 0;
        // The channel closes when every worker is done. A worker that panicked leaves a
        // gap, and the scope then resumes that panic.
        for (index, result) in finished {
            early.insert(index, result);
            while let Some(result) = early.remove(&wanted) {
                consume(wanted, result?)?;
                wanted += 1;
                queue.consumed(wanted);
            }
        }
        Ok(())
    })
}

/// Like [`in_order`] for work that reports its own problems in its result.
pub(crate) fn map<T: Sync, R: Send>(items: &[T], work: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let mut results = Vec::with_capacity(items.len());
    let outcome = in_order(
        items,
        |item| Ok::<_, std::convert::Infallible>(work(item)),
        |_, result| {
            results.push(result);
            Ok(())
        },
    );
    match outcome {
        Ok(()) => results,
        Err(never) => match never {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[test]
    fn items_overlap_and_are_consumed_in_input_order_on_the_calling_thread() {
        // Every worker must be inside `work` at once for the barrier to open.
        let barrier = Barrier::new(WORKERS);
        let items = (0..WORKERS).collect::<Vec<_>>();
        let caller = std::thread::current().id();
        let mut seen = Vec::new();
        in_order(
            &items,
            |item| {
                barrier.wait();
                std::thread::sleep(Duration::from_millis((WORKERS - item) as u64));
                Ok::<_, ()>(item * 2)
            },
            |index, value| {
                assert_eq!(std::thread::current().id(), caller);
                seen.push((index, value));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(seen, items.iter().map(|n| (*n, n * 2)).collect::<Vec<_>>());
    }

    #[test]
    fn the_first_error_in_input_order_wins_and_stops_new_work() {
        let items = (0..1000).collect::<Vec<usize>>();
        let started = Mutex::new(0);
        let mut consumed = Vec::new();
        let error = in_order(
            &items,
            |item| {
                *started.lock().unwrap() += 1;
                match item {
                    3 => {
                        std::thread::sleep(Duration::from_millis(30));
                        Err("third")
                    }
                    4 => Err("fourth"),
                    _ => {
                        std::thread::sleep(Duration::from_millis(2));
                        Ok(*item)
                    }
                }
            },
            |_, value| {
                consumed.push(value);
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(error, "third");
        assert_eq!(consumed, [0, 1, 2]);
        assert!(*started.lock().unwrap() < items.len());
    }

    #[test]
    fn a_slow_item_bounds_how_many_later_results_wait_for_it() {
        let items = (0..1000).collect::<Vec<usize>>();
        let finished = AtomicUsize::new(0);
        let mut consumed = 0;
        in_order(
            &items,
            |item| {
                if *item == 0 {
                    std::thread::sleep(Duration::from_millis(100));
                }
                finished.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ()>(())
            },
            |index, ()| {
                assert!(finished.load(Ordering::SeqCst) <= index + 2 * WINDOW);
                consumed += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(consumed, items.len());
    }

    #[test]
    fn a_failure_or_panic_releases_workers_that_wait_for_it() {
        let items = (0..1000).collect::<Vec<usize>>();
        let slow_first = |item: &usize| {
            if *item == 0 {
                std::thread::sleep(Duration::from_millis(50));
            }
        };
        let failed = in_order(
            &items,
            |item| {
                slow_first(item);
                if *item == 0 { Err("first") } else { Ok(()) }
            },
            |_, ()| Ok(()),
        );
        assert_eq!(failed, Err("first"));
        for panic_in_work in [true, false] {
            let panicked = std::panic::catch_unwind(|| {
                in_order(
                    &items,
                    |item| {
                        slow_first(item);
                        assert!(*item != 0 || !panic_in_work);
                        Ok::<_, ()>(())
                    },
                    |_, ()| {
                        assert!(panic_in_work);
                        Ok(())
                    },
                )
            });
            assert!(panicked.is_err());
        }
    }

    #[test]
    fn a_consumer_error_is_returned_and_empty_input_is_fine() {
        assert_eq!(
            in_order(&[1, 2], |_| Ok(()), |_, ()| Err("full")),
            Err("full")
        );
        assert_eq!(
            in_order(&[(); 0], |()| Ok::<_, ()>(()), |_, ()| Ok(())),
            Ok(())
        );
        assert_eq!(map(&[1, 2, 3], |n| n + 1), [2, 3, 4]);
    }

    #[test]
    #[should_panic]
    fn a_panicking_item_does_not_look_like_success() {
        let _ = in_order(
            &[1, 2, 3],
            |item| {
                assert_ne!(*item, 2);
                Ok::<_, ()>(())
            },
            |_, ()| Ok(()),
        );
    }
}
