//! Bounded parallel work whose results are used in input order.
//!
//! Only the work itself runs on worker threads. Results, and therefore receipts,
//! reports and the error that is returned, do not depend on which item finishes first.
use std::collections::BTreeMap;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    mpsc,
};

/// Simultaneous items, about as many connections as npm opens to one registry.
pub(crate) const WORKERS: usize = 16;

/// Runs `work` for each item on up to [`WORKERS`] threads and passes each success to
/// `consume` on the calling thread, in input order. Returns the first error in input
/// order; items that have not started by then are skipped, running ones finish first.
pub(crate) fn in_order<T: Sync, R: Send, E: Send>(
    items: &[T],
    work: impl Fn(&T) -> Result<R, E> + Sync,
    mut consume: impl FnMut(usize, R) -> Result<(), E>,
) -> Result<(), E> {
    let next = AtomicUsize::new(0);
    let stopped = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let (results, finished) = mpsc::channel();
        for _ in 0..WORKERS.min(items.len()) {
            let results = results.clone();
            let (next, stopped, work) = (&next, &stopped, &work);
            scope.spawn(move || {
                while !stopped.load(Ordering::Acquire) {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(index) else { return };
                    if results.send((index, work(item))).is_err() {
                        return;
                    }
                }
            });
        }
        drop(results);
        let mut early = BTreeMap::new();
        let mut wanted = 0;
        // The channel closes when every worker is done. A worker that panicked leaves a
        // gap, and the scope then resumes that panic.
        for (index, result) in finished {
            early.insert(index, result);
            while let Some(result) = early.remove(&wanted) {
                if let Err(error) = result.and_then(|value| consume(wanted, value)) {
                    stopped.store(true, Ordering::Release);
                    return Err(error);
                }
                wanted += 1;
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
    use std::sync::{Barrier, Mutex};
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
