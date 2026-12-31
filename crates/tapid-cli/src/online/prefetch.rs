//! Bounded background retrieval of registry metadata ahead of resolution.
//!
//! Workers only fetch and parse documents. Release-age and provenance policy,
//! record normalization and every resolution decision stay on the consumer in
//! resolution order, so results and reports do not depend on request timing.
//! A request is made only for a package whose route and transport the consumer
//! already validated, so credentials never reach an origin a normal fetch would
//! not use. A worker error is kept until the consumer asks for that package; a
//! prediction that resolution never needs costs bandwidth and nothing else.
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread::JoinHandle;

use tapid_core::{PackageName, PackageSource, RegistryOrigin};
use tapid_registry_client::{HttpsTransport, RegistryArtifact, RegistryClientError};

use super::fetch_artifacts;
use crate::parallel::WORKERS;

pub(super) type Key = (PackageSource, PackageName);
pub(super) type Fetched = Result<Vec<RegistryArtifact>, RegistryClientError>;

enum Slot {
    Pending,
    Done(Result<Arc<Vec<RegistryArtifact>>, RegistryClientError>),
}

pub(super) struct Job {
    key: Key,
    transport: Arc<HttpsTransport>,
    registry: RegistryOrigin,
    allow_missing_integrity: bool,
    quiet_before: Option<i64>,
}

#[derive(Default)]
struct State {
    slots: BTreeMap<Key, Slot>,
    /// Packages that finished since the consumer last looked, oldest first.
    arrivals: VecDeque<Key>,
}

struct Shared {
    state: Mutex<State>,
    done: Condvar,
    /// Set when the prefetcher is dropped: queued requests are then discarded.
    shutdown: AtomicBool,
}

type FetchFn = dyn Fn(&Job) -> Fetched + Send + Sync;

pub(super) struct Prefetcher {
    shared: Arc<Shared>,
    jobs: Option<mpsc::Sender<Job>>,
    workers: Vec<JoinHandle<()>>,
    max_outstanding: usize,
}

impl Prefetcher {
    /// `max_outstanding` bounds requests queued or running and documents not yet taken.
    pub(super) fn new(max_outstanding: usize) -> Self {
        Self::with_fetch(max_outstanding, |job| {
            fetch_artifacts(
                &job.transport,
                &job.registry,
                &job.key.1,
                job.allow_missing_integrity,
                job.quiet_before,
            )
        })
    }

    pub(super) fn with_fetch(
        max_outstanding: usize,
        fetch: impl Fn(&Job) -> Fetched + Send + Sync + 'static,
    ) -> Self {
        let fetch: Arc<FetchFn> = Arc::new(fetch);
        let shared = Arc::new(Shared {
            state: Mutex::new(State::default()),
            done: Condvar::new(),
            shutdown: AtomicBool::new(false),
        });
        let (jobs, queue) = mpsc::channel::<Job>();
        let queue = Arc::new(Mutex::new(queue));
        let workers = (0..WORKERS)
            .map(|_| {
                let shared = Arc::clone(&shared);
                let queue = Arc::clone(&queue);
                let fetch = Arc::clone(&fetch);
                std::thread::spawn(move || {
                    loop {
                        let job = match queue.lock() {
                            Ok(queue) => queue.recv(),
                            Err(_) => return,
                        };
                        let Ok(job) = job else { return };
                        if shared.shutdown.load(Ordering::Acquire) {
                            return;
                        }
                        // A panic drops the slot, so the consumer fetches it directly
                        // instead of waiting for a result that will never arrive.
                        let fetched =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fetch(&job)));
                        let Ok(mut state) = shared.state.lock() else {
                            return;
                        };
                        match fetched {
                            Ok(fetched) => {
                                state.arrivals.push_back(job.key.clone());
                                state
                                    .slots
                                    .insert(job.key, Slot::Done(fetched.map(Arc::new)));
                            }
                            Err(_) => {
                                state.slots.remove(&job.key);
                            }
                        }
                        shared.done.notify_all();
                    }
                })
            })
            .collect();
        Self {
            shared,
            jobs: Some(jobs),
            workers,
            max_outstanding,
        }
    }

    /// Queues a request unless it is already queued or finished, or the bound is
    /// reached by requests that are all still running.
    pub(super) fn request(
        &self,
        registry: &PackageSource,
        name: &PackageName,
        transport: Arc<HttpsTransport>,
        allow_missing_integrity: bool,
        quiet_before: Option<i64>,
    ) {
        let (Some(origin), Some(jobs)) = (registry.registry(), &self.jobs) else {
            return;
        };
        let key = (registry.clone(), name.clone());
        let Ok(mut state) = self.shared.state.lock() else {
            return;
        };
        if state.slots.contains_key(&key) {
            return;
        }
        if state.slots.len() >= self.max_outstanding {
            // Finished results that resolution has not asked for are speculation
            // that may never be used; drop one rather than stop prefetching.
            // Running requests are never evicted.
            let evictable = state
                .slots
                .iter()
                .find(|(_, slot)| matches!(slot, Slot::Done(_)))
                .map(|(key, _)| key.clone());
            match evictable {
                Some(evicted) => {
                    state.slots.remove(&evicted);
                }
                None => return,
            }
        }
        state.slots.insert(key.clone(), Slot::Pending);
        let job = Job {
            key: key.clone(),
            transport,
            registry: origin.clone(),
            allow_missing_integrity,
            quiet_before,
        };
        if jobs.send(job).is_err() {
            state.slots.remove(&key);
        }
    }

    /// Returns the finished result for a requested package, waiting if it is
    /// still running, or `None` when it was never requested.
    pub(super) fn take(&self, registry: &PackageSource, name: &PackageName) -> Option<Fetched> {
        let key = (registry.clone(), name.clone());
        loop {
            while self.next_arrival().is_some() {}
            if let Some(answer) = self.take_or_wait(&key) {
                return answer;
            }
        }
    }

    /// Answers like [`Self::take`], except that it returns `None` whenever
    /// [`Self::next_arrival`] has something, so the caller can act on it and ask again.
    pub(super) fn take_or_wait(&self, key: &Key) -> Option<Option<Fetched>> {
        let Ok(mut state) = self.shared.state.lock() else {
            return Some(None);
        };
        loop {
            // Also when the wanted document is ready: it can be one of the arrivals, and
            // taking it first would hide it from the caller.
            if !state.arrivals.is_empty() {
                return None;
            }
            match state.slots.get(key) {
                None => return Some(None),
                Some(Slot::Done(_)) => {
                    return Some(match state.slots.remove(key) {
                        Some(Slot::Done(fetched)) => Some(fetched.map(Arc::unwrap_or_clone)),
                        _ => None,
                    });
                }
                Some(Slot::Pending) => match self.shared.done.wait(state) {
                    Ok(woken) => state = woken,
                    Err(_) => return Some(None),
                },
            }
        }
    }

    /// The next successful document that finished and was not taken yet.
    pub(super) fn next_arrival(&self) -> Option<(Key, Arc<Vec<RegistryArtifact>>)> {
        let mut state = self.shared.state.lock().ok()?;
        while let Some(key) = state.arrivals.pop_front() {
            if let Some(Slot::Done(Ok(artifacts))) = state.slots.get(&key) {
                let artifacts = Arc::clone(artifacts);
                return Some((key, artifacts));
            }
        }
        None
    }

    /// The document of a request that succeeded and was not taken yet.
    pub(super) fn finished(&self, key: &Key) -> Option<Arc<Vec<RegistryArtifact>>> {
        match self.shared.state.lock().ok()?.slots.get(key) {
            Some(Slot::Done(Ok(artifacts))) => Some(Arc::clone(artifacts)),
            _ => None,
        }
    }
}

impl Drop for Prefetcher {
    fn drop(&mut self) {
        // Requests that have not started are discarded; running ones finish first.
        self.shared.shutdown.store(true, Ordering::Release);
        self.jobs.take();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    const MAX_OUTSTANDING: usize = 32;

    fn source(name: &str) -> (PackageSource, PackageName) {
        (
            "https://registry.npmjs.org".parse().unwrap(),
            name.parse().unwrap(),
        )
    }

    fn transport() -> Arc<HttpsTransport> {
        Arc::new(
            HttpsTransport::authenticated_metadata(
                ["https://registry.npmjs.org".to_owned()],
                std::iter::empty(),
            )
            .unwrap(),
        )
    }

    #[test]
    fn requests_run_concurrently_within_the_worker_limit_and_return_by_package() {
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let (running_in, peak_in) = (Arc::clone(&running), Arc::clone(&peak));
        let prefetcher = Prefetcher::with_fetch(MAX_OUTSTANDING, move |_| {
            let now = running_in.fetch_add(1, Ordering::SeqCst) + 1;
            peak_in.fetch_max(now, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(40));
            running_in.fetch_sub(1, Ordering::SeqCst);
            Ok(Vec::new())
        });
        let transport = transport();
        let names: Vec<_> = (0..MAX_OUTSTANDING).map(|n| format!("pkg-{n}")).collect();
        for name in &names {
            let (registry, name) = source(name);
            prefetcher.request(&registry, &name, Arc::clone(&transport), false, None);
        }
        for name in &names {
            let (registry, name) = source(name);
            assert!(prefetcher.take(&registry, &name).unwrap().is_ok());
        }
        let peak = peak.load(Ordering::SeqCst);
        assert!(peak > 1, "requests never overlapped");
        assert!(peak <= WORKERS, "{peak} simultaneous requests");
        let (registry, name) = source("never-requested");
        assert!(prefetcher.take(&registry, &name).is_none());
    }

    #[test]
    fn running_requests_are_never_evicted_and_finished_speculation_is_reclaimed() {
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let gate = Arc::clone(&release);
        let prefetcher = Prefetcher::with_fetch(MAX_OUTSTANDING, move |_| {
            let (open, changed) = &*gate;
            let mut open = open.lock().unwrap();
            while !*open {
                open = changed.wait(open).unwrap();
            }
            Ok(Vec::new())
        });
        let transport = transport();
        for n in 0..MAX_OUTSTANDING + 8 {
            let (registry, name) = source(&format!("pkg-{n}"));
            prefetcher.request(&registry, &name, Arc::clone(&transport), false, None);
        }
        // Nothing has finished yet, so the extra requests found no room.
        let (registry, name) = source(&format!("pkg-{}", MAX_OUTSTANDING + 7));
        assert!(prefetcher.take(&registry, &name).is_none());
        {
            let (open, changed) = &*release;
            *open.lock().unwrap() = true;
            changed.notify_all();
        }
        let (registry, name) = source("pkg-0");
        assert!(prefetcher.take(&registry, &name).unwrap().is_ok());
        // Wait until every earlier request has finished without being consumed.
        while prefetcher
            .shared
            .state
            .lock()
            .unwrap()
            .slots
            .values()
            .any(|slot| matches!(slot, Slot::Pending))
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        // They are finished and unconsumed, so each new request evicts one.
        for n in 100..100 + MAX_OUTSTANDING {
            let (registry, name) = source(&format!("later-{n}"));
            prefetcher.request(&registry, &name, Arc::clone(&transport), false, None);
        }
        let (registry, name) = source(&format!("later-{}", 100 + MAX_OUTSTANDING - 1));
        assert!(prefetcher.take(&registry, &name).unwrap().is_ok());
    }

    #[test]
    fn waiting_returns_early_when_another_request_finishes() {
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let gate = Arc::clone(&release);
        let prefetcher = Prefetcher::with_fetch(MAX_OUTSTANDING, move |job| {
            let (open, changed) = &*gate;
            let mut open = open.lock().unwrap();
            while job.key.1.as_str() == "slow" && !*open {
                open = changed.wait(open).unwrap();
            }
            Ok(Vec::new())
        });
        let transport = transport();
        for name in ["slow", "quick"] {
            let (registry, name) = source(name);
            prefetcher.request(&registry, &name, Arc::clone(&transport), false, None);
        }
        let slow = source("slow");
        // Blocks until "quick" arrives, although "slow" is still running, and does not
        // hand over "quick" itself before its arrival was seen.
        assert!(prefetcher.take_or_wait(&slow).is_none());
        assert!(prefetcher.take_or_wait(&source("quick")).is_none());
        assert_eq!(prefetcher.next_arrival().unwrap().0, source("quick"));
        assert!(prefetcher.next_arrival().is_none());
        assert!(prefetcher.finished(&source("quick")).is_some());
        assert!(prefetcher.finished(&slow).is_none());
        {
            let (open, changed) = &*release;
            *open.lock().unwrap() = true;
            changed.notify_all();
        }
        assert!(prefetcher.take(&slow.0, &slow.1).unwrap().is_ok());
    }

    #[test]
    fn dropping_the_prefetcher_discards_requests_that_have_not_started() {
        let started = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&started);
        let prefetcher = Prefetcher::with_fetch(MAX_OUTSTANDING, move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(250));
            Ok(Vec::new())
        });
        let transport = transport();
        for n in 0..MAX_OUTSTANDING {
            let (registry, name) = source(&format!("pkg-{n}"));
            prefetcher.request(&registry, &name, Arc::clone(&transport), false, None);
        }
        std::thread::sleep(Duration::from_millis(30));
        let begun = Instant::now();
        drop(prefetcher);
        assert!(
            begun.elapsed() < Duration::from_millis(700),
            "drop waited for queued requests"
        );
        assert!(started.load(Ordering::SeqCst) <= WORKERS + WORKERS);
    }

    #[test]
    fn a_panicking_fetch_is_dropped_so_the_consumer_never_waits_for_it() {
        let prefetcher = Prefetcher::with_fetch(MAX_OUTSTANDING, |_| panic!("worker failure"));
        let (registry, name) = source("broken");
        prefetcher.request(&registry, &name, transport(), false, None);
        assert!(prefetcher.take(&registry, &name).is_none());
    }
}
