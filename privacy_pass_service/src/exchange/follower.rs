//! Live source scheduling. Directory and history network I/O precede the store transaction.
use super::*;
use crate::fsutil::hex;
use std::{collections::HashMap, sync::Arc};
use tokio::{sync::mpsc, task::JoinHandle, time::Instant};

const REFRESH_GAP: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(super) struct Refetch(Mutex<HashMap<String, Wake>>);

#[derive(Default)]
struct Wake {
    sender: Option<mpsc::Sender<()>>,
    last: Option<Instant>,
}

impl Refetch {
    fn set(&self, name: &str, sender: Option<mpsc::Sender<()>>) {
        if let Ok(mut entries) = self.0.lock() {
            if let Some(sender) = sender {
                entries.entry(name.to_owned()).or_default().sender = Some(sender);
            } else if let Some(wake) = entries.get_mut(name) {
                wake.sender = None;
            }
        }
    }

    pub(super) fn signal(&self, now: Instant) {
        if let Ok(mut entries) = self.0.lock() {
            entries.retain(|_, wake| {
                let ready = wake.last.is_none_or(|at| now >= at + REFRESH_GAP);
                if ready
                    && wake
                        .sender
                        .as_ref()
                        .is_some_and(|tx| tx.try_send(()).is_ok())
                {
                    wake.last = Some(now);
                }
                wake.sender.as_ref().is_some_and(|tx| !tx.is_closed()) || !ready
            });
        }
    }
}

#[derive(PartialEq, Eq)]
struct Source {
    settings: SourceSettings,
    epoch: [u8; 32],
    notice: u64,
}

impl Source {
    fn same_follower(&self, other: &Self) -> bool {
        self.epoch == other.epoch
            && self.settings.issuer_name == other.settings.issuer_name
            && self.settings.directory_url == other.settings.directory_url
            && self.settings.ca_pem == other.settings.ca_pem
            && self.settings.notice_hours == other.settings.notice_hours
            && self.notice == other.notice
            && self.settings.cutoff == other.settings.cutoff
            && self.settings.rate == other.settings.rate
    }
}

struct Worker {
    source: Arc<Source>,
    task: JoinHandle<()>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Exchange {
    fn followers(&self, default_notice: u64) -> Result<Vec<Source>> {
        let db = self.db()?;
        require_plain_schema(&db)?;
        let mut query = db.prepare(&format!(
            "SELECT {SETTINGS},epoch FROM sources WHERE active=1"
        ))?;
        let rows = query.query_map([], |r| {
            let settings = settings(r)?;
            Ok(Source {
                notice: settings
                    .notice_hours
                    .map_or(default_notice, |hours| u64::from(hours) * follow::HOUR),
                settings,
                epoch: r.get(10)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The manager reconciles only on management changes (or retries a failed store read).
    /// Dropping it cancels its workers; workers validate their configuration again at commit.
    pub(super) async fn follow_sources(self: Arc<Self>, default_notice: u64, issuer_name: String) {
        let mut changes = self.changed.subscribe();
        let mut workers = HashMap::<String, Worker>::new();
        loop {
            let store = self.clone();
            let sources =
                tokio::task::spawn_blocking(move || store.followers(default_notice)).await;
            match sources {
                Ok(Ok(sources)) => {
                    let sources: HashMap<_, _> = sources
                        .into_iter()
                        .map(|source| (source.settings.name.clone(), source))
                        .collect();
                    workers.retain(|name, worker| {
                        let keep = sources
                            .get(name)
                            .is_some_and(|source| source.same_follower(&worker.source));
                        if !keep {
                            self.refetch.set(name, None);
                        }
                        keep
                    });
                    for (name, source) in sources {
                        workers.entry(name.clone()).or_insert_with(|| {
                            let source = Arc::new(source);
                            let (wake, notifications) = mpsc::channel(1);
                            self.refetch
                                .set(&name, (source.notice == 0).then_some(wake));
                            Worker {
                                task: tokio::spawn(run(
                                    self.clone(),
                                    source.clone(),
                                    notifications,
                                    issuer_name.clone(),
                                )),
                                source,
                            }
                        });
                    }
                    if changes.changed().await.is_err() {
                        return;
                    }
                }
                _ => {
                    eprintln!("exchange follower: could not read source settings");
                    tokio::time::sleep(follow::FIRST_RETRY).await;
                }
            }
        }
    }
}

struct Snapshot {
    keys: Vec<Announced>,
    observed: i64,
    history: Option<Vec<Entry>>,
}

async fn fetch(source: &SourceSettings, client: &Follower) -> Result<Snapshot> {
    let keys = follow::parse_directory(&client.fetch().await?, &source.issuer_name)?;
    let observed =
        crate::app_admission::now_seconds().ok_or_else(|| anyhow::anyhow!("no clock"))?;
    let history = source.history(client).await.ok();
    Ok(Snapshot {
        keys,
        observed,
        history,
    })
}

async fn run(
    store: Arc<Exchange>,
    source: Arc<Source>,
    mut wake: mpsc::Receiver<()>,
    issuer_name: String,
) {
    let name = &source.settings.name;
    let Ok(client) = source.settings.follower() else {
        eprintln!("exchange follower: {name}: cannot build directory client");
        return;
    };
    let mut retry = follow::FIRST_RETRY;
    let mut last = Vec::new();
    loop {
        let (snapshot, warning) = tokio::join!(
            fetch(&source.settings, &client),
            amplification_warning(&source.settings, &client, &issuer_name),
        );
        if let Some(warning) = warning {
            eprintln!("exchange follower: {name}: {warning}");
        }
        let result = match snapshot {
            Ok(snapshot) => {
                if snapshot.history.is_none() {
                    eprintln!("exchange follower: {name}: key history unavailable or invalid");
                }
                let (store, source) = (store.clone(), source.clone());
                tokio::task::spawn_blocking(move || apply(&store, &source, &snapshot))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .ok_or("store update failed")
            }
            Err(_) => Err("directory check failed"),
        };
        let (delay, notices) = match result {
            Ok(report) => {
                for change in report.changes {
                    eprintln!("exchange follower: {name}: {change}");
                }
                retry = follow::FIRST_RETRY;
                (follow::POLL, report.notices)
            }
            Err(message) => {
                let delay = retry;
                retry = (retry * 2).min(follow::POLL);
                (delay, vec![message.to_owned()])
            }
        };
        if notices != last {
            for notice in &notices {
                eprintln!("exchange follower: {name}: {notice}");
            }
            last = notices;
        }
        // A buffered wake can arrive while the check is in progress. No channel is kept for
        // positive-notice sources, which only sleep the regular poll/retry interval.
        tokio::select! {
            _ = tokio::time::sleep(delay) => {},
            wake = wake.recv(), if source.notice == 0 => {
                if wake.is_none() {
                    return;
                }
            },
        }
    }
}

async fn amplification_warning(
    settings: &SourceSettings,
    client: &Follower,
    issuer_name: &str,
) -> Option<&'static str> {
    if settings.rate > 1 && matches!(settings.amplification(client, issuer_name).await, Ok(true)) {
        Some("direct exchange cycle can amplify tokens")
    } else {
        None
    }
}

#[derive(Default)]
struct Report {
    changes: Vec<String>,
    notices: Vec<String>,
}

#[derive(Debug)]
struct Held {
    id: [u8; 32],
    spki: Vec<u8>,
    start: Start,
    usable_at: i64,
    superseded_at: Option<i64>,
}

fn held(tx: &Transaction<'_>, name: &str) -> Result<Vec<Held>> {
    let mut stmt = tx.prepare(
        "SELECT key_id,spki,starts_at,start_evidence,usable_at,superseded_at
         FROM source_keys WHERE source=?1 AND retired_at IS NULL ORDER BY usable_at",
    )?;
    let rows = stmt.query_map([name], |r| {
        Ok(Held {
            id: r.get(0)?,
            spki: r.get(1)?,
            start: read_start(r, 2)?,
            usable_at: r.get(4)?,
            superseded_at: r.get(5)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn retired(tx: &Transaction<'_>, name: &str, id: &[u8; 32]) -> Result<bool> {
    Ok(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM source_keys WHERE source=?1 AND key_id=?2 AND retired_at IS NOT NULL)",
        params![name, id],
        |r| r.get(0),
    )?)
}

fn remember(
    tx: &Transaction<'_>,
    name: &str,
    key: &Announced,
    now: i64,
    announcement: Option<i64>,
) -> Result<Start> {
    let (at, evidence) = match announcement {
        Some(at) => (at, Evidence::Announced),
        None => (now, Evidence::FirstSeen),
    };
    tx.execute(
        "INSERT INTO source_observations(source,key_id,starts_at,start_evidence) VALUES(?1,?2,?3,?4)
         ON CONFLICT(source,key_id) DO UPDATE SET starts_at=excluded.starts_at,start_evidence=excluded.start_evidence
         WHERE source_observations.start_evidence='first-seen' AND excluded.start_evidence='announced'",
        params![name, key.key_id, at, evidence.label()],
    )?;
    Ok(tx.query_row(
        "SELECT starts_at,start_evidence FROM source_observations WHERE source=?1 AND key_id=?2",
        params![name, key.key_id],
        |r| read_start(r, 0),
    )?)
}

fn supersede(tx: &Transaction<'_>, name: &str, usable_at: i64, at: i64) -> Result<usize> {
    Ok(tx.execute(
        "UPDATE source_keys SET superseded_at=?3
         WHERE source=?1 AND usable_at<?2 AND retired_at IS NULL AND superseded_at IS NULL",
        params![name, usable_at, at],
    )?)
}

struct Plan<'a, 'db> {
    tx: &'a Transaction<'db>,
    source: &'a Source,
    snapshot: &'a Snapshot,
    held: Vec<Held>,
    report: Report,
}

impl Plan<'_, '_> {
    fn consider(&mut self, key: &Announced, when: i64, announced: bool) -> Result<()> {
        let name = &self.source.settings.name;
        let id = hex(&key.key_id);
        let now = self.snapshot.observed;
        let known = self.held.iter().find(|held| held.id == key.key_id);
        if known.is_none() && retired(self.tx, name, &key.key_id)? {
            self.report
                .notices
                .push(format!("key {id} was retired and cannot return"));
            return Ok(());
        }
        let soon = if announced {
            let (whole_hour, soon) =
                follow::announcement_timing(when as u64, now as u64, self.source.notice);
            if !whole_hour {
                self.report
                    .notices
                    .push(format!("announced key {id} does not start on a whole hour"));
                return Ok(());
            }
            soon
        } else {
            false
        };
        let start = match known {
            Some(held) => held.start,
            None => {
                let fallback = remember(self.tx, name, key, now, announced.then_some(when))?;
                if announced {
                    fallback
                } else {
                    self.snapshot
                        .history
                        .as_deref()
                        .and_then(|history| Start::from_history(history, &key.spki, now))
                        .unwrap_or(fallback)
                }
            }
        };
        if !start.allowed(self.source.settings.cutoff) {
            let verb = if known.is_some() {
                "will not use"
            } else {
                "will not install"
            };
            self.report
                .notices
                .push(format!("{verb} key {id} at or after cutoff"));
            return Ok(());
        }

        if !announced {
            if let Some(current) = known {
                // A zero-notice source starts retirement when this new current key is observed.
                // Do not resurrect a superseded key if a directory rolls back.
                if self.source.notice == 0
                    && current.usable_at <= now
                    && current.superseded_at.is_none()
                    && supersede(self.tx, name, current.usable_at, now)? != 0
                {
                    self.report.changes.push(format!(
                        "observed current key {id}; scheduled predecessor retirement"
                    ));
                }
                return Ok(());
            }
            if self.source.notice != 0 {
                self.report
                    .notices
                    .push(format!("current key {id} is not installed"));
                return Ok(());
            }
        }

        if known.is_some_and(|held| held.usable_at == when) {
            return Ok(());
        }
        if soon {
            self.report.notices.push(format!(
                "announced key {id} is less than the minimum notice away"
            ));
            return Ok(());
        }
        if known.is_some_and(|held| held.usable_at <= now) {
            self.report
                .notices
                .push(format!("announced key {id} already started"));
            return Ok(());
        }
        if self
            .held
            .iter()
            .any(|held| held.id != key.key_id && held.usable_at > now)
        {
            self.report
                .notices
                .push(format!("key {id} waits because another key is pending"));
            return Ok(());
        }
        let out_of_order: bool = self.tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM source_keys WHERE source=?1 AND usable_at>=?3 AND key_id<>?2)
             OR (?4 AND EXISTS(SELECT 1 FROM source_keys WHERE source=?1 AND starts_at>=?5))",
            params![name, key.key_id, when, known.is_none(), start.at],
            |r| r.get(0),
        )?;
        if out_of_order {
            self.report
                .notices
                .push(format!("key {id} does not start after existing keys"));
            return Ok(());
        }
        if known.is_none() && announced && self.held.iter().any(|held| held.superseded_at.is_some())
        {
            return Ok(());
        }
        if let Some(known) = known {
            self.tx.execute(
                "UPDATE source_keys SET superseded_at=?3
                 WHERE source=?1 AND superseded_at=?2 AND retired_at IS NULL",
                params![name, known.usable_at, when],
            )?;
            self.tx.execute(
                "UPDATE source_keys SET usable_at=?3 WHERE source=?1 AND key_id=?2",
                params![name, key.key_id, when],
            )?;
            self.report
                .changes
                .push(format!("rescheduled key {id} to {when}"));
        } else {
            self.tx.execute(
                "INSERT INTO source_keys(source,key_id,spki,starts_at,start_evidence,installed_at,usable_at)
                 VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![name, key.key_id, key.spki, start.at, start.evidence.label(), now, when],
            )?;
            self.tx.execute(
                "DELETE FROM source_observations WHERE source=?1 AND key_id=?2",
                params![name, key.key_id],
            )?;
            self.report.changes.push(format!(
                "installed key {id} to start at {} (evidence {})",
                start.at,
                start.evidence.label()
            ));
        }
        if !announced || self.source.notice != 0 {
            supersede(self.tx, name, when, when)?;
        }
        if known.is_none() {
            trust::append(self.tx)?;
        }
        // The current-key step can precede an announcement in the same snapshot.
        self.held = held(self.tx, name)?;
        Ok(())
    }
}

fn apply(store: &Exchange, source: &Source, snapshot: &Snapshot) -> Result<Report> {
    let mut db = store.db()?;
    let tx = begin(&mut db)?;
    let name = &source.settings.name;
    let unchanged = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sources WHERE name=?1 AND active=1 AND epoch=?2
         AND notice_hours IS ?3 AND cutoff IS ?4)",
        params![
            name,
            source.epoch,
            source.settings.notice_hours,
            source.settings.cutoff
        ],
        |r| r.get::<_, bool>(0),
    )?;
    if !unchanged {
        return Ok(Report::default());
    }
    let now = snapshot.observed;
    let retired_ids = {
        let mut stmt = tx.prepare(
            "SELECT key_id FROM source_keys WHERE source=?1 AND retired_at IS NULL
             AND superseded_at<=?2 ORDER BY key_id",
        )?;
        let rows = stmt.query_map(params![name, retirement_threshold(now)], |r| {
            r.get::<_, [u8; 32]>(0)
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    for id in &retired_ids {
        tx.execute(
            "UPDATE source_keys SET retired_at=MAX(installed_at,superseded_at+?3)
             WHERE source=?1 AND key_id=?2",
            params![name, id, follow::RETIRE_AFTER as i64],
        )?;
        trust::append(&tx)?;
    }
    let changes = retired_ids
        .iter()
        .map(|id| format!("retired superseded key {}", hex(id)))
        .collect();
    let mut plan = Plan {
        tx: &tx,
        source,
        snapshot,
        held: held(&tx, name)?,
        report: Report {
            changes,
            notices: Vec::new(),
        },
    };
    let mut cutoff_membership_changed = false;
    if let Some(history) = &snapshot.history {
        for key in &mut plan.held {
            if key.start.evidence != Evidence::History {
                if let Some(start) = Start::from_history(history, &key.spki, now) {
                    tx.execute(
                        "UPDATE source_keys SET starts_at=?3,start_evidence='history' WHERE source=?1 AND key_id=?2",
                        params![name, key.id, start.at],
                    )?;
                    let cutoff = source.settings.cutoff;
                    cutoff_membership_changed |= key.start.allowed(cutoff) != start.allowed(cutoff);
                    key.start = start;
                    plan.report.changes.push(format!(
                        "updated key {} start to {} (evidence history)",
                        hex(&key.id),
                        start.at
                    ));
                }
            }
        }
    }
    if cutoff_membership_changed {
        trust::append_if_changed(&tx)?;
    }
    let typed = || {
        snapshot
            .keys
            .iter()
            .filter(|key| key.token_type == TOKEN_TYPE)
    };
    if let Some(current) = typed().find(|key| key.not_before.is_none_or(|at| at <= now as u64)) {
        plan.consider(current, now, false)?;
    }
    let mut future: Vec<_> = typed()
        .filter_map(|key| Some((i64::try_from(key.not_before?).ok()?, key)))
        .filter(|(at, _)| *at > now)
        .collect();
    future.sort_by_key(|(at, _)| *at);
    if let Some((&(at, next), later)) = future.split_first() {
        // Only the earliest candidate is eligible to install this poll, but a later candidate
        // was still seen announced. Preserve its evidence before the directory can change it.
        for &(at, key) in later {
            if (at as u64).is_multiple_of(follow::HOUR)
                && !plan.held.iter().any(|held| held.id == key.key_id)
                && !retired(&tx, name, &key.key_id)?
            {
                remember(&tx, name, key, now, Some(at))?;
            }
        }
        plan.consider(next, at, true)?;
    }
    let report = plan.report;
    prune(&tx, now)?;
    tx.commit()?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64ct::{Base64Url, Encoding};
    use freebird_crypto::privacy_pass::SecretKey;

    const HOUR: i64 = follow::HOUR as i64;
    const AT: i64 = 500_000 * HOUR;

    fn key() -> PublicKey {
        SecretKey::generate().unwrap().public_key().unwrap()
    }

    fn announce(public: &PublicKey, at: Option<i64>) -> Announced {
        Announced {
            token_type: TOKEN_TYPE,
            key_id: public.key_id(),
            spki: public.to_spki().to_vec(),
            not_before: at.map(|at| at as u64),
        }
    }

    fn fixture(
        settings: SourceSettings,
        now: i64,
    ) -> (tempfile::TempDir, Exchange, Source, PublicKey) {
        let dir = tempfile::tempdir().unwrap();
        initialize(dir.path()).unwrap();
        let store = Exchange::open(dir.path()).unwrap();
        let first = super::super::tests::secret().public_key().unwrap();
        store
            .add(&settings, first.to_spki(), Start::first_seen(now), now)
            .unwrap()
            .unwrap();
        let source = store.followers(follow::HOUR).unwrap().pop().unwrap();
        (dir, store, source, first)
    }

    fn poll(store: &Exchange, source: &Source, observed: i64, keys: Vec<Announced>) -> Report {
        apply(
            store,
            source,
            &Snapshot {
                keys,
                observed,
                history: None,
            },
        )
        .unwrap()
    }

    fn start_of(store: &Exchange, public: &PublicKey) -> Option<Start> {
        store.db().unwrap().query_row(
            "SELECT starts_at,start_evidence FROM source_keys WHERE source='alpha' AND key_id=?1",
            [public.key_id()], |r| read_start(r, 0),
        ).optional().unwrap()
    }

    #[test]
    fn plan_honors_per_source_notice_schedule_and_retired_ids() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let mut settings = super::super::tests::settings(1, 1);
        settings.notice_hours = Some(2);
        let (_dir, store, source, first) = fixture(settings, AT - 10 * HOUR);
        let (next, other) = (key(), key());
        let initial = announce(&first, None);
        let later = announce(&next, Some(AT));
        let report = poll(
            &store,
            &source,
            AT - 3 * HOUR,
            vec![initial.clone(), announce(&next, Some(AT + 1))],
        );
        assert!(report.notices[0].contains("whole hour"));
        let report = poll(
            &store,
            &source,
            AT - 2 * HOUR + 1,
            vec![initial.clone(), announce(&other, Some(AT))],
        );
        assert!(report.notices[0].contains("minimum notice"));
        assert!(start_of(&store, &other).is_none());
        let report = poll(
            &store,
            &source,
            AT - 2 * HOUR,
            vec![initial.clone(), later.clone()],
        );
        assert_eq!(report.changes.len(), 1);
        assert_eq!(
            start_of(&store, &next),
            Some(Start {
                at: AT,
                evidence: Evidence::Announced
            })
        );
        let report = poll(
            &store,
            &source,
            AT - 2 * HOUR,
            vec![initial.clone(), announce(&other, Some(AT + HOUR))],
        );
        assert!(report.notices[0].contains("another key is pending"));
        assert!(start_of(&store, &other).is_none());
        assert!(poll(&store, &source, AT + 419, vec![announce(&next, None)])
            .changes
            .is_empty());
        assert_eq!(
            store
                .sources_for_key(&first.key_id(), AT + 419)
                .unwrap()
                .len(),
            1
        );
        assert!(store
            .sources_for_key(&first.key_id(), AT + 420)
            .unwrap()
            .is_empty());
        let report = poll(&store, &source, AT + 420, vec![announce(&next, None)]);
        assert!(report.changes[0].contains("retired superseded key"));
        let body = store.trust_document("issuer.test").unwrap();
        let versions = trust::verify(body.as_bytes(), "issuer.test", None).unwrap();
        assert_eq!(versions.len(), 3);
        let mut both = vec![hex(&first.key_id()), hex(&next.key_id())];
        both.sort();
        assert_eq!(versions[0].sources[0].token_keys, [hex(&first.key_id())]);
        assert_eq!(versions[1].sources[0].token_keys, both);
        assert_eq!(versions[2].sources[0].token_keys, [hex(&next.key_id())]);
        let report = poll(
            &store,
            &source,
            AT + HOUR,
            vec![announce(&next, None), announce(&first, Some(AT + 4 * HOUR))],
        );
        assert!(report.notices[0].contains("was retired"));
        assert!(store
            .sources_for_key(&first.key_id(), AT + 4 * HOUR)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn zero_notice_follows_current_at_observation_and_accepts_short_announcements() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let mut settings = super::super::tests::settings(1, 1);
        settings.notice_hours = Some(0);
        let (_dir, store, source, first) = fixture(settings, AT - HOUR);
        let (next, future) = (key(), key());
        let observed = AT + 13;
        let report = poll(&store, &source, observed, vec![announce(&next, Some(AT))]);
        assert_eq!(report.changes.len(), 1);
        assert_eq!(start_of(&store, &next), Some(Start::first_seen(observed)));
        assert_eq!(
            store
                .current("alpha", observed)
                .unwrap()
                .unwrap()
                .public
                .key_id(),
            next.key_id()
        );
        assert_eq!(
            store
                .sources_for_key(&first.key_id(), observed + 419)
                .unwrap()
                .len(),
            1
        );
        let report = poll(&store, &source, observed + 420, vec![announce(&next, None)]);
        assert!(report.changes[0].contains("retired superseded key"));
        let scheduled = AT + HOUR;
        let report = poll(
            &store,
            &source,
            scheduled - 1,
            vec![announce(&next, None), announce(&future, Some(scheduled))],
        );
        assert!(report.changes[0].contains("evidence announced"));
        let report = poll(
            &store,
            &source,
            scheduled + 70,
            vec![announce(&future, None)],
        );
        assert!(report.changes[0].contains("scheduled predecessor retirement"));
        assert_eq!(
            store
                .sources_for_key(&next.key_id(), scheduled + 70 + 419)
                .unwrap()
                .len(),
            1
        );
        assert!(store
            .sources_for_key(&next.key_id(), scheduled + 70 + 420)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn known_start_prevents_backdating_and_cutoff_uses_first_valid_announcement() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let mut settings = super::super::tests::settings(1, 1);
        settings.cutoff = Some(AT);
        let (_dir, store, source, first) = fixture(settings, AT - 10 * HOUR);
        let (next, earlier) = (key(), key());
        let current = announce(&first, None);
        let report = poll(
            &store,
            &source,
            AT - 2 * HOUR + 1,
            vec![
                current.clone(),
                announce(&earlier, Some(AT - HOUR)),
                announce(&next, Some(AT)),
            ],
        );
        assert!(report.notices[0].contains("minimum notice"));
        assert!(start_of(&store, &next).is_none());
        let report = poll(
            &store,
            &source,
            AT - 2 * HOUR + 2,
            vec![current, announce(&next, Some(AT - HOUR))],
        );
        assert!(report.notices[0].contains("will not install"));
        assert!(start_of(&store, &next).is_none());

        let mut settings = super::super::tests::settings(1, 1);
        settings.notice_hours = Some(0);
        let (_dir, store, source, _) = fixture(settings, AT - HOUR);
        let key = announce(&next, None);
        let snapshot = Snapshot {
            keys: vec![key],
            observed: AT,
            history: Some(vec![Entry {
                token_type: TOKEN_TYPE,
                spki: next.to_spki().to_vec(),
                not_before: (AT - 2 * HOUR) as u64,
            }]),
        };
        assert!(apply(&store, &source, &snapshot).unwrap().notices[0].contains("after existing"));
        assert!(start_of(&store, &next).is_none());
    }

    #[test]
    fn refetch_signals_each_subscriber_at_most_once_a_minute() {
        let wake = Refetch::default();
        let (one, mut a) = mpsc::channel(1);
        let (two, mut b) = mpsc::channel(1);
        wake.set("a", Some(one));
        wake.set("b", Some(two));
        let now = Instant::now();
        wake.signal(now);
        assert_eq!(a.try_recv(), Ok(()));
        assert_eq!(b.try_recv(), Ok(()));
        wake.signal(now + REFRESH_GAP - Duration::from_secs(1));
        assert!(a.try_recv().is_err());
        assert!(b.try_recv().is_err());
        let (replacement, mut replaced) = mpsc::channel(1);
        wake.set("a", Some(replacement));
        wake.set("b", None);
        wake.signal(now + REFRESH_GAP - Duration::from_secs(1));
        assert!(replaced.try_recv().is_err());
        wake.signal(now + REFRESH_GAP);
        assert_eq!(replaced.try_recv(), Ok(()));
        assert!(b.try_recv().is_err());
    }

    #[derive(Clone)]
    struct Replies {
        directory: String,
        history: Option<String>,
        trust: Option<String>,
    }

    async fn serve(
        replies: Arc<Mutex<Replies>>,
    ) -> (String, JoinHandle<()>, mpsc::UnboundedReceiver<()>) {
        use axum::{http::StatusCode, routing::get, Router};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/unusual/directory?ignored=1",
            listener.local_addr().unwrap()
        );
        let history = replies.clone();
        let trust_list = replies.clone();
        let (requests, received) = mpsc::unbounded_channel();
        let app = Router::new()
            .route(
                "/unusual/directory",
                get(move || async move {
                    let _ = requests.send(());
                    let body = replies.lock().unwrap().directory.clone();
                    (
                        [("content-type", "application/private-token-issuer-directory")],
                        body,
                    )
                }),
            )
            .route(
                key_history::PATH,
                get(move || async move {
                    history
                        .lock()
                        .unwrap()
                        .history
                        .clone()
                        .ok_or(StatusCode::NOT_FOUND)
                }),
            )
            .route(
                trust::PATH,
                get(move || async move {
                    trust_list
                        .lock()
                        .unwrap()
                        .trust
                        .clone()
                        .ok_or(StatusCode::NOT_FOUND)
                }),
            );
        (
            url,
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() }),
            received,
        )
    }

    fn directory(keys: &[Announced]) -> String {
        let entries: Vec<_> = keys
            .iter()
            .map(|key| {
                let mut entry = serde_json::json!({"token-type": key.token_type,
                                              "token-key": Base64Url::encode_string(&key.spki)});
                if let Some(at) = key.not_before {
                    entry["not-before"] = at.into();
                }
                entry
            })
            .collect();
        serde_json::json!({"issuer-request-uri": "/issue", "token-keys": entries}).to_string()
    }

    #[tokio::test]
    async fn follower_warns_on_valid_amplification_without_removing_the_source() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let now = crate::app_admission::now_seconds().unwrap();
        let first = super::super::tests::secret().public_key().unwrap();
        let replies = Arc::new(Mutex::new(Replies {
            directory: directory(&[announce(&first, None)]),
            history: None,
            trust: Some(trust::partner_document(true)),
        }));
        let (url, server, _) = serve(replies.clone()).await;
        let mut settings = super::super::tests::settings(2, 2);
        settings.directory_url = url;
        let (_dir, store, _, _) = fixture(settings.clone(), now);
        let client = settings.follower().unwrap();
        assert_eq!(
            amplification_warning(&settings, &client, "issuer.test").await,
            Some("direct exchange cycle can amplify tokens")
        );
        assert!(store.current("alpha", now).unwrap().is_some());
        settings.rate = 1;
        assert!(amplification_warning(&settings, &client, "issuer.test")
            .await
            .is_none());
        settings.rate = 2;
        replies.lock().unwrap().trust = Some(trust::partner_document(false));
        assert!(amplification_warning(&settings, &client, "issuer.test")
            .await
            .is_none());
        server.abort();
    }

    #[tokio::test]
    async fn verified_history_wins_and_later_upgrades_held_announced_and_first_seen_keys() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let now = crate::app_admission::now_seconds().unwrap();
        let hour = now / HOUR * HOUR;
        let next = key();
        let first = super::super::tests::secret().public_key().unwrap();
        let entry = |key: &PublicKey, at| Entry {
            token_type: TOKEN_TYPE,
            spki: key.to_spki().to_vec(),
            not_before: at,
        };
        let first_entry = entry(&first, (hour - HOUR) as u64);
        let history = key_history::document("source.test", std::slice::from_ref(&first_entry));
        let mut broken: serde_json::Value = serde_json::from_str(&history).unwrap();
        broken["keys"][0]["chain"] = "wrong".into();
        let mut head: serde_json::Value = serde_json::from_str(&history).unwrap();
        head["head"] = "wrong".into();
        let future = hour + 3 * HOUR;
        let replies = Arc::new(Mutex::new(Replies {
            trust: None,
            directory: directory(&[announce(&next, Some(future)), announce(&first, None)]),
            history: None,
        }));
        let (url, server, _requests) = serve(replies.clone()).await;
        let mut settings = super::super::tests::settings(1, 1);
        settings.directory_url = url;
        for response in [
            None,
            Some(key_history::document(
                "wrong.test",
                std::slice::from_ref(&first_entry),
            )),
            Some(broken.to_string()),
            Some(head.to_string()),
        ] {
            replies.lock().unwrap().history = response;
            let (_, start, valid) = settings.fetch_key().await.unwrap();
            assert!(!valid);
            assert_eq!(start.evidence, Evidence::FirstSeen);
        }
        replies.lock().unwrap().history = Some(history.clone());
        let (_, start, valid) = settings.fetch_key().await.unwrap();
        assert!(valid);
        assert_eq!(
            start,
            Start {
                at: hour - HOUR,
                evidence: Evidence::History
            }
        );

        replies.lock().unwrap().history = None;
        let (_dir, store, source, _) = fixture(settings.clone(), now - 10);
        let client = settings.follower().unwrap();
        let snapshot = fetch(&settings, &client).await.unwrap();
        assert!(snapshot.history.is_none());
        apply(&store, &source, &snapshot).unwrap();
        assert_eq!(
            start_of(&store, &next).unwrap(),
            Start {
                at: future,
                evidence: Evidence::Announced
            }
        );
        assert_eq!(
            start_of(&store, &first).unwrap().evidence,
            Evidence::FirstSeen
        );

        let original = replies.lock().unwrap().directory.clone();
        replies.lock().unwrap().directory = "{}".into();
        replies.lock().unwrap().history = Some(history);
        assert!(fetch(&settings, &client).await.is_err());
        assert_eq!(
            start_of(&store, &first).unwrap().evidence,
            Evidence::FirstSeen
        );
        replies.lock().unwrap().directory = original;
        apply(&store, &source, &fetch(&settings, &client).await.unwrap()).unwrap();
        assert_eq!(start_of(&store, &first), Some(start));

        // Simulate the rotation hour without a wall-clock wait; Freebird only publishes
        // a started key in history. Its verified time supersedes the saved announcement.
        let actual = future + HOUR;
        replies.lock().unwrap().directory = directory(&[announce(&next, None)]);
        replies.lock().unwrap().history = Some(key_history::document(
            "source.test",
            &[first_entry, entry(&next, actual as u64)],
        ));
        let mut snapshot = fetch(&settings, &client).await.unwrap();
        snapshot.observed = actual;
        apply(&store, &source, &snapshot).unwrap();
        assert_eq!(
            start_of(&store, &next).unwrap(),
            Start {
                at: actual,
                evidence: Evidence::History
            }
        );
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
        // The old HTTP pool can keep a connection alive after the listening socket closes.
        assert!(fetch(&settings, &settings.follower().unwrap())
            .await
            .is_err());
        assert_eq!(start_of(&store, &next).unwrap().at, actual);
    }

    #[tokio::test]
    async fn unknown_key_wakes_the_live_zero_notice_worker_and_reactivation_starts_it_again() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let now = crate::app_admission::now_seconds().unwrap();
        let genesis = super::super::tests::secret().public_key().unwrap();
        let replies = Arc::new(Mutex::new(Replies {
            trust: None,
            directory: directory(&[announce(&genesis, None)]),
            history: None,
        }));
        let (url, server, mut requests) = serve(replies).await;
        let mut settings = super::super::tests::settings(1, 1);
        settings.directory_url = url;
        settings.notice_hours = Some(0);
        let (_dir, store, _, _) = fixture(settings.clone(), now);
        let store = Arc::new(store);
        let manager = store.start_followers(follow::HOUR, "issuer.test".to_owned());
        let wait = Duration::from_secs(5);
        assert_eq!(
            tokio::time::timeout(wait, requests.recv()).await.unwrap(),
            Some(())
        );
        assert_eq!(
            store.sources_for_key(&genesis.key_id(), now).unwrap().len(),
            1
        );
        assert!(requests.try_recv().is_err());
        assert!(store.sources_for_key(&[255; 32], now).unwrap().is_empty());
        assert_eq!(
            tokio::time::timeout(wait, requests.recv()).await.unwrap(),
            Some(())
        );
        assert!(store.sources_for_key(&[254; 32], now).unwrap().is_empty());
        assert!(requests.try_recv().is_err());

        assert!(store.remove("alpha").unwrap());
        tokio::time::timeout(wait, async {
            loop {
                if store
                    .refetch
                    .0
                    .lock()
                    .unwrap()
                    .get("alpha")
                    .is_none_or(|wake| wake.sender.is_none())
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(store
            .sources_for_key(&genesis.key_id(), now)
            .unwrap()
            .is_empty());
        store
            .add(&settings, genesis.to_spki(), Start::first_seen(now), now)
            .unwrap()
            .unwrap();
        assert_eq!(
            tokio::time::timeout(wait, requests.recv()).await.unwrap(),
            Some(())
        );
        manager.abort();
        server.abort();
    }
}
