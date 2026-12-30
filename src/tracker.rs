//! Pure state machine: file events in, lock conflicts out. No Windows calls,
//! so every rule here is unit-testable without elevation.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::Serialize;

pub const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
pub const STATUS_SHARING_VIOLATION: u32 = 0xC000_0043;
pub const STATUS_DELETE_PENDING: u32 = 0xC000_0056;
pub const STATUS_CANNOT_DELETE: u32 = 0xC000_0121;
/// The open was redirected (symlink/junction); no handle came out of it.
const STATUS_REPARSE: u32 = 0x104;

const SHARE_ALL: u32 = 0b111;
/// Retry loops hit the same path many times per second; one live lookup covers this window.
const LIVE_CACHE_100NS: i64 = 500 * 10_000;

#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    /// FILETIME: 100 ns ticks since 1601, UTC.
    pub time: i64,
    pub pid: u32,
    pub kind: Kind,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    Open {
        irp: u64,
        file: u64,
        share: u32,
        path: String,
    },
    Rename {
        irp: u64,
        file: u64,
        target: String,
    },
    Delete {
        irp: u64,
        file: u64,
        path: String,
    },
    OpEnd {
        irp: u64,
        status: u32,
    },
    /// Last handle to the file object closed. This is when Windows drops the share-mode claim.
    Cleanup {
        file: u64,
    },
    ProcessStart {
        pid: u32,
        parent: u32,
        image: String,
    },
    ProcessEnd {
        pid: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Op {
    Open,
    Rename,
    Delete,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProcessRef {
    pub pid: u32,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// Had the file open with a share mode that can cause this failure.
    Likely,
    /// Had the file open, but shared it fully; only guilty if the victim refused to share.
    Possible,
    /// Not in the trace; Windows reported it as a user of the file just after the failure.
    Live,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Holder {
    pub process: ProcessRef,
    pub confidence: Confidence,
    /// The path the holder has open; differs from the conflict path when a directory is blocked.
    pub path: String,
    pub share: Option<u32>,
    pub opened: Option<i64>,
    pub released: Option<i64>,
    /// The opener is gone but the handle is not: a child inherited or duplicated it.
    pub opener_exited: bool,
    handle: Option<u64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Conflict {
    pub victim: ProcessRef,
    pub op: Op,
    pub status: u32,
    pub path: String,
    /// What was being renamed; `path` is the target.
    pub source: Option<String>,
    pub first: i64,
    pub last: i64,
    pub count: u32,
    pub holders: Vec<Holder>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Update {
    New(usize),
    /// Holder `.1` of conflict `.0` let go of the file.
    Released(usize, usize),
}

struct Process {
    name: String,
    parent: u32,
    alive: bool,
}

struct Handle {
    /// Unique across the trace; file object addresses are recycled.
    id: u64,
    pid: u32,
    path: String,
    share: u32,
    opened: i64,
}

enum Pending {
    Open { file: u64, share: u32, path: String },
    Rename { file: u64, target: String },
    Delete { file: u64, path: String },
}

#[derive(PartialEq, Eq, Hash)]
struct ConflictKey {
    victim: u32,
    op: Op,
    path: String,
}

pub struct Scope {
    /// Only report failures of this process's descendants.
    pub descendants_of: Option<u32>,
    /// Only report failures at or below this path.
    pub under: Option<String>,
}

pub struct Tracker<L> {
    scope: Scope,
    own_pid: u32,
    live_lookup: L,
    live_cache: HashMap<String, (i64, Vec<u32>)>,
    processes: HashMap<u32, Process>,
    handles: HashMap<u64, Handle>,
    by_path: HashMap<String, Vec<u64>>,
    pending: HashMap<u64, (u32, Pending)>,
    next_handle: u64,
    latest: HashMap<ConflictKey, usize>,
    waiting: HashMap<u64, Vec<(usize, usize)>>,
    next_conflict: usize,
    /// By number, in order of appearance; `prune` leaves gaps.
    pub conflicts: BTreeMap<usize, Conflict>,
}

fn key(path: &str) -> String {
    path.to_lowercase()
}

fn is_under(path_key: &str, dir_key: &str) -> bool {
    path_key
        .strip_prefix(dir_key.trim_end_matches('\\'))
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
}

impl<L: FnMut(&str) -> Vec<u32>> Tracker<L> {
    /// `live_lookup` maps a path to the PIDs using it right now.
    pub fn new(own_pid: u32, scope: Scope, live_lookup: L) -> Self {
        let scope = Scope {
            under: scope.under.as_deref().map(key),
            ..scope
        };
        Self {
            scope,
            own_pid,
            live_lookup,
            live_cache: HashMap::new(),
            processes: HashMap::new(),
            handles: HashMap::new(),
            by_path: HashMap::new(),
            pending: HashMap::new(),
            next_handle: 0,
            latest: HashMap::new(),
            waiting: HashMap::new(),
            next_conflict: 0,
            conflicts: BTreeMap::new(),
        }
    }

    pub fn add_process(&mut self, pid: u32, parent: u32, image: &str) {
        let name = image.rsplit('\\').next().unwrap_or(image).to_owned();
        self.processes.insert(
            pid,
            Process {
                name,
                parent,
                alive: true,
            },
        );
    }

    pub fn handle(&mut self, event: Event) -> Vec<Update> {
        let Event { time, pid, kind } = event;
        // Our own live lookups touch the very files being investigated.
        let own = pid == self.own_pid;
        match kind {
            Kind::ProcessStart { pid, parent, image } => self.add_process(pid, parent, &image),
            Kind::ProcessEnd { pid } => {
                if let Some(process) = self.processes.get_mut(&pid) {
                    process.alive = false;
                }
            }
            Kind::Open {
                irp,
                file,
                share,
                path,
            } if !own => {
                self.pending
                    .insert(irp, (pid, Pending::Open { file, share, path }));
            }
            Kind::Rename { irp, file, target } if !own => {
                self.pending
                    .insert(irp, (pid, Pending::Rename { file, target }));
            }
            Kind::Delete { irp, file, path } if !own => {
                self.pending
                    .insert(irp, (pid, Pending::Delete { file, path }));
            }
            Kind::Open { .. } | Kind::Rename { .. } | Kind::Delete { .. } => {}
            Kind::OpEnd { irp, status } => {
                if let Some((pid, op)) = self.pending.remove(&irp) {
                    return self.complete(time, pid, op, status);
                }
            }
            Kind::Cleanup { file } => return self.release(file, time),
        }
        Vec::new()
    }

    fn complete(&mut self, time: i64, pid: u32, op: Pending, status: u32) -> Vec<Update> {
        let failed = status >> 30 == 3;
        match op {
            Pending::Open { file, share, path } if !failed => {
                // A recycled address means we missed the old cleanup.
                let updates = self.release(file, time);
                if status != STATUS_REPARSE {
                    self.next_handle += 1;
                    self.by_path.entry(key(&path)).or_default().push(file);
                    let id = self.next_handle;
                    self.handles.insert(
                        file,
                        Handle {
                            id,
                            pid,
                            path,
                            share,
                            opened: time,
                        },
                    );
                }
                updates
            }
            Pending::Rename { file, target } if !failed => {
                self.move_handle(file, target);
                Vec::new()
            }
            Pending::Delete { .. } if !failed => Vec::new(),
            Pending::Open { path, .. } => match status {
                STATUS_SHARING_VIOLATION | STATUS_DELETE_PENDING => {
                    self.conflict(time, pid, Op::Open, status, path, None)
                }
                _ => Vec::new(),
            },
            Pending::Rename { file, target } => match status {
                STATUS_SHARING_VIOLATION | STATUS_ACCESS_DENIED => {
                    self.conflict(time, pid, Op::Rename, status, target, Some(file))
                }
                _ => Vec::new(),
            },
            Pending::Delete { file, path } => match status {
                STATUS_SHARING_VIOLATION | STATUS_CANNOT_DELETE => {
                    self.conflict(time, pid, Op::Delete, status, path, Some(file))
                }
                _ => Vec::new(),
            },
        }
    }

    fn move_handle(&mut self, file: u64, target: String) {
        if let Some(handle) = self.handles.get_mut(&file) {
            let old = std::mem::replace(&mut handle.path, target);
            let new = key(&handle.path);
            self.unlink(&key(&old), file);
            self.by_path.entry(new).or_default().push(file);
        }
    }

    fn unlink(&mut self, path_key: &str, file: u64) {
        if let Some(files) = self.by_path.get_mut(path_key) {
            files.retain(|f| *f != file);
            if files.is_empty() {
                self.by_path.remove(path_key);
            }
        }
    }

    fn release(&mut self, file: u64, time: i64) -> Vec<Update> {
        let Some(handle) = self.handles.remove(&file) else {
            return Vec::new();
        };
        self.unlink(&key(&handle.path), file);
        let mut updates = Vec::new();
        for (conflict, holder) in self.waiting.remove(&handle.id).unwrap_or_default() {
            if let Some(conflict) = self.conflicts.get_mut(&conflict) {
                conflict.holders[holder].released = Some(time);
            }
            updates.push(Update::Released(conflict, holder));
        }
        updates
    }

    fn in_scope(&self, pid: u32, path_key: &str) -> bool {
        if self
            .scope
            .under
            .as_ref()
            .is_some_and(|dir| !is_under(path_key, dir))
        {
            return false;
        }
        let Some(root) = self.scope.descendants_of else {
            return true;
        };
        let mut current = pid;
        // Bounded because recycled PIDs can form parent cycles.
        for _ in 0..64 {
            match self.processes.get(&current) {
                Some(process) if process.parent == root => return true,
                Some(process) => current = process.parent,
                None => return false,
            }
        }
        false
    }

    fn process_ref(&self, pid: u32) -> ProcessRef {
        let name = self
            .processes
            .get(&pid)
            .map_or("unknown", |p| &p.name)
            .to_owned();
        ProcessRef { pid, name }
    }

    fn holder(&self, file: u64, confidence: Confidence) -> Holder {
        let handle = &self.handles[&file];
        Holder {
            process: self.process_ref(handle.pid),
            confidence,
            path: handle.path.clone(),
            share: Some(handle.share),
            opened: Some(handle.opened),
            released: None,
            opener_exited: self.processes.get(&handle.pid).is_some_and(|p| !p.alive),
            handle: Some(handle.id),
        }
    }

    /// `own_file` is the victim's own handle for rename/delete, never a suspect.
    fn conflict(
        &mut self,
        time: i64,
        pid: u32,
        op: Op,
        status: u32,
        path: String,
        own_file: Option<u64>,
    ) -> Vec<Update> {
        let path_key = key(&path);
        if !self.in_scope(pid, &path_key) {
            return Vec::new();
        }

        let mut holders: Vec<Holder> = self
            .by_path
            .get(&path_key)
            .into_iter()
            .flatten()
            // CANNOT_DELETE means a running image (or a read-only file), not an open handle.
            .filter(|file| Some(**file) != own_file && status != STATUS_CANNOT_DELETE)
            .map(|file| {
                let shares_all = self.handles[file].share & SHARE_ALL == SHARE_ALL;
                // Replacing a file fails on any open handle; opening one depends on share modes.
                let likely = !shares_all || op != Op::Open || status == STATUS_DELETE_PENDING;
                self.holder(
                    *file,
                    if likely {
                        Confidence::Likely
                    } else {
                        Confidence::Possible
                    },
                )
            })
            .collect();

        // A directory cannot be renamed while anything below it is open.
        let source = own_file
            .filter(|_| op == Op::Rename)
            .and_then(|f| self.handles.get(&f))
            .map(|h| h.path.clone());
        if let Some(source) = source.as_deref().map(key) {
            holders.extend(
                self.handles
                    .iter()
                    .filter(|(_, h)| {
                        let k = key(&h.path);
                        k != source && is_under(&k, &source)
                    })
                    .map(|(file, _)| self.holder(*file, Confidence::Likely)),
            );
        }

        let explained = holders
            .iter()
            .any(|h| h.confidence == Confidence::Likely && !h.opener_exited);
        if !explained {
            for live in self.live_users(&path, &path_key, time) {
                if holders.iter().all(|h| h.process.pid != live) {
                    holders.push(Holder {
                        process: self.process_ref(live),
                        confidence: Confidence::Live,
                        path: path.clone(),
                        share: None,
                        opened: None,
                        released: None,
                        opener_exited: false,
                        handle: None,
                    });
                }
            }
        }

        // Permissions and read-only files fail the same way; without a holder it is not a lock.
        if holders.is_empty() && matches!(status, STATUS_ACCESS_DENIED | STATUS_CANNOT_DELETE) {
            return Vec::new();
        }
        holders.sort_by_key(|h| (h.confidence as u8, h.opened, h.process.pid));
        self.record(Conflict {
            victim: self.process_ref(pid),
            op,
            status,
            path,
            source,
            first: time,
            last: time,
            count: 1,
            holders,
        })
    }

    fn live_users(&mut self, path: &str, path_key: &str, time: i64) -> Vec<u32> {
        if let Some((at, pids)) = self.live_cache.get(path_key)
            && time - at < LIVE_CACHE_100NS
        {
            return pids.clone();
        }
        let mut pids = (self.live_lookup)(path);
        pids.retain(|p| *p != self.own_pid);
        self.live_cache
            .retain(|_, (at, _)| time - *at < LIVE_CACHE_100NS);
        self.live_cache
            .insert(path_key.to_owned(), (time, pids.clone()));
        pids
    }

    /// Folds retries into one conflict. Status is ignored on purpose: Windows itself retries a
    /// rename in older ways, failing with a different status each time.
    fn record(&mut self, conflict: Conflict) -> Vec<Update> {
        let identity = |holders: &[Holder]| -> BTreeSet<(u32, Option<u64>)> {
            holders.iter().map(|h| (h.process.pid, h.handle)).collect()
        };
        let conflict_key = ConflictKey {
            victim: conflict.victim.pid,
            op: conflict.op,
            path: key(&conflict.path),
        };
        if let Some(index) = self.latest.get(&conflict_key)
            && let Some(known) = self.conflicts.get_mut(index)
            && identity(&known.holders) == identity(&conflict.holders)
        {
            known.count += 1;
            known.last = conflict.last;
            return Vec::new();
        }
        let index = self.next_conflict;
        self.next_conflict += 1;
        for (position, holder) in conflict.holders.iter().enumerate() {
            if let Some(handle) = holder.handle {
                self.waiting
                    .entry(handle)
                    .or_default()
                    .push((index, position));
            }
        }
        self.latest.insert(conflict_key, index);
        self.conflicts.insert(index, conflict);
        vec![Update::New(index)]
    }

    /// Forgets conflicts that ended before `before` and exited processes nothing refers to, so
    /// that `watch` can run for days. A later retry shows up as a new conflict.
    pub fn prune(&mut self, before: i64) {
        let waiting: HashSet<usize> = self.waiting.values().flatten().map(|w| w.0).collect();
        self.conflicts
            .retain(|index, c| c.last >= before || waiting.contains(index));
        let conflicts = &self.conflicts;
        self.latest.retain(|_, index| conflicts.contains_key(index));

        // The opener of an inherited handle is named long after it has exited, and the
        // process tree is followed through exited parents.
        let mut needed: HashSet<u32> = self.handles.values().map(|h| h.pid).collect();
        needed.extend(
            self.processes
                .values()
                .filter(|p| p.alive)
                .map(|p| p.parent),
        );
        self.processes
            .retain(|pid, p| p.alive || needed.contains(pid));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: u32 = 1;
    const VICTIM: u32 = 20;
    const HOLDER: u32 = 30;
    const FILE: &str = r"C:\repo\out.dll";

    struct Sim<L> {
        t: Tracker<L>,
        now: i64,
        irp: u64,
    }

    fn sim_with<L: FnMut(&str) -> Vec<u32>>(scope: Scope, live: L) -> Sim<L> {
        let mut t = Tracker::new(ROOT, scope, live);
        t.add_process(10, ROOT, r"C:\bin\npm.exe");
        t.add_process(VICTIM, 10, r"C:\bin\node.exe");
        t.add_process(HOLDER, 4, r"C:\bin\indexer.exe");
        Sim { t, now: 0, irp: 0 }
    }

    fn sim() -> Sim<impl FnMut(&str) -> Vec<u32>> {
        sim_with(
            Scope {
                descendants_of: Some(ROOT),
                under: None,
            },
            |_| Vec::new(),
        )
    }

    impl<L: FnMut(&str) -> Vec<u32>> Sim<L> {
        fn send(&mut self, pid: u32, kind: Kind) -> Vec<Update> {
            self.now += 10;
            self.t.handle(Event {
                time: self.now,
                pid,
                kind,
            })
        }
        fn end(&mut self, status: u32) -> Vec<Update> {
            let irp = self.irp;
            self.send(0, Kind::OpEnd { irp, status })
        }
        fn open(
            &mut self,
            pid: u32,
            file: u64,
            share: u32,
            path: &str,
            status: u32,
        ) -> Vec<Update> {
            self.irp += 1;
            let irp = self.irp;
            self.send(
                pid,
                Kind::Open {
                    irp,
                    file,
                    share,
                    path: path.into(),
                },
            );
            self.end(status)
        }
        fn rename(&mut self, pid: u32, file: u64, target: &str, status: u32) -> Vec<Update> {
            self.irp += 1;
            let irp = self.irp;
            self.send(
                pid,
                Kind::Rename {
                    irp,
                    file,
                    target: target.into(),
                },
            );
            self.end(status)
        }
        fn holders(&self, index: usize) -> Vec<(u32, Confidence)> {
            let holders = &self.t.conflicts[&index].holders;
            holders
                .iter()
                .map(|h| (h.process.pid, h.confidence))
                .collect()
        }
    }

    #[test]
    fn names_the_holder_and_when_it_let_go() {
        let mut s = sim();
        s.open(HOLDER, 100, 1, FILE, 0);
        // Windows paths are case-insensitive.
        let hit = s.open(VICTIM, 200, 7, r"c:\REPO\Out.dll", STATUS_SHARING_VIOLATION);
        assert_eq!(hit, [Update::New(0)]);
        assert_eq!(s.holders(0), [(HOLDER, Confidence::Likely)]);
        assert_eq!(s.t.conflicts[&0].holders[0].process.name, "indexer.exe");
        assert_eq!(
            s.send(HOLDER, Kind::Cleanup { file: 100 }),
            [Update::Released(0, 0)]
        );
        let h = &s.t.conflicts[&0].holders[0];
        assert!(h.opened.unwrap() < s.t.conflicts[&0].first);
        assert!(h.released.unwrap() > s.t.conflicts[&0].first);
    }

    #[test]
    fn a_handle_closed_before_the_failure_is_not_blamed() {
        let mut s = sim();
        s.open(HOLDER, 100, 0, FILE, 0);
        s.send(HOLDER, Kind::Cleanup { file: 100 });
        s.open(VICTIM, 200, 7, FILE, STATUS_SHARING_VIOLATION);
        assert_eq!(s.holders(0), []);
    }

    #[test]
    fn a_failed_open_never_becomes_a_holder() {
        let mut s = sim();
        s.open(HOLDER, 100, 0, FILE, STATUS_ACCESS_DENIED);
        s.open(HOLDER, 101, 0, FILE, STATUS_REPARSE);
        s.open(VICTIM, 200, 7, FILE, STATUS_SHARING_VIOLATION);
        assert_eq!(s.holders(0), []);
    }

    #[test]
    fn restrictive_share_mode_outranks_full_sharing() {
        let mut s = sim();
        s.open(HOLDER, 100, 7, FILE, 0);
        s.open(VICTIM, 101, 1, FILE, 0);
        s.open(VICTIM, 200, 7, FILE, STATUS_SHARING_VIOLATION);
        assert_eq!(
            s.holders(0),
            [(VICTIM, Confidence::Likely), (HOLDER, Confidence::Possible)]
        );
    }

    #[test]
    fn retries_collapse_until_the_holder_changes() {
        let mut s = sim();
        s.open(HOLDER, 100, 0, FILE, 0);
        for _ in 0..5 {
            s.open(VICTIM, 200, 7, FILE, STATUS_SHARING_VIOLATION);
        }
        assert_eq!((s.t.conflicts.len(), s.t.conflicts[&0].count), (1, 5));
        s.send(HOLDER, Kind::Cleanup { file: 100 });
        // Same process and recycled address, but a different handle.
        s.open(HOLDER, 100, 0, FILE, 0);
        s.open(VICTIM, 200, 7, FILE, STATUS_SHARING_VIOLATION);
        assert_eq!(s.t.conflicts.len(), 2);
        assert_eq!(s.t.conflicts[&1].holders[0].released, None);
    }

    #[test]
    fn live_lookup_covers_handles_opened_before_recording() {
        let mut calls = 0;
        let mut s = sim_with(
            Scope {
                descendants_of: None,
                under: None,
            },
            |path| {
                assert_eq!(path, FILE);
                calls += 1;
                vec![HOLDER, ROOT]
            },
        );
        s.open(VICTIM, 200, 7, FILE, STATUS_SHARING_VIOLATION);
        s.open(VICTIM, 200, 7, FILE, STATUS_SHARING_VIOLATION);
        assert_eq!(s.holders(0), [(HOLDER, Confidence::Live)]);
        assert_eq!(s.t.conflicts[&0].count, 2);
        drop(s);
        assert_eq!(calls, 1);
    }

    #[test]
    fn inherited_handles_are_flagged_and_looked_up() {
        let mut s = sim_with(
            Scope {
                descendants_of: None,
                under: None,
            },
            |_| vec![31],
        );
        s.t.add_process(31, HOLDER, "child.exe");
        s.open(HOLDER, 100, 0, FILE, 0);
        s.send(HOLDER, Kind::ProcessEnd { pid: HOLDER });
        s.open(VICTIM, 200, 7, FILE, STATUS_SHARING_VIOLATION);
        assert!(s.t.conflicts[&0].holders[0].opener_exited);
        assert_eq!(
            s.holders(0),
            [(HOLDER, Confidence::Likely), (31, Confidence::Live)]
        );
    }

    #[test]
    fn replacing_an_open_file_blames_its_holder_not_the_source_handle() {
        let mut s = sim();
        s.open(HOLDER, 100, 7, FILE, 0);
        s.open(VICTIM, 200, 7, r"C:\repo\out.tmp", 0);
        s.rename(VICTIM, 200, FILE, STATUS_ACCESS_DENIED);
        assert_eq!(s.t.conflicts[&0].op, Op::Rename);
        assert_eq!(s.holders(0), [(HOLDER, Confidence::Likely)]);
    }

    #[test]
    fn renaming_a_directory_blames_open_descendants_only() {
        let mut s = sim();
        s.open(HOLDER, 100, 7, r"C:\repo\pkg\a.js", 0);
        s.open(HOLDER, 101, 7, r"C:\repo\pkg-old\b.js", 0);
        s.open(VICTIM, 200, 7, r"C:\repo\pkg", 0);
        s.rename(VICTIM, 200, r"C:\repo\pkg2", STATUS_ACCESS_DENIED);
        let paths: Vec<_> = s.t.conflicts[&0]
            .holders
            .iter()
            .map(|h| h.path.as_str())
            .collect();
        assert_eq!(paths, [r"C:\repo\pkg\a.js"]);
    }

    #[test]
    fn a_handle_follows_its_file_through_a_rename() {
        let mut s = sim();
        s.open(HOLDER, 100, 0, r"C:\repo\tmp1", 0);
        s.rename(HOLDER, 100, FILE, 0);
        s.open(VICTIM, 200, 7, FILE, STATUS_SHARING_VIOLATION);
        assert_eq!(s.holders(0), [(HOLDER, Confidence::Likely)]);
        s.open(VICTIM, 201, 7, r"C:\repo\tmp1", STATUS_SHARING_VIOLATION);
        assert_eq!(s.holders(1), []);
    }

    #[test]
    fn permission_errors_without_a_holder_are_not_locks() {
        let mut s = sim();
        s.open(VICTIM, 200, 7, r"C:\repo\out.tmp", 0);
        assert_eq!(s.rename(VICTIM, 200, FILE, STATUS_ACCESS_DENIED), []);
        assert_eq!(s.open(VICTIM, 201, 7, FILE, STATUS_ACCESS_DENIED), []);
    }

    #[test]
    fn undeletable_image_ignores_open_handles_and_needs_a_live_user() {
        for (users, expected) in [(vec![], 0), (vec![31], 1)] {
            let mut s = sim_with(
                Scope {
                    descendants_of: None,
                    under: None,
                },
                |_| users.clone(),
            );
            s.open(HOLDER, 100, 1, FILE, 0);
            s.open(VICTIM, 200, 7, FILE, 0);
            s.irp += 1;
            let irp = s.irp;
            s.send(
                VICTIM,
                Kind::Delete {
                    irp,
                    file: 200,
                    path: FILE.into(),
                },
            );
            s.end(STATUS_CANNOT_DELETE);
            assert_eq!(s.t.conflicts.len(), expected);
            if expected == 1 {
                assert_eq!(s.holders(0), [(31, Confidence::Live)]);
            }
        }
    }

    #[test]
    fn scope_filters_by_process_tree_and_path() {
        let mut s = sim();
        s.open(HOLDER, 100, 0, FILE, 0);
        assert_eq!(s.open(40, 200, 7, FILE, STATUS_SHARING_VIOLATION), []);

        let under = Some(r"c:\Repo\".to_owned());
        let mut s = sim_with(
            Scope {
                descendants_of: None,
                under,
            },
            |_| Vec::new(),
        );
        assert_eq!(
            s.open(40, 200, 7, r"C:\repository\x", STATUS_SHARING_VIOLATION),
            []
        );
        assert_eq!(
            s.open(40, 200, 7, FILE, STATUS_SHARING_VIOLATION),
            [Update::New(0)]
        );
    }

    #[test]
    fn pruning_keeps_only_what_is_still_going_on() {
        let mut s = sim_with(
            Scope {
                descendants_of: None,
                under: None,
            },
            |_| Vec::new(),
        );
        s.open(HOLDER, 100, 0, r"C:\done", 0);
        s.open(VICTIM, 200, 7, r"C:\done", STATUS_SHARING_VIOLATION);
        s.send(HOLDER, Kind::Cleanup { file: 100 });
        s.open(HOLDER, 101, 0, FILE, 0);
        s.open(VICTIM, 200, 7, FILE, STATUS_SHARING_VIOLATION);
        for pid in [HOLDER, VICTIM] {
            s.send(pid, Kind::ProcessEnd { pid });
        }
        s.t.prune(s.now + 1);

        assert_eq!(s.t.conflicts.keys().collect::<Vec<_>>(), [&1]);
        assert_eq!(s.t.latest.len(), 1);
        assert!(s.t.processes.contains_key(&HOLDER) && !s.t.processes.contains_key(&VICTIM));
        assert_eq!(
            s.send(HOLDER, Kind::Cleanup { file: 101 }),
            [Update::Released(1, 0)]
        );
        // The old number is not handed out again.
        assert_eq!(
            s.open(10, 200, 7, r"C:\done", STATUS_SHARING_VIOLATION),
            [Update::New(2)]
        );
    }
}
