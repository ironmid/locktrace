//! Conflicts as text for people and as JSON for scripts.

use std::fmt::Write;

use serde::Serialize;

use crate::tracker::{
    Confidence, Conflict, Holder, Op, ProcessRef, STATUS_ACCESS_DENIED, STATUS_CANNOT_DELETE,
    STATUS_DELETE_PENDING, STATUS_SHARING_VIOLATION,
};
use crate::win::{local_clock, utc_timestamp};

fn status_name(status: u32) -> &'static str {
    match status {
        STATUS_SHARING_VIOLATION => "SHARING_VIOLATION",
        STATUS_DELETE_PENDING => "DELETE_PENDING",
        STATUS_CANNOT_DELETE => "CANNOT_DELETE",
        STATUS_ACCESS_DENIED => "ACCESS_DENIED",
        _ => "UNKNOWN",
    }
}

fn share_name(share: u32) -> String {
    let names = [(1, "read"), (2, "write"), (4, "delete")];
    let allowed: Vec<_> = names
        .iter()
        .filter(|(bit, _)| share & bit != 0)
        .map(|n| n.1)
        .collect();
    if allowed.is_empty() {
        "nothing".into()
    } else {
        allowed.join("+")
    }
}

pub fn duration(ticks: i64) -> String {
    let ms = ticks as f64 / 10_000.0;
    match ms {
        ms if ms < 10.0 => format!("{ms:.1}ms"),
        ms if ms < 1_000.0 => format!("{ms:.0}ms"),
        ms if ms < 60_000.0 => format!("{:.1}s", ms / 1_000.0),
        ms => format!("{}m{:02}s", ms as u64 / 60_000, ms as u64 / 1_000 % 60),
    }
}

fn holder_text(conflict: &Conflict, holder: &Holder) -> String {
    let mut out = format!("{} (pid {})", holder.process.name, holder.process.pid);
    if holder.process.pid == conflict.victim.pid {
        out += ", the same process";
    }
    if let (Some(opened), Some(share)) = (holder.opened, holder.share) {
        let _ = write!(
            out,
            ", opened it {} earlier, sharing {}",
            duration(conflict.first - opened),
            share_name(share)
        );
        match holder.released {
            Some(at) => {
                let _ = write!(
                    out,
                    ", released {} after the failure",
                    duration(at - conflict.first)
                );
            }
            None => out += ", not released yet",
        }
    } else {
        out += ", found by a live lookup right after the failure";
    }
    if holder.opener_exited {
        out += "; it has exited, so a child process still has the handle";
    }
    out
}

pub fn text(conflict: &Conflict) -> String {
    let action = match (conflict.op, &conflict.source) {
        (Op::Open, _) => "open it".to_owned(),
        (Op::Delete, _) => "delete it".to_owned(),
        (Op::Rename, Some(source)) => format!("rename {source} to it"),
        (Op::Rename, None) => "rename something to it".to_owned(),
    };
    let mut out = format!("{}\n", conflict.path);
    let _ = write!(
        out,
        "  {}  {} (pid {}) could not {action}: {}",
        local_clock(conflict.first),
        conflict.victim.name,
        conflict.victim.pid,
        status_name(conflict.status)
    );
    if conflict.count > 1 {
        let span = duration(conflict.last - conflict.first);
        let _ = write!(out, ", {} times over {span}", conflict.count);
    }
    out.push('\n');

    // Fully sharing holders are noise once a restrictive one is known.
    let has_likely = conflict
        .holders
        .iter()
        .any(|h| h.confidence == Confidence::Likely);
    let mut shown = 0;
    for holder in &conflict.holders {
        if has_likely && holder.confidence == Confidence::Possible {
            continue;
        }
        let label = match holder.confidence {
            Confidence::Likely => "held by",
            Confidence::Possible => "maybe held by",
            Confidence::Live => "in use by",
        };
        let _ = writeln!(out, "  {label} {}", holder_text(conflict, holder));
        if !holder.path.eq_ignore_ascii_case(&conflict.path) {
            let _ = writeln!(out, "    through {}", holder.path);
        }
        shown += 1;
    }
    if shown == 0 {
        out +=
            "  holder unknown: it was there before recording started and Windows cannot name it\n";
    }
    out
}

pub fn released_text(conflict: &Conflict, holder: &Holder) -> Option<String> {
    let held = duration(holder.released? - holder.opened?);
    let ProcessRef { name, pid } = &holder.process;
    Some(format!(
        "{}\n  released by {name} (pid {pid}) after {held}\n",
        conflict.path
    ))
}

#[derive(Serialize)]
struct HolderJson<'a> {
    pid: u32,
    name: &'a str,
    confidence: Confidence,
    path: &'a str,
    share: Option<String>,
    opened: Option<String>,
    released: Option<String>,
    opener_exited: bool,
}

#[derive(Serialize)]
pub struct ConflictJson<'a> {
    path: &'a str,
    source: Option<&'a str>,
    operation: Op,
    status: &'static str,
    victim: &'a ProcessRef,
    first: String,
    last: String,
    count: u32,
    holders: Vec<HolderJson<'a>>,
}

pub fn json(conflict: &Conflict) -> ConflictJson<'_> {
    ConflictJson {
        path: &conflict.path,
        source: conflict.source.as_deref(),
        operation: conflict.op,
        status: status_name(conflict.status),
        victim: &conflict.victim,
        first: utc_timestamp(conflict.first),
        last: utc_timestamp(conflict.last),
        count: conflict.count,
        holders: conflict
            .holders
            .iter()
            .map(|h| HolderJson {
                pid: h.process.pid,
                name: &h.process.name,
                confidence: h.confidence,
                path: &h.path,
                share: h.share.map(share_name),
                opened: h.opened.map(utc_timestamp),
                released: h.released.map(utc_timestamp),
                opener_exited: h.opener_exited,
            })
            .collect(),
    }
}
