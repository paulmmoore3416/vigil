//! Kernel module load/unload detection by diffing `/proc/modules`.

use super::{Ctx, Raw};
use std::collections::BTreeSet;
use std::time::Duration;
use vigil_core::event::{Event, EventKind, Severity};
use vigil_core::procfs::Proc;

pub fn diff(old: &BTreeSet<String>, new: &BTreeSet<String>) -> Vec<Event> {
    let mut out = Vec::new();
    for m in new.difference(old) {
        let mut e = Event::new("vigil-mon", EventKind::ModuleChange);
        e.message = Some(format!("loaded {m}"));
        out.push(e);
    }
    for m in old.difference(new) {
        let mut e = Event::new("vigil-mon", EventKind::ModuleChange);
        e.message = Some(format!("unloaded {m}"));
        out.push(e);
    }
    out
}

pub fn run(ctx: Ctx, every: Duration) {
    let proc = Proc::default();
    let mut cur: BTreeSet<String> = proc.modules().into_iter().collect();
    ctx.status(
        "modules",
        Severity::Info,
        format!("module sensor: {} modules loaded at start", cur.len()),
    );
    while !ctx.stopped() {
        std::thread::sleep(every);
        let now: BTreeSet<String> = proc.modules().into_iter().collect();
        if now.is_empty() {
            continue; // transient read failure
        }
        for e in diff(&cur, &now) {
            ctx.send(Raw::Ready(e));
        }
        cur = now;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn diffs() {
        let a = ["x", "y"].iter().map(|s| s.to_string()).collect();
        let b = ["y", "z"].iter().map(|s| s.to_string()).collect();
        let ev = super::diff(&a, &b);
        let msgs: Vec<_> = ev.iter().map(|e| e.message.clone().unwrap()).collect();
        assert_eq!(msgs, vec!["loaded z", "unloaded x"]);
    }
}
