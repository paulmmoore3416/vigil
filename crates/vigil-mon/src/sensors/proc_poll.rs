//! Unprivileged fallback: diff `/proc` every `interval`. Misses processes that
//! live shorter than one interval and cannot see uid changes, but needs no
//! capabilities.

use super::{Ctx, Raw};
use std::collections::HashMap;
use std::time::Duration;
use vigil_core::event::Severity;
use vigil_core::procfs::Proc;

/// Key = (pid, start time) so pid reuse is detected; value = comm (to detect exec in place).
pub type Seen = HashMap<(i32, u64), String>;

/// One diff step: returns (execs, exits) and updates `seen`.
pub fn diff(proc: &Proc, seen: &mut Seen) -> (Vec<i32>, Vec<i32>) {
    let mut now: Seen = HashMap::with_capacity(seen.len() + 16);
    for pid in proc.pids() {
        if let Some(st) = proc.stat(pid) {
            now.insert((pid, st.starttime), st.comm);
        }
    }
    let mut execs = Vec::new();
    for (k, comm) in &now {
        match seen.get(k) {
            None => execs.push(k.0),
            Some(old) if old != comm => execs.push(k.0), // exec without fork
            _ => {}
        }
    }
    let exits: Vec<i32> = seen
        .keys()
        .filter(|k| !now.contains_key(k))
        .map(|k| k.0)
        .collect();
    *seen = now;
    execs.sort_unstable();
    (execs, exits)
}

pub fn run(ctx: Ctx, interval: Duration, emit_exit: bool) {
    let proc = Proc::default();
    let mut seen = Seen::new();
    diff(&proc, &mut seen); // baseline: do not report everything already running
    ctx.status(
        "process",
        Severity::Low,
        format!(
            "process sensor: polling /proc every {} ms (degraded: run as root for netlink)",
            interval.as_millis()
        ),
    );
    while !ctx.stopped() {
        std::thread::sleep(interval);
        let (execs, exits) = diff(&proc, &mut seen);
        for pid in execs {
            // Skip kernel threads.
            if proc.stat(pid).is_some_and(|s| s.ppid == 2 || pid == 2) {
                continue;
            }
            ctx.send(Raw::Exec {
                pid,
                info: proc.process_info(pid),
            });
        }
        for pid in exits {
            ctx.send(Raw::Exit {
                pid,
                code: if emit_exit { 0 } else { i32::MIN },
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_child() {
        let p = Proc::default();
        let mut seen = Seen::new();
        diff(&p, &mut seen);
        let mut child = std::process::Command::new("sleep")
            .arg("2")
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let (execs, _) = diff(&p, &mut seen);
        assert!(execs.contains(&(child.id() as i32)), "{execs:?}");
        child.kill().unwrap();
        child.wait().unwrap();
        let (_, exits) = diff(&p, &mut seen);
        assert!(exits.contains(&(child.id() as i32)));
    }
}
