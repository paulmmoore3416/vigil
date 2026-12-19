# Adding a sensor to vigil-mon

A sensor is a thread that turns a kernel interface into `sensors::Raw` messages, or directly into `Event`s, and sends them to the pipeline through a bounded channel. Use this guide for a new data source, such as an eBPF backend, auditd, USB device events or DNS from systemd-resolved.

## 1. The contract

```rust
// crates/vigil-mon/src/sensors/mod.rs
pub enum Raw {
    Exec { pid: i32, info: Option<ProcessInfo> },   // info captured at exec time if possible
    Exit { pid: i32, code: i32 },
    Fork { parent: i32, child: i32 },
    Cred { pid: i32, ruid: u32, euid: u32 },
    Ready(Event),                                    // a fully built event
    Status { sensor: &'static str, sev: Severity, msg: String },
}

#[derive(Clone)]
pub struct Ctx {
    pub tx: SyncSender<Raw>,
    pub stop: Arc<AtomicBool>,       // set on shutdown or when the pipeline is gone
    pub dropped: Arc<AtomicU64>,
}
impl Ctx {
    pub fn send(&self, r: Raw);   // try_send: never blocks; counts drops
}
```

Rules for a sensor:

- **Never block the pipeline.** Use `ctx.send`; on overflow the event is dropped and counted.
- **Check `ctx.stopped()`** in your loop, and use read timeouts (e.g. 500 ms) so shutdown is prompt.
- **Degrade, do not die.** If the interface is unavailable (EPERM, ENOENT, old kernel), send one `Raw::Status` with a clear message and either fall back or return `Ok(())`.
- **Capture context early.** If your source reports a pid, read `/proc/<pid>` *immediately* (`Proc::process_info`), because the process may be gone milliseconds later.
- **Emit `Ready(Event)`** for anything that is not process lifecycle. Set `kind`, `sensor = "vigil-mon"` and the relevant info struct; the pipeline fills in `process` from its cache when you only know a pid.

## 2. Example: a USB device sensor (udev netlink)

```rust
// crates/vigil-mon/src/sensors/usb.rs
use super::{netlink::NlSocket, Ctx, Raw};
use vigil_core::{Event, EventKind, Severity};

pub fn run(ctx: Ctx) -> anyhow::Result<()> {
    // NETLINK_KOBJECT_UEVENT, group 1 = kernel uevents
    let sock = match NlSocket::open(libc::SOCK_DGRAM, libc::NETLINK_KOBJECT_UEVENT, 1) {
        Ok(s) => s,
        Err(e) => {
            ctx.send(Raw::Status { sensor: "usb", sev: Severity::Low, msg: format!("uevent socket: {e}") });
            return Ok(());
        }
    };
    let mut buf = vec![0u8; 64 * 1024];
    while !ctx.stopped() {
        let Ok(n) = sock.recv(&mut buf) else { continue }; // timeout → loop
        let msg = String::from_utf8_lossy(&buf[..n]);
        let kv: Vec<&str> = msg.split('\0').collect();
        if kv.iter().any(|s| *s == "SUBSYSTEM=usb") && kv.iter().any(|s| *s == "ACTION=add") {
            let mut e = Event::new("vigil-mon", EventKind::SensorStatus); // or a new kind
            e.message = Some(format!("USB device added: {}", kv.iter().find(|s| s.starts_with("PRODUCT=")).unwrap_or(&"?")));
            ctx.send(Raw::Ready(e));
        }
    }
    Ok(())
}
```

## 3. Wire it up

1. `pub mod usb;` in `sensors/mod.rs`.
2. Add a config section to `config.rs` (`#[serde(default)]`, with `enabled`).
3. Spawn the thread in `main.rs` next to the others, with `ctx.clone()`.
4. Report availability in `vigil-mon check`.
5. If you add an `EventKind`, add it to `event.rs`, the [schema doc](../reference/event-schema.md), and Sentinel's `record::from_vigil` if it needs special fields.

## 4. Test it

- Unit-test the **parser** with captured bytes; see `proc_netlink.rs` and `conntrack.rs`, which decode hand-built netlink messages.
- Unit-test pipeline behaviour through `Pipeline::handle` with an in-memory `Sink` (see the `Mem` sink in the `pipeline.rs` tests).
- Live-test unprivileged with the `VIGIL_*` path overrides described in the [developer guide](development.md).

## An eBPF backend

The netlink, conntrack and fanotify sensors were chosen because they need no compiler or BTF on the target. An eBPF backend (for example with `aya`) would add syscall-level context: `execve` argv before `/proc` is readable, `connect()` with the pid for UDP, `openat` with the pid for every file. It slots in as `process.backend = "ebpf"` producing the same `Raw` messages. Build it behind a cargo feature so the default build stays toolchain-free.
