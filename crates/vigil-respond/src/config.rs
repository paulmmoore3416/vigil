//! `/etc/vigil/respond.toml`.

use anyhow::{bail, Context, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use vigil_core::config as paths;
use vigil_core::net::Cidr;
use vigil_core::Severity;

/// What a playbook may do. Killing is deliberately absent: it cannot be undone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaybookAction {
    FreezeProcess,
    QuarantineFile,
    BlockIp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Playbook {
    pub id: String,
    /// Sentinel correlation rules that trigger it.
    pub rules: Vec<String>,
    pub action: PlaybookAction,
    #[serde(default = "high")]
    pub min_severity: Severity,
    #[serde(default)]
    pub enabled: bool,
    /// Act without waiting for `vigil-respond approve`.
    #[serde(default)]
    pub auto: bool,
}

fn high() -> Severity {
    Severity::High
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RespondConfig {
    /// Validate and record actions, but change nothing.
    pub dry_run: bool,
    /// Members of this group may *request* actions. Only root may approve them.
    pub request_group: String,
    /// Sentinel database, read for new incidents (playbooks).
    pub sentinel_db: PathBuf,
    pub state: PathBuf,
    pub quarantine: PathBuf,
    pub events: PathBuf,
    /// Requests nobody approved in time are dropped.
    pub pending_ttl_secs: u64,
    pub max_pending: usize,
    /// Automatic actions beyond this wait for approval instead.
    pub max_auto_per_hour: usize,
    pub block_ttl_secs: u64,
    pub max_block_ttl_secs: u64,
    /// Never blocked (private and local ranges never are either).
    pub allow_ips: Vec<String>,
    /// Executables that are never frozen or killed (globs on the resolved path).
    pub protected_exes: Vec<String>,
    /// Files can only be quarantined below these directories …
    pub quarantine_roots: Vec<PathBuf>,
    /// … and never when they match one of these globs.
    pub protected_paths: Vec<String>,
    pub max_file_mb: u64,
    pub nft: PathBuf,
    #[serde(rename = "playbook")]
    pub playbooks: Vec<Playbook>,
}

impl Default for RespondConfig {
    fn default() -> Self {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        RespondConfig {
            dry_run: true,
            request_group: "vigil".into(),
            sentinel_db: paths::state_dir().join("sentinel.db"),
            state: paths::state_dir().join("respond.json"),
            quarantine: paths::state_dir().join("quarantine"),
            events: paths::log_dir().join("respond.jsonl"),
            pending_ttl_secs: 3600,
            max_pending: 50,
            max_auto_per_hour: 20,
            block_ttl_secs: 4 * 3600,
            max_block_ttl_secs: 7 * 86_400,
            allow_ips: vec![],
            protected_exes: s(&[
                "/{,usr/}lib/systemd/**",
                "/{,usr/}{bin,sbin}/{init,systemd*,dbus-*,sshd*,login,sudo,su,agetty}",
                "/usr/{bin,sbin,lib,libexec}/{gdm*,sddm*,lightdm*,Xorg,Xwayland,gnome-shell,kwin*,plasmashell,Hyprland,sway,NetworkManager,polkitd}",
                "/usr/lib/{openssh,gdm*,polkit-1,ssh}/**",
                "/usr/{,local/}bin/vigil*",
            ]),
            quarantine_roots: ["/tmp", "/var/tmp", "/dev/shm", "/home"]
                .iter()
                .map(PathBuf::from)
                .collect(),
            protected_paths: s(&[
                "/home/*/.ssh/**",
                "/home/*/.gnupg/**",
                "/home/*/.{bashrc,profile,bash_profile,zshrc}",
            ]),
            max_file_mb: 256,
            nft: "nft".into(),
            playbooks: vec![],
        }
    }
}

pub fn globs(list: &[String]) -> Result<GlobSet> {
    let mut b = GlobSetBuilder::new();
    for g in list {
        b.add(Glob::new(g).with_context(|| format!("bad glob '{g}'"))?);
    }
    Ok(b.build()?)
}

impl RespondConfig {
    pub fn validate(&self) -> Result<()> {
        globs(&self.protected_exes)?;
        globs(&self.protected_paths)?;
        for a in &self.allow_ips {
            a.parse::<Cidr>()
                .map_err(|e| anyhow::anyhow!("allow_ips '{a}': {e}"))?;
        }
        if self.block_ttl_secs == 0 || self.block_ttl_secs > self.max_block_ttl_secs {
            bail!("block_ttl_secs must be between 1 and max_block_ttl_secs");
        }
        for r in &self.quarantine_roots {
            if !r.is_absolute() || r.parent().is_none() {
                bail!(
                    "quarantine root {} must be a directory below /",
                    r.display()
                );
            }
        }
        let mut seen = std::collections::HashSet::new();
        for p in &self.playbooks {
            if p.rules.is_empty() {
                bail!("playbook {} has no rules", p.id);
            }
            if !seen.insert(&p.id) {
                bail!("duplicate playbook id {}", p.id);
            }
        }
        Ok(())
    }
}
