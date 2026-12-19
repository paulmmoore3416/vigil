//! Escrow storage.
//!
//! ```text
//! <store>/index.json                 plaintext metadata, never secrets (0600)
//! <store>/<account>/<ts>.age         one age-encrypted JSON record per rotation (0600)
//! ```
//!
//! Records are encrypted to *public* recipients only, so the rotating daemon can
//! write but never read them; reading needs the matching identity (private key),
//! which should live offline (USB key, password manager).

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Version {
    pub ts: DateTime<Local>,
    pub file: String,
    /// The password was successfully applied to the target.
    pub applied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct AccountState {
    pub versions: Vec<Version>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotate_after: Option<DateTime<Local>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_retrieved: Option<DateTime<Local>>,
}

impl AccountState {
    /// Latest version whose password is actually in effect.
    pub fn current(&self) -> Option<&Version> {
        self.versions.iter().rev().find(|v| v.applied)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Index {
    pub accounts: BTreeMap<String, AccountState>,
}

/// The decrypted escrow record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Secret {
    pub account: String,
    pub password: String,
    pub set_at: DateTime<Local>,
    pub host: String,
}

pub struct Vault {
    pub dir: PathBuf,
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn parse_recipients(list: &[String]) -> Result<Vec<age::x25519::Recipient>> {
    if list.is_empty() {
        bail!("no recipients configured: run `vigil-laps keygen` and put the age1… public key in laps.toml");
    }
    list.iter()
        .map(|r| {
            age::x25519::Recipient::from_str(r.trim())
                .map_err(|e| anyhow::anyhow!("bad recipient '{r}': {e}"))
        })
        .collect()
}

/// Read identities (AGE-SECRET-KEY-1… lines) from a file.
pub fn read_identities(path: &Path) -> Result<Vec<age::x25519::Identity>> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading identity {}", path.display()))?;
    let ids: Vec<_> = raw
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("AGE-SECRET-KEY-"))
        .map(|l| {
            age::x25519::Identity::from_str(l).map_err(|e| anyhow::anyhow!("bad identity: {e}"))
        })
        .collect::<Result<_>>()?;
    if ids.is_empty() {
        bail!("{} contains no AGE-SECRET-KEY line", path.display());
    }
    Ok(ids)
}

impl Vault {
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        Ok(Vault { dir })
    }

    pub fn index(&self) -> Result<Index> {
        match std::fs::read(self.dir.join("index.json")) {
            Ok(b) => Ok(serde_json::from_slice(&b).context("corrupt index.json")?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Index::default()),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save_index(&self, idx: &Index) -> Result<()> {
        write_private(
            &self.dir.join("index.json"),
            &serde_json::to_vec_pretty(idx)?,
        )
    }

    /// Encrypt and durably store a new secret; returns the relative file name.
    pub fn escrow(&self, s: &Secret, recipients: &[age::x25519::Recipient]) -> Result<String> {
        let plain = serde_json::to_vec(s)?;
        let enc =
            age::Encryptor::with_recipients(recipients.iter().map(|r| r as &dyn age::Recipient))
                .map_err(|e| anyhow::anyhow!("age: {e}"))?;
        let mut out = Vec::new();
        let mut w = enc.wrap_output(&mut out)?;
        w.write_all(&plain)?;
        w.finish()?;
        let acct_dir = self.dir.join(&s.account);
        std::fs::create_dir_all(&acct_dir)?;
        std::fs::set_permissions(&acct_dir, std::fs::Permissions::from_mode(0o700))?;
        let name = format!("{}/{}.age", s.account, s.set_at.format("%Y%m%dT%H%M%S%.3f"));
        write_private(&self.dir.join(&name), &out)?;
        Ok(name)
    }

    pub fn reveal(&self, file: &str, identities: &[age::x25519::Identity]) -> Result<Secret> {
        if file.contains("..") {
            bail!("invalid escrow file name");
        }
        let data = std::fs::read(self.dir.join(file))
            .with_context(|| format!("reading escrow {file} (run with sudo?)"))?;
        let dec = age::Decryptor::new(&data[..]).map_err(|e| anyhow::anyhow!("age: {e}"))?;
        let mut r = dec
            .decrypt(identities.iter().map(|i| i as &dyn age::Identity))
            .map_err(|e| anyhow::anyhow!("cannot decrypt {file}: {e} (wrong identity?)"))?;
        let mut plain = Vec::new();
        r.read_to_end(&mut plain)?;
        Ok(serde_json::from_slice(&plain)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use age::secrecy::ExposeSecret;

    #[test]
    fn escrow_roundtrip_and_wrong_key() {
        let d = tempfile::tempdir().unwrap();
        let v = Vault::open(d.path().join("laps")).unwrap();
        let id = age::x25519::Identity::generate();
        let other = age::x25519::Identity::generate();
        let recips = parse_recipients(&[id.to_public().to_string()]).unwrap();
        let s = Secret {
            account: "svc".into(),
            password: "hunter2-but-longer".into(),
            set_at: Local::now(),
            host: "h".into(),
        };
        let f = v.escrow(&s, &recips).unwrap();
        let mode = std::fs::metadata(v.dir.join(&f))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert!(!std::fs::read_to_string(v.dir.join(&f))
            .unwrap_or_default()
            .contains("hunter2"));
        assert_eq!(v.reveal(&f, std::slice::from_ref(&id)).unwrap(), s);
        assert!(v.reveal(&f, &[other]).is_err());
        assert!(v
            .reveal("../etc/shadow", std::slice::from_ref(&id))
            .is_err());
        // identity file parsing
        let idf = d.path().join("key.txt");
        std::fs::write(
            &idf,
            format!("# comment\n{}\n", id.to_string().expose_secret()),
        )
        .unwrap();
        assert_eq!(read_identities(&idf).unwrap().len(), 1);
        assert!(parse_recipients(&[]).is_err());
        assert!(parse_recipients(&["nope".into()]).is_err());
    }

    #[test]
    fn index_current_skips_failed() {
        let mut st = AccountState::default();
        st.versions.push(Version {
            ts: Local::now(),
            file: "a".into(),
            applied: true,
            error: None,
        });
        st.versions.push(Version {
            ts: Local::now(),
            file: "b".into(),
            applied: false,
            error: Some("x".into()),
        });
        assert_eq!(st.current().unwrap().file, "a");
        let d = tempfile::tempdir().unwrap();
        let v = Vault::open(d.path()).unwrap();
        let mut idx = v.index().unwrap();
        idx.accounts.insert("x".into(), st);
        v.save_index(&idx).unwrap();
        assert_eq!(v.index().unwrap(), idx);
    }
}
