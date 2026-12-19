//! SHA-256 of files with a small cache keyed by (device, inode, size, mtime),
//! so hashing every exec of `/usr/bin/bash` costs one `stat`.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Files larger than this are not hashed (returns `None`).
pub const MAX_HASH_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    mtime_ns: i64,
}

/// Bounded hash cache.
#[derive(Debug)]
pub struct HashCache {
    map: HashMap<Key, String>,
    cap: usize,
    pub hits: u64,
    pub misses: u64,
}

impl Default for HashCache {
    fn default() -> Self {
        Self::new(4096)
    }
}

impl HashCache {
    pub fn new(cap: usize) -> Self {
        HashCache {
            map: HashMap::new(),
            cap,
            hits: 0,
            misses: 0,
        }
    }

    /// Hex SHA-256 of `path`, or `None` if unreadable / too large / not a regular file.
    pub fn sha256(&mut self, path: &Path) -> Option<String> {
        let md = std::fs::metadata(path).ok()?;
        if !md.is_file() || md.len() > MAX_HASH_BYTES {
            return None;
        }
        let key = Key {
            dev: md.dev(),
            ino: md.ino(),
            size: md.len(),
            mtime: md.mtime(),
            mtime_ns: md.mtime_nsec(),
        };
        if let Some(h) = self.map.get(&key) {
            self.hits += 1;
            return Some(h.clone());
        }
        self.misses += 1;
        let h = sha256_file(path)?;
        if self.map.len() >= self.cap {
            // Cheap eviction: drop everything. Exec working sets are small.
            self.map.clear();
        }
        self.map.insert(key, h.clone());
        Some(h)
    }
}

/// Uncached SHA-256 of a file.
pub fn sha256_file(path: &Path) -> Option<String> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(hex::encode(h.finalize()))
}

/// SHA-256 of bytes.
pub fn sha256_bytes(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn caches() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f");
        std::fs::write(&p, b"abc").unwrap();
        let mut c = HashCache::new(8);
        let h = c.sha256(&p).unwrap();
        assert_eq!(
            h,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        c.sha256(&p).unwrap();
        assert_eq!((c.hits, c.misses), (1, 1));
        assert_eq!(sha256_bytes(b"abc"), h);
    }
}
