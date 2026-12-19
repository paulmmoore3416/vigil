//! uid → user name lookup via `/etc/passwd` (cached; no NSS/glibc dependency).

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

fn cache() -> &'static Mutex<HashMap<u32, Option<String>>> {
    static C: OnceLock<Mutex<HashMap<u32, Option<String>>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Parse passwd-format text into uid → name.
pub fn parse_passwd(raw: &str) -> HashMap<u32, String> {
    raw.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?;
            let _pw = f.next()?;
            let uid = f.next()?.parse().ok()?;
            Some((uid, name.to_string()))
        })
        .collect()
}

/// Resolve a uid to a user name. Unknown uids return `None`.
pub fn name(uid: u32) -> Option<String> {
    let mut c = cache().lock().unwrap_or_else(|p| p.into_inner());
    if let Some(v) = c.get(&uid) {
        return v.clone();
    }
    let all = std::fs::read_to_string("/etc/passwd")
        .map(|s| parse_passwd(&s))
        .unwrap_or_default();
    let v = all.get(&uid).cloned();
    c.insert(uid, v.clone());
    v
}

/// Resolve a user name to uid.
pub fn uid(name: &str) -> Option<u32> {
    let all = std::fs::read_to_string("/etc/passwd")
        .map(|s| parse_passwd(&s))
        .ok()?;
    all.into_iter().find(|(_, n)| n == name).map(|(u, _)| u)
}

#[cfg(test)]
mod tests {
    #[test]
    fn parse() {
        let m = super::parse_passwd(
            "root:x:0:0::/root:/bin/bash\n# c\nbob:x:1000:1000::/home/bob:/bin/zsh\nbad\n",
        );
        assert_eq!(m[&0], "root");
        assert_eq!(m[&1000], "bob");
        assert_eq!(super::name(0).as_deref(), Some("root"));
    }
}
