//! ACL: users, passwords, command allowlists (5b MVP).
//!
//! Supported SETUSER selectors: `on|off`, `nopass`, `resetpass`, `reset`,
//! `+cmd`, `-cmd`, `+@all`, `-@all`, `>plaintext-pass`, `#sha256-hex`.
//! Everything else (`~patterns`, `&channels`, other `@categories`) is
//! REJECTED (fail closed) — key patterns arrive in a later step.
//! Users live in memory; `aclfile` is loaded at startup (save-back deferred).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct AclUser {
    pub name: String,
    pub enabled: bool,
    pub nopass: bool,
    pub pass_hashes: Vec<[u8; 32]>,
    pub allow_all: bool,
    pub allowed: HashSet<Vec<u8>>,
    pub denied: HashSet<Vec<u8>>,
}

impl AclUser {
    pub fn default_open() -> Self {
        Self {
            name: "default".into(),
            enabled: true,
            nopass: true,
            pass_hashes: Vec::new(),
            allow_all: true,
            allowed: HashSet::new(),
            denied: HashSet::new(),
        }
    }

    pub fn check_password(&self, pass: &[u8]) -> bool {
        if !self.enabled {
            return false;
        }
        if self.nopass {
            return true;
        }
        let hash = sha256(pass);
        self.pass_hashes.iter().any(|h| h == &hash)
    }

    /// Command gate: exact-name allowlist on top of the +@all baseline.
    /// Deny always wins (Redis semantics for overlapping rules).
    pub fn may_run(&self, upper_cmd: &[u8]) -> bool {
        if !self.enabled {
            return false;
        }
        if self.denied.contains(upper_cmd) {
            return false;
        }
        if self.allow_all {
            return true;
        }
        self.allowed.contains(upper_cmd)
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// Apply one `ACL SETUSER name ...` rule list. Errors fail the whole command.
pub fn apply_rules(user: &mut AclUser, rules: &[Vec<u8>]) -> Result<(), String> {
    for r in rules {
        let s = String::from_utf8_lossy(r);
        if s.eq_ignore_ascii_case("on") {
            user.enabled = true;
        } else if s.eq_ignore_ascii_case("off") {
            user.enabled = false;
        } else if s.eq_ignore_ascii_case("nopass") {
            user.nopass = true;
        } else if s.eq_ignore_ascii_case("resetpass") {
            user.pass_hashes.clear();
            user.nopass = false;
        } else if s.eq_ignore_ascii_case("reset") {
            let name = std::mem::take(&mut user.name);
            *user = AclUser {
                name,
                enabled: false,
                nopass: false,
                pass_hashes: Vec::new(),
                allow_all: false,
                allowed: HashSet::new(),
                denied: HashSet::new(),
            };
        } else if s.eq_ignore_ascii_case("+@all") {
            user.allow_all = true;
        } else if s.eq_ignore_ascii_case("-@all") {
            user.allow_all = false;
        } else if s.starts_with('+') && !s[1..].starts_with('@') {
            user.allowed
                .insert(s[1..].to_ascii_uppercase().into_bytes());
        } else if s.starts_with('-') && !s[1..].starts_with('@') {
            user.denied.insert(s[1..].to_ascii_uppercase().into_bytes());
        } else if let Some(pass) = s.strip_prefix('>') {
            user.pass_hashes.push(sha256(pass.as_bytes()));
            user.nopass = false;
        } else if let Some(hex) = s.strip_prefix('#') {
            user.pass_hashes.push(decode_hex32(hex)?);
            user.nopass = false;
        } else {
            return Err(format!(
                "ERR unsupported ACL selector '{s}' (only on/off/nopass/resetpass/reset/+cmd/-cmd/+@all/-@all/>pass/#hash)"
            ));
        }
    }
    Ok(())
}

fn decode_hex32(hex: &str) -> Result<[u8; 32], String> {
    if hex.len() != 64 {
        return Err("ERR invalid password hash (want 64 hex chars)".into());
    }
    let mut out = [0u8; 32];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let hi = hex_val(chunk[0]).ok_or("ERR invalid password hash")?;
        let lo = hex_val(chunk[1]).ok_or("ERR invalid password hash")?;
        out[i] = hi << 4 | lo;
    }
    Ok(out)
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Parse an `aclfile` (Redis format, `user ...` lines; `#` comments, blanks
/// skipped). Unknown lines and unsupported selectors are hard errors.
pub fn load_aclfile(path: &str) -> Result<HashMap<String, Arc<AclUser>>, String> {
    let data = std::fs::read_to_string(path).map_err(|e| format!("ERR opening aclfile: {e}"))?;
    let mut users = HashMap::new();
    for (lineno, line) in data.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.len() < 2 || !words[0].eq_ignore_ascii_case("user") {
            return Err(format!(
                "ERR aclfile line {}: want 'user <name> ...'",
                lineno + 1
            ));
        }
        let name = words[1].to_string();
        let mut user = AclUser {
            name: name.clone(),
            enabled: true,
            nopass: false,
            pass_hashes: Vec::new(),
            allow_all: false,
            allowed: HashSet::new(),
            denied: HashSet::new(),
        };
        let rules: Vec<Vec<u8>> = words[2..].iter().map(|w| w.as_bytes().to_vec()).collect();
        apply_rules(&mut user, &rules)
            .map_err(|e| format!("ERR aclfile line {}: {e}", lineno + 1))?;
        users.insert(name, Arc::new(user));
    }
    Ok(users)
}

/// Render users back in aclfile format (for ADMIN tooling; server keeps
/// load-only in 5b — no live rewrite of the file).
#[allow(dead_code)]
pub fn render_aclfile(users: &HashMap<String, Arc<AclUser>>) -> String {
    let mut names: Vec<&String> = users.keys().collect();
    names.sort();
    let mut out = String::new();
    for n in names {
        let u = &users[n];
        out.push_str(&format!(
            "user {} {} ",
            u.name,
            if u.enabled { "on" } else { "off" }
        ));
        if u.nopass {
            out.push_str("nopass ");
        }
        for h in &u.pass_hashes {
            out.push('#');
            for b in h {
                out.push_str(&format!("{b:02x}"));
            }
            out.push(' ');
        }
        if u.allow_all {
            out.push_str("+@all ");
        }
        let mut cmds: Vec<&Vec<u8>> = u.allowed.iter().collect();
        cmds.sort();
        for c in cmds {
            out.push('+');
            out.push_str(&String::from_utf8_lossy(c));
            out.push(' ');
        }
        let mut denied: Vec<&Vec<u8>> = u.denied.iter().collect();
        denied.sort();
        for c in denied {
            out.push('-');
            out.push_str(&String::from_utf8_lossy(c));
            out.push(' ');
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_gating() {
        let mut u = AclUser::default_open();
        assert!(u.may_run(b"GET"));
        u.allow_all = false;
        assert!(!u.may_run(b"GET"));
        u.allowed.insert(b"GET".to_vec());
        assert!(u.may_run(b"GET"));
        assert!(!u.may_run(b"SET"));
        u.denied.insert(b"GET".to_vec());
        assert!(!u.may_run(b"GET")); // deny wins
        u.enabled = false;
        assert!(!u.may_run(b"SET"));
    }

    #[test]
    fn passwords() {
        let mut u = AclUser {
            name: "a".into(),
            enabled: true,
            nopass: false,
            pass_hashes: vec![],
            allow_all: true,
            allowed: HashSet::new(),
            denied: HashSet::new(),
        };
        assert!(!u.check_password(b"secret"));
        apply_rules(&mut u, &[b">secret".to_vec()]).unwrap();
        assert!(u.check_password(b"secret"));
        assert!(!u.check_password(b"nope"));
        apply_rules(&mut u, &[b"nopass".to_vec()]).unwrap();
        assert!(u.check_password(b"anything"));
    }

    #[test]
    fn rejects_key_patterns() {
        let mut u = AclUser::default_open();
        assert!(apply_rules(&mut u, &[b"~keys:*".to_vec()]).is_err());
        assert!(apply_rules(&mut u, &[b"+@connection".to_vec()]).is_err());
        assert!(apply_rules(&mut u, &[b"+@all".to_vec()]).is_ok());
        assert!(apply_rules(&mut u, &[b"-@all".to_vec()]).is_ok());
    }

    #[test]
    fn aclfile_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users.acl");
        std::fs::write(
            &path,
            "# comment\n\nuser alice on >secret +@all\nuser bob off -@all +GET\n",
        )
        .unwrap();
        let users = load_aclfile(path.to_str().unwrap()).unwrap();
        assert!(users["alice"].check_password(b"secret"));
        assert!(users["alice"].may_run(b"FLUSHALL"));
        assert!(!users["bob"].check_password(b"x"));
        assert!(!users["bob"].may_run(b"GET")); // disabled
        let back = render_aclfile(&users);
        assert!(back.contains("user alice on"));
        assert!(back.contains("+@all"));
    }
}
