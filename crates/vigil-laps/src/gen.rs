//! Password generation from the OS CSPRNG.

use rand::rngs::OsRng;
use rand::TryRngCore;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Style {
    /// Letters, digits and symbols, ambiguous characters (0/O, 1/l/I) removed.
    #[default]
    Random,
    /// Consonant-vowel syllable groups (`kabu-rexo-…`) plus a digit: easy to type on a console.
    Pronounceable,
}

const RANDOM: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%+-=?@^_";
const CONS: &[u8] = b"bcdfghjkmnprstvwxz";
const VOWS: &[u8] = b"aeiou";

/// Uniform index in `0..n` without modulo bias.
fn pick(n: usize) -> usize {
    let n = n as u32;
    let zone = u32::MAX - (u32::MAX % n);
    loop {
        let v = OsRng
            .try_next_u32()
            .expect("OS random number generator unavailable");
        if v < zone {
            return (v % n) as usize;
        }
    }
}

/// Generate a password and return it with its entropy in bits.
pub fn generate(style: Style, length: usize) -> (String, f64) {
    match style {
        Style::Random => {
            let length = length.max(12);
            loop {
                let p: String = (0..length)
                    .map(|_| RANDOM[pick(RANDOM.len())] as char)
                    .collect();
                // Require each class so legacy complexity policies accept it.
                let ok = p.chars().any(|c| c.is_ascii_uppercase())
                    && p.chars().any(|c| c.is_ascii_lowercase())
                    && p.chars().any(|c| c.is_ascii_digit())
                    && p.chars().any(|c| !c.is_ascii_alphanumeric());
                if ok {
                    return (p, length as f64 * (RANDOM.len() as f64).log2());
                }
            }
        }
        Style::Pronounceable => {
            // length = number of 4-letter groups (min 5).
            let groups = length.clamp(5, 12);
            let mut parts = Vec::new();
            for _ in 0..groups {
                let mut g = String::new();
                for _ in 0..2 {
                    g.push(CONS[pick(CONS.len())] as char);
                    g.push(VOWS[pick(VOWS.len())] as char);
                }
                parts.push(g);
            }
            let digit = pick(10);
            let bits =
                groups as f64 * 2.0 * ((CONS.len() * VOWS.len()) as f64).log2() + 10f64.log2();
            (format!("{}-{digit}", parts.join("-")), bits)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn random_has_classes_and_entropy() {
        for _ in 0..50 {
            let (p, bits) = generate(Style::Random, 24);
            assert_eq!(p.len(), 24);
            assert!(bits > 140.0);
            assert!(!p.contains(['0', 'O', '1', 'l', 'I', ':', '\n']));
        }
        assert_eq!(
            generate(Style::Random, 4).0.len(),
            12,
            "minimum length enforced"
        );
    }
    #[test]
    fn pronounceable() {
        let (p, bits) = generate(Style::Pronounceable, 6);
        assert_eq!(p.split('-').count(), 7);
        assert!(bits > 70.0, "{bits}");
        let (a, _) = generate(Style::Pronounceable, 6);
        let (b, _) = generate(Style::Pronounceable, 6);
        assert_ne!(a, b);
    }
}
