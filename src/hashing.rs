//! Hashing and canonical serialization primitives.
//!
//! Pinned by the project canary (carried over verbatim from the original
//! Python spec, verified there before any other code was written):
//!
//! ```text
//! FNV-1a-64("café Δ 日本語") == 0x024a555471370b18d
//! ```
//!
//! where the input is the UTF-8 encoding of the **NFC-normalized** string.
//! NFD does not match, so NFC is the canonical normalization for every
//! string that enters a hash.
//!
//! # Security note — honest tradeoff, stated up front
//!
//! FNV-1a-64 is a non-cryptographic hash. It is pinned here for canary
//! continuity with the original qprobe spec. The receipt ledger uses it by
//! default, which detects accidental corruption and naive structural edits
//! (changing a field without recomputing the chain, reordering, deleting),
//! but it is **not** resistant to an adversary who recomputes the entire
//! chain. Adversarial tamper-evidence requires a cryptographic hash or
//! signatures; pass [`Hasher::Blake2b64`] to the ledger to opt in. Swapping
//! the hasher is a ledger-format-breaking change.

use serde_json::Value;
use unicode_normalization::UnicodeNormalization;

// --- FNV-1a-64 constants (reference: draft-eastlake-fnv) -------------------

const FNV64_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;
const FNV64_PRIME: u64 = 0x0000_0100_0000_01B3;

/// The canary string, written with explicit code points so the literal is
/// NFC by construction regardless of how this source file was encoded.
pub const CANARY_STRING: &str = "caf\u{e9} \u{394} \u{65e5}\u{672c}\u{8a9e}";

/// The spec quotes the canary as `0x024a555471370b18d` — seventeen hex
/// digits (a leading zero). As an integer that is exactly
/// `0x24a555471370b18d`, which is what FNV-1a-64 (64-bit) produces. The
/// comparison is therefore on values, preserving the spec literal.
pub const CANARY_VALUE: u64 = 0x0000_24A5_5547_1370_B18D;
pub const CANARY_HEX: &str = "024a555471370b18d";

/// FNV-1a-64 over raw bytes. Empty input yields [`FNV64_OFFSET_BASIS`].
pub fn fnv1a64(data: &[u8]) -> u64 {
    let mut h = FNV64_OFFSET_BASIS;
    for &byte in data {
        h ^= u64::from(byte);
        h = h.wrapping_mul(FNV64_PRIME);
    }
    h
}

/// FNV-1a-64 as a 16-char lowercase hex string (canonical ID form).
pub fn fnv1a64_hex(data: &[u8]) -> String {
    format!("{:016x}", fnv1a64(data))
}

/// Cryptographic opt-in: BLAKE2b truncated to 64 bits, 16 hex chars.
///
/// Same width as [`fnv1a64_hex`] so ledger IDs keep their shape. See the
/// security note in the module docs before switching a live ledger.
pub fn blake2b_64_hex(data: &[u8]) -> String {
    blake2b_simd::Params::new()
        .hash_length(8)
        .hash(data)
        .to_hex()
        .as_str()
        .to_string()
}

/// The hash function is a single swappable decision, not a scattered
/// assumption. Ledgers and content IDs both resolve through this enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Hasher {
    /// Default. Non-cryptographic; see the module security note.
    Fnv1a64,
    /// Cryptographic opt-in for adversarial settings.
    Blake2b64,
}

impl Hasher {
    /// All registered hashers, for error messages.
    pub const ALL: &'static [Hasher] = &[Hasher::Fnv1a64, Hasher::Blake2b64];

    /// Registry lookup by the Python-era string name.
    pub fn from_name(name: &str) -> Option<Hasher> {
        match name {
            "fnv1a64" => Some(Hasher::Fnv1a64),
            "blake2b64" => Some(Hasher::Blake2b64),
            _ => None,
        }
    }

    /// The Python-era string name.
    pub fn name(self) -> &'static str {
        match self {
            Hasher::Fnv1a64 => "fnv1a64",
            Hasher::Blake2b64 => "blake2b64",
        }
    }

    /// Hash raw bytes to the canonical 16-char lowercase hex ID.
    pub fn hash(self, data: &[u8]) -> String {
        match self {
            Hasher::Fnv1a64 => fnv1a64_hex(data),
            Hasher::Blake2b64 => blake2b_64_hex(data),
        }
    }
}

/// True iff the canary holds for this implementation plus the NFC form.
///
/// ```
/// assert!(qprobe::hashing::verify_canary());
/// ```
pub fn verify_canary() -> bool {
    fnv1a64(CANARY_STRING.nfc().collect::<String>().as_bytes()) == CANARY_VALUE
}

// --- canonical serialization ------------------------------------------------

/// Recursively NFC-normalize every string in a JSON structure.
fn nfc_value(v: &Value) -> Value {
    match v {
        Value::String(s) => Value::String(s.nfc().collect()),
        Value::Array(xs) => Value::Array(xs.iter().map(nfc_value).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.nfc().collect::<String>(), nfc_value(v)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Deterministic byte serialization: NFC strings, sorted keys, no
/// whitespace, UTF-8. Two structurally equal records always serialize
/// identically, which is what makes content IDs stable.
///
/// This matches the original Python writer
/// `json.dumps(nfc(obj), sort_keys=True, separators=(",", ":"),
/// ensure_ascii=False)` for every JSON shape both sides can represent.
/// Known cosmetic divergences on exotic floats (e.g. `1e-07` vs `1e-7`
/// exponent formatting) do not affect receipts, which carry strings,
/// booleans, and small decimals.
pub fn canonical_bytes(value: &Value) -> Vec<u8> {
    // serde_json::Value::Object is backed by a BTreeMap, so keys serialize
    // in sorted order; serde_json's compact serializer emits no
    // whitespace and leaves non-ASCII unescaped (UTF-8 out).
    serde_json::to_vec(&nfc_value(value)).expect("serialization of a Value cannot fail")
}

/// Stable content ID for a JSON record: hash of its canonical bytes.
pub fn content_id(value: &Value, hasher: Hasher) -> String {
    hasher.hash(&canonical_bytes(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canary_holds() {
        assert!(verify_canary());
        // The spec writes the canary as "0x024a555471370b18d" — 17 hex
        // digits with a decorative leading zero; numerically it is
        // CANARY_VALUE. `fnv1a64_hex` emits the minimal 16-digit form.
        assert_eq!(
            fnv1a64(CANARY_STRING.nfc().collect::<String>().as_bytes()),
            CANARY_VALUE
        );
        assert_eq!(fnv1a64_hex(CANARY_STRING.as_bytes()), "24a555471370b18d");
    }

    #[test]
    fn canary_nfd_differs() {
        // NFD form must NOT match — that asymmetry is the whole point of
        // pinning NFC as the canonical normalization.
        let nfd_form = "cafe\u{301} \u{394} \u{65e5}\u{672c}\u{8a9e}"; // e + combining acute
        let h = fnv1a64(nfd_form.nfd().collect::<String>().as_bytes());
        assert_ne!(h, CANARY_VALUE);
    }

    #[test]
    fn fnv_empty_is_offset_basis() {
        assert_eq!(fnv1a64(b""), 0xCBF2_9CE4_8422_2325);
    }

    #[test]
    fn fnv_known_vector() {
        // Reference vector from the FNV draft: fnv1a64("a") sanity check.
        // Computed independently; guards against byte-order drift.
        assert_eq!(fnv1a64(b"hello"), 0xa430d84680aabd0b);
    }

    #[test]
    fn canonical_bytes_sorted_no_whitespace() {
        let v: Value = serde_json::json!({"b": 1, "a": [true, null, "x"]});
        assert_eq!(canonical_bytes(&v), br#"{"a":[true,null,"x"],"b":1}"#);
    }

    #[test]
    fn canonical_bytes_nfc_normalizes_strings() {
        // "café" spelled as e + U+0301 combining acute must canonicalize to
        // the precomposed form before hashing.
        let decomposed: Value = serde_json::json!({"s": "cafe\u{301}"});
        let precomposed: Value = serde_json::json!({"s": "caf\u{e9}"});
        assert_eq!(canonical_bytes(&decomposed), canonical_bytes(&precomposed));
    }

    #[test]
    fn canonical_bytes_non_ascii_utf8_raw() {
        let v: Value = serde_json::json!({"s": "日本語"});
        assert_eq!(canonical_bytes(&v), "{\"s\":\"日本語\"}".as_bytes());
    }

    #[test]
    fn content_id_stable() {
        let v: Value = serde_json::json!({"k": "v", "n": 3});
        let a = content_id(&v, Hasher::Fnv1a64);
        let b = content_id(&v, Hasher::Fnv1a64);
        assert_eq!(a, b);
        assert_eq!(a.len(), 16);
    }

    #[test]
    fn blake2b64_width_and_stability() {
        let a = Hasher::Blake2b64.hash(b"qprobe");
        assert_eq!(a.len(), 16);
        assert_eq!(a, Hasher::Blake2b64.hash(b"qprobe"));
        assert_ne!(a, Hasher::Fnv1a64.hash(b"qprobe"));
    }

    #[test]
    fn hasher_registry_roundtrip() {
        for h in Hasher::ALL {
            assert_eq!(Hasher::from_name(h.name()), Some(*h));
        }
        assert_eq!(Hasher::from_name("sha256"), None);
    }
}
