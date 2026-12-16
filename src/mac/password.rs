//! Password layer for protected archives (Installer VISE "Installer Password").
//!
//! When a developer sets an installer password, VISE encrypts the file data
//! with a stream cipher seeded from the password before the usual byte-pair
//! swap, substitution table and DEFLATE. The file table itself is only
//! compressed, so the catalog reads without the password; only the file data
//! needs it.
//!
//! The cipher is the stream cipher of the original PKZIP encryption: three
//! words (A, B, C) updated with a CRC-32 table (polynomial `0xEDB88320`) and a
//! multiply-and-add step. It is seeded by folding the key bytes through
//! [`advance`], then each output byte is `ciphertext ^ keystream(C)` with the
//! decrypted byte fed back. Unlike a ZIP entry, the data has no check header.
//!
//! The key is the password a single-password installer takes, or the numeric
//! seed an auto-validating installer was built with. Each generated serial
//! such an installer accepts carries that seed in its first group, and the data
//! is keyed by the seed itself, so [`serial_seed`] reads it out of a serial.

/// CRC-32 table, polynomial `0xEDB88320`, built once.
static CRC_TABLE: std::sync::LazyLock<[u32; 256]> = std::sync::LazyLock::new(|| {
    let mut table = [0u32; 256];
    let mut i = 0u32;
    while i < 256 {
        let mut c = i;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i as usize] = c;
        i += 1;
    }
    table
});

#[inline]
fn advance(table: &[u32; 256], a: &mut u32, b: &mut u32, c: &mut u32, m: u8) {
    *a = (*a >> 8) ^ table[((*a ^ u32::from(m)) & 0xFF) as usize];
    *b = (*b)
        .wrapping_add(*a & 0xFF)
        .wrapping_mul(0x0808_8405)
        .wrapping_add(1);
    *c = (*c >> 8) ^ table[((*c ^ (*b >> 24)) & 0xFF) as usize];
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
fn keystream(c: u32) -> u8 {
    let v = (c & 0xFFFF) | 2;
    (v.wrapping_mul(v ^ 1) >> 8) as u8
}

/// Decrypts `body` in place with `key`, seeding a fresh cipher state. This is
/// the outermost layer: the result still needs the byte-pair swap,
/// substitution table and DEFLATE that every v3 file fork goes through.
pub(crate) fn decrypt_in_place(key: &[u8], body: &mut [u8]) {
    let table = &*CRC_TABLE;
    let (mut a, mut b, mut c) = seeded(table, key);
    for byte in body.iter_mut() {
        let pt = *byte ^ keystream(c);
        *byte = pt;
        advance(table, &mut a, &mut b, &mut c, pt);
    }
}

/// The inverse of [`decrypt_in_place`], used to put the data back as it was
/// when a key turns out to be the wrong one.
pub(crate) fn encrypt_in_place(key: &[u8], body: &mut [u8]) {
    let table = &*CRC_TABLE;
    let (mut a, mut b, mut c) = seeded(table, key);
    for byte in body.iter_mut() {
        let pt = *byte;
        *byte = pt ^ keystream(c);
        advance(table, &mut a, &mut b, &mut c, pt);
    }
}

/// The cipher state after the key bytes have been folded in.
fn seeded(table: &[u32; 256], key: &[u8]) -> (u32, u32, u32) {
    let (mut a, mut b, mut c) = (0x1234_5678u32, 0x2345_6789u32, 0x3456_7890u32);
    for &kb in key {
        advance(table, &mut a, &mut b, &mut c, kb);
    }
    (a, b, c)
}

/// The seed carried by an auto-validating serial, or `None` if `password` does
/// not have the shape of one.
///
/// A single-password installer takes the password verbatim, and that is the
/// key. An auto-validating installer accepts many generated serials, so one
/// installer has many passwords; each is formatted as the seed and one
/// check digit, then a dash, a group starting with `A` or `B`, then further
/// dash-separated groups (for example `123451-B3160064-1` for seed `12345`).
/// Every such serial is keyed by the installer's seed, which is the first group
/// with its check digit removed.
///
/// The check digit is not verified here. A single password can have this shape
/// too, so the caller tries the password as typed before it tries the seed.
pub(crate) fn serial_seed(password: &[u8]) -> Option<Vec<u8>> {
    let mut groups = password.split(|&b| b == b'-');
    let first = groups.next().unwrap_or(b"");
    let flagged = groups.next().is_some_and(|g| {
        matches!(g.first(), Some(b'A' | b'B'))
            && g.len() > 1
            && g[1..].iter().all(u8::is_ascii_digit)
    });
    if !flagged || first.is_empty() || !first.iter().all(u8::is_ascii_digit) {
        return None;
    }
    // The first group is the decimal seed followed by one check digit, so the
    // seed is that number with its last digit dropped.
    let first_group = first.iter().fold(0u64, |n, &b| {
        n.saturating_mul(10).saturating_add(u64::from(b - b'0'))
    });
    Some((first_group / 10).to_string().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_password_is_not_a_serial() {
        assert_eq!(serial_seed(b"test"), None);
        assert_eq!(serial_seed(b"my-secret"), None);
        assert_eq!(serial_seed(b"123"), None);
    }

    #[test]
    fn encrypt_undoes_decrypt() {
        let original: Vec<u8> = (0u8..=255).collect();
        let mut buf = original.clone();
        decrypt_in_place(b"test", &mut buf);
        assert_ne!(buf, original);
        encrypt_in_place(b"test", &mut buf);
        assert_eq!(buf, original);
    }

    #[test]
    fn auto_validating_serial_yields_the_seed() {
        // seed -> one generated password (Start With 1, How Many 1)
        for (serial, seed) in [
            (&b"11-B0-1"[..], &b"1"[..]),
            (b"111-B2560-1", b"11"),
            (b"1001-B25088-2", b"100"),
            (b"123451-B3160064-1", b"12345"),
            (b"9999991-B255999488-1", b"999999"),
            (b"5001-B0-500", b"500"),
        ] {
            assert_eq!(
                serial_seed(serial).as_deref(),
                Some(seed),
                "serial {serial:?}"
            );
        }
    }

    #[test]
    fn empty_key_is_deterministic() {
        let mut buf = [0u8; 4];
        decrypt_in_place(&[], &mut buf);
        // First keystream byte depends only on C0 = 0x34567890:
        // v = 0x7890 | 2 = 0x7892, ks = (0x7892 * 0x7893 >> 8) & 0xFF
        let v: u32 = 0x7892;
        #[allow(clippy::cast_possible_truncation)]
        let first = (v.wrapping_mul(v ^ 1) >> 8) as u8;
        assert_eq!(buf[0], first);
    }

    #[test]
    fn different_keys_diverge() {
        let (mut x, mut y) = ([0u8; 16], [0u8; 16]);
        decrypt_in_place(b"test", &mut x);
        decrypt_in_place(b"123", &mut y);
        assert_ne!(x, y);
    }
}
