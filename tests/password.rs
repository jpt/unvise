//! Password-protected archives. Each fixture is a minimal installer holding
//! one text file with both forks: a twelve-byte data fork, which VISE stores
//! uncompressed, and a 332-byte resource fork, which it compresses. The two forks are encrypted as one continuous stream, and a read
//! checks both against the file's CRC-32. One fixture uses a single password;
//! the other two are auto-validating, built with seeds 123 and 12345.

use unvise::{Archive, Error};

const SINGLE: &[u8] = include_bytes!("fixtures/password_single.svct");
const AUTOVALIDATE: &[u8] = include_bytes!("fixtures/password_autovalidate.svct");
const AUTOVALIDATE_12345: &[u8] = include_bytes!("fixtures/password_autovalidate_12345.svct");

const DATA_FORK: &[u8] = b"AAAAAAAAAAAA";
const RSRC_FORK_LEN: usize = 332;

/// Both forks of the one file, read with `password`
fn read_forks(fixture: &[u8], password: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let archive = Archive::parse(fixture.to_vec())?.with_password(password)?;
    let file = archive.files().next().expect("fixture holds one file");
    let forks = archive.reader().read(file)?;
    Ok((forks.data, forks.rsrc))
}

fn assert_decrypts(fixture: &[u8], password: &[u8]) {
    let (data, rsrc) = read_forks(fixture, password).unwrap();
    assert_eq!(data, DATA_FORK);
    assert_eq!(rsrc.len(), RSRC_FORK_LEN);
}

#[test]
fn single_password_decrypts_both_forks() {
    assert_decrypts(SINGLE, b"test");
}

#[test]
fn auto_validating_decrypts_from_a_generated_serial() {
    // The user types one of the generated serials the installer accepts, not
    // the seed; the seed is read out of the serial, and it keys the data
    assert_decrypts(AUTOVALIDATE, b"1231-B31232-11-B30976-2");
    assert_decrypts(AUTOVALIDATE_12345, b"123451-B3160064-1");
}

#[test]
fn auto_validating_also_accepts_the_bare_seed() {
    assert_decrypts(AUTOVALIDATE, b"123");
    assert_decrypts(AUTOVALIDATE_12345, b"12345");
}

#[test]
fn wrong_password_is_reported() {
    for (fixture, password) in [
        (SINGLE, &b"wrong"[..]),
        (SINGLE, b""),
        // a well-formed serial for another seed
        (AUTOVALIDATE, b"123451-B3160064-1"),
    ] {
        let result = Archive::parse(fixture.to_vec())
            .unwrap()
            .with_password(password);
        assert!(matches!(result, Err(Error::WrongPassword)));
    }
}

#[test]
fn a_password_given_twice_is_applied_once() {
    let archive = Archive::parse(SINGLE.to_vec())
        .unwrap()
        .with_password(b"test")
        .unwrap()
        .with_password(b"test")
        .unwrap();
    let file = archive.files().next().unwrap();
    assert_eq!(archive.reader().read(file).unwrap().data, DATA_FORK);
}

#[test]
fn the_file_table_reads_without_a_password() {
    let archive = Archive::parse(SINGLE.to_vec()).unwrap();
    let file = archive.files().next().unwrap();
    assert_eq!(file.name, "A.txt copy");
    assert_eq!(file.uncomp_data, DATA_FORK.len());
    assert_eq!(file.uncomp_rsrc, RSRC_FORK_LEN);
    // the contents do not
    assert!(archive.reader().read(file).is_err());
}
