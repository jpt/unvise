//! Extractor for Installer VISE archives (`MindVision`, 1990s-2000s)
//!
//! Reads Mac archives of format versions 00 01 through 03 0e and 0b 00
//! ([`Archive`]) and Windows installers, which are executables carrying
//! the archive in a `_mvdata` section or after the image ([`WinArchive`])
//!
//! The library never prints. [`Archive::extract`] and [`WinArchive::extract`]
//! write every file to a directory; the `extract_with` variants also report
//! each entry through a callback. To get file contents in memory instead, use
//! [`Archive::reader`] or [`WinArchive::read`]:
//!
//! ```no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let raw = std::fs::read("Installer")?;
//! match unvise::detect_format(raw) {
//!     unvise::InputKind::Mac(data) => {
//!         let archive = unvise::Archive::parse(data)?;
//!         let mut reader = archive.reader();
//!         for file in archive.files() {
//!             if let Ok(forks) = reader.read(file) {
//!                 println!("{}: {} bytes", file.name, forks.data.len());
//!             }
//!         }
//!     }
//!     unvise::InputKind::WinPe(data) => {
//!         let archive = unvise::WinArchive::from_pe(data, None)?;
//!         for entry in &archive.info.entries {
//!             let bytes = archive.read(entry)?;
//!             println!("{}: {} bytes", entry.name, bytes.len());
//!         }
//!     }
//!     _ => eprintln!("not a VISE archive"),
//! }
//! # Ok(())
//! # }
//! ```

#![warn(clippy::pedantic)]

pub mod appledouble;
pub(crate) mod deflate;
mod mac;
pub mod macbinary;
pub mod pe;
mod text;
pub mod win;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::SystemTime;

pub use mac::{Archive, ArchiveInfo, Entry, FileEntry, PATH_SEPARATOR, Reader};
pub use text::NameEncoding;
pub use win::{WinArchive, WinArchiveInfo, WinEntry};

/// Detected input format for auto-dispatch
#[derive(Debug)]
#[non_exhaustive]
pub enum InputKind {
    Mac(Vec<u8>),
    WinPe(Vec<u8>),
    Unknown(Vec<u8>),
}

/// Detects whether `data` is a Mac VISE archive, a Windows VISE PE, or unknown.
/// Mac data is returned after `MacBinary` stripping
#[must_use]
pub fn detect_format(data: Vec<u8>) -> InputKind {
    if data.len() >= 2 && &data[..2] == b"MZ" {
        return InputKind::WinPe(data);
    }
    if data.len() >= 4 && &data[..4] == b"SVCT" {
        return InputKind::Mac(data);
    }
    let stripped = macbinary::strip(data);
    if stripped.len() >= 4 && &stripped[..4] == b"SVCT" {
        return InputKind::Mac(stripped);
    }
    InputKind::Unknown(stripped)
}

/// The encoding of the names in a Mac installer, read from the installer
/// itself. `file` is the installer as stored, still in its `MacBinary`
/// wrapper: the region code in its `vers` resource says which system it was
/// built for. A bare data fork, or an installer without that resource,
/// gives Mac Roman
#[must_use]
pub fn mac_name_encoding(file: &[u8]) -> NameEncoding {
    macbinary::region(file).map_or(NameEncoding::MacRoman, NameEncoding::from_region)
}

/// Internals for the fuzz targets and for checking the parsers from outside,
/// under the `fuzzing` feature only; not public API
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    pub use crate::deflate::decode_and_decompress;
    pub use crate::deflate::word_deflate;

    use std::path::{Path, PathBuf};

    /// Runs the real name sanitizer then the join guard, the way `extract` does,
    /// so a fuzz target can assert the pipeline never escapes the base
    #[must_use]
    pub fn sanitize_and_join(base: &Path, raw: &str) -> Option<PathBuf> {
        let cleaned = super::clean_name(raw);
        super::safe_join(base, &cleaned)
    }

    /// The same for a Mac entry, whose folder path and name go through a
    /// different sanitizer: each name is kept as one path component
    #[must_use]
    pub fn mac_sanitize_and_join(base: &Path, dir: &str, name: &str) -> Option<PathBuf> {
        super::safe_join(base, &super::mac_rel_path(dir, name))
    }

    /// Parses a VISE archive and decompresses all entries, exercising
    /// shared-block reuse and fork slicing without filesystem I/O
    pub fn parse_and_decompress(data: &[u8]) {
        let Ok(archive) = super::Archive::parse(data.to_vec()) else {
            return;
        };
        let mut reader = archive.reader();
        for f in archive.files() {
            let _ = reader.decompress_only(f);
        }
    }

    /// Reads a Mac archive's table as if its format version were not
    /// listed, so the name offsets are worked out from the archive. For
    /// comparing with the ordinary read
    ///
    /// # Errors
    ///
    /// Returns what the ordinary read would
    pub fn mac_parse_unlisted(
        data: &[u8],
        encoding: super::NameEncoding,
    ) -> Result<crate::mac::ArchiveInfo, super::Error> {
        crate::mac::parse_as(data, encoding, false)
    }

    /// Parses the input as a Windows record stream, skipping the header and
    /// runtime DLL a whole payload needs first, and reads the entries found.
    /// The first byte selects the record layout and offset handling
    pub fn parse_win_records(data: &[u8]) {
        crate::win::fuzz_records(data);
    }

    /// For checking a layout table against an installer, outside the
    /// parser's own choice of layout.
    ///
    /// Where the sections in front of the record stream end in an
    /// installer's payload under one named layout, and whether a record
    /// stream starts there
    ///
    /// # Errors
    ///
    /// Returns what stopped the read
    pub fn win_stream_start(file: &[u8], layout: &str) -> Result<(usize, bool), crate::Error> {
        let (payload, _) = crate::pe::extract_payload(file)?;
        crate::win::stream_start(payload, layout)
    }

    /// For checking a layout table against an installer: the positions can
    /// be compared with ones known some other way.
    ///
    /// Reads the record stream at `start` in an installer's payload under
    /// one named layout, without searching: each record's position and type,
    /// where the read ended, and the error that stopped it
    #[must_use]
    pub fn win_record_spans(
        file: &[u8],
        start: usize,
        layout: &str,
    ) -> (Vec<(usize, u32)>, usize, Option<String>) {
        match crate::pe::extract_payload(file) {
            Ok((payload, _)) => crate::win::record_spans(payload, start, layout),
            Err(e) => (Vec::new(), start, Some(e.to_string())),
        }
    }

    /// Reports how each Windows record layout fares on an installer, for
    /// working out why one does not parse
    #[must_use]
    pub fn trace_win_layouts(file: &[u8]) -> Vec<String> {
        match crate::pe::extract_payload(file) {
            Ok((payload, _)) => crate::win::trace_layouts(payload),
            Err(e) => vec![e.to_string()],
        }
    }

    /// Parses a Windows VISE payload (or a whole PE) and decompresses every
    /// entry without filesystem I/O
    pub fn parse_and_decompress_win(data: &[u8]) {
        if let Ok(archive) = super::WinArchive::parse(data.to_vec(), None, 0) {
            for entry in &archive.info.entries {
                let _ = archive.read(entry);
            }
        }
        if let Ok(archive) = super::WinArchive::from_pe(data.to_vec(), None) {
            for entry in &archive.info.entries {
                let _ = archive.read(entry);
            }
        }
    }
}

/// How far total extracted output may exceed the archive size before extraction
/// aborts. DEFLATE's exact maximum expansion is 1032:1, so legitimate output
/// stays well under this; anything beyond is a bomb
pub(crate) const OUTPUT_BUDGET_RATIO: usize = 1032;
/// Floor for the output budget so tiny archives still extract normally
pub(crate) const OUTPUT_BUDGET_HEADROOM: usize = 1 << 20;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("invalid archive: {0}")]
    InvalidArchive(String),
    /// A structure in the archive does not read as what should be there.
    /// `offset` counts from the start of the data being parsed
    #[error("invalid archive: {what} at 0x{offset:x}")]
    Malformed { what: &'static str, offset: usize },
    #[error("decompression failed: {0}")]
    Decompression(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The entry exists in the file table but has no data to return
    #[error("entry not extractable: {0}")]
    Skipped(SkipReason),
    /// The decoded contents do not match the CRC-32 stored in the file table
    #[error("checksum mismatch: file table says {expected:08x}, contents give {actual:08x}")]
    Checksum { expected: u32, actual: u32 },
    /// No file decodes with the password given to [`Archive::with_password`]
    #[error("the password does not decrypt this archive")]
    WrongPassword,
}

/// Why an entry was not extracted
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SkipReason {
    /// An installer condition record, not a file
    Condition { flags: u32 },
    /// The file lives on the distribution disc, outside the archive
    OnDisc,
    /// The file is in a segment file that was not loaded
    SegmentNotLoaded(u16),
    /// The file's data is not in the loaded archive: it lies past the end,
    /// or the entry records a size but stores no bytes
    MissingData,
    /// The name is empty once sanitized
    EmptyName,
    /// The name would escape the output directory
    UnsafePath,
    /// Windows stub installer whose companion `.qdat` volume was not supplied
    MissingQdat,
    /// A Windows web installer downloads the file when it runs
    Downloaded,
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Condition { flags } => write!(f, "condition record (flags 0x{flags:08x})"),
            Self::OnDisc => f.write_str("on the distribution disc"),
            Self::SegmentNotLoaded(n) => write!(f, "segment {n} not loaded"),
            Self::MissingData => f.write_str("data is not in the archive"),
            Self::EmptyName => f.write_str("empty name"),
            Self::UnsafePath => f.write_str("unsafe path"),
            Self::MissingQdat => f.write_str("companion .qdat not available"),
            Self::Downloaded => f.write_str("downloaded by the installer when it runs"),
        }
    }
}

/// One step of an extraction run, passed to the `extract_with` callback.
/// Every `name` is the entry's path relative to the output directory
#[derive(Debug)]
#[non_exhaustive]
pub enum Progress<'a> {
    /// A file was written. `rsrc_len` is `None` for formats without resource
    /// forks
    Extracted {
        name: &'a str,
        data_len: usize,
        rsrc_len: Option<usize>,
    },
    /// An entry was passed over
    Skipped { name: &'a str, reason: SkipReason },
    /// An entry could not be decoded or written
    Failed { name: &'a str, error: &'a Error },
    /// Extraction stopped early because total output passed the safety budget
    BudgetExceeded { budget: usize },
}

/// Outcome of an extraction run
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExtractResult {
    pub extracted: usize,
    pub skipped: usize,
    pub failed: usize,
    /// Extraction stopped at the output limit, with entries left unread.
    /// Those entries are in none of the counts
    pub stopped_early: bool,
}

/// How a Mac file's resource fork and Finder information are written out
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ForkFormat {
    /// The data fork as the file, and the resource fork next to it as
    /// `name.rsrc`. Type and creator codes are not written
    #[default]
    Rsrc,
    /// `AppleDouble`: the data fork as the file, and a `._name` file next to
    /// it holding the resource fork, type and creator codes and Finder
    /// flags. macOS reads the pair back as one file
    AppleDouble,
    /// `MacBinary` II: one `name.bin` file holding both forks, type and
    /// creator codes, Finder flags and dates. HFS tools take this form
    MacBinary,
}

/// Settings for [`Archive::extract_with_options`]
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct ExtractOptions {
    pub forks: ForkFormat,
}

impl ExtractOptions {
    /// These options with resource forks written as `forks`
    #[must_use]
    pub const fn with_forks(mut self, forks: ForkFormat) -> Self {
        self.forks = forks;
        self
    }
}

/// The decompressed contents of one file. Either fork may be empty
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Forks {
    pub data: Vec<u8>,
    pub rsrc: Vec<u8>,
}

/// Relative paths already written during one extraction run. Names are
/// compared without regard to case, as most target filesystems do
#[derive(Debug, Default)]
pub(crate) struct UsedPaths {
    taken: HashSet<String>,
    /// Next number to try for a name that has collided before
    next: HashMap<String, usize>,
}

impl UsedPaths {
    /// Returns `rel`, or a numbered variant of it when an earlier entry took
    /// that path: `a/file.txt` becomes `a/file (2).txt`. The second file an
    /// entry writes, if any, is reserved along with it
    pub(crate) fn claim(&mut self, rel: String, companion: Companion) -> String {
        let key = rel.to_lowercase();
        if self.reserve(&key, companion) {
            return rel;
        }
        // the number goes before the extension of the last path component
        let name_start = rel.rfind('/').map_or(0, |i| i + 1);
        let dot = rel[name_start..]
            .rfind('.')
            .filter(|&i| i > 0)
            .map_or(rel.len(), |i| name_start + i);
        let (stem, ext) = rel.split_at(dot);
        let mut n = self.next.get(&key).copied().unwrap_or(2);
        loop {
            let candidate = format!("{stem} ({n}){ext}");
            n += 1;
            if self.reserve(&candidate.to_lowercase(), companion) {
                self.next.insert(key, n);
                return candidate;
            }
        }
    }

    fn reserve(&mut self, key: &str, companion: Companion) -> bool {
        let second = match companion {
            Companion::None => None,
            Companion::Suffix(suffix) => Some(format!("{key}{suffix}")),
            Companion::AppleDouble => {
                let name_start = key.rfind('/').map_or(0, |i| i + 1);
                let (dir, name) = key.split_at(name_start);
                Some(format!("{dir}{}", appledouble::sidecar_name(name)))
            }
        };
        if self.taken.contains(key) || second.as_ref().is_some_and(|s| self.taken.contains(s)) {
            return false;
        }
        self.taken.insert(key.to_owned());
        self.taken.extend(second);
        true
    }
}

/// The second file written next to an extracted entry, which must not
/// collide with anything either
#[derive(Debug, Clone, Copy)]
pub(crate) enum Companion {
    None,
    /// The entry's own path with this appended
    Suffix(&'static str),
    /// An `AppleDouble` `._name` file in the same folder
    AppleDouble,
}

/// Declared output size at which a batch of entries stops growing. Bounds
/// how much decoded data extraction holds in memory at once
pub(crate) const BATCH_BYTES: usize = 64 << 20;
/// Most entries decoded in one batch
pub(crate) const BATCH_ENTRIES: usize = 1024;
/// Most threads used to decode a batch
const MAX_THREADS: usize = 16;

/// Runs `work` on each index in `0..n` across the available cores and
/// returns the results in index order. With one item, one core, or no
/// thread support, it runs on the calling thread
pub(crate) fn parallel_map<T: Send>(n: usize, work: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZero::get)
        .min(MAX_THREADS)
        .min(n);
    if threads <= 1 {
        return (0..n).map(work).collect();
    }

    // each worker takes the next unclaimed index until none are left
    let next = AtomicUsize::new(0);
    let run = || {
        let mut done = Vec::new();
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            if i >= n {
                break done;
            }
            done.push((i, work(i)));
        }
    };

    let mut slots: Vec<Option<T>> = (0..n).map(|_| None).collect();
    std::thread::scope(|scope| {
        // a thread that cannot be started just leaves more for the others
        let workers: Vec<_> = (1..threads)
            .filter_map(|_| std::thread::Builder::new().spawn_scoped(scope, run).ok())
            .collect();
        let mut finished = run();
        for worker in workers {
            match worker.join() {
                Ok(done) => finished.extend(done),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        for (i, value) in finished {
            slots[i] = Some(value);
        }
    });
    slots
        .into_iter()
        .map(|slot| slot.expect("each index is claimed by exactly one worker"))
        .collect()
}

/// Writes `data` to `path` and stamps it with the archive's modification time
pub(crate) fn write_file(
    path: &Path,
    data: &[u8],
    modified: Option<SystemTime>,
) -> std::io::Result<()> {
    let mut file = fs::File::create(path)?;
    file.write_all(data)?;
    if let Some(time) = modified {
        // a filesystem that cannot store the time still has the file
        let _ = file.set_modified(time);
    }
    Ok(())
}

/// Joins a cleaned entry name onto `base`, refusing any name that would escape
/// it. `clean_name` already strips `..` and leading separators, so this is
/// defense in depth and the single enforcement point for no traversal
pub(crate) fn safe_join(base: &Path, name: &str) -> Option<PathBuf> {
    use std::path::Component;
    let escapes = Path::new(name)
        .components()
        .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir));
    if escapes {
        return None;
    }
    Some(base.join(name))
}

/// Creates the folder a Mac folder record names, so that one with nothing in
/// it still exists afterwards. Returns `false` if it could not be created
fn make_folder(out_dir: &Path, dir: &str, on_progress: &mut impl FnMut(Progress<'_>)) -> bool {
    let rel = mac_rel_path(dir, "");
    if rel.is_empty() {
        return true;
    }
    let Some(path) = safe_join(out_dir, &rel) else {
        on_progress(Progress::Skipped {
            name: &rel,
            reason: SkipReason::UnsafePath,
        });
        return true;
    };
    match fs::create_dir_all(&path) {
        Ok(()) => true,
        Err(e) => {
            on_progress(Progress::Failed {
                name: &rel,
                error: &Error::Io(e),
            });
            false
        }
    }
}

/// One Mac file or folder name made safe to use as a single path component.
/// A Mac name may contain `/`, which would otherwise split it into folders
pub(crate) fn clean_component(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|&c| c != '\0')
        .map(|c| {
            if matches!(c, '/' | '\\' | ':') {
                '_'
            } else {
                c
            }
        })
        .collect();
    if cleaned.trim().is_empty() || cleaned == "." || cleaned == ".." {
        String::new()
    } else {
        cleaned
    }
}

/// The output path, relative to the extraction root, for a Mac entry named
/// `name` in the folder path `dir`. An empty `name` gives the folder itself
pub(crate) fn mac_rel_path(dir: &str, name: &str) -> String {
    let mut out = String::new();
    let parts = dir
        .split(PATH_SEPARATOR)
        .chain(std::iter::once(name))
        .map(clean_component)
        .filter(|part| !part.is_empty());
    for part in parts {
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(&part);
    }
    out
}

pub(crate) fn clean_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for segment in name.split([':', '/']) {
        let s = segment.trim().trim_matches('\0');
        if s.is_empty() || s == "." || s == ".." {
            continue;
        }
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(s);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_name_neutralizes_traversal() {
        assert_eq!(clean_name("../../etc/passwd"), "etc/passwd");
        assert_eq!(clean_name("/etc/passwd"), "etc/passwd");
        assert_eq!(
            clean_name("Macintosh HD:System:Prefs"),
            "Macintosh HD/System/Prefs"
        );
        assert_eq!(clean_name("a/../../b"), "a/b");
        assert_eq!(clean_name(".."), "");
        assert_eq!(clean_name("."), "");
    }

    #[test]
    fn safe_join_rejects_escapes() {
        let base = Path::new("/out");
        assert_eq!(
            safe_join(base, "sub/file.txt"),
            Some(PathBuf::from("/out/sub/file.txt"))
        );
        assert_eq!(safe_join(base, "../escape"), None);
        assert_eq!(safe_join(base, "a/../b"), None);
        assert_eq!(safe_join(base, "/abs/path"), None);
    }

    #[test]
    fn used_paths_numbers_before_the_extension() {
        let mut used = UsedPaths::default();
        assert_eq!(
            used.claim("a/b.tar.gz".into(), Companion::None),
            "a/b.tar.gz"
        );
        assert_eq!(
            used.claim("a/b.tar.gz".into(), Companion::None),
            "a/b.tar (2).gz"
        );
        assert_eq!(used.claim("a/.hidden".into(), Companion::None), "a/.hidden");
        assert_eq!(
            used.claim("a/.hidden".into(), Companion::None),
            "a/.hidden (2)"
        );
        // a dot in a folder name is not an extension
        assert_eq!(used.claim("v1.2/file".into(), Companion::None), "v1.2/file");
        assert_eq!(
            used.claim("v1.2/file".into(), Companion::None),
            "v1.2/file (2)"
        );
        // a file with a resource fork also needs its `.rsrc` name free
        assert_eq!(used.claim("x.rsrc".into(), Companion::None), "x.rsrc");
        assert_eq!(used.claim("x".into(), Companion::Suffix(".rsrc")), "x (2)");
    }

    #[test]
    fn parallel_map_keeps_index_order() {
        let squares = parallel_map(1000, |i| i * i);
        assert_eq!(squares.len(), 1000);
        assert!(squares.iter().enumerate().all(|(i, &v)| v == i * i));
        assert_eq!(parallel_map(0, |i| i), [] as [usize; 0]);
        assert_eq!(parallel_map(1, |i| i + 7), [7]);
    }

    #[test]
    fn mac_paths_keep_each_name_as_one_component() {
        assert_eq!(mac_rel_path("A:B", "file"), "A/B/file");
        assert_eq!(mac_rel_path("", "file"), "file");
        assert_eq!(mac_rel_path("A:B", ""), "A/B");
        assert_eq!(mac_rel_path("A/B:C\\D", "e/f"), "A_B/C_D/e_f");
        // nothing a name holds can climb out of the output folder
        assert_eq!(mac_rel_path("..:.", ".."), "");
        assert_eq!(mac_rel_path("..:x", "../../y"), "x/.._.._y");
        // leading and trailing spaces are part of a Mac name
        assert_eq!(mac_rel_path(" A ", " b "), " A / b ");
    }
}
