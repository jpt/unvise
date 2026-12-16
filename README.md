# unvise

Extracts files from Mac and Windows installers made with MindVision's Installer VISE.

## Install

```sh
cargo install unvise
```

To build from source instead:

```sh
git clone git@github.com:jpt/unvise.git
cd unvise
cargo build --release
```

## Usage

```sh
unvise [--forks rsrc|appledouble|macbinary] [--encoding <name>] [--password <pw>] <installer_file> [output_dir]
```

Output goes to `unvise_out/` unless you name a directory. If the installer came as several files, keep them in one folder and `unvise` finds the rest.

### Resource Forks and Finder Information

Classic Mac files carry a resource fork and Finder information, which other filesystems have no place for. `--forks` sets how they are written:

| Format | Output | Keeps |
|---|---|---|
| `rsrc` (default) | `name` and, if there is a resource fork, `name.rsrc` | Both forks |
| `appledouble` | `name` and `._name` | Both forks, type and creator codes, Finder flags |
| `macbinary` | `name.bin` | Both forks, type and creator codes, Finder flags, creation and modification dates |

On macOS, `dot_clean --keep=dotbar <dir>` merges AppleDouble pairs into native files.

### Name Encodings

Names are stored in pre-Unicode encodings, and the archive doesn't say which one. `unvise` goes by the installer's language.

On the Mac side, that is the region code in the `vers` resource, which maps to Mac Roman, Japanese, Korean, Simplified or Traditional Chinese, or Cyrillic. The resource lives in the resource fork, so it is only there when the input is a MacBinary file. Otherwise names are read as Mac Roman. To override the choice, pass `--encoding` with `macroman`, `macjapanese`, `mackorean`, `macchinesesimp`, `macchinesetrad`, or `maccyrillic`.

On Windows, it is a language ID in the payload, which maps to an ANSI code page: 932 for Japanese, 1252 for Western European languages, and so on.

### Password-Protected Installers

An installer built with a password has its file data encrypted; the file table is not, so the archive still lists its files without one. Pass `--password` to decrypt the data. A wrong password is reported before anything is extracted.

This applies to Mac archives. Multi-segment installers and Mac OS X bundles with a password have not been tested.

A Windows installer with a password needs no option. The password is only checked by a screen in the installer, and the file data is not encrypted.

### HFS Disk Images

`hcopy -m` copies a file out as MacBinary, which keeps its resource fork:

```sh
brew install hfsutils
hmount image.iso
hcopy -m "Installer Name" installer.bin
humount
unvise installer.bin output
```

### Example Output

Each size is the data fork plus the resource fork:

```
VISE format: 03 03
CVCT: 12 entries, 1 segments
12 extractable, 0 condition records

Extracting to output/

  Example Folder/Example App (412876 + 30212 bytes)
  Example Folder/Read Me (4821 + 0 bytes)
  Example Folder/Data/presets.dat (45143 + 0 bytes)
  ...

Done: 12 extracted, 0 skipped, 0 failed
```

## Library

```toml
[dependencies]
unvise = "0.6"
```

This example lists a Mac archive and reads each file into memory:

```rust
let raw = std::fs::read("Installer")?;
if let unvise::InputKind::Mac(data) = unvise::detect_format(raw) {
    let archive = unvise::Archive::parse(data)?;
    let mut reader = archive.reader();
    for file in archive.files() {
        let forks = reader.read(file)?;
        println!("{}: {} + {} bytes", file.name, forks.data.len(), forks.rsrc.len());
    }
}
```

The Mac entry points are on `Archive`:

- `parse` assumes Mac Roman names. `parse_with_encoding` takes the encoding, which `mac_name_encoding` can read from a MacBinary file.
- `with_password` decrypts a password-protected archive, and returns `Error::WrongPassword` if no file decodes with the password.
- `reader` decodes entries into memory.
- `extract` writes everything to a directory. `extract_with` adds a progress callback, and `extract_with_options` adds the fork format.

The Windows ones are on `WinArchive`:

- `from_pe` parses an executable.
- `read`, `extract`, and `extract_with` work like their Mac counterparts.
- `set_volumes` supplies the later parts of a multi-part installer.

A `FileEntry` has a folder path (`dir`), type and creator codes, Finder flags, dates, and a CRC-32. A `WinEntry` has an install path, sizes, a modification time, a CRC-32, and a `location` that says where the data is: the executable, a later part, a `.qdat` file, or a download item.

Every read checks the CRC-32 and returns `Error::Checksum` on a mismatch.

## Testing

The unit tests cover decompression, parsing, and the safety checks. They also build small archives in memory and extract them:

```sh
cargo test
```

The password tests in `tests/password.rs` read three small installers kept in `tests/fixtures/`.

The Windows test payloads are built from the same layout tables that the parser reads with. They test the reader, not the tables: a wrong table would pass them.

CI also runs the formatter and the linter:

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo clippy --all-targets -- -D warnings
```

## Acknowledgements

This software package is dedicated to the memory of Tyler Kellen

## Disclaimer

This software is provided AS-IS and without any express or implied warranties of safety or suitability for any purpose. Use of this software does not give you the right to access, copy, or use the archived materials; by using this software, you confirm that you have the legal right to access the archived materials, via license or otherwise. By using this software, you agree you are solely responsible for compliance with applicable laws and EULAs. You expressly hold the developers of this software harmless for any misuse or violations resulting from your use of the tool

## Trademarks

"Installer VISE," "MindVision," "Apple," "Mac," "Macintosh," "Microsoft," "Windows," and any other trademarks used throughout this project remain the property of their respective owners and are used herein for identification purposes only

## License

MIT
