// ---------------------------------------------------------------------------
// path_checker — file / directory / icon existence checks
//
// Mirrors the logic from LittleRegistryCleaner's Utils class:
//   1. Trim & unquote
//   2. Expand environment variables  (%ProgramFiles% → C:\Program Files)
//   3. Check for illegal path characters
//   4. Validate drive type (skip removable / network / CD-ROM per policy)
//   5. Check existence (std::path + PathFileExistsW + SearchPathW)
// ---------------------------------------------------------------------------

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::null_mut;

// ---- Win32 FFI ------------------------------------------------------------

#[link(name = "kernel32")]
extern "system" {
    fn ExpandEnvironmentStringsW(
        lpSrc: *const u16,
        lpDst: *mut u16,
        nSize: u32,
    ) -> u32;

    fn GetDriveTypeW(lpRootPathName: *const u16) -> u32;

    fn SearchPathW(
        lpPath: *const u16,
        lpFileName: *const u16,
        lpExtension: *const u16,
        nBufferLength: u32,
        lpBuffer: *mut u16,
        lpFilePart: *mut *mut u16,
    ) -> u32;
}

#[link(name = "shlwapi")]
extern "system" {
    fn PathFileExistsW(pszPath: *const u16) -> i32;
}

// ---- DriveType constants --------------------------------------------------

const DRIVE_UNKNOWN: u32 = 0;
const DRIVE_NO_ROOT_DIR: u32 = 1;
const DRIVE_REMOVABLE: u32 = 2;
#[allow(dead_code)]
const DRIVE_FIXED: u32 = 3;
const DRIVE_REMOTE: u32 = 4;
const DRIVE_CDROM: u32 = 5;

// ---- Wide-string helpers --------------------------------------------------

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn from_wide_lossy(wide: &[u16]) -> String {
    let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    String::from_utf16_lossy(&wide[..end])
}

// ---- Public helpers --------------------------------------------------------

/// Expands embedded `%VAR%` references via `ExpandEnvironmentStringsW`.
pub fn expand_env(s: &str) -> String {
    let wide_in = to_wide(s);
    unsafe {
        let size = ExpandEnvironmentStringsW(wide_in.as_ptr(), null_mut(), 0);
        if size == 0 {
            return s.to_string();
        }
        let mut buf = vec![0u16; size as usize];
        ExpandEnvironmentStringsW(wide_in.as_ptr(), buf.as_mut_ptr(), size);
        from_wide_lossy(&buf)
    }
}

/// Returns the drive type for a path (uses `GetDriveTypeW`).
pub fn get_drive_type(path: &str) -> u32 {
    // Extract the drive root, e.g. "C:\"
    let p = Path::new(path);
    let root = match p.components().next() {
        Some(c) => {
            let mut r = c.as_os_str().to_string_lossy().to_string();
            if !r.ends_with('\\') {
                r.push('\\');
            }
            r
        }
        None => return DRIVE_UNKNOWN,
    };
    let wide = to_wide(&root);
    unsafe { GetDriveTypeW(wide.as_ptr()) }
}

/// Checks if the path refers to removable / network / CD-ROM media.
#[allow(dead_code)]
pub fn is_removable_drive(path: &str) -> bool {
    match get_drive_type(path) {
        DRIVE_REMOVABLE | DRIVE_REMOTE | DRIVE_CDROM => true,
        _ => false,
    }
}

/// Core file-existence check, mirroring LRC's `Utils.FileExists`.
///
/// Steps:
///   1. Trim & de-quote
///   2. Expand environment variables
///   3. Skip on illegal characters
///   4. Skip on known-bad drive types (no-root / unknown)
///   5. `std::path::Path::exists()` + `PathFileExistsW` fallback
///   6. `SearchPathW` fallback for simple filenames
pub fn file_exists(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() {
        return false;
    }

    // Strip surrounding quotes
    let s = unquote(s);

    // Expand environment variables
    let s = expand_env(s);

    // If the path has illegal characters, bail
    if has_illegal_path_chars(&s) {
        return false;
    }

    // Drive-type gate (skip for non-absolute paths like bare filenames)
    let is_absolute = s.contains(":\\") || s.starts_with("\\\\");
    if is_absolute {
        let dt = get_drive_type(&s);
        match dt {
            DRIVE_NO_ROOT_DIR | DRIVE_UNKNOWN => return false,
            DRIVE_REMOVABLE | DRIVE_REMOTE | DRIVE_CDROM => {
                // Still check existence — if it exists on a USB stick, don't flag it
            }
            _ => {}
        }
    }

    let p = Path::new(&s);

    // Primary check — is_file() returns false for directories.
    if p.is_file() {
        return true;
    }

    // PathFileExistsW catches edge cases like long paths (\\?\).
    // Check is_file() via metadata to exclude directories.
    if win32_file_exists(&s) {
        if let Ok(meta) = p.metadata() {
            if meta.is_file() {
                return true;
            }
        }
    }

    // Bare filename: search %PATH% via SearchPathW
    if let Some(name) = p.file_name() {
        if search_path(&name.to_string_lossy()) {
            return true;
        }
    }

    false
}

/// Wrapper for `PathFileExistsW`.
fn win32_file_exists(path: &str) -> bool {
    let wide = to_wide(path);
    unsafe { PathFileExistsW(wide.as_ptr()) != 0 }
}

/// Search for a bare filename in `%PATH%` via `SearchPathW`.
fn search_path(file_name: &str) -> bool {
    let wide_name = to_wide(file_name);
    unsafe {
        let mut buf = [0u16; 260usize];
        let r = SearchPathW(
            null_mut(),
            wide_name.as_ptr(),
            null_mut(),
            260,
            buf.as_mut_ptr(),
            null_mut(),
        );
        r > 0
    }
}

/// Directory-existence check (mirrors LRC's `Utils.DirExists`).
pub fn dir_exists(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() {
        return false;
    }
    let s = unquote(s);
    let s = expand_env(s);

    match get_drive_type(&s) {
        DRIVE_NO_ROOT_DIR | DRIVE_UNKNOWN => return false,
        _ => {}
    }

    Path::new(&s).is_dir()
}

/// Icon-existence check (mirrors LRC's `Utils.IconExists`).
///
/// Handles formats like:
///   - `C:\path\to\icon.ico`
///   - `C:\path\to\icon.dll,123`
///   - `%1`
///   - `@C:\path\to\icon.dll,-123`
pub fn icon_exists(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() {
        return false;
    }

    // Unquote first (many values are like "%1" or "C:\path\to\icon.dll")
    let s = unquote(s);

    // Strip leading '@'
    let s = if s.starts_with('@') { &s[1..] } else { s };

    // %1 means "use the file itself as the icon"
    if s == "%1" {
        return true;
    }

    // Remove comma-separated index (icon.dll,123 → icon.dll)
    let s = match s.find(',') {
        Some(pos) => s[..pos].trim(),
        None => s,
    };

    file_exists(s)
}

/// Extract the real file path from a command line.
///
/// Uses progressive path-building (LRC's `ExtractArguments2` approach):
/// accumulates characters until `is_file()` returns true, then returns
/// that prefix. This naturally handles quoted paths and arguments
/// without stopping at directory prefixes (e.g. "C:\Program Files\").
pub fn extract_file_path(cmdline: &str) -> Option<String> {
    let s = cmdline.trim();
    if s.is_empty() {
        return None;
    }

    let s = unquote(s);
    let s = expand_env(s);

    let mut acc = String::new();
    let mut in_quote = false;

    for c in s.chars() {
        if c == '"' {
            in_quote = !in_quote;
            continue;
        }
        acc.push(c);
        let check = acc.trim();
        if !check.is_empty() {
            let p = std::path::Path::new(check);
            // Use is_file() so directories like "C:\Program Files\" don't match
            if p.is_file() {
                return Some(check.to_string());
            }
            // Also try with .exe appended (common for entries without extension)
            let with_exe = format!("{}.exe", check);
            if std::path::Path::new(&with_exe).is_file() {
                return Some(with_exe);
            }
        }
    }

    None
}

// ---- Internal helpers -----------------------------------------------------

fn unquote(s: &str) -> &str {
    let s = s.trim();
    if (s.starts_with('"') && s.ends_with('"'))
        || (s.starts_with('\'') && s.ends_with('\''))
    {
        &s[1..s.len().saturating_sub(1)]
    } else {
        s
    }
}

fn has_illegal_path_chars(s: &str) -> bool {
    for c in s.chars() {
        if c < ' ' || c == '<' || c == '>' || c == '"' || c == '|' || c == '?' || c == '*' {
            return true;
        }
    }
    false
}
