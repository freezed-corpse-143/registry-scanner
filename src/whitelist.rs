// ---------------------------------------------------------------------------
// Whitelists — protects system-critical entries from being flagged
// ---------------------------------------------------------------------------

/// File extensions that should NEVER be scanned or cleaned.
pub const SYSTEM_EXT_WHITELIST: &[&str] = &[
    ".exe", ".dll", ".sys", ".com", ".scr",
    ".txt", ".ini", ".log", ".cfg",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".ico", ".svg", ".webp",
    ".html", ".htm", ".xhtml",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".zip", ".rar", ".7z", ".tar", ".gz",
    ".msi", ".cab", ".ps1", ".bat", ".cmd", ".vbs", ".js",
    ".css", ".xml", ".json", ".rtf", ".csv", ".tsv",
];

/// ProgIDs that are part of the Windows shell and must be preserved.
pub const SYSTEM_PROGIDS: &[&str] = &[
    "batfile", "cmdfile", "comfile", "exefile",
    "regfile", "scrfile", "txtfile", "inifile",
    "htmlfile", "pdfile", "jsfile", "vbsfile",
    "ps1file", "docfile", "xlsfile", "xlsxfile",
    "Msi.Package", "Msi.Document",
    "System.FileSystem", "AllFilesystemObjects",
    "Directory", "Folder", "Drive",
    "lnkfile", "piffile", "cplfile",
    "Shortcut", "InternetShortcut",
    "CLSID", "*",
    "Unknown", "Applications",
];

/// System executables that should always be trusted (their arguments may vary).
pub const TRUSTED_SYSTEM_EXES: &[&str] = &[
    "rundll32.exe", "msiexec.exe", "dllhost.exe",
    "svchost.exe", "taskhostw.exe", "sihost.exe",
    "explorer.exe", "mmc.exe", "regedit.exe", "regedt32.exe",
    "notepad.exe", "calc.exe", "mspaint.exe",
    "cmd.exe", "powershell.exe", "pwsh.exe", "wmic.exe",
    "wscript.exe", "cscript.exe", "ctfmon.exe",
    "rundll32", "msiexec", "dllhost",
    "svchost", "taskhostw", "sihost",
    "explorer", "mmc", "regedit", "regedt32",
    "notepad", "calc", "mspaint",
    "cmd", "powershell", "pwsh", "wmic",
    "wscript", "cscript", "ctfmon",
];

/// Returns true if `ext` (e.g. ".exe") is on the system whitelist.
pub fn is_system_extension(ext: &str) -> bool {
    SYSTEM_EXT_WHITELIST
        .iter()
        .any(|&w| w.eq_ignore_ascii_case(ext))
}

/// Returns true if `progid` is a known system ProgID.
pub fn is_system_progid(progid: &str) -> bool {
    SYSTEM_PROGIDS
        .iter()
        .any(|&w| w.eq_ignore_ascii_case(progid))
}

/// Returns true if `name` (filename or stem) is a trusted system executable.
pub fn is_trusted_system_exe(name: &str) -> bool {
    let name = name.trim().to_lowercase();
    TRUSTED_SYSTEM_EXES
        .iter()
        .any(|&w| w.eq_ignore_ascii_case(&name))
}

/// Returns true if `progid` is a UWP / AppX application reference.
pub fn is_uwp_progid(progid: &str) -> bool {
    progid.starts_with("AppX") || progid.starts_with("Appx")
}

/// Returns true if the command value contains a UWP delegate reference.
pub fn has_delegate_execute(value: &str) -> bool {
    let l = value.to_lowercase();
    l.contains("delegateexecute")
}
