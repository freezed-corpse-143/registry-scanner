// ---------------------------------------------------------------------------
// ActiveX/COM Issue scanner
//
// Mirrors LRC's ActivexComObjects.ScanCLSIDSubKey
// Optimized with cached file-existence checks and early-exit per GUID.
// ---------------------------------------------------------------------------

use std::collections::HashMap;

use crate::issue::{IssueCategory, RegistryIssue, RiskLevel};
use crate::path_checker;
use crate::scanner::{self, Scanner};
use winreg::RegKey;
use winreg::enums::*;

pub struct ActiveXComScanner;

impl Scanner for ActiveXComScanner {
    fn name(&self) -> &'static str {
        "ActiveX/COM Issues"
    }
    fn category(&self) -> IssueCategory {
        IssueCategory::ActiveXCom
    }
    fn scan(&self) -> Vec<RegistryIssue> {
        let mut issues = Vec::new();
        // Thread-local file-existence cache — many CLSIDs reference the same
        // system DLLs (combase.dll, ole32.dll, etc.), so caching saves
        // redundant filesystem calls.
        let mut cache: HashMap<String, bool> = HashMap::new();

        // HKCR is the merged view of HKLM\Classes + HKCU\Classes
        let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
        scan_clsid(&hkcr, "CLSID", &mut cache, &mut issues);

        // 32-bit-on-64-bit (Wow6432Node) view — also accessible via HKCR
        if hkcr.open_subkey_with_flags("Wow6432Node", KEY_READ).is_ok() {
            scan_clsid(&hkcr, "Wow6432Node\\CLSID", &mut cache, &mut issues);
        }

        issues
    }
}

fn scan_clsid(
    hive: &RegKey,
    sub_path: &str,
    cache: &mut HashMap<String, bool>,
    issues: &mut Vec<RegistryIssue>,
) {
    let base = match hive.open_subkey_with_flags(sub_path, KEY_READ) {
        Ok(k) => k,
        Err(_) => return,
    };

    for guid in base.enum_keys().filter_map(|r| r.ok()) {
        let clsid_key = match base.open_subkey_with_flags(&guid, KEY_READ) {
            Ok(k) => k,
            Err(_) => continue,
        };

        let reg_path = format!("HKCR\\{}\\{}", sub_path, guid);
        let mut found_valid = false;

        // ── InprocServer32 ─────────────────────────────────────────
        if let Ok(inproc32) = clsid_key.open_subkey("InprocServer32") {
            if let Some(val) = scanner::read_default(&inproc32) {
                if cached_file_exists(&val, cache) {
                    found_valid = true;
                } else {
                    issues.push(RegistryIssue::new(
                        IssueCategory::ActiveXCom,
                        RiskLevel::Level2,
                        format!("InProcServer32\\{}", val),
                        reg_path.clone(),
                    ));
                }
            }
        }

        // Early exit: if we found a valid server entry, skip remaining checks
        if found_valid {
            continue;
        }

        // ── InprocServer ────────────────────────────────────────────
        if let Ok(inproc) = clsid_key.open_subkey("InprocServer") {
            if let Some(val) = scanner::read_default(&inproc) {
                if cached_file_exists(&val, cache) {
                    continue;
                }
                issues.push(RegistryIssue::new(
                    IssueCategory::ActiveXCom,
                    RiskLevel::Level2,
                    format!("InProcServer\\{}", val),
                    reg_path.clone(),
                ));
            }
        }

        // ── LocalServer32 ───────────────────────────────────────────
        if let Ok(local32) = clsid_key.open_subkey("LocalServer32") {
            if let Some(val) = scanner::read_default(&local32) {
                if let Some(exe) = path_checker::extract_file_path(&val) {
                    if cached_file_exists(&exe, cache) {
                        continue;
                    }
                    issues.push(RegistryIssue::new(
                        IssueCategory::ActiveXCom,
                        RiskLevel::Level2,
                        format!("LocalServer32\\{}", exe),
                        reg_path.clone(),
                    ));
                }
            }
        }

        // ── DefaultIcon ─────────────────────────────────────────────
        if let Ok(di) = clsid_key.open_subkey("DefaultIcon") {
            if let Some(val) = scanner::read_default(&di) {
                if !path_checker::icon_exists(&val) {
                    issues.push(RegistryIssue::new(
                        IssueCategory::ActiveXCom,
                        RiskLevel::Level2,
                        format!("DefaultIcon\\{}", val),
                        reg_path,
                    ));
                }
            }
        }
    }
}

/// Check `file_exists` with a per-scan thread-local cache.
fn cached_file_exists(path: &str, cache: &mut HashMap<String, bool>) -> bool {
    if let Some(&result) = cache.get(path) {
        return result;
    }
    let result = path_checker::file_exists(path);
    cache.insert(path.to_string(), result);
    result
}
