// ---------------------------------------------------------------------------
// Invalid or Empty File Class scanner
//
// Mirrors LRC's ActivexComObjects.ScanClasses — ProgID branch:
//   1. Completely empty ProgIDs (no values, no subkeys)
//   2. ProgIDs that exist but have no valid shell\open\command handler
// ---------------------------------------------------------------------------

use crate::issue::{IssueCategory, RegistryIssue, RiskLevel};
use crate::scanner::Scanner;
use crate::whitelist;
use winreg::RegKey;
use winreg::enums::*;

pub struct FileClassesScanner;

impl Scanner for FileClassesScanner {
    fn name(&self) -> &'static str {
        "Invalid File Classes"
    }
    fn category(&self) -> IssueCategory {
        IssueCategory::InvalidOrEmptyFileClass
    }
    fn scan(&self) -> Vec<RegistryIssue> {
        let mut issues = Vec::new();
        // HKCR is the merged view of HKLM\Classes + HKCU\Classes — scanning
        // it once covers both machine-wide and per-user ProgIDs.
        let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
        scan_progids(&hkcr, &mut issues);
        issues
    }
}

fn scan_progids(root: &RegKey, issues: &mut Vec<RegistryIssue>) {
    for name in root.enum_keys().filter_map(|r| r.ok()) {
        // Skip file extensions (handled by file_extensions scanner)
        if name.starts_with('.') || name.starts_with('{') {
            continue;
        }
        if whitelist::is_system_progid(&name) || whitelist::is_uwp_progid(&name) {
            continue;
        }

        let sub = match root.open_subkey_with_flags(&name, KEY_READ) {
            Ok(k) => k,
            Err(_) => continue,
        };

        let reg_path = format!("HKCR\\{}", name);

        // Condition 1: completely empty (no values, no subkeys) — L1
        let val_count = sub.enum_values().count();
        let sub_count = sub.enum_keys().count();

        if val_count == 0 && sub_count == 0 {
            issues.push(RegistryIssue::new(
                IssueCategory::InvalidOrEmptyFileClass,
                RiskLevel::Level1,
                &name,
                &reg_path,
            ));
            continue;
        }

        // Condition 2: has subkeys but no valid shell\open\command — L2
        let has_valid_cmd = root.open_subkey_with_flags(&format!("{}\\shell", name), KEY_READ)
            .ok()
            .map_or(true, |shell_key| {
                for verb in shell_key.enum_keys().filter_map(|r| r.ok()) {
                    let cmd_sub = format!("{}\\shell\\{}\\command", name, verb);
                    if let Ok(cmd_key) = root.open_subkey_with_flags(&cmd_sub, KEY_READ) {
                        if let Ok(val) = cmd_key.get_value::<String, _>("") {
                            if !val.is_empty() {
                                return true;
                            }
                        }
                    }
                }
                false
            });

        if !has_valid_cmd {
            // The key exists but has no valid command handler
            // Only report if it's not a UWP/system key
            issues.push(RegistryIssue::new(
                IssueCategory::InvalidOrEmptyFileClass,
                RiskLevel::Level2,
                &name,
                &reg_path,
            ));
        }
    }
}
