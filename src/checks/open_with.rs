// ---------------------------------------------------------------------------
// Open With Application Issue scanner
//
// Scans HKCR\{ProgID}\shell\{verb}\command for missing executables.
// ---------------------------------------------------------------------------

use crate::issue::{IssueCategory, RegistryIssue, RiskLevel};
use crate::path_checker;
use crate::scanner::{self, Scanner};
use crate::whitelist;
use winreg::RegKey;
use winreg::enums::*;

pub struct OpenWithScanner;

impl Scanner for OpenWithScanner {
    fn name(&self) -> &'static str {
        "Open With Applications"
    }
    fn category(&self) -> IssueCategory {
        IssueCategory::OpenWithApplicationIssue
    }
    fn scan(&self) -> Vec<RegistryIssue> {
        let mut issues = Vec::new();
        let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);

        let root = match hkcr.open_subkey_with_flags("", KEY_READ) {
            Ok(k) => k,
            Err(_) => return issues,
        };

        for progid in root.enum_keys().filter_map(|r| r.ok()) {
            // Skip extensions and GUIDs and system ProgIDs
            if progid.starts_with('.') || progid.starts_with('{') {
                continue;
            }
            if whitelist::is_system_progid(&progid) || whitelist::is_uwp_progid(&progid) {
                continue;
            }

            // Check shell\open\command
            if let Ok(shell_key) = root.open_subkey_with_flags(
                &format!("{}\\shell", progid),
                KEY_READ,
            ) {
                for verb in shell_key.enum_keys().filter_map(|r| r.ok()) {
                    let verb_key = format!("{}\\shell\\{}", progid, verb);
                    let cmd_path = format!("{}\\command", verb_key);
                    let cmd_key = match root.open_subkey_with_flags(&cmd_path, KEY_READ) {
                        Ok(k) => k,
                        Err(_) => continue,
                    };

                    if let Some(cmd_val) = scanner::read_default(&cmd_key) {
                        if whitelist::has_delegate_execute(&cmd_val) {
                            continue;
                        }

                        // Check if the referenced exe exists
                        // CCleaner format: path is the verb key (not the command subkey)
                        match path_checker::extract_file_path(&cmd_val) {
                            Some(exe) if !path_checker::file_exists(&exe) => {
                                issues.push(RegistryIssue::new(
                                    IssueCategory::OpenWithApplicationIssue,
                                    RiskLevel::Level2,
                                    exe,
                                    format!("HKCR\\{}", verb_key),
                                ));
                            }
                            None => {
                                issues.push(RegistryIssue::new(
                                    IssueCategory::OpenWithApplicationIssue,
                                    RiskLevel::Level2,
                                    cmd_val.trim().to_string(),
                                    format!("HKCR\\{}", verb_key),
                                ));
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        issues
    }
}
