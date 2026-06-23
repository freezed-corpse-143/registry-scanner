// ---------------------------------------------------------------------------
// Unused File Extension scanner
//
// Mirrors LRC's ActivexComObjects.ScanClasses + ScanExplorer.ValidateFileExt
// ---------------------------------------------------------------------------

use crate::issue::{IssueCategory, RegistryIssue, RiskLevel};
use crate::path_checker;
use crate::scanner::Scanner;
use crate::whitelist;
use winreg::RegKey;
use winreg::enums::*;

pub struct FileExtensionsScanner;

impl Scanner for FileExtensionsScanner {
    fn name(&self) -> &'static str {
        "Unused File Extensions"
    }
    fn category(&self) -> IssueCategory {
        IssueCategory::UnusedFileExtension
    }
    fn scan(&self) -> Vec<RegistryIssue> {
        let mut issues = Vec::new();

        // ── HKCR root extensions ──────────────────────────────────────
        let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
        if let Ok(key) = hkcr.open_subkey_with_flags("", KEY_READ) {
            for name in key.enum_keys().filter_map(|r| r.ok()) {
                if !name.starts_with('.') {
                    continue;
                }
                if whitelist::is_system_extension(&name) {
                    continue;
                }

                let reg_path = format!("HKCR\\{}", name);

                // Read (Default) value → ProgID
                let progid = match key.open_subkey_with_flags(&name, KEY_READ) {
                    Ok(sub) => sub.get_value::<String, _>("").ok().filter(|s| !s.is_empty()),
                    Err(_) => None,
                };

                match progid {
                    None => {
                        // No ProgID at all → L1
                        issues.push(RegistryIssue::new(
                            IssueCategory::UnusedFileExtension,
                            RiskLevel::Level1,
                            &name,
                            &reg_path,
                        ));
                    }
                    Some(pid) => {
                        if whitelist::is_uwp_progid(&pid) || whitelist::is_system_progid(&pid) {
                            continue;
                        }
                        // ProgID exists; check shell\open\command
                        let cmd_key = format!("{}\\shell\\open\\command", pid);
                        if let Ok(cmd) = key.open_subkey_with_flags(&cmd_key, KEY_READ) {
                            if let Some(cmd_val) =
                                cmd.get_value::<String, _>("").ok().filter(|s| !s.is_empty())
                            {
                                // Check for UWP delegate
                                if whitelist::has_delegate_execute(&cmd_val) {
                                    continue;
                                }
                                // Extract exe path and validate
                                if let Some(exe) = path_checker::extract_file_path(&cmd_val) {
                                    if !path_checker::file_exists(&exe) {
                                        issues.push(RegistryIssue::new(
                                            IssueCategory::UnusedFileExtension,
                                            RiskLevel::Level2,
                                            format!("{} -> {}", name, exe),
                                            &reg_path,
                                        ));
                                    }
                                } else {
                                    // Could not extract any valid path → L2
                                    issues.push(RegistryIssue::new(
                                        IssueCategory::UnusedFileExtension,
                                        RiskLevel::Level2,
                                        format!("{} -> invalid command", name),
                                        &reg_path,
                                    ));
                                }
                            } else {
                                // No command value → L1
                                issues.push(RegistryIssue::new(
                                    IssueCategory::UnusedFileExtension,
                                    RiskLevel::Level1,
                                    &name,
                                    &reg_path,
                                ));
                            }
                        } else {
                            // ProgID has no shell\open\command → L1
                            issues.push(RegistryIssue::new(
                                IssueCategory::UnusedFileExtension,
                                RiskLevel::Level1,
                                format!("{} -> no handler", name),
                                &reg_path,
                            ));
                        }
                    }
                }
            }
        }

        // ── HKCU\...\FileExts ──────────────────────────────────────────
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let file_exts_path =
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts";
        if let Ok(exts_key) = hkcu.open_subkey_with_flags(file_exts_path, KEY_READ) {
            for name in exts_key.enum_keys().filter_map(|r| r.ok()) {
                if !name.starts_with('.') {
                    continue;
                }
                if whitelist::is_system_extension(&name) {
                    continue;
                }

                // Skip if UserChoice exists (user explicitly chose)
                let ext_sub_path = format!("{}\\{}", file_exts_path, name);
                let ext_key = match hkcu.open_subkey_with_flags(&ext_sub_path, KEY_READ) {
                    Ok(k) => k,
                    Err(_) => continue,
                };
                if ext_key.open_subkey("UserChoice").is_ok() {
                    continue;
                }

                let reg_path = format!("HKCU\\{}", ext_sub_path);
                let mut has_valid = false;

                // Check OpenWithProgids values (value names are ProgIDs)
                if let Ok(progids) = ext_key.open_subkey("OpenWithProgids") {
                    for result in progids.enum_values() {
                        let (progid_name, _) = match result {
                            Ok(v) => v,
                            Err(_) => continue,
                        };
                        // Check if this ProgID exists under HKCR or other Classes roots
                        if progid_exists(&progid_name) {
                            has_valid = true;
                            break;
                        }
                    }
                }

                // Check OpenWithList
                if let Ok(open_list) = ext_key.open_subkey("OpenWithList") {
                    for result in open_list.enum_values() {
                        let (val_name, _val) = match result {
                            Ok(v) => v,
                            Err(_) => continue,
                        };
                        if val_name == "MRUList" {
                            continue;
                        }
                        // The value data contains the app name
                        let app_data = crate::reg_value_to_string(&_val).unwrap_or_default();
                        if !app_data.is_empty() {
                            if app_exists(&app_data) {
                                has_valid = true;
                                break;
                            }
                        } else if !val_name.is_empty() {
                            // Try the value name as app reference
                            if app_exists(&val_name) {
                                has_valid = true;
                                break;
                            }
                        }
                    }
                }

                if !has_valid {
                    issues.push(RegistryIssue::new(
                        IssueCategory::UnusedFileExtension,
                        RiskLevel::Level1,
                        &name,
                        &reg_path,
                    ));
                }
            }
        }

        issues
    }
}

/// Check if a ProgID exists under any of the Classes registry roots.
fn progid_exists(progid: &str) -> bool {
    use winreg::RegKey;
    use winreg::enums::*;

    for (hive, path) in &[
        (RegKey::predef(HKEY_CLASSES_ROOT), ""),
        (RegKey::predef(HKEY_LOCAL_MACHINE), r"SOFTWARE\Classes"),
        (RegKey::predef(HKEY_CURRENT_USER), r"SOFTWARE\Classes"),
    ] {
        let key = if path.is_empty() {
            hive.open_subkey_with_flags(progid, KEY_READ)
        } else {
            let base = match hive.open_subkey_with_flags(path, KEY_READ) {
                Ok(k) => k,
                Err(_) => continue,
            };
            base.open_subkey_with_flags(progid, KEY_READ)
        };
        if key.is_ok() {
            return true;
        }
    }
    false
}

/// Check if an app reference exists under HKCR\Applications.
fn app_exists(app: &str) -> bool {
    use winreg::RegKey;
    use winreg::enums::*;
    let app = app.trim().trim_matches('"');
    if app.is_empty() {
        return false;
    }
    // Check HKCR\Applications\{app}
    RegKey::predef(HKEY_CLASSES_ROOT)
        .open_subkey_with_flags(&format!("Applications\\{}", app), KEY_READ)
        .is_ok()
}
