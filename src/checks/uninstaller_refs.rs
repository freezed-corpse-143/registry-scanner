// ---------------------------------------------------------------------------
// Uninstaller Reference Issue scanner
//
// Scans HKLM\...\Uninstall for UninstallString / QuietUninstallString values
// pointing to missing executables.
// ---------------------------------------------------------------------------

use crate::issue::{IssueCategory, RegistryIssue, RiskLevel};
use crate::path_checker;
use crate::scanner::Scanner;
use winreg::RegKey;
use winreg::enums::*;

pub struct UninstallerRefsScanner;

impl Scanner for UninstallerRefsScanner {
    fn name(&self) -> &'static str {
        "Uninstaller References"
    }
    fn category(&self) -> IssueCategory {
        IssueCategory::UninstallerReferenceIssue
    }
    fn scan(&self) -> Vec<RegistryIssue> {
        let mut issues = Vec::new();
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);

        let uninstall_paths = [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ];

        for path in &uninstall_paths {
            let key = match hklm.open_subkey_with_flags(path, KEY_READ) {
                Ok(k) => k,
                Err(_) => continue,
            };

            for app in key.enum_keys().filter_map(|r| r.ok()) {
                let sub = match key.open_subkey_with_flags(&app, KEY_READ) {
                    Ok(k) => k,
                    Err(_) => continue,
                };

                // Check UninstallString
                if let Ok(cmd) = sub.get_value::<String, _>("UninstallString") {
                    check_uninstall_cmd(&cmd, &app, path, &mut issues);
                }

                // Check QuietUninstallString
                if let Ok(cmd) = sub.get_value::<String, _>("QuietUninstallString") {
                    check_uninstall_cmd(&cmd, &app, path, &mut issues);
                }
            }
        }

        issues
    }
}

fn check_uninstall_cmd(
    cmd: &str,
    app_name: &str,
    uninstall_path: &str,
    issues: &mut Vec<RegistryIssue>,
) {
    if cmd.is_empty() {
        return;
    }

    if let Some(exe) = path_checker::extract_file_path(cmd) {
        if !path_checker::file_exists(&exe) {
            issues.push(RegistryIssue::new(
                IssueCategory::UninstallerReferenceIssue,
                RiskLevel::Level2,
                format!("\"{}\" / {}", cmd.trim(), exe),
                format!("HKLM\\{}\\{}", uninstall_path, app_name),
            ));
        }
    }
}
