// ---------------------------------------------------------------------------
// Installer Reference Issue scanner
//
// Mirrors LRC's ApplicationPaths.ScanInstallFolders
// ---------------------------------------------------------------------------

use crate::issue::{IssueCategory, RegistryIssue, RiskLevel};
use crate::path_checker;
use crate::scanner::Scanner;
use winreg::RegKey;
use winreg::enums::*;

pub struct InstallerRefsScanner;

impl Scanner for InstallerRefsScanner {
    fn name(&self) -> &'static str {
        "Installer References"
    }
    fn category(&self) -> IssueCategory {
        IssueCategory::InstallerReference
    }
    fn scan(&self) -> Vec<RegistryIssue> {
        let mut issues = Vec::new();
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);

        let installer_folders = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\Folders";
        let key = match hklm.open_subkey_with_flags(installer_folders, KEY_READ) {
            Ok(k) => k,
            Err(_) => return issues,
        };

        for result in key.enum_values() {
            let (folder_path, _val) = match result {
                Ok(t) => t,
                Err(_) => continue,
            };

            if !path_checker::dir_exists(&folder_path) {
                // CCleaner format: path is the key, detail is the folder path
                issues.push(RegistryIssue::new(
                    IssueCategory::InstallerReference,
                    RiskLevel::Level2,
                    &folder_path,
                    format!("HKLM\\{}", installer_folders),
                ));
            }
        }

        issues
    }
}
