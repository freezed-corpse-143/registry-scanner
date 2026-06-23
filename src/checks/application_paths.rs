// ---------------------------------------------------------------------------
// Application Paths Issue scanner
//
// Scans AppCompatFlags locations (Layers + Compatibility Assistant Store).
// ---------------------------------------------------------------------------

use crate::issue::{IssueCategory, RegistryIssue, RiskLevel};
use crate::path_checker;
use crate::scanner::Scanner;
use winreg::RegKey;
use winreg::enums::*;

pub struct ApplicationPathsScanner;

impl Scanner for ApplicationPathsScanner {
    fn name(&self) -> &'static str {
        "Application Paths"
    }
    fn category(&self) -> IssueCategory {
        IssueCategory::ApplicationPathsIssue
    }
    fn scan(&self) -> Vec<RegistryIssue> {
        let mut issues = Vec::new();
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);

        // 1. AppCompatFlags\Layers
        let layers_path = r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers";
        if let Ok(key) = hkcu.open_subkey_with_flags(layers_path, KEY_READ) {
            for result in key.enum_values() {
                let (exe_path, _val) = match result {
                    Ok(t) => t,
                    Err(_) => continue,
                };
                if !path_checker::file_exists(&exe_path) {
                    // CCleaner format: path is the key, detail is the exe path
                    issues.push(RegistryIssue::new(
                        IssueCategory::ApplicationPathsIssue,
                        RiskLevel::Level2,
                        &exe_path,
                        format!("HKCU\\{}", layers_path),
                    ));
                }
            }
        }

        // 2. Compatibility Assistant\Store
        let compat_store =
            r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store";
        if let Ok(key) = hkcu.open_subkey_with_flags(compat_store, KEY_READ) {
            for result in key.enum_values() {
                let (exe_path, _val) = match result {
                    Ok(t) => t,
                    Err(_) => continue,
                };
                if !path_checker::file_exists(&exe_path) {
                    issues.push(RegistryIssue::new(
                        IssueCategory::ApplicationPathsIssue,
                        RiskLevel::Level2,
                        &exe_path,
                        format!("HKCU\\{}", compat_store),
                    ));
                }
            }
        }

        // 3. Compatibility Assistant\Persisted
        let compat_persisted =
            r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Persisted";
        if let Ok(key) = hkcu.open_subkey_with_flags(compat_persisted, KEY_READ) {
            for result in key.enum_values() {
                let (exe_path, _val) = match result {
                    Ok(t) => t,
                    Err(_) => continue,
                };
                if !path_checker::file_exists(&exe_path) {
                    issues.push(RegistryIssue::new(
                        IssueCategory::ApplicationPathsIssue,
                        RiskLevel::Level2,
                        &exe_path,
                        format!("HKCU\\{}", compat_persisted),
                    ));
                }
            }
        }

        issues
    }
}
