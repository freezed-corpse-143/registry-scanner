// ---------------------------------------------------------------------------
// Missing MUI Reference scanner
//
// Scans HKCU\...\MuiCache for file paths that no longer exist.
// ---------------------------------------------------------------------------

use crate::issue::{IssueCategory, RegistryIssue, RiskLevel};
use crate::path_checker;
use crate::scanner::Scanner;
use winreg::RegKey;
use winreg::enums::*;

pub struct MuiReferencesScanner;

impl Scanner for MuiReferencesScanner {
    fn name(&self) -> &'static str {
        "Missing MUI References"
    }
    fn category(&self) -> IssueCategory {
        IssueCategory::MissingMuiReference
    }
    fn scan(&self) -> Vec<RegistryIssue> {
        let mut issues = Vec::new();
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);

        // MuiCache can be in several locations
        let paths = [
            r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
            r"Software\Microsoft\Windows\Shell\MuiCache",
        ];

        for path in &paths {
            let key = match hkcu.open_subkey_with_flags(path, KEY_READ) {
                Ok(k) => k,
                Err(_) => continue,
            };

            for result in key.enum_values() {
                let (name, _val) = match result {
                    Ok(t) => t,
                    Err(_) => continue,
                };

                // The value NAME is the file path (e.g. "C:\Users\...\app.exe")
                // Possibly with .FriendlyAppName / .ApplicationCompany suffix
                let file_path = if let Some(pos) = name.rfind(".FriendlyAppName") {
                    &name[..pos]
                } else if let Some(pos) = name.rfind(".ApplicationCompany") {
                    &name[..pos]
                } else {
                    &name
                };

                if !path_checker::file_exists(file_path) {
                    // CCleaner format: path is the key, detail is the value name
                    issues.push(RegistryIssue::new(
                        IssueCategory::MissingMuiReference,
                        RiskLevel::Level2,
                        file_path,
                        format!("HKCU\\{}", path),
                    ));
                }
            }
        }

        issues
    }
}
