// ---------------------------------------------------------------------------
// Invalid File Reference scanner
//
// Scans HKLM\SYSTEM\...\Services for ImagePath values referencing missing
// executables. Mirrors LRC's SystemDrivers scanner approach.
// ---------------------------------------------------------------------------

use crate::issue::{IssueCategory, RegistryIssue, RiskLevel};
use crate::path_checker;
use crate::scanner::Scanner;
use crate::whitelist;
use winreg::RegKey;
use winreg::enums::*;

pub struct FileReferencesScanner;

impl Scanner for FileReferencesScanner {
    fn name(&self) -> &'static str {
        "File References"
    }
    fn category(&self) -> IssueCategory {
        IssueCategory::InvalidFileReference
    }
    fn scan(&self) -> Vec<RegistryIssue> {
        let mut issues = Vec::new();
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);

        let svc_path = r"SYSTEM\CurrentControlSet\Services";
        let svc_key = match hklm.open_subkey_with_flags(svc_path, KEY_READ) {
            Ok(k) => k,
            Err(_) => return issues,
        };

        for svc_name in svc_key.enum_keys().filter_map(|r| r.ok()) {
            let key = match svc_key.open_subkey_with_flags(&svc_name, KEY_READ) {
                Ok(k) => k,
                Err(_) => continue,
            };

            if let Ok(image_path) = key.get_value::<String, _>("ImagePath") {
                if image_path.is_empty() {
                    continue;
                }

                // Check if it's a system/known driver (skip)
                let image_lower = image_path.to_lowercase();
                if image_lower.contains("system32\\drivers\\")
                    || image_lower.contains("systemroot\\system32\\drivers\\")
                {
                    continue;
                }

                if let Some(exe) = path_checker::extract_file_path(&image_path) {
                    if whitelist::is_trusted_system_exe(
                        std::path::Path::new(&exe)
                            .file_name()
                            .map(|n| n.to_string_lossy())
                            .unwrap_or_default()
                            .as_ref(),
                    ) {
                        continue;
                    }
                    if !path_checker::file_exists(&exe) {
                        issues.push(RegistryIssue::new(
                            IssueCategory::InvalidFileReference,
                            RiskLevel::Level2,
                            format!("ImagePath - {}", image_path.trim()),
                            format!("HKLM\\{}\\{}", svc_path, svc_name),
                        ));
                    }
                }
            }
        }

        issues
    }
}
