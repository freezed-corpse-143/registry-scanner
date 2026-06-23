// ---------------------------------------------------------------------------
// Invalid Default Icon scanner
//
// Scans HKCR\{ProgID}\DefaultIcon for icon paths that don't exist.
// Mirrors LRC's ActivexComObjects.ScanClasses — DefaultIcon check.
// ---------------------------------------------------------------------------

use crate::issue::{IssueCategory, RegistryIssue, RiskLevel};
use crate::path_checker;
use crate::scanner::{self, Scanner};
use crate::whitelist;
use winreg::RegKey;
use winreg::enums::*;

pub struct DefaultIconScanner;

impl Scanner for DefaultIconScanner {
    fn name(&self) -> &'static str {
        "Invalid Default Icons"
    }
    fn category(&self) -> IssueCategory {
        IssueCategory::InvalidDefaultIcon
    }
    fn scan(&self) -> Vec<RegistryIssue> {
        let mut issues = Vec::new();
        let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);

        let root = match hkcr.open_subkey_with_flags("", KEY_READ) {
            Ok(k) => k,
            Err(_) => return issues,
        };

        for name in root.enum_keys().filter_map(|r| r.ok()) {
            // Skip extensions, GUIDs, system ProgIDs
            if name.starts_with('.') || name.starts_with('{') {
                continue;
            }
            if whitelist::is_system_progid(&name) || whitelist::is_uwp_progid(&name) {
                continue;
            }

            let di_path = format!("{}\\DefaultIcon", name);
            let di_key = match root.open_subkey_with_flags(&di_path, KEY_READ) {
                Ok(k) => k,
                Err(_) => continue,
            };

            if let Some(icon_val) = scanner::read_default(&di_key) {
                if !path_checker::icon_exists(&icon_val) {
                    issues.push(RegistryIssue::new(
                        IssueCategory::InvalidDefaultIcon,
                        RiskLevel::Level2,
                        icon_val,
                        format!("HKCR\\{}\\DefaultIcon", name),
                    ));
                }
            }
        }

        issues
    }
}
