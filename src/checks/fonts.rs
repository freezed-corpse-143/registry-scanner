// ---------------------------------------------------------------------------
// Font Issue scanner
//
// Mirrors LRC's WindowsFonts.Scan
// ---------------------------------------------------------------------------

use crate::issue::{IssueCategory, RegistryIssue, RiskLevel};
use crate::path_checker;
use crate::scanner::Scanner;
use winreg::RegKey;
use winreg::enums::*;
use std::path::Path;

pub struct FontsScanner;

impl Scanner for FontsScanner {
    fn name(&self) -> &'static str {
        "Font Issues"
    }
    fn category(&self) -> IssueCategory {
        IssueCategory::FontIssue
    }
    fn scan(&self) -> Vec<RegistryIssue> {
        let mut issues = Vec::new();
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);

        let fonts_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts";
        let key = match hklm.open_subkey_with_flags(fonts_path, KEY_READ) {
            Ok(k) => k,
            Err(_) => return issues,
        };

        // Get the Windows Fonts directory
        let windir = std::env::var("SystemRoot")
            .unwrap_or_else(|_| "C:\\Windows".to_string());
        let fonts_dir = Path::new(&windir).join("Fonts");

        for result in key.enum_values() {
            let (font_name, val) = match result {
                Ok(t) => t,
                Err(_) => continue,
            };

            let val_str = crate::reg_value_to_string(&val).unwrap_or_default();
            if val_str.is_empty() {
                continue;
            }

            // Try the value as-is (full path or filename)
            if path_checker::file_exists(&val_str) {
                continue;
            }

            // Try with fonts directory
            let font_path = fonts_dir.join(&val_str);
            if path_checker::file_exists(&font_path.to_string_lossy()) {
                continue;
            }

            // Not found anywhere
            // CCleaner format: path is the key, detail is the font name
            issues.push(RegistryIssue::new(
                IssueCategory::FontIssue,
                RiskLevel::Level2,
                &font_name,
                format!("HKLM\\{}", fonts_path),
            ));
        }

        issues
    }
}
