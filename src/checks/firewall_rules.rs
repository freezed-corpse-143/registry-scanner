// ---------------------------------------------------------------------------
// Invalid Firewall Rule scanner
//
// Scans HKLM\...\FirewallRules for rules referencing missing executables.
// ---------------------------------------------------------------------------

use crate::issue::{IssueCategory, RegistryIssue, RiskLevel};
use crate::path_checker;
use crate::scanner::Scanner;
use winreg::RegKey;
use winreg::enums::*;

pub struct FirewallRulesScanner;

impl Scanner for FirewallRulesScanner {
    fn name(&self) -> &'static str {
        "Firewall Rules"
    }
    fn category(&self) -> IssueCategory {
        IssueCategory::InvalidFirewallRule
    }
    fn scan(&self) -> Vec<RegistryIssue> {
        let mut issues = Vec::new();
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);

        let fw_path =
            r"SYSTEM\ControlSet001\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
        let key = match hklm.open_subkey_with_flags(fw_path, KEY_READ) {
            Ok(k) => k,
            Err(_) => return issues,
        };

        for result in key.enum_values() {
            let (rule_name, val) = match result {
                Ok(t) => t,
                Err(_) => continue,
            };

            let val_str = crate::reg_value_to_string(&val).unwrap_or_default();
            // Firewall rule values contain paths embedded in the string.
            // Format: "TCP Query User{GUID}C:\path\to\exe - C:\path\to\exe"
            // or: "{GUID} - C:\path\to\exe"
            // Extract any path that looks like a file system path.
            let paths = extract_paths_from_rule(&val_str);
            for p in &paths {
                if !path_checker::file_exists(p) {
                    // CCleaner format: path is the key, detail is the rule string
                    issues.push(RegistryIssue::new(
                        IssueCategory::InvalidFirewallRule,
                        RiskLevel::Level2,
                        format!("{} - {}", rule_name, p),
                        format!("HKLM\\{}", fw_path),
                    ));
                }
            }
        }

        issues
    }
}

/// Extract potential file paths from a firewall rule string.
///
/// Firewall rule values use formats like:
///   - v2.40|Action=Block|App=C:\path\to\exe|...
///   - {GUID} - C:\path\to\exe
///   - TCP Query User{GUID}C:\path\to\exe - C:\path\to\exe
fn extract_paths_from_rule(rule: &str) -> Vec<String> {
    let mut paths = Vec::new();
    // Check for App= path (common in v2.x format)
    for segment in rule.split('|') {
        if let Some(val) = segment.strip_prefix("App=") {
            let val = val.trim();
            if !val.is_empty() && !paths.contains(&val.to_string()) {
                paths.push(val.to_string());
            }
            continue;
        }
        // Check for Service= path
        if let Some(val) = segment.strip_prefix("Service=") {
            let val = val.trim();
            if !val.is_empty() && !paths.contains(&val.to_string()) {
                paths.push(val.to_string());
            }
            continue;
        }
    }

    // Also look for direct drive-letter paths in the raw string
    for token in rule.split('|') {
        for part in token.split(" - ") {
            let part = part.trim();
            // Look for drive-letter paths
            if part.len() > 2
                && part.as_bytes()[1] == b':'
                && (part.as_bytes().get(2) == Some(&b'\\')
                    || part.as_bytes().get(2) == Some(&b'/'))
            {
                let cleaned = if part.len() > 2 && part.ends_with('"') {
                    &part[..part.len()-1]
                } else {
                    part
                };
                if !paths.contains(&cleaned.to_string()) {
                    paths.push(cleaned.to_string());
                }
            }
        }
    }
    paths
}
