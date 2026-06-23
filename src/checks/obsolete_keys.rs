// ---------------------------------------------------------------------------
// Obsolete Software Key scanner
//
// Scans HKLM\Software and HKCU\Software for vendor keys left behind by
// uninstalled software. Checks if the software appears in the Uninstall key.
// ---------------------------------------------------------------------------

use crate::issue::{IssueCategory, RegistryIssue, RiskLevel};
use crate::scanner::Scanner;
use winreg::RegKey;
use winreg::enums::*;

pub struct ObsoleteKeysScanner;

impl Scanner for ObsoleteKeysScanner {
    fn name(&self) -> &'static str {
        "Obsolete Software Keys"
    }
    fn category(&self) -> IssueCategory {
        IssueCategory::ObsoleteSoftwareKey
    }
    fn scan(&self) -> Vec<RegistryIssue> {
        let mut issues = Vec::new();

        // Build a set of known installed apps from Uninstall key
        let installed = get_installed_apps();

        // Scan HKLM\Software
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        if let Ok(soft_key) = hklm.open_subkey_with_flags(r"SOFTWARE", KEY_READ) {
            for name in soft_key.enum_keys().filter_map(|r| r.ok()) {
                // Skip Microsoft, Windows, system keys
                if is_system_software_key(&name) {
                    continue;
                }
                // If not found in installed list, flag it
                let name_lower = name.to_lowercase();
                if !installed.iter().any(|app| app.contains(&name_lower)) {
                    issues.push(RegistryIssue::new(
                        IssueCategory::ObsoleteSoftwareKey,
                        RiskLevel::Level3,
                        &name,
                        format!("HKLM\\SOFTWARE\\{}", name),
                    ));
                }
            }
        }

        // Scan HKLM\Software\WOW6432Node
        if let Ok(soft_key) = hklm.open_subkey_with_flags(r"SOFTWARE\WOW6432Node", KEY_READ) {
            for name in soft_key.enum_keys().filter_map(|r| r.ok()) {
                if is_system_software_key(&name) {
                    continue;
                }
                let name_lower = name.to_lowercase();
                if !installed.iter().any(|app| app.contains(&name_lower)) {
                    issues.push(RegistryIssue::new(
                        IssueCategory::ObsoleteSoftwareKey,
                        RiskLevel::Level3,
                        &name,
                        format!("HKLM\\SOFTWARE\\WOW6432Node\\{}", name),
                    ));
                }
            }
        }

        // Scan HKCU\Software
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(soft_key) = hkcu.open_subkey_with_flags(r"SOFTWARE", KEY_READ) {
            for name in soft_key.enum_keys().filter_map(|r| r.ok()) {
                if is_system_software_key(&name) {
                    continue;
                }
                let name_lower = name.to_lowercase();
                if !installed.iter().any(|app| app.contains(&name_lower)) {
                    issues.push(RegistryIssue::new(
                        IssueCategory::ObsoleteSoftwareKey,
                        RiskLevel::Level3,
                        &name,
                        format!("HKCU\\SOFTWARE\\{}", name),
                    ));
                }
            }
        }

        issues
    }
}

/// Collect DisplayName / Publisher strings from all Uninstall subkeys.
fn get_installed_apps() -> Vec<String> {
    let mut apps = Vec::new();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);

    let uninstall_paths = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ];

    for path in &uninstall_paths {
        if let Ok(key) = hklm.open_subkey_with_flags(path, KEY_READ) {
            for name in key.enum_keys().filter_map(|r| r.ok()) {
                let sub = match key.open_subkey_with_flags(&name, KEY_READ) {
                    Ok(k) => k,
                    Err(_) => continue,
                };
                if let Ok(display) = sub.get_value::<String, _>("DisplayName") {
                    apps.push(display.to_lowercase());
                }
                if let Ok(publisher) = sub.get_value::<String, _>("Publisher") {
                    apps.push(publisher.to_lowercase());
                }
                // Also store the subkey name itself
                apps.push(name.to_lowercase());
            }
        }
    }

    apps
}

fn is_system_software_key(name: &str) -> bool {
    let lower = name.to_lowercase();
    matches!(
        lower.as_str(),
        "microsoft"
            | "windows"
            | "classes"
            | "clients"
            | "microsoft.com"
            | "microsoft sql server"
            | "microsoft .net"
            | "microsoft shared"
            | "microsoft visual studio"
            | "microsoft vsta"
            | "microsoft vstahost"
            | "microsoft wbem"
            | "microsoft windows"
            | "microsoft windows nt"
            | "microsoft windows sdk"
            | "microsoft synchronization services"
            | "microsoft system center"
            | "microsoft update"
            | "microsoft office"
            | "microsoft edge"
            | "microsoft speech"
            | "microsoft cryptograph"
            | "microsoft device health"
            | "microsoft enterprise"
            | "microsoft messaging"
            | "microsoft onedrive"
            | "microsoft provisioning"
            | "microsoft sqlserver"
            | "microsoft visualstudio"
            | "microsoft windows defender"
            | "microsoft windows security health"
            | "microsoft windows security"
            | "odbc"
            | "policies"
            | "registeredapplications"
            | "wow6432node"
            | "mozilla"
            | "google"
            | "apple"
            | "adobe"
            | "oracle"
            | "intel"
            | "nvidia"
            | "amd"
            | "vmware"
            | "virtualbox"
            | "docker"
            | "node.js"
            | "python"
            | "rust"
            | "golang"
            | "github"
            | "git"
            | "jetbrains"
            | "microsoft corporation"
            | "microsoft co."
    )
}
