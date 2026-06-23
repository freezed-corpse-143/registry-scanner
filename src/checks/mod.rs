// ---------------------------------------------------------------------------
// checks — aggregation of all 13 registry scanners
// ---------------------------------------------------------------------------

use crate::scanner::Scanner;

mod activex_com;
mod application_paths;
mod default_icon;
mod file_classes;
mod file_extensions;
mod file_references;
mod firewall_rules;
mod fonts;
mod installer_refs;
mod mui_references;
mod obsolete_keys;
mod open_with;
mod uninstaller_refs;

/// Returns all registered scanners.
pub fn all_scanners() -> Vec<Box<dyn Scanner>> {
    vec![
        Box::new(file_extensions::FileExtensionsScanner),
        Box::new(activex_com::ActiveXComScanner),
        Box::new(mui_references::MuiReferencesScanner),
        Box::new(installer_refs::InstallerRefsScanner),
        Box::new(application_paths::ApplicationPathsScanner),
        Box::new(firewall_rules::FirewallRulesScanner),
        Box::new(file_classes::FileClassesScanner),
        Box::new(open_with::OpenWithScanner),
        Box::new(obsolete_keys::ObsoleteKeysScanner),
        Box::new(file_references::FileReferencesScanner),
        Box::new(fonts::FontsScanner),
        Box::new(default_icon::DefaultIconScanner),
        Box::new(uninstaller_refs::UninstallerRefsScanner),
    ]
}
