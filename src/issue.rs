use serde::Serialize;

// ---------------------------------------------------------------------------
// IssueCategory — mirrors CCleaner's 13 registry issue types
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub enum IssueCategory {
    UnusedFileExtension,
    ActiveXCom,
    MissingMuiReference,
    InstallerReference,
    ApplicationPathsIssue,
    InvalidFirewallRule,
    InvalidOrEmptyFileClass,
    OpenWithApplicationIssue,
    ObsoleteSoftwareKey,
    InvalidFileReference,
    FontIssue,
    InvalidDefaultIcon,
    UninstallerReferenceIssue,
}

impl IssueCategory {
    /// Human-readable name, matching CCleaner's convention exactly.
    pub fn name(&self) -> &'static str {
        match self {
            Self::UnusedFileExtension => "Unused File Extension",
            Self::ActiveXCom => "ActiveX/COM Issue",
            Self::MissingMuiReference => "Missing MUI Reference",
            Self::InstallerReference => "Installer Reference Issue",
            Self::ApplicationPathsIssue => "Application Paths Issue",
            Self::InvalidFirewallRule => "Invalid firewall rule",
            Self::InvalidOrEmptyFileClass => "Invalid or empty file class",
            Self::OpenWithApplicationIssue => "Open with Application Issue",
            Self::ObsoleteSoftwareKey => "Obsolete software key",
            Self::InvalidFileReference => "Invalid file reference",
            Self::FontIssue => "Font Issue",
            Self::InvalidDefaultIcon => "Invalid Default Icon",
            Self::UninstallerReferenceIssue => "Uninstaller Reference Issue",
        }
    }
}

// ---------------------------------------------------------------------------
// RiskLevel — three-tier severity classification
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum RiskLevel {
    /// Level 1 — definitely invalid (ProgID completely missing)
    Level1,
    /// Level 2 — path points to a file that does not exist on disk
    Level2,
    /// Level 3 — suspicious (removable media, known false-positive patterns)
    Level3,
}

impl RiskLevel {
    pub fn as_u8(&self) -> u8 {
        match self {
            Self::Level1 => 1,
            Self::Level2 => 2,
            Self::Level3 => 3,
        }
    }
}

// ---------------------------------------------------------------------------
// RegistryIssue — one problem found during scanning
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Serialize)]
pub struct RegistryIssue {
    pub category: IssueCategory,
    pub risk_level: RiskLevel,
    /// Descriptive detail, e.g. ".bak" or "C:\\path\\to\\missing.exe"
    pub detail: String,
    /// Full registry path, e.g. "HKCR\\.bak" or "HKCR\\CLSID\\{GUID}"
    pub registry_path: String,
}

impl RegistryIssue {
    pub fn new(
        category: IssueCategory,
        risk_level: RiskLevel,
        detail: impl Into<String>,
        registry_path: impl Into<String>,
    ) -> Self {
        Self {
            category,
            risk_level,
            detail: detail.into(),
            registry_path: registry_path.into(),
        }
    }
}
