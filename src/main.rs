// ---------------------------------------------------------------------------
// registry-scanner — Windows Registry cleaner CLI
//
// Replicates CCleaner's registry scanning logic, inspired by
// LittleRegistryCleaner (https://github.com/little-apps/LittleRegistryCleaner).
//
// Outputs TSV (default) or JSON Lines to stdout.
// Progress / diagnostics go to stderr.
// ---------------------------------------------------------------------------

#![deny(rust_2018_idioms)]

mod checks;
mod issue;
mod path_checker;
mod scanner;
mod whitelist;

use std::io::{self, Read};
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, ValueEnum};
use winreg::RegValue;

use issue::IssueCategory;

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

#[derive(Parser)]
#[command(name = "registry-scanner", version, about = "READ-ONLY scan Windows Registry for orphaned/invalid entries (CCleaner-compatible). No registry keys are modified.")]
struct Cli {
    /// Output format
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Tsv)]
    output: OutputFormat,

    /// Minimum risk level to report (1=strict, 2=normal, 3=loose)
    #[arg(short = 'l', long, default_value_t = 1)]
    min_level: u8,

    /// Only scan these categories (repeatable)
    #[arg(short = 'c', long)]
    category: Vec<String>,

    /// Compare results against a CCleaner baseline file
    #[arg(long)]
    compare: Option<PathBuf>,

    /// Only show issues NOT found in the baseline
    #[arg(long)]
    only_new: bool,

    /// List available categories and exit
    #[arg(long)]
    list_categories: bool,
}

#[derive(Clone, ValueEnum)]
enum OutputFormat {
    Tsv,
    Json,
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

fn main() -> Result<()> {
    let cli = Cli::parse();

    if cli.list_categories {
        list_categories();
        return Ok(());
    }

    // Parse category filter
    let cat_filter: Vec<IssueCategory> = if cli.category.is_empty() {
        vec![]
    } else {
        cli.category.iter().filter_map(|s| parse_category(s)).collect()
    };

    // Load baseline if needed
    let baseline: Vec<(String, String)> = if cli.compare.is_some() || cli.only_new {
        let path = cli
            .compare
            .as_ref()
            .cloned()
            .unwrap_or_else(|| PathBuf::from("CCleaner.registry.txt"));
        load_baseline_tsv(&path)?
    } else {
        vec![]
    };

    // Scan (suppress output if we'll filter in --only-new mode)
    let suppress_output = cli.only_new && baseline.len() > 0;
    let tsv_output = matches!(cli.output, OutputFormat::Tsv) && !suppress_output;
    let json_output = matches!(cli.output, OutputFormat::Json) && !suppress_output;

    let all_scanners = checks::all_scanners();
    let issues = scanner::run_scanners(
        &all_scanners,
        &cat_filter,
        cli.min_level,
        tsv_output,
        json_output,
    );

    // --only-new filtering
    if cli.only_new && !baseline.is_empty() {
        let new_refs: Vec<_> = issues
            .iter()
            .filter(|i| {
                let key = (i.category.name().to_string(), i.registry_path.to_lowercase());
                !baseline.contains(&key)
            })
            .collect();

        eprintln!("\n── New issues not in CCleaner baseline ({}) ──", new_refs.len());
        for issue in &new_refs {
            println!(
                "{}\t{}\t{}",
                issue.category.name(),
                issue.detail,
                issue.registry_path
            );
        }

        print_summary_refs(&new_refs);
    } else {
        print_summary(&issues);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Registry value → string (used by scanner.rs helpers)
// ---------------------------------------------------------------------------

/// Convert a `RegValue` (binary) to its string representation.
pub fn reg_value_to_string(val: &RegValue) -> Option<String> {
    use winreg::enums::*;
    if val.vtype == REG_SZ || val.vtype == REG_EXPAND_SZ {
        let bytes = &val.bytes;
        if bytes.len() < 2 {
            return None;
        }
        let u16_data: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&c| c != 0)
            .collect();
        if u16_data.is_empty() {
            return None;
        }
        Some(String::from_utf16_lossy(&u16_data))
    } else if val.vtype == REG_MULTI_SZ {
        let s = String::from_utf8_lossy(&val.bytes);
        Some(s.trim_end_matches('\0').to_string())
    } else if val.vtype == REG_DWORD {
        if val.bytes.len() >= 4 {
            Some(format!(
                "{}",
                u32::from_le_bytes([val.bytes[0], val.bytes[1], val.bytes[2], val.bytes[3]])
            ))
        } else {
            None
        }
    } else {
        String::from_utf8(val.bytes.clone()).ok()
    }
}

// ---------------------------------------------------------------------------
// Baseline loader (CCleaner TSV format)
// ---------------------------------------------------------------------------

fn load_baseline_tsv(path: &PathBuf) -> io::Result<Vec<(String, String)>> {
    let mut raw = Vec::new();
    std::fs::File::open(path)?.read_to_end(&mut raw)?;

    let content = if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
        // UTF-16LE BOM
        let u16_data: Vec<u16> = raw[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&c| c != 0)
            .collect();
        String::from_utf16_lossy(&u16_data)
    } else {
        String::from_utf8_lossy(&raw).to_string()
    };

    let mut entries = Vec::new();
    for line in content.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() >= 3 {
            entries.push((parts[0].to_string(), parts[2].to_lowercase()));
        }
    }
    Ok(entries)
}

// ---------------------------------------------------------------------------
// Category helpers
// ---------------------------------------------------------------------------

const ALL_CATEGORIES: &[IssueCategory] = &[
    IssueCategory::UnusedFileExtension,
    IssueCategory::ActiveXCom,
    IssueCategory::MissingMuiReference,
    IssueCategory::InstallerReference,
    IssueCategory::ApplicationPathsIssue,
    IssueCategory::InvalidFirewallRule,
    IssueCategory::InvalidOrEmptyFileClass,
    IssueCategory::OpenWithApplicationIssue,
    IssueCategory::ObsoleteSoftwareKey,
    IssueCategory::InvalidFileReference,
    IssueCategory::FontIssue,
    IssueCategory::InvalidDefaultIcon,
    IssueCategory::UninstallerReferenceIssue,
];

fn list_categories() {
    println!("Available categories:");
    for (i, cat) in ALL_CATEGORIES.iter().enumerate() {
        println!("  {:>2}. {}  ({})", i + 1, cat.name(), slug(cat));
    }
}

fn slug(cat: &IssueCategory) -> &'static str {
    match cat {
        IssueCategory::UnusedFileExtension => "file-extensions",
        IssueCategory::ActiveXCom => "activex",
        IssueCategory::MissingMuiReference => "mui",
        IssueCategory::InstallerReference => "installer",
        IssueCategory::ApplicationPathsIssue => "app-paths",
        IssueCategory::InvalidFirewallRule => "firewall",
        IssueCategory::InvalidOrEmptyFileClass => "file-classes",
        IssueCategory::OpenWithApplicationIssue => "open-with",
        IssueCategory::ObsoleteSoftwareKey => "obsolete-keys",
        IssueCategory::InvalidFileReference => "file-refs",
        IssueCategory::FontIssue => "fonts",
        IssueCategory::InvalidDefaultIcon => "icons",
        IssueCategory::UninstallerReferenceIssue => "uninstaller",
    }
}

fn parse_category(s: &str) -> Option<IssueCategory> {
    let s = s.to_lowercase();
    ALL_CATEGORIES.iter().find(|c| {
        slug(c) == s
            || c.name().to_lowercase() == s
            || format!("{:?}", c).to_lowercase() == s
    }).cloned()
}

// ---------------------------------------------------------------------------
// Summary
// ---------------------------------------------------------------------------

fn print_summary(issues: &[issue::RegistryIssue]) {
    let refs: Vec<&issue::RegistryIssue> = issues.iter().collect();
    print_summary_impl(refs)
}

fn print_summary_refs(issues: &[&issue::RegistryIssue]) {
    print_summary_impl(issues.to_vec())
}

fn print_summary_impl(issues: Vec<&issue::RegistryIssue>) {
    use std::collections::HashMap;
    
    let mut counts: HashMap<&'static str, usize> = HashMap::new();
    for issue in &issues {
        *counts.entry(issue.category.name()).or_default() += 1;
    }

    eprintln!();
    eprintln!("── Summary ──────────────────────────────────");

    let mut sorted: Vec<_> = counts.into_iter().collect();
    sorted.sort_by(|a, b| b.1.cmp(&a.1));

    for (name, count) in &sorted {
        eprintln!("  {:>4}  {}", count, name);
    }
    eprintln!();
    eprintln!("  {:>4}  TOTAL issues found", issues.len());
}
