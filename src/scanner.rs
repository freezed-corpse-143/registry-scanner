// ---------------------------------------------------------------------------
// scanner — Scanner trait + parallel scan engine
// ---------------------------------------------------------------------------

use std::io::{self, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Instant;

use crate::issue::{IssueCategory, RegistryIssue};

/// Every scanner implements this trait.
/// Must be `Send + Sync` for parallel execution via `std::thread::scope`.
pub trait Scanner: Send + Sync {
    fn name(&self) -> &'static str;
    fn category(&self) -> IssueCategory;
    fn scan(&self) -> Vec<RegistryIssue>;
}

/// Run all matching scanners in parallel, collecting results.
///
/// Phase 1 — parallel: all scanners run concurrently via `std::thread::scope`.
/// Phase 2 — sequential: filtered results are output in TSV/JSON and gathered.
pub fn run_scanners(
    scanners: &[Box<dyn Scanner>],
    category_filter: &[IssueCategory],
    min_level: u8,
    tsv_output: bool,
    json_output: bool,
) -> Vec<RegistryIssue> {
    let active: Vec<&dyn Scanner> = scanners
        .iter()
        .filter(|s| {
            category_filter.is_empty() || category_filter.contains(&s.category())
        })
        .map(|b| b.as_ref())
        .collect();

    let total = active.len();
    if total == 0 {
        return vec![];
    }

    let start = Instant::now();
    let completed = AtomicUsize::new(0);

    // ── Phase 1: Run all scanners in parallel ──────────────────────
    eprint!("\r  [0/{}] scanning...  ", total);
    io::stderr().flush().ok();

    let results: Vec<(String, Vec<RegistryIssue>)> = thread::scope(|scope| {
        // Progress updater (runs concurrently with scanners)
        scope.spawn(|| {
            while completed.load(Ordering::Relaxed) < total {
                let c = completed.load(Ordering::Relaxed);
                let elapsed = start.elapsed();
                eprint!(
                    "\r  [{}/{}] {:.1}s  ",
                    c, total, elapsed.as_secs_f64()
                );
                io::stderr().flush().ok();
                thread::sleep(std::time::Duration::from_millis(150));
            }
        });

        // Spawn one thread per scanner
        let handles: Vec<_> = active
            .iter()
            .map(|scanner| {
                let name_str = scanner.name().to_string();
                scope.spawn(|| {
                    let issues = scanner.scan();
                    completed.fetch_add(1, Ordering::SeqCst);
                    (name_str, issues)
                })
            })
            .collect();

        // Collect all results (join handles in order)
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });

    // ── Phase 2: Output sequentially ───────────────────────────────
    let mut all = Vec::new();
    for (_name, issues) in &results {
        let filtered: Vec<_> = issues
            .iter()
            .filter(|i| i.risk_level.as_u8() >= min_level)
            .collect();

        for issue in &filtered {
            if tsv_output {
                println!(
                    "{}\t{}\t{}",
                    issue.category.name(),
                    issue.detail,
                    issue.registry_path
                );
            }
            if json_output {
                if let Ok(line) = serde_json::to_string(issue) {
                    println!("{}", line);
                }
            }
        }

        all.extend(filtered.into_iter().cloned());
    }

    let elapsed = start.elapsed();
    eprint!(
        "\r  ✓ [{}/{}] done — {} issues in {:.1}s",
        total, total, all.len(), elapsed.as_secs_f64()
    );
    // Clear the progress line
    eprintln!();
    io::stderr().flush().ok();

    all
}

// ---- Registry helpers (shared among scanners) -----------------------------

use winreg::RegKey;
use winreg::enums::*;

/// Open a subkey, returning `None` if it doesn't exist or can't be read.
#[allow(dead_code)]
pub fn open_key(hive: RegKey, path: &str) -> Option<RegKey> {
    hive.open_subkey_with_flags(path, KEY_READ).ok()
}

/// Enumerate sub-key names under `parent\path`, filtering out failures.
#[allow(dead_code)]
pub fn enum_subkeys(parent: &RegKey, path: &str) -> Vec<String> {
    let key = match parent.open_subkey_with_flags(path, KEY_READ) {
        Ok(k) => k,
        Err(_) => return vec![],
    };
    key.enum_keys().filter_map(|r| r.ok()).collect()
}

/// Enumerate value names under `parent\path`, returning `(name, value_string)`.
#[allow(dead_code)]
pub fn enum_values(parent: &RegKey, path: &str) -> Vec<(String, String)> {
    let key = match parent.open_subkey_with_flags(path, KEY_READ) {
        Ok(k) => k,
        Err(_) => return vec![],
    };
    key.enum_values()
        .filter_map(|r| r.ok())
        .filter_map(|(name, val)| {
            crate::reg_value_to_string(&val).map(|s| (name, s))
        })
        .collect()
}

/// Read the default value (empty name "") of a key.
pub fn read_default(key: &RegKey) -> Option<String> {
    key.get_value::<String, _>("").ok().filter(|s| !s.is_empty())
}

/// Read the default value of a subkey under `parent`.
#[allow(dead_code)]
pub fn read_default_at(parent: &RegKey, path: &str) -> Option<String> {
    let key = parent.open_subkey_with_flags(path, KEY_READ).ok()?;
    key.get_value::<String, _>("").ok().filter(|s| !s.is_empty())
}
