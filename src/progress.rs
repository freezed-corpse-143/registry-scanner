// ---------------------------------------------------------------------------
// Progress — inline progress display with ETA
// ---------------------------------------------------------------------------

use std::io::{self, Write};
use std::time::Instant;

pub struct Progress {
    total_items: usize,
    completed: usize,
    found: usize,
    start: Instant,
    current_label: String,
}

impl Progress {
    pub fn new(total_items: usize) -> Self {
        Self {
            total_items,
            completed: 0,
            found: 0,
            start: Instant::now(),
            current_label: String::new(),
        }
    }

    pub fn set_label(&mut self, label: impl Into<String>) {
        self.current_label = label.into();
    }

    pub fn tick(&mut self, new_found: usize) {
        self.completed += 1;
        self.found += new_found;
        self.render();
    }

    pub fn render(&self) {
        let elapsed = self.start.elapsed();
        let pct = if self.total_items > 0 {
            (self.completed as f64 / self.total_items as f64 * 100.0) as u32
        } else {
            0
        };
        let eta = if self.completed > 0 {
            let rate = self.completed as f64 / elapsed.as_secs_f64().max(0.01);
            let remaining = (self.total_items - self.completed) as f64 / rate.max(0.01);
            format_eta(remaining as u64)
        } else {
            "--:--".to_string()
        };

        let label_short = if self.current_label.len() > 60 {
            format!("...{}", &self.current_label[self.current_label.len().saturating_sub(57)..])
        } else {
            self.current_label.clone()
        };

        // Carriage-return + ANSI clear-to-end-of-line
        eprint!(
            "\r\x1b[K  [{:>4}/{}] {:>3}%  •  {} issues  •  ETA {}  •  {}",
            self.completed, self.total_items, pct, self.found, eta, label_short
        );
        io::stderr().flush().ok();
    }

    pub fn finish(&self) {
        let elapsed = self.start.elapsed();
        eprintln!(
            "\r\x1b[K  ✓ Scan complete — {} issues found in {}.{}s",
            self.found,
            elapsed.as_secs(),
            elapsed.subsec_millis()
        );
    }
}

fn format_eta(secs: u64) -> String {
    if secs >= 3600 {
        format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{}s", secs)
    }
}
