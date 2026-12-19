//! Process and system readings for Micrometer's `ProcessorMetrics` and `FileDescriptorMetrics` (and the MicroProfile
//! `base_cpu_*` gauges SmallRye registers beside them), measured as HotSpot measures them on Linux:
//! `OperatingSystemImpl.getProcessCpuTime` is `times()` user plus system ticks in nanoseconds, the "recent cpu usage"
//! gauges are the tick deltas since the previous reading over the machine's total tick delta (`/proc/stat`), the load
//! average is `/proc/loadavg`'s first field, and the file descriptors are `/proc/self/fd` against the soft
//! `RLIMIT_NOFILE` (`/proc/self/limits`).
//!
//! Where `/proc` is missing (macOS development hosts) a reading is `None` and the scrape keeps the catalog's value,
//! except the open descriptors, which `/dev/fd` lists there too.

use std::sync::Mutex;

/// `sysconf(_SC_CLK_TCK)`: Linux's `USER_HZ`, 100 on every architecture user space sees.
const CLOCK_TICKS_PER_SECOND: u64 = 100;

/// The process's user plus system CPU time in nanoseconds.
pub fn cpu_time_nanos() -> Option<f64> {
    process_ticks().map(|t| (t * (1_000_000_000 / CLOCK_TICKS_PER_SECOND)) as f64)
}

/// `/proc/self/stat` fields 14 and 15 (utime, stime), after the parenthesised command name.
fn process_ticks() -> Option<u64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    parse_process_ticks(&stat)
}

fn parse_process_ticks(stat: &str) -> Option<u64> {
    let rest = &stat[stat.rfind(')')? + 1..];
    let mut fields = rest.split_whitespace();
    // `rest` starts at field 3 (state); utime is field 14.
    let utime: u64 = fields.nth(11)?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    Some(utime + stime)
}

/// The machine's `cpu` line of `/proc/stat`: (total ticks, idle plus iowait ticks).
fn system_ticks() -> Option<(u64, u64)> {
    let stat = std::fs::read_to_string("/proc/stat").ok()?;
    parse_system_ticks(&stat)
}

fn parse_system_ticks(stat: &str) -> Option<(u64, u64)> {
    let line = stat.lines().find(|l| l.starts_with("cpu "))?;
    let values: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|v| v.parse().ok())
        .collect();
    if values.len() < 4 {
        return None;
    }
    // user nice system idle iowait irq softirq steal (guest and guest_nice are already in user and nice).
    let total: u64 = values.iter().take(8).sum();
    let idle = values[3] + values.get(4).copied().unwrap_or(0);
    Some((total, idle))
}

/// One "recent cpu usage" gauge: the ticks seen at its previous reading.
pub struct RecentUsage {
    last: Mutex<Option<(u64, u64)>>,
}

impl RecentUsage {
    pub const fn new() -> Self {
        RecentUsage {
            last: Mutex::new(None),
        }
    }

    /// The process's share of the machine since the previous reading (since start on the first), in [0, 1].
    pub fn process(&self) -> Option<f64> {
        let (total, _) = system_ticks()?;
        let process = process_ticks()?;
        self.share(total, process)
    }

    /// The machine's busy share since the previous reading, in [0, 1].
    pub fn system(&self) -> Option<f64> {
        let (total, idle) = system_ticks()?;
        self.share(total, total.saturating_sub(idle))
    }

    fn share(&self, total: u64, busy: u64) -> Option<f64> {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        // HotSpot's first reading compares against zero counters.
        let (prev_total, prev_busy) = last.unwrap_or((0, 0));
        *last = Some((total, busy));
        let dt = total.saturating_sub(prev_total);
        if dt == 0 {
            return Some(0.0);
        }
        Some((busy.saturating_sub(prev_busy) as f64 / dt as f64).clamp(0.0, 1.0))
    }
}

/// `/proc/loadavg`'s one-minute load average.
pub fn load_average() -> Option<f64> {
    std::fs::read_to_string("/proc/loadavg")
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// The open file descriptors: the entries of `/proc/self/fd` (`/dev/fd` elsewhere), the directory's own descriptor
/// among them, as the JDK counts them.
pub fn open_files() -> Option<f64> {
    let dir = std::fs::read_dir("/proc/self/fd")
        .or_else(|_| std::fs::read_dir("/dev/fd"))
        .ok()?;
    Some(dir.count() as f64)
}

/// The soft limit on open files (`getrlimit(RLIMIT_NOFILE).rlim_cur`), from `/proc/self/limits`.
pub fn max_files() -> Option<f64> {
    let limits = std::fs::read_to_string("/proc/self/limits").ok()?;
    parse_max_files(&limits)
}

fn parse_max_files(limits: &str) -> Option<f64> {
    let line = limits.lines().find(|l| l.starts_with("Max open files"))?;
    let soft = line["Max open files".len()..].split_whitespace().next()?;
    match soft {
        // `RLIM_INFINITY` as the JDK's `long` reads it.
        "unlimited" => Some(u64::MAX as f64),
        v => v.parse::<u64>().ok().map(|n| n as f64),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_ticks_skip_the_command_name() {
        let stat =
            "4242 (kc (rs) x) S 1 4242 4242 0 -1 4194560 1000 0 0 0 1234 567 0 0 20 0 30 0 100 0 0";
        assert_eq!(parse_process_ticks(stat), Some(1801));
    }

    #[test]
    fn system_ticks_sum_the_cpu_line() {
        let stat = "cpu  10 1 5 100 4 0 2 0 7 0\ncpu0 1 1 1 1 1 1 1 1 1 1\n";
        assert_eq!(parse_system_ticks(stat), Some((122, 104)));
    }

    #[test]
    fn max_files_is_the_soft_limit() {
        let limits = "Limit                     Soft Limit           Hard Limit           Units     \n\
                      Max processes             unlimited            unlimited            processes \n\
                      Max open files            1048576              1048576              files     \n";
        assert_eq!(parse_max_files(limits), Some(1048576.0));
    }

    #[test]
    fn recent_usage_is_the_delta_share() {
        let usage = RecentUsage::new();
        assert_eq!(usage.share(100, 25), Some(0.25));
        assert_eq!(usage.share(200, 75), Some(0.5));
        assert_eq!(usage.share(200, 75), Some(0.0));
    }

    #[test]
    fn open_files_counts_descriptors() {
        let before = open_files().unwrap();
        let _f = std::fs::File::open(file!()).or_else(|_| std::fs::File::open("/dev/null"));
        assert!(open_files().unwrap() >= before);
        assert!(before >= 3.0);
    }
}
