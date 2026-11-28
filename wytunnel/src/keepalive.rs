//! Incoming-packet-anchored keepalive probe schedule (derived from b1gbr0/phantun),
//! extended for eBPF-aware liveness checks.

use clap::{Arg, ArgMatches, value_parser};
use std::time::Duration;
use tokio::time::Instant;

/// CLI-configurable keepalive parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeepaliveConfig {
    /// Idle duration before sending the first probe; `None` disables keepalive.
    pub time: Option<Duration>,
    /// Interval between consecutive probes.
    pub interval: Duration,
    /// Number of unacknowledged probes before declaring the stream dead.
    pub retries: u32,
}

impl Default for KeepaliveConfig {
    fn default() -> Self {
        Self {
            time: Some(Duration::from_secs(25)),
            interval: Duration::from_secs(5),
            retries: 3,
        }
    }
}

impl KeepaliveConfig {
    pub fn args() -> [Arg; 3] {
        [
            Arg::new("keepalive_time")
                .long("keepalive-time")
                .required(false)
                .value_name("SECS")
                .value_parser(value_parser!(u64))
                .default_value("25")
                .help(
                    "Seconds without incoming fake-TCP traffic before sending a keepalive probe \
                     (0 disables keepalive)",
                ),
            Arg::new("keepalive_interval")
                .long("keepalive-interval")
                .required(false)
                .value_name("SECS")
                .value_parser(value_parser!(u64).range(1..=300))
                .default_value("5")
                .help("Seconds between consecutive keepalive probes"),
            Arg::new("keepalive_retries")
                .long("keepalive-retries")
                .required(false)
                .value_name("N")
                .value_parser(value_parser!(u32).range(1..=20))
                .default_value("3")
                .help("Unanswered keepalive probes before closing and replacing the connection"),
        ]
    }

    pub fn from_matches(matches: &ArgMatches) -> Self {
        let time_secs = *matches.get_one::<u64>("keepalive_time").unwrap_or(&25);
        let interval_secs = *matches.get_one::<u64>("keepalive_interval").unwrap_or(&5);
        let retries = *matches.get_one::<u32>("keepalive_retries").unwrap_or(&3);
        Self {
            time: (time_secs > 0).then(|| Duration::from_secs(time_secs)),
            interval: Duration::from_secs(interval_secs),
            retries,
        }
    }
}

/// Deadline schedule of keepalive probes anchored to `last_incoming`.
pub struct KeepaliveTimer {
    last_incoming: Instant,
    time: Duration,
    interval: Duration,
    retries: u32,
    probes_sent: u32,
}

impl KeepaliveTimer {
    pub fn new(now: Instant, time: Duration, interval: Duration, retries: u32) -> Self {
        Self {
            last_incoming: now,
            time,
            interval,
            retries,
            probes_sent: 0,
        }
    }

    /// Records an incoming fake-TCP packet (userspace or eBPF), restarting the probe budget.
    pub fn on_incoming(&mut self, now: Instant) {
        self.last_incoming = now;
        self.probes_sent = 0;
    }

    /// Absolute deadline of the next probe or termination.
    pub fn next_deadline(&self) -> Instant {
        self.last_incoming + self.time + self.interval * self.probes_sent
    }

    /// Absolute time at which the retry budget runs out.
    pub fn exhaustion_deadline(&self) -> Instant {
        self.last_incoming + self.time + self.interval * self.retries
    }

    pub fn probes_exhausted(&self) -> bool {
        self.probes_sent >= self.retries
    }

    pub fn probes_sent(&self) -> u32 {
        self.probes_sent
    }

    pub fn probe_sent(&mut self) {
        self.probes_sent += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn probes_and_termination_follow_the_incoming_anchor() {
        let t0 = Instant::now();
        let mut timer = KeepaliveTimer::new(t0, secs(20), secs(5), 3);

        assert_eq!(timer.next_deadline(), t0 + secs(20));
        assert!(!timer.probes_exhausted());
        timer.probe_sent();

        assert_eq!(timer.next_deadline(), t0 + secs(25));
        timer.probe_sent();

        assert_eq!(timer.next_deadline(), t0 + secs(30));
        timer.probe_sent();

        assert!(timer.probes_exhausted());
        assert_eq!(timer.next_deadline(), t0 + secs(35));
    }

    #[test]
    fn incoming_packet_restarts_the_budget() {
        let t0 = Instant::now();
        let mut timer = KeepaliveTimer::new(t0, secs(20), secs(5), 3);
        timer.probe_sent();
        timer.probe_sent();

        let t1 = t0 + secs(22);
        timer.on_incoming(t1);
        assert_eq!(timer.probes_sent(), 0);
        assert!(!timer.probes_exhausted());
        assert_eq!(timer.next_deadline(), t1 + secs(20));
    }
}
