//! Deterministic idle auto-stop policy for managed servers (`ADR-024`, `PNL-005`).
//!
//! Accepts explicit timestamps (`Instant`) so callers and unit tests never rely on wall-clock
//! sleeps. Only counts down when the server is [`ManagedServerState::Running`], both confirmed
//! presence and observed overlay TCP flows are zero, and `startup_grace` has elapsed.

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::supervisor::ManagedServerState;

/// Minimum allowed idle timeout (`1 minute`).
pub const MIN_IDLE_TIMEOUT_MINUTES: u16 = 1;

/// Maximum allowed idle timeout (`240 minutes` / 4 hours).
pub const MAX_IDLE_TIMEOUT_MINUTES: u16 = 240;

/// Default idle timeout (`15 minutes`).
pub const DEFAULT_IDLE_TIMEOUT_MINUTES: u16 = 15;

/// Default startup grace period (`5 minutes`).
pub const DEFAULT_STARTUP_GRACE_SECONDS: u64 = 300;

/// Configuration for automatic idle shutdown (`PNL-005`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdleShutdownConfig {
    /// Whether automatic idle shutdown is active.
    pub enabled: bool,
    /// Duration of continuous zero-player, zero-flow activity before stopping.
    pub idle_timeout: Duration,
    /// Grace window after entering [`ManagedServerState::Running`] before the timer starts.
    pub startup_grace: Duration,
}

impl Default for IdleShutdownConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            idle_timeout: Duration::from_secs(u64::from(DEFAULT_IDLE_TIMEOUT_MINUTES) * 60),
            startup_grace: Duration::from_secs(DEFAULT_STARTUP_GRACE_SECONDS),
        }
    }
}

impl IdleShutdownConfig {
    /// Clamp `idle_timeout` to `[1m, 240m]` and `startup_grace` to `[0s, 30m]`.
    pub fn normalized(mut self) -> Self {
        let min_secs = u64::from(MIN_IDLE_TIMEOUT_MINUTES) * 60;
        let max_secs = u64::from(MAX_IDLE_TIMEOUT_MINUTES) * 60;
        self.idle_timeout =
            Duration::from_secs(self.idle_timeout.as_secs().clamp(min_secs, max_secs));
        self.startup_grace = Duration::from_secs(self.startup_grace.as_secs().min(1800));
        self
    }

    /// Construct from a user-supplied minute count (clamped to `1..=240`).
    pub fn from_minutes(enabled: bool, minutes: u16) -> Self {
        Self {
            enabled,
            idle_timeout: Duration::from_secs(u64::from(minutes) * 60),
            startup_grace: Duration::from_secs(DEFAULT_STARTUP_GRACE_SECONDS),
        }
        .normalized()
    }
}

/// Outcome returned by [`IdleTracker::observe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdleDecision {
    /// Keep the server running; `seconds_until_stop` is `Some` while counting down.
    KeepRunning {
        /// Remaining seconds before auto-stop triggers, or `None` when active/disabled/in grace.
        seconds_until_stop: Option<u64>,
    },
    /// Server has remained idle past `idle_timeout` and should be stopped gracefully.
    StopNow,
}

/// Stateful tracker computing [`IdleDecision`] across supervisor polls.
#[derive(Debug, Clone)]
pub struct IdleTracker {
    config: IdleShutdownConfig,
    running_since: Option<Instant>,
    idle_since: Option<Instant>,
}

impl IdleTracker {
    /// Create a new tracker using a normalized copy of `config`.
    pub fn new(config: IdleShutdownConfig) -> Self {
        Self {
            config: config.normalized(),
            running_since: None,
            idle_since: None,
        }
    }

    /// Read the active normalized configuration.
    pub const fn config(&self) -> IdleShutdownConfig {
        self.config
    }

    /// Update configuration and reset the idle countdown cleanly.
    pub fn set_config(&mut self, config: IdleShutdownConfig) {
        self.config = config.normalized();
        self.idle_since = None;
    }

    /// Reset all timers (for example after stopping the server).
    pub fn reset(&mut self) {
        self.running_since = None;
        self.idle_since = None;
    }

    /// Observe current server state and player/flow counters at monotonic time `now`.
    pub fn observe(
        &mut self,
        now: Instant,
        state: ManagedServerState,
        confirmed_players: u32,
        observed_tcp_flows: u32,
    ) -> IdleDecision {
        if !self.config.enabled || state != ManagedServerState::Running {
            self.reset();
            return IdleDecision::KeepRunning {
                seconds_until_stop: None,
            };
        }

        let started = *self.running_since.get_or_insert(now);
        if confirmed_players > 0 || observed_tcp_flows > 0 {
            self.idle_since = None;
            return IdleDecision::KeepRunning {
                seconds_until_stop: None,
            };
        }

        if now.saturating_duration_since(started) < self.config.startup_grace {
            self.idle_since = None;
            return IdleDecision::KeepRunning {
                seconds_until_stop: None,
            };
        }

        let idle_start = *self.idle_since.get_or_insert(now);
        let elapsed = now.saturating_duration_since(idle_start);
        if elapsed >= self.config.idle_timeout {
            IdleDecision::StopNow
        } else {
            let remaining = self.config.idle_timeout.saturating_sub(elapsed).as_secs();
            IdleDecision::KeepRunning {
                seconds_until_stop: Some(remaining),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respects_startup_grace_and_resets_on_activity() {
        let cfg = IdleShutdownConfig {
            enabled: true,
            idle_timeout: Duration::from_secs(120),
            startup_grace: Duration::from_secs(60),
        };
        let mut tracker = IdleTracker::new(cfg);
        let t0 = Instant::now();

        assert_eq!(
            tracker.observe(t0, ManagedServerState::Running, 0, 0),
            IdleDecision::KeepRunning {
                seconds_until_stop: None
            }
        );
        // Still inside grace window at +59s.
        assert_eq!(
            tracker.observe(
                t0 + Duration::from_secs(59),
                ManagedServerState::Running,
                0,
                0
            ),
            IdleDecision::KeepRunning {
                seconds_until_stop: None
            }
        );
        // Grace ended at +60s -> countdown starts at 120s.
        assert_eq!(
            tracker.observe(
                t0 + Duration::from_secs(60),
                ManagedServerState::Running,
                0,
                0
            ),
            IdleDecision::KeepRunning {
                seconds_until_stop: Some(120)
            }
        );
        // Player joins via overlay TCP flow at +150s -> resets idle timer.
        assert_eq!(
            tracker.observe(
                t0 + Duration::from_secs(150),
                ManagedServerState::Running,
                0,
                1
            ),
            IdleDecision::KeepRunning {
                seconds_until_stop: None
            }
        );
        // Leaves at +160s -> starts fresh 120s countdown.
        assert_eq!(
            tracker.observe(
                t0 + Duration::from_secs(160),
                ManagedServerState::Running,
                0,
                0
            ),
            IdleDecision::KeepRunning {
                seconds_until_stop: Some(120)
            }
        );
        // Triggers StopNow at +280s.
        assert_eq!(
            tracker.observe(
                t0 + Duration::from_secs(280),
                ManagedServerState::Running,
                0,
                0
            ),
            IdleDecision::StopNow
        );
    }

    #[test]
    fn disabled_or_non_running_never_triggers_stop() {
        let mut tracker = IdleTracker::new(IdleShutdownConfig::from_minutes(false, 1));
        let t0 = Instant::now();
        assert_eq!(
            tracker.observe(
                t0 + Duration::from_secs(600),
                ManagedServerState::Running,
                0,
                0
            ),
            IdleDecision::KeepRunning {
                seconds_until_stop: None
            }
        );

        tracker.set_config(IdleShutdownConfig {
            enabled: true,
            idle_timeout: Duration::from_secs(60),
            startup_grace: Duration::ZERO,
        });
        assert_eq!(
            tracker.observe(
                t0 + Duration::from_secs(900),
                ManagedServerState::Starting,
                0,
                0
            ),
            IdleDecision::KeepRunning {
                seconds_until_stop: None
            }
        );
    }
}
