// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded RTT estimation and a read-only transport capability preview.
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Timing {
    srtt: Option<f64>,
    variation: f64,
    ceiling: f64,
    pub samples: u32,
    pub losses: u32,
}
impl Timing {
    pub fn new(ceiling: Duration) -> Self {
        Self {
            srtt: None,
            variation: 0.0,
            ceiling: ceiling.as_secs_f64() * 1000.0,
            samples: 0,
            losses: 0,
        }
    }
    pub fn timeout(&self) -> Duration {
        let millis = self
            .srtt
            .map_or(self.ceiling, |rtt| rtt + 4.0 * self.variation + 25.0);
        Duration::from_secs_f64(
            millis.clamp(self.ceiling.min(100.0), self.ceiling.max(1.0)) / 1000.0,
        )
    }
    pub fn reply(&mut self, elapsed: Duration, retransmitted: bool) {
        // Retransmitted probes cannot identify which transmission produced a reply.
        if retransmitted {
            return;
        }
        let measured = elapsed.as_secs_f64() * 1000.0;
        if let Some(previous) = self.srtt {
            self.variation = 0.75 * self.variation + 0.25 * (previous - measured).abs();
            self.srtt = Some(0.875 * previous + 0.125 * measured);
        } else {
            self.srtt = Some(measured);
            self.variation = measured / 2.0;
        }
        self.samples = self.samples.saturating_add(1);
    }
    pub fn loss(&mut self) {
        self.losses = self.losses.saturating_add(1);
        self.variation = (self.variation * 2.0).max(50.0).min(self.ceiling);
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Preflight {
    pub requested_mode: String,
    pub effective_mode: String,
    pub raw_tcp_available: bool,
    pub interface: String,
    pub warnings: Vec<String>,
}
pub fn preflight(settings: &crate::model::Settings, ipv6: bool) -> Preflight {
    let capability = crate::pcap_scan::capability();
    let available = capability.is_ok();
    let mut warnings = Vec::new();
    let effective = if settings.scan_mode == "socket" {
        "socket"
    } else if ipv6 {
        warnings.push(
            "IPv6 TCP discovery uses socket connections; raw IPv4 stack traits are unavailable"
                .into(),
        );
        "socket"
    } else if !available {
        warnings.push(capability.err().unwrap_or_default());
        "socket"
    } else if !settings.network_interface.is_empty() {
        // The raw sender currently chooses its route itself; never silently ignore a selected interface.
        warnings.push(
            "An explicit interface requires socket discovery to preserve interface binding".into(),
        );
        "socket"
    } else {
        "pcap"
    };
    Preflight {
        requested_mode: settings.scan_mode.clone(),
        effective_mode: effective.into(),
        raw_tcp_available: available,
        interface: settings.network_interface.clone(),
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn timing_adapts_but_keeps_ceiling_and_ignores_ambiguous_samples() {
        let mut t = Timing::new(Duration::from_millis(1000));
        assert_eq!(t.timeout().as_millis(), 1000);
        for _ in 0..20 {
            t.reply(Duration::from_millis(10), false);
        }
        assert!(t.timeout() <= Duration::from_millis(120));
        let prior = t.timeout();
        t.reply(Duration::from_secs(10), true);
        assert_eq!(prior, t.timeout());
        t.loss();
        assert!(t.timeout() > prior);
        assert!(t.timeout() <= Duration::from_millis(1000));
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Probe {
    pub state: String,
    pub reason: String,
    pub attempts: u8,
    pub rtt_ms: Option<f64>,
}
impl Probe {
    pub fn valid(&self) -> bool {
        [
            "open",
            "closed",
            "filtered",
            "unreachable",
            "no_response",
            "error",
        ]
        .contains(&self.state.as_str())
            && self.reason.len() <= 160
            && (1..=2).contains(&self.attempts)
            && self
                .rtt_ms
                .is_none_or(|rtt| rtt.is_finite() && (0.0..=3600000.0).contains(&rtt))
    }
}

pub mod admission;

pub mod live;

pub mod web_progress;
