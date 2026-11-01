// SPDX-License-Identifier: AGPL-3.0-only
//! Reserve declared per-role work before distributing spare shared allowance.
use super::*;
use crate::web_sessions::model::Snapshot;

#[derive(Clone, Copy)]
pub(super) struct Need {
    pub states: usize,
    pub interactions: usize,
    pub requests: usize,
    pub pages: usize,
}
pub(super) struct Plan {
    needs: Vec<Need>,
    pub metadata_error: Option<String>,
}
impl Plan {
    pub fn new(config: &Config, sessions: Result<Vec<Snapshot>, String>) -> Self {
        let metadata = usize::from(config.discover_robots) + usize::from(config.discover_sitemap);
        let controls = 2 * usize::from(config.soft404_checks);
        let pages = metadata + controls + 1;
        let mut needs = vec![Need {
            states: 1,
            interactions: 0,
            requests: pages,
            pages,
        }];
        let (sessions, metadata_error) = match sessions {
            Ok(sessions) => (sessions, None),
            Err(reason) => (vec![], Some(reason)),
        };
        for reference in &config.sessions {
            // Counts are immutable after creation. Reserve them even if the reference
            // is preparing or becomes unavailable; crawl access still enforces live scope.
            // Unused allowance is reclaimed from actual counters at the next phase.
            let session = sessions
                .iter()
                .find(|session| session.id == reference.id && session.role == reference.role);
            let steps = session.map_or(0, |session| session.browser_journey_steps);
            needs.push(Need {
                states: steps + 1,
                interactions: session.map_or(0, |session| session.browser_journey_interactions),
                requests: metadata
                    + 2 * controls
                    + session
                        .filter(|_| steps > 0)
                        .map_or(4, |session| session.browser_journey_min_requests),
                pages,
            });
        }
        Self {
            needs,
            metadata_error,
        }
    }
    /// If all known remaining work fits, preserve later minima. Otherwise retain bounded
    /// fair partial coverage; the engine reports which checkpoints could not run.
    pub fn share(&self, remaining: usize, index: usize, metric: fn(&Need) -> usize) -> usize {
        let needs = &self.needs[index..];
        let fair = remaining / needs.len();
        let own = metric(&needs[0]);
        let later: usize = needs[1..].iter().map(metric).sum();
        if remaining >= own + later {
            fair.max(own).min(remaining - later)
        } else {
            fair
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unequal_programs_keep_later_minima_and_reclaim_unused_allowance_without_increasing_it() {
        let plan = Plan {
            needs: vec![
                Need {
                    states: 1,
                    interactions: 0,
                    requests: 1,
                    pages: 1,
                },
                Need {
                    states: 7,
                    interactions: 6,
                    requests: 42,
                    pages: 1,
                },
                Need {
                    states: 2,
                    interactions: 1,
                    requests: 12,
                    pages: 1,
                },
                Need {
                    states: 6,
                    interactions: 5,
                    requests: 36,
                    pages: 1,
                },
            ],
            metadata_error: None,
        };
        for (total, metric) in [
            (16, (|need: &Need| need.states) as fn(&Need) -> usize),
            (12, |need: &Need| need.interactions),
            (91, |need: &Need| need.requests),
        ] {
            let mut left = total;
            for index in 0..plan.needs.len() {
                let share = plan.share(left, index, metric);
                let required = metric(&plan.needs[index]);
                assert!(share >= required && share <= left);
                left -= required;
            }
            assert_eq!(left, 0);
        }
        assert_eq!(plan.share(15, 0, |need| need.states), 3);
        assert_eq!(plan.share(0, 2, |need| need.interactions), 0);
        // A vanished/early-ended role consumes zero, so the next role can use its share.
        assert!(plan.share(16, 2, |need| need.states) >= 2);
    }
}
