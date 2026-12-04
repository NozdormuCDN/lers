use lers_proto::{Authorization, Challenge, ChallengeStatus, ChallengeType, SubjectId};
use lers_solver::{ChallengeSolver, DynChallengeSolver};

/// Challenge solvers for [`Issuer`](crate::Issuer), in order of preference.
///
/// For each authorization the issuer uses the first solver whose challenge type the CA offers and
/// which may validate the identifier:
///
/// - wildcard identifiers only with `dns-01` (CA/Browser Forum Baseline Requirements §3.2.2.4);
/// - IP address identifiers never with `dns-01` (RFC 8738 §7).
///
/// ```
/// # use lers_core::SolverSet;
/// # use lers_solver::{CleanupReaper, Http01Responder, Http01Solver, ReaperOptions};
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() {
/// let reaper = CleanupReaper::spawn(ReaperOptions::default());
/// let responder = Http01Responder::new();
/// let solvers = SolverSet::new().with_solver(Http01Solver::new(&responder, reaper));
/// assert!(!solvers.is_empty());
/// # }
/// ```
#[derive(Clone, Debug, Default)]
pub struct SolverSet {
    solvers: Vec<DynChallengeSolver>,
}

impl SolverSet {
    /// Creates an empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a solver after the ones already in the set.
    #[must_use]
    pub fn with_solver(mut self, solver: impl ChallengeSolver + 'static) -> Self {
        self.push(solver);
        self
    }

    /// Adds a solver after the ones already in the set.
    pub fn push(&mut self, solver: impl ChallengeSolver + 'static) {
        self.solvers.push(DynChallengeSolver::new(solver));
    }

    /// Returns whether the set has no solver.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.solvers.is_empty()
    }

    /// Returns the challenge types of the solvers, in order of preference.
    pub fn challenge_types(&self) -> impl Iterator<Item = ChallengeType> + use<'_> {
        self.solvers.iter().map(ChallengeSolver::challenge_type)
    }

    /// Picks the preferred solver and the matching challenge for a pending authorization.
    pub(crate) fn select<'set, 'authz>(
        &'set self,
        authorization: &'authz Authorization,
    ) -> Option<(&'set DynChallengeSolver, &'authz Challenge)> {
        self.solvers.iter().find_map(|solver| {
            let kind = solver.challenge_type();
            if !permits(&kind, &authorization.identifier, authorization.wildcard) {
                return None;
            }
            authorization
                .challenges
                .iter()
                .find(|challenge| {
                    challenge.kind == kind
                        && challenge.token.is_some()
                        && challenge.status != ChallengeStatus::Invalid
                })
                .map(|challenge| (solver, challenge))
        })
    }
}

/// Returns whether a challenge type may validate an identifier.
///
/// Challenge types this version does not know are left to the CA and the solver.
fn permits(kind: &ChallengeType, identifier: &SubjectId, wildcard: bool) -> bool {
    match kind {
        ChallengeType::Dns01 => identifier.as_dns().is_some(),
        ChallengeType::Http01 | ChallengeType::TlsAlpn01 => !wildcard,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use std::{future, slice};

    use lers_solver::{ChallengeContext, ChallengeLease, SolverError};
    use serde_json::{Value, json};

    use super::*;

    /// Solver that only reports its challenge type.
    struct StubSolver(ChallengeType);

    impl ChallengeSolver for StubSolver {
        fn challenge_type(&self) -> ChallengeType {
            self.0.clone()
        }

        fn present(
            &self,
            _: &ChallengeContext,
        ) -> impl Future<Output = Result<ChallengeLease, SolverError>> + Send {
            // Selection never sets up a challenge.
            future::pending()
        }
    }

    fn set(kinds: &[ChallengeType]) -> SolverSet {
        kinds.iter().fold(SolverSet::new(), |set, kind| {
            set.with_solver(StubSolver(kind.clone()))
        })
    }

    fn authorization(identifier: &Value, wildcard: bool, offered: &[&str]) -> Authorization {
        let challenges: Vec<_> = offered
            .iter()
            .map(|kind| {
                json!({
                    "type": kind,
                    "url": format!("https://ca.test/chall/{kind}"),
                    "status": "pending",
                    "token": "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA"
                })
            })
            .collect();
        serde_json::from_value(json!({
            "identifier": identifier,
            "status": "pending",
            "challenges": challenges,
            "wildcard": wildcard
        }))
        .unwrap()
    }

    fn dns(name: &str) -> Value {
        json!({ "type": "dns", "value": name })
    }

    fn selected(set: &SolverSet, authorization: &Authorization) -> Option<ChallengeType> {
        set.select(authorization).map(|(solver, challenge)| {
            assert_eq!(solver.challenge_type(), challenge.kind);
            challenge.kind.clone()
        })
    }

    const ALL: [ChallengeType; 3] = [
        ChallengeType::Http01,
        ChallengeType::TlsAlpn01,
        ChallengeType::Dns01,
    ];

    #[test]
    fn prefers_solvers_in_insertion_order() {
        let set = set(&ALL);
        let all = authorization(
            &dns("example.com"),
            false,
            &["dns-01", "tls-alpn-01", "http-01"],
        );
        assert_eq!(selected(&set, &all), Some(ChallengeType::Http01));
        let no_http = authorization(&dns("example.com"), false, &["dns-01", "tls-alpn-01"]);
        assert_eq!(selected(&set, &no_http), Some(ChallengeType::TlsAlpn01));
        assert_eq!(
            set.challenge_types().collect::<Vec<_>>(),
            ALL,
            "challenge types must come back in order of preference"
        );
    }

    #[test]
    fn wildcards_only_use_dns01() {
        let set = set(&ALL);
        let wildcard = authorization(&dns("example.com"), true, &["http-01", "dns-01"]);
        assert_eq!(selected(&set, &wildcard), Some(ChallengeType::Dns01));
        let without_dns = authorization(&dns("example.com"), true, &["http-01", "tls-alpn-01"]);
        assert_eq!(selected(&set, &without_dns), None);
    }

    #[test]
    fn ip_addresses_never_use_dns01() {
        let ip = authorization(
            &json!({ "type": "ip", "value": "192.0.2.1" }),
            false,
            &["dns-01"],
        );
        assert_eq!(selected(&set(&[ChallengeType::Dns01]), &ip), None);
    }

    #[test]
    fn skips_invalid_challenges_and_challenges_without_a_token() {
        let mut authorization = authorization(&dns("example.com"), false, &["http-01", "dns-01"]);
        authorization.challenges[0].status = ChallengeStatus::Invalid;
        authorization.challenges[1].token = None;
        assert_eq!(selected(&set(&ALL), &authorization), None);
    }

    #[test]
    fn unknown_challenge_types_are_left_to_the_ca() {
        let custom = ChallengeType::from("custom-01".to_owned());
        let wildcard = authorization(&dns("example.com"), true, &["custom-01"]);
        assert_eq!(
            selected(&set(slice::from_ref(&custom)), &wildcard),
            Some(custom)
        );
    }
}
