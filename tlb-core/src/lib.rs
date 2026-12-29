use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Stamp(pub i128);

impl Stamp {
    pub const fn new(nanos: i128) -> Self {
        Self(nanos)
    }
    pub const fn epoch() -> Self {
        Self(0)
    }
    pub const fn day(n: i64) -> Self {
        Self(n as i128 * 86_400_000_000_000)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Ext {
    NegInf,
    Finite(Stamp),
    PosInf,
}

impl Ext {
    #[allow(clippy::should_implement_trait)]
    pub fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Ext::NegInf, Ext::NegInf) => Ordering::Equal,
            (Ext::NegInf, _) => Ordering::Less,
            (_, Ext::NegInf) => Ordering::Greater,
            (Ext::PosInf, Ext::PosInf) => Ordering::Equal,
            (Ext::PosInf, _) => Ordering::Greater,
            (_, Ext::PosInf) => Ordering::Less,
            (Ext::Finite(a), Ext::Finite(b)) => a.cmp(b),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Interval {
    Unknown,
    Never,
    Always,
    Closed { lo: Ext, hi: Ext },
}

impl Interval {
    pub fn unknown() -> Self {
        Self::Unknown
    }
    pub fn never() -> Self {
        Self::Never
    }
    pub fn always() -> Self {
        Self::Always
    }
    pub fn point(t: Stamp) -> Self {
        Self::Closed {
            lo: Ext::Finite(t),
            hi: Ext::Finite(t),
        }
    }
    pub fn closed(lo: Ext, hi: Ext) -> Self {
        match lo.cmp(&hi) {
            Ordering::Less | Ordering::Equal => Self::Closed { lo, hi },
            Ordering::Greater => Self::Unknown,
        }
    }
    pub fn lo(&self) -> Ext {
        match self {
            Self::Always => Ext::NegInf,
            Self::Never => Ext::NegInf,
            Self::Unknown => Ext::PosInf,
            Self::Closed { lo, .. } => *lo,
        }
    }
    pub fn hi(&self) -> Ext {
        match self {
            Self::Always => Ext::NegInf,
            Self::Never => Ext::PosInf,
            Self::Unknown => Ext::PosInf,
            Self::Closed { hi, .. } => *hi,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Verdict {
    CertifiedSafe,
    Violation,
    Indeterminate,
    StructuralProof,
}

impl std::fmt::Display for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Verdict::CertifiedSafe => write!(f, "PASS"),
            Verdict::Violation => write!(f, "FAIL"),
            Verdict::Indeterminate => write!(f, "IND"),
            Verdict::StructuralProof => write!(f, "PROOF"),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Vintage {
    pub release_time: i128, // r_k
    pub valid_interval: Interval,
    pub value: String,
}

#[derive(Clone, Debug)]
pub struct VintageChain {
    pub chain: Vec<Vintage>,
}

impl VintageChain {
    pub fn new() -> Self {
        Self { chain: Vec::new() }
    }

    pub fn add(&mut self, vintage: Vintage) {
        self.chain.push(vintage);
    }

    /// Retorna as revisões declaradas, na ordem em que foram inseridas.
    pub fn revisions(&self) -> &[Vintage] {
        &self.chain
    }

    /// Consulta a versão vigente no instante `t`.
    ///
    /// Semântica: entre as revisões já liberadas (`release_time <= t`) cujo
    /// `valid_interval` (fechado) contém `t`, retorna o máximo por
    /// `(release_time, value)` — ou seja, a revisão mais recente publicada até
    /// `t`, com desempate determinístico pelo maior `value` lexicográfico em
    /// caso de mesmo `release_time`, independentemente da ordem de inserção.
    pub fn version_at(&self, t: i128) -> Option<&Vintage> {
        let mut best: Option<&Vintage> = None;
        for v in &self.chain {
            if v.release_time > t {
                continue;
            }
            let contains = match &v.valid_interval {
                Interval::Closed { lo, hi } => {
                    let tstamp = Ext::Finite(Stamp::new(t));
                    lo.cmp(&tstamp) != Ordering::Greater && hi.cmp(&tstamp) != Ordering::Less
                }
                _ => false,
            };
            if !contains {
                continue;
            }
            let better = match best {
                None => true,
                Some(cur) => {
                    v.release_time > cur.release_time
                        || (v.release_time == cur.release_time && v.value > cur.value)
                }
            };
            if better {
                best = Some(v);
            }
        }
        best
    }

    /// Verifica se a cadeia está completa para o instante t
    pub fn is_complete(&self, t: i128) -> bool {
        self.version_at(t).is_some()
    }
}

impl Default for VintageChain {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub class: String,
    pub verdict: Verdict,
    #[serde(default)]
    pub decision_id: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_interval_accepts_equal_bounds() {
        let t = Stamp::new(5);
        let iv = Interval::closed(Ext::Finite(t), Ext::Finite(t));
        assert!(matches!(iv, Interval::Closed { .. }));
    }

    #[test]
    fn point_interval() {
        let iv = Interval::point(Stamp::new(10));
        assert_eq!(iv.lo(), Ext::Finite(Stamp::new(10)));
        assert_eq!(iv.hi(), Ext::Finite(Stamp::new(10)));
    }

    #[test]
    fn ext_order() {
        assert_eq!(
            Ext::NegInf.cmp(&Ext::Finite(Stamp::new(0))),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            Ext::Finite(Stamp::new(1)).cmp(&Ext::PosInf),
            std::cmp::Ordering::Less
        );
        assert_eq!(Ext::NegInf.cmp(&Ext::NegInf), std::cmp::Ordering::Equal);
        assert_eq!(Ext::PosInf.cmp(&Ext::PosInf), std::cmp::Ordering::Equal);
        assert_eq!(
            Ext::PosInf.cmp(&Ext::Finite(Stamp::new(1))),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            Ext::Finite(Stamp::new(1)).cmp(&Ext::NegInf),
            std::cmp::Ordering::Greater
        );
    }

    #[test]
    fn verdict_display_matches_contract() {
        assert_eq!(Verdict::CertifiedSafe.to_string(), "PASS");
        assert_eq!(Verdict::Violation.to_string(), "FAIL");
        assert_eq!(Verdict::Indeterminate.to_string(), "IND");
        assert_eq!(Verdict::StructuralProof.to_string(), "PROOF");
    }

    #[test]
    fn interval_helpers_cover_all_variants() {
        assert_eq!(Interval::always().lo(), Ext::NegInf);
        assert_eq!(Interval::always().hi(), Ext::NegInf);
        assert_eq!(Interval::never().lo(), Ext::NegInf);
        assert_eq!(Interval::never().hi(), Ext::PosInf);
        assert_eq!(Interval::unknown().lo(), Ext::PosInf);
        assert_eq!(Interval::unknown().hi(), Ext::PosInf);

        let inverted = Interval::closed(Ext::Finite(Stamp::new(10)), Ext::Finite(Stamp::new(5)));
        assert_eq!(inverted, Interval::Unknown);
    }

    #[test]
    fn stamp_constructors() {
        assert_eq!(Stamp::epoch().0, 0);
        assert_eq!(Stamp::day(1).0, 86_400_000_000_000);
        assert_eq!(Stamp::new(7).0, 7);
    }

    #[test]
    fn vintage_chain_empty_chain_is_never_complete() {
        let chain = VintageChain::new();
        assert!(chain.version_at(0).is_none());
        assert!(!chain.is_complete(0));
    }

    #[test]
    fn vintage_chain_respects_release_time_and_valid_interval() {
        let mut chain = VintageChain::new();
        chain.add(Vintage {
            release_time: 10,
            valid_interval: Interval::closed(
                Ext::Finite(Stamp::new(5)),
                Ext::Finite(Stamp::new(15)),
            ),
            value: "a".into(),
        });

        // Not released yet at t=9.
        assert!(chain.version_at(9).is_none());
        // Released and valid at t=10 and t=15.
        assert_eq!(chain.version_at(10).unwrap().value, "a");
        assert_eq!(chain.version_at(15).unwrap().value, "a");
        assert!(chain.is_complete(15));
        // Outside the valid interval.
        assert!(chain.version_at(16).is_none());
        assert!(!chain.is_complete(4));
    }

    #[test]
    fn vintage_chain_returns_latest_released_matching_revision() {
        let mut chain = VintageChain::new();
        chain.add(Vintage {
            release_time: 5,
            valid_interval: Interval::closed(Ext::NegInf, Ext::PosInf),
            value: "v1".into(),
        });
        chain.add(Vintage {
            release_time: 20,
            valid_interval: Interval::closed(Ext::NegInf, Ext::PosInf),
            value: "v2".into(),
        });

        assert_eq!(chain.version_at(10).unwrap().value, "v1");
        assert_eq!(chain.version_at(25).unwrap().value, "v2");
    }

    #[test]
    fn vintage_chain_version_at_uses_max_release_time_even_out_of_order() {
        let mut chain = VintageChain::new();
        // Inserted in reverse release order on purpose: release 20 before release 5.
        chain.add(Vintage {
            release_time: 20,
            valid_interval: Interval::closed(Ext::NegInf, Ext::PosInf),
            value: "v20".into(),
        });
        chain.add(Vintage {
            release_time: 5,
            valid_interval: Interval::closed(Ext::NegInf, Ext::PosInf),
            value: "v5".into(),
        });

        // At t=25 both revisions cover t and are released; the latest release wins.
        assert_eq!(chain.version_at(25).unwrap().value, "v20");
        // At t=10 only release 5 is available.
        assert_eq!(chain.version_at(10).unwrap().value, "v5");

        // revisions() exposes the inserted slice in insertion order.
        let revisions = chain.revisions();
        assert_eq!(revisions.len(), 2);
        assert_eq!(revisions[0].release_time, 20);
        assert_eq!(revisions[0].value, "v20");
        assert_eq!(revisions[1].release_time, 5);
        assert_eq!(revisions[1].value, "v5");
        assert_eq!(VintageChain::new().revisions().len(), 0);
    }

    #[test]
    fn vintage_chain_version_at_tiebreak_is_order_independent() {
        let make = |first: &str, second: &str| {
            let mut chain = VintageChain::new();
            for value in [first, second] {
                chain.add(Vintage {
                    release_time: 10,
                    valid_interval: Interval::closed(Ext::NegInf, Ext::PosInf),
                    value: value.to_string(),
                });
            }
            chain
        };

        let ab = make("a", "b");
        let ba = make("b", "a");
        assert_eq!(ab.version_at(10).unwrap().value, "b");
        assert_eq!(ba.version_at(10).unwrap().value, "b");
    }

    #[test]
    fn vintage_chain_non_closed_interval_never_matches() {
        let mut chain = VintageChain::new();
        chain.add(Vintage {
            release_time: 0,
            valid_interval: Interval::Always,
            value: "w".into(),
        });
        assert!(chain.version_at(0).is_none());
    }

    #[test]
    fn finding_serde_roundtrip_uses_verdict_names() {
        let finding = Finding {
            class: "L5".into(),
            verdict: Verdict::StructuralProof,
            decision_id: Some("d1".into()),
        };
        let json = serde_json::to_string(&finding).unwrap();
        assert!(json.contains("\"StructuralProof\""));
        assert!(json.contains("\"L5\""));
        let back: Finding = serde_json::from_str(&json).unwrap();
        assert_eq!(back, finding);

        // decision_id is optional when absent.
        let minimal: Finding =
            serde_json::from_str(r#"{"class":"L1","verdict":"Violation"}"#).unwrap();
        assert!(minimal.decision_id.is_none());
        assert_eq!(minimal.verdict, Verdict::Violation);

        // Unknown fields are rejected.
        assert!(serde_json::from_str::<Finding>(
            r#"{"class":"L1","verdict":"Violation","extra":true}"#
        )
        .is_err());
    }
}
