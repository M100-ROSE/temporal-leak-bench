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

    /// Consulta a versão vigente em instante t
    pub fn version_at(&self, t: i128) -> Option<&Vintage> {
        // Implementação simplificada: encontra a última versão
        // com release_time <= t cuja valid_interval contém t
        let mut last: Option<&Vintage> = None;
        for v in &self.chain {
            if v.release_time <= t {
                // Verifica se t está dentro da valid_interval
                let contains = match &v.valid_interval {
                    Interval::Closed { lo, hi } => {
                        let tstamp = Ext::Finite(Stamp::new(t));
                        lo.cmp(&tstamp) != Ordering::Greater && hi.cmp(&tstamp) != Ordering::Less
                    }
                    _ => false,
                };
                if contains {
                    last = Some(v);
                }
            }
        }
        last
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
    }
}
