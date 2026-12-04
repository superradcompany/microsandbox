//! Approved bandwidth and scheduling weight for one run. A missing CPU policy
//! must not introduce a controller requirement on an otherwise valid host.

use crate::AdmissionError;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Exact CPU controls; the guest vCPU topology is unrelated.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JailCpuBudget {
    quota: Option<(u64, u64)>,
    weight: Option<u32>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl JailCpuBudget {
    /// Convert positive millicores into an exact quota/period pair in microseconds.
    pub fn new(millicores: Option<u32>, weight: Option<u32>) -> Result<Self, AdmissionError> {
        if millicores == Some(0) || weight.is_some_and(|w| !(1..=10_000).contains(&w)) {
            return Err(AdmissionError::PlanPolicy);
        }
        let quota = millicores.map(|m| {
            // Linux requires a quota of at least 1ms. Use a longer period only
            // for small quotas rather than silently rounding them up to 10m.
            let period = if m < 10 { 1_000_000 } else { 100_000 };
            (u64::from(m) * period / 1000, period)
        });
        Ok(Self { quota, weight })
    }

    /// Exact cpu.max values, if required.
    pub fn quota(self) -> Option<(u64, u64)> {
        self.quota
    }

    /// Exact cpu.weight, if required.
    pub fn weight(self) -> Option<u32> {
        self.weight
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotas_are_exact_and_omission_is_not_a_cap() {
        assert_eq!(
            JailCpuBudget::new(None, None).unwrap(),
            JailCpuBudget::default()
        );
        for m in [1, 9, 10, 500, 1000, 2000, u32::MAX] {
            let (q, p) = JailCpuBudget::new(Some(m), None).unwrap().quota().unwrap();
            assert!(q >= 1000 && p <= 1_000_000);
            assert_eq!(q * 1000, u64::from(m) * p);
        }
        assert!(JailCpuBudget::new(Some(0), None).is_err());
        for w in [0, 10_001] {
            assert!(JailCpuBudget::new(None, Some(w)).is_err());
        }
        for w in [1, 100, 10_000] {
            assert_eq!(JailCpuBudget::new(None, Some(w)).unwrap().weight(), Some(w));
        }
    }
}
