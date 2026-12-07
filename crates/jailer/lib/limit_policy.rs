//! Host policy resolution. A resolved value is a decision, not proof that a
//! particular run successfully installed the corresponding kernel control.

use thiserror::Error;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Kernel-backed v1 settings with existing per-run enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JailLimit {
    /// Writable capacity of the private runtime /tmp mount, in MiB.
    ScratchMib,
    /// Number of tasks in the run cgroup, including threads.
    Tasks,
    /// Per-process file descriptor limit.
    OpenFiles,
    /// Host CPU bandwidth in thousandths of a CPU.
    CpuQuotaMillicores,
    /// CPU scheduling weight relative to siblings.
    CpuWeight,
}

/// Inclusive host bounds on a single resource.
#[derive(Debug, Clone, Copy)]
pub struct JailLimitRule {
    /// Optional operator floor in addition to the implementation floor.
    pub min: Option<u32>,
    /// Used only when the caller omitted the value.
    pub default: u32,
    /// Maximum request permitted by the operator.
    pub max: u32,
}

/// Preserve explicit choices even when they happen to equal the host default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedJailLimit {
    /// Supplied by the caller.
    Requested(u32),
    /// Selected by host policy.
    HostDefault(u32),
}

/// Distinguish invalid operator configuration from a rejected caller request.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum JailLimitError {
    /// The policy is inconsistent or the launcher cannot enforce its advertised range.
    #[error("{limit:?}: {detail}")]
    InvalidPolicy {
        /// Resource whose policy must be corrected.
        limit: JailLimit,
        /// Actionable explanation of why the configured range cannot be enforced.
        detail: String,
    },
    /// No automatic clamping: admission must return this rejection.
    #[error("{limit}: requested {requested}; permitted range {min}..={max}")]
    OutsideRange {
        /// Requested resource.
        limit: JailLimit,
        /// Exact requested value.
        requested: u32,
        /// Effective floor.
        min: u32,
        /// Host ceiling.
        max: u32,
    },
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl JailLimitRule {
    /// Existing scalar operator configuration grants no flexibility.
    pub fn fixed(value: u32) -> Self {
        Self {
            min: Some(value),
            default: value,
            max: value,
        }
    }

    /// Resolve before admission; no filesystem changes or resource allocation.
    pub fn resolve(
        self,
        limit: JailLimit,
        requested: Option<u32>,
        inherited_nofile: u64,
    ) -> Result<ResolvedJailLimit, JailLimitError> {
        let (floor, ceiling) = match limit {
            JailLimit::OpenFiles => (1024, inherited_nofile.min(u64::from(u32::MAX - 1))),
            // The launch plan rejects the unlimited sentinel for the task count.
            JailLimit::Tasks => (1, u64::from(u32::MAX - 1)),
            JailLimit::ScratchMib => (1, u64::from(u32::MAX)),
            JailLimit::CpuQuotaMillicores => (1, u64::from(u32::MAX)),
            JailLimit::CpuWeight => (1, 10_000),
        };
        let min = self.min.unwrap_or(floor);
        if min < floor {
            return Err(JailLimitError::InvalidPolicy {
                limit,
                detail: format!(
                    "configured min {min} is below the minimum supported floor {floor}"
                ),
            });
        }
        if min > self.default || self.default > self.max {
            return Err(JailLimitError::InvalidPolicy {
                limit,
                detail: format!(
                    "configured bounds min={min}, default={}, max={} must satisfy min <= default <= max",
                    self.default, self.max
                ),
            });
        }
        if u64::from(self.max) > ceiling {
            let detail = match limit {
                JailLimit::OpenFiles => format!(
                    "configured max {} exceeds process RLIMIT_NOFILE ceiling {ceiling} (raise LimitNOFILE= in the supervisor service or ulimit -n)",
                    self.max
                ),
                _ => format!(
                    "configured max {} exceeds maximum supported ceiling {ceiling}",
                    self.max
                ),
            };
            return Err(JailLimitError::InvalidPolicy { limit, detail });
        }
        match requested {
            Some(n) if !(min..=self.max).contains(&n) => Err(JailLimitError::OutsideRange {
                limit,
                requested: n,
                min,
                max: self.max,
            }),
            Some(n) => Ok(ResolvedJailLimit::Requested(n)),
            None => Ok(ResolvedJailLimit::HostDefault(self.default)),
        }
    }
}

impl ResolvedJailLimit {
    /// Numeric setting to install; callers can retain the enum to record its origin.
    pub fn value(self) -> u32 {
        match self {
            Self::Requested(n) | Self::HostDefault(n) => n,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl std::fmt::Display for JailLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ScratchMib => "runtime_scratch_mib",
            Self::Tasks => "max_tasks",
            Self::OpenFiles => "max_open_files",
            Self::CpuQuotaMillicores => "cpu_quota_millicores",
            Self::CpuWeight => "cpu_weight",
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inherited_default_and_explicit_equal_value_stay_distinct() {
        let r = JailLimitRule {
            min: None,
            default: 4096,
            max: 8192,
        };
        for (req, expected) in [
            (None, ResolvedJailLimit::HostDefault(4096)),
            (Some(4096), ResolvedJailLimit::Requested(4096)),
            (Some(8192), ResolvedJailLimit::Requested(8192)),
        ] {
            assert_eq!(r.resolve(JailLimit::OpenFiles, req, 8192), Ok(expected));
        }
        assert!(matches!(
            r.resolve(JailLimit::OpenFiles, Some(1023), 8192),
            Err(JailLimitError::OutsideRange { min: 1024, .. })
        ));
        let error = r.resolve(JailLimit::OpenFiles, None, 4096).unwrap_err();
        assert!(matches!(error, JailLimitError::InvalidPolicy { .. }));
        assert!(
            error.to_string().contains("RLIMIT_NOFILE ceiling 4096"),
            "{error}"
        );
    }

    #[test]
    fn reject_unknown_capacity_without_clamping_or_widening_fixed_policy() {
        let r = JailLimitRule {
            min: None,
            default: 96,
            max: 256,
        };
        assert!(matches!(
            r.resolve(JailLimit::ScratchMib, Some(320), 0),
            Err(JailLimitError::OutsideRange {
                requested: 320,
                max: 256,
                ..
            })
        ));
        let r = JailLimitRule::fixed(128);
        assert!(r.resolve(JailLimit::Tasks, Some(127), 0).is_err());
        assert!(r.resolve(JailLimit::Tasks, Some(129), 0).is_err());
    }

    #[test]
    fn invalid_operator_policy_is_rejected_even_for_valid_requests() {
        for r in [
            JailLimitRule {
                min: Some(0),
                default: 128,
                max: 256,
            },
            JailLimitRule {
                min: Some(256),
                default: 128,
                max: 512,
            },
            JailLimitRule {
                min: None,
                default: 128,
                max: 64,
            },
            JailLimitRule::fixed(u32::MAX),
        ] {
            assert!(matches!(
                r.resolve(JailLimit::Tasks, Some(128), 0),
                Err(JailLimitError::InvalidPolicy { .. })
            ));
        }
    }
}
