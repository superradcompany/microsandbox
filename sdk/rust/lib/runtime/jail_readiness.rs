//! Instance-scoped proof that the configured host can prepare the enforcing launch route.
//! This never authorizes a weaker launch: every admitted VM still repeats exact resource checks.

use crate::{MicrosandboxError, MicrosandboxResult, context::LocalContext};

#[cfg(target_os = "linux")]
use std::{
    fs::File,
    io::{self, Read},
    os::{
        fd::{AsFd, AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    path::PathBuf,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Opaque enforcing-route readiness. Only host validation can construct this proof; a requested
/// profile, a test flag or a successfully decoded jail plan cannot manufacture it.
#[doc(hidden)]
pub struct SupervisorJailerReadiness {
    #[cfg(target_os = "linux")]
    parent: File,
    #[cfg(target_os = "linux")]
    local: LocalContext,
    #[cfg(target_os = "linux")]
    parent_path: PathBuf,
    #[cfg(target_os = "linux")]
    policy: crate::config::JailerConfig,
    #[cfg(target_os = "linux")]
    _bundle: super::jail_bundle::PreparedBundle,
    #[cfg(not(target_os = "linux"))]
    _unavailable: std::convert::Infallible,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LocalContext {
    /// Qualify only an explicitly configured jailer, independently of supervisor discovery.
    /// This may publish content-addressed immutable bundle objects and create/remove one empty
    /// test leaf under the operator's delegated cgroup, but never changes ancestor controllers.
    #[doc(hidden)]
    pub async fn prepare_supervisor_jailer(
        &self,
    ) -> MicrosandboxResult<Option<SupervisorJailerReadiness>> {
        if self.config().supervisor.jailer.is_none() {
            return Ok(None);
        }
        #[cfg(not(target_os = "linux"))]
        return Err(MicrosandboxError::InvalidConfig(
            "linux-jail-v1 requires Linux; the configured jailer is unavailable".into(),
        ));
        #[cfg(target_os = "linux")]
        {
            let local = self.clone();
            tokio::task::spawn_blocking(move || prepare(local))
                .await
                .map_err(|error| MicrosandboxError::Runtime(format!("jailer readiness: {error}")))?
                .map(Some)
                .map_err(|error| {
                    MicrosandboxError::InvalidConfig(format!(
                        "linux-jail-v1 prerequisites are unavailable: {error}"
                    ))
                })
        }
    }
}

impl SupervisorJailerReadiness {
    /// Whether the pinned jailed runtime companion supports managed per-sandbox TLS CAs.
    pub fn supports_managed_tls_ca(&self) -> bool {
        #[cfg(not(target_os = "linux"))]
        match self._unavailable {}
        #[cfg(all(target_os = "linux", feature = "net"))]
        {
            self._bundle.supports_managed_tls_ca
        }
        #[cfg(all(target_os = "linux", not(feature = "net")))]
        {
            false
        }
    }

    /// Check the caller's sparse request against the same operator policy as launch.
    pub fn validate_request(
        &self,
        request: microsandbox_protocol::supervisor::JailLimitRequest,
    ) -> MicrosandboxResult<()> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = request;
            match self._unavailable {}
        }
        #[cfg(target_os = "linux")]
        {
            self.revalidate()?;
            resolve_limits(&self.policy, request)
                .map(|_| ())
                .map_err(|e| MicrosandboxError::InvalidConfig(e.to_string()))
        }
    }
    /// Whether a host default or requested value requires the storage proof.
    pub fn needs_disk_proof(
        &self,
        req: microsandbox_protocol::supervisor::JailLimitRequest,
    ) -> MicrosandboxResult<bool> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = req;
            match self._unavailable {}
        }
        #[cfg(target_os = "linux")]
        {
            let limits = resolve_limits(&self.policy, req)?;
            Ok(limits.disk_read_bytes_per_sec.is_some() || limits.disk_read_iops.is_some())
        }
    }

    /// Resolve the actual restore configuration (including inherited mounts) before reservation.
    /// Preparation here reads metadata; it does not extract payloads or start a VM.
    pub async fn check_disk_layout(
        &self,
        cfg: crate::SandboxConfig,
        name: &str,
        req: microsandbox_protocol::supervisor::JailLimitRequest,
    ) -> MicrosandboxResult<()> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (cfg, name, req);
            match self._unavailable {}
        }
        #[cfg(target_os = "linux")]
        {
            let mut cfg = cfg;
            let _ = resolve_limits(&self.policy, req)?;
            if let Some(reference) = cfg.snapshot_reference.clone() {
                self.local
                    .prepare_local_restore(self.local.clone().into(), &mut cfg, reference)
                    .await?;
            }
            let dev = super::jail_io::DiskDevice::for_file(&self._bundle.stage1)?;
            for member in &self._bundle.members {
                dev.verify(&member.file)?;
            }
            dev.validate_layout(self.local.config(), &cfg, name)?;
            if !read_control(&self.parent, c"cgroup.subtree_control")?
                .split_ascii_whitespace()
                .any(|c| c == "io")
            {
                return Err(MicrosandboxError::InvalidConfig(
                    "disk caps require delegated io controller".into(),
                ));
            }
            Ok(())
        }
    }
    /// Admission and discovery recheck the same retained delegation. Bundle content is already
    /// immutable and pinned; per-launch compilation independently verifies the selected closure.
    #[doc(hidden)]
    pub fn revalidate(&self) -> MicrosandboxResult<()> {
        #[cfg(not(target_os = "linux"))]
        match self._unavailable {}
        #[cfg(target_os = "linux")]
        {
            let result = (|| -> io::Result<()> {
                let current = super::jail::open_resource(&self.parent_path, false, false)?;
                let expected = self.parent.metadata()?;
                let actual = current.metadata()?;
                if (actual.dev(), actual.ino()) != (expected.dev(), expected.ino()) {
                    return Err(io::Error::other("delegated cgroup identity changed"));
                }
                validate_parent(&current, requires_cpu_controller(&self.policy))
            })();
            result.map_err(|error| {
                MicrosandboxError::InvalidConfig(format!(
                    "linux-jail-v1 prerequisites changed: {error}"
                ))
            })
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

#[cfg(target_os = "linux")]
pub(super) struct RunLimits {
    pub(super) tasks: u32,
    pub(super) open_files: u32,
    pub(super) scratch_mib: u32,
    pub(super) cpu: microsandbox_jailer::JailCpuBudget,
    pub(super) disk_read_bytes_per_sec: Option<u64>,
    pub(super) disk_read_iops: Option<u64>,
}

#[cfg(target_os = "linux")]
pub(super) fn resolve_limits(
    policy: &crate::config::JailerConfig,
    req: microsandbox_protocol::supervisor::JailLimitRequest,
) -> io::Result<RunLimits> {
    use microsandbox_jailer::{JailCpuBudget, JailLimit, JailLimitRule};

    if policy.memory_overhead_mib == 0 {
        return Err(io::Error::other("jailer requires nonzero memory overhead"));
    }
    let mut inherited = std::mem::MaybeUninit::<libc::rlimit>::uninit();
    // The runtime drops privilege before activation; an impossible hard-limit increase is
    // a known missing prerequisite, not a reason to admit work and try an ordinary launch.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, inherited.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let nofile = unsafe { inherited.assume_init() }.rlim_max;
    let resolve = |kind, rule: crate::config::JailLimitRange, req| {
        JailLimitRule {
            min: rule.min,
            default: rule.default,
            max: rule.max,
        }
        .resolve(kind, req, nofile)
        .map(|v| v.value())
        .map_err(io::Error::other)
    };
    let optional = |kind, rule, req: Option<u32>| match (rule, req) {
        (Some(rule), req) => resolve(kind, rule, req).map(Some),
        (None, None) => Ok(None),
        (None, Some(_)) => Err(io::Error::other(format!(
            "{kind:?} is not enabled by host policy"
        ))),
    };
    let rules = &policy.limits;
    let disk_rate = |key: &str,
                     rule: Option<crate::config::JailIoRange>,
                     requested: Option<u64>,
                     ceiling: u64| {
        let Some(rule) = rule else {
            return if requested.is_some() {
                Err(io::Error::other(format!(
                    "{key} is not enabled by host policy"
                )))
            } else {
                Ok(None)
            };
        };
        let min = rule.min.unwrap_or(1);
        if min == 0
            || min > rule.max
            || rule.max > ceiling
            || rule
                .default
                .is_some_and(|default| !(min..=rule.max).contains(&default))
        {
            return Err(io::Error::other(format!(
                "{key}: host range or default cannot be enforced"
            )));
        }
        let Some(n) = requested.or(rule.default) else {
            return Ok(None);
        };
        if !(min..=rule.max).contains(&n) {
            return Err(io::Error::other(format!(
                "{key}: requested {n}; permitted range {min}..={}",
                rule.max
            )));
        }
        Ok(Some(n))
    };
    Ok(RunLimits {
        disk_read_bytes_per_sec: disk_rate(
            "disk_read_bytes_per_sec",
            rules.disk_read_bytes_per_sec,
            req.disk_read_bytes_per_sec,
            u64::MAX - 1,
        )?,
        disk_read_iops: disk_rate(
            "disk_read_iops",
            rules.disk_read_iops,
            req.disk_read_iops,
            u64::from(u32::MAX - 1),
        )?,
        tasks: resolve(JailLimit::Tasks, rules.max_tasks, req.max_tasks)?,
        open_files: resolve(
            JailLimit::OpenFiles,
            rules.max_open_files,
            req.max_open_files,
        )?,
        scratch_mib: resolve(
            JailLimit::ScratchMib,
            rules.runtime_scratch_mib,
            req.runtime_scratch_mib,
        )?,
        cpu: JailCpuBudget::new(
            optional(
                JailLimit::CpuQuotaMillicores,
                rules.cpu_quota_millicores,
                req.cpu_quota_millicores,
            )?,
            optional(JailLimit::CpuWeight, rules.cpu_weight, req.cpu_weight)?,
        )
        .map_err(io::Error::other)?,
    })
}

#[cfg(target_os = "linux")]
fn validate_limits(policy: &crate::config::JailerConfig) -> io::Result<()> {
    resolve_limits(policy, Default::default()).map(|_| ())
}

#[cfg(target_os = "linux")]
fn prepare(local: LocalContext) -> io::Result<SupervisorJailerReadiness> {
    let config = local.config();
    let policy = config
        .supervisor
        .jailer
        .as_ref()
        .expect("configuration checked");
    validate_limits(policy)?;
    // Admission checks the actual launcher domain (both namespace roles) and the pinned,
    // role-matched executable pair. Each launch independently requires its own boot receipt.
    let parent = super::jail::open_resource(&policy.cgroup_parent, false, false).map_err(|err| {
        let hint = if err.kind() == io::ErrorKind::NotFound {
            " (verify the delegated cgroup directory exists and the supervisor runs inside that systemd unit)"
        } else {
            ""
        };
        io::Error::new(
            err.kind(),
            format!(
                "cgroup_parent '{}': {err}{hint}",
                policy.cgroup_parent.display()
            ),
        )
    })?;
    validate_parent(&parent, requires_cpu_controller(policy))?;
    let runtime = crate::setup::resolve_runtime(config).map_err(io::Error::other)?;
    let agent =
        microsandbox_filesystem::agentd::AgentdPayload::resolve_from(config.paths.agentd.clone())
            .map_err(io::Error::other)?;
    let stage1 = policy
        .executable
        .clone()
        .unwrap_or_else(|| runtime.msb_path.with_file_name("msb-jailer"));
    let bundle = super::jail_bundle::prepare_bundle(
        &policy
            .bundle_directory
            .clone()
            .unwrap_or_else(|| config.home().join("bundles/jailer")),
        &runtime.libkrunfw_path,
        &stage1,
        agent.as_bytes(),
        env!("CARGO_PKG_VERSION"),
    )
    .map_err(|err| io::Error::new(err.kind(), format!("immutable launcher bundle: {err}")))?;
    probe_delegation(&parent, policy, &bundle.stage1).map_err(|err| {
        let message = err.to_string();
        let hint = if err.kind() == io::ErrorKind::PermissionDenied
            || matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES))
            || message.contains("jailer readiness child did not complete")
        {
            " (on Ubuntu 24.04+, install an AppArmor profile granting userns to msb and ensure the supervisor runs in a systemd service with Delegate=yes)"
        } else {
            ""
        };
        io::Error::new(
            err.kind(),
            format!("delegated namespace entry probe: {err}{hint}"),
        )
    })?;
    Ok(SupervisorJailerReadiness {
        parent,
        parent_path: policy.cgroup_parent.clone(),
        policy: policy.clone(),
        _bundle: bundle,
        local,
    })
}

#[cfg(target_os = "linux")]
fn read_control(parent: &File, name: &std::ffi::CStr) -> io::Result<String> {
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let mut value = String::new();
    file.take(4097).read_to_string(&mut value)?;
    if value.len() > 4096 {
        return Err(io::Error::other("cgroup observation exceeds bound"));
    }
    Ok(value)
}

#[cfg(target_os = "linux")]
fn requires_cpu_controller(policy: &crate::config::JailerConfig) -> bool {
    policy.limits.cpu_weight.is_some() || policy.limits.cpu_quota_millicores.is_some()
}

#[cfg(target_os = "linux")]
fn validate_parent(parent: &File, requires_cpu: bool) -> io::Result<()> {
    let metadata = parent.metadata()?;
    let mut fs = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(parent.as_raw_fd(), fs.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[allow(clippy::unnecessary_cast)]
    let kind = unsafe { fs.assume_init() }.f_type as u64;
    if kind != 0x6367_7270
        || !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
        || read_control(parent, c"cgroup.type")?.trim() != "domain"
    {
        return Err(io::Error::other(
            "jailer requires an owner-controlled cgroup-v2 domain",
        ));
    }
    let controllers = read_control(parent, c"cgroup.subtree_control")?;
    // A controller can be withdrawn after initial readiness. Reject before
    // admission instead of trusting an earlier probe until the next launch.
    if requires_cpu && !controllers.split_whitespace().any(|value| value == "cpu") {
        return Err(io::Error::other(
            "delegated cgroup requires the enabled cpu controller",
        ));
    }
    if !["memory", "pids"].iter().all(|required| {
        controllers
            .split_whitespace()
            .any(|value| value == *required)
    }) {
        return Err(io::Error::other(
            "delegated cgroup requires enabled memory and pids controllers",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn probe_delegation(
    parent: &File,
    policy: &crate::config::JailerConfig,
    stage1: &File,
) -> io::Result<()> {
    let name =
        std::ffi::CString::new(format!("msb-readiness-{:032x}", rand::random::<u128>())).unwrap();
    if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // Only short-lived entry probes populate the leaf. Remove only this child through the retained
    // parent, including failures partway through controller configuration; no recursive cleanup.
    let result = (|| -> io::Result<()> {
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let directory = unsafe { File::from_raw_fd(fd) };
        let limits = resolve_limits(policy, Default::default())?;
        let group = microsandbox_jailer::RunCgroup::configure_empty_with_cpu(
            directory.as_fd().try_clone_to_owned()?,
            microsandbox_jailer::CgroupLimits {
                memory_bytes: (u64::from(policy.memory_overhead_mib) + 1) << 20,
                swap_bytes: 0,
                tasks: limits.tasks,
            },
            limits.cpu,
        )
        .map_err(io::Error::other)?;
        let read_caps = [
            limits.disk_read_bytes_per_sec,
            None,
            limits.disk_read_iops,
            None,
        ];
        let group = if read_caps.iter().any(Option::is_some) {
            let dev = super::jail_io::DiskDevice::for_file(stage1)?;
            group
                .with_disk_limits((dev.0, dev.1), read_caps)
                .map_err(io::Error::other)?
        } else {
            group
        };
        microsandbox_jailer::check_namespace_readiness(&group, stage1)
    })();
    let cleanup = unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) };
    result?;
    if cleanup != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn read_io_caps_respect_optional_defaults_and_bounds() {
        use microsandbox_protocol::supervisor::JailLimitRequest;
        let mut policy: crate::config::JailerConfig = serde_json::from_value(serde_json::json!({
            "cgroup_parent":"/unused", "memory_overhead_mib":768, "limits":{
                "runtime_scratch_mib":{"default":96,"max":256},
                "max_tasks":{"default":256,"max":512},
                "max_open_files":{"default":1024,"max":4096}}
        }))
        .unwrap();
        assert!(
            resolve_limits(
                &policy,
                JailLimitRequest {
                    disk_read_bytes_per_sec: Some(4096),
                    ..Default::default()
                }
            )
            .is_err()
        );
        policy.limits.disk_read_bytes_per_sec = Some(
            serde_json::from_value(serde_json::json!({
                "max": 8192
            }))
            .unwrap(),
        );
        let resolved = resolve_limits(&policy, JailLimitRequest::default()).unwrap();
        assert_eq!(resolved.disk_read_bytes_per_sec, None);
        let resolved = resolve_limits(
            &policy,
            JailLimitRequest {
                disk_read_bytes_per_sec: Some(4096),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(resolved.disk_read_bytes_per_sec, Some(4096));
        for invalid in [
            JailLimitRequest {
                disk_read_bytes_per_sec: Some(0),
                ..Default::default()
            },
            JailLimitRequest {
                disk_read_bytes_per_sec: Some(8193),
                ..Default::default()
            },
            JailLimitRequest {
                disk_read_iops: Some(100),
                ..Default::default()
            },
            JailLimitRequest {
                max_tasks: Some(513),
                ..Default::default()
            },
        ] {
            assert!(resolve_limits(&policy, invalid).is_err());
        }
        policy.limits.disk_read_iops = Some(
            serde_json::from_value(serde_json::json!({
                "default": 5, "max": 10
            }))
            .unwrap(),
        );
        let resolved = resolve_limits(&policy, JailLimitRequest::default()).unwrap();
        assert_eq!(resolved.disk_read_iops, Some(5));
        assert!(
            resolve_limits(
                &policy,
                JailLimitRequest {
                    disk_read_iops: Some(11),
                    ..Default::default()
                }
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn missing_configuration_is_none_and_invalid_prerequisites_never_open_catalog() {
        let directory = tempfile::tempdir().unwrap();
        for (case, jailer) in [
            ("omitted", None),
            (
                "zero_limit",
                Some(serde_json::json!({
                    "cgroup_parent": directory.path(), "memory_overhead_mib": 0,
                    "limits": {"max_tasks":{"default":128,"max":128},"max_open_files":{"default":1024,"max":1024},"runtime_scratch_mib":{"default":16,"max":16}},
                })),
            ),
            (
                "ordinary_directory",
                Some(serde_json::json!({
                    "cgroup_parent": directory.path(), "memory_overhead_mib": 64,
                    "limits": {"max_tasks":{"default":128,"max":128},"max_open_files":{"default":1024,"max":1024},"runtime_scratch_mib":{"default":16,"max":16}},
                })),
            ),
        ] {
            let home = directory.path().join(case);
            let config = directory.path().join(format!("{case}.json"));
            std::fs::write(
                &config,
                serde_json::to_vec(&serde_json::json!({
                    "supervisor": { "enabled": true, "jailer": jailer }
                }))
                .unwrap(),
            )
            .unwrap();
            let local = LocalContext::builder()
                .home(&home)
                .config_path(config)
                .managed_config_path(directory.path().join("absent-managed.json"))
                .build()
                .unwrap();
            let result = local.prepare_supervisor_jailer().await;
            if case == "omitted" {
                assert!(matches!(result, Ok(None)));
            } else {
                assert!(result.is_err(), "{case}");
            }
            assert!(!home.join(microsandbox_utils::DB_SUBDIR).exists(), "{case}");
        }
    }

    #[test]
    fn ordinary_directory_never_attests_delegation() {
        let directory = tempfile::tempdir().unwrap();
        assert!(validate_parent(&File::open(directory.path()).unwrap(), false).is_err());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    }

    #[test]
    fn incomplete_bounds_are_not_readiness() {
        let mut policy = crate::config::JailerConfig {
            cgroup_parent: "/invalid".into(),
            bundle_directory: None,
            executable: None,
            memory_overhead_mib: 64,
            limits: serde_json::from_value(serde_json::json!({
                "max_tasks":{"default":128,"max":256},"max_open_files":{"default":1024,"max":1024},
                "runtime_scratch_mib":{"default":16,"max":32}
            }))
            .unwrap(),
        };
        assert!(validate_limits(&policy).is_ok());
        policy.limits.max_tasks.default = 0;
        assert!(validate_limits(&policy).is_err());
        policy.limits.max_tasks.default = 128;
        policy.limits.max_open_files.default = 1023;
        assert!(validate_limits(&policy).is_err());
        policy.limits.max_open_files.default = 1024;
        policy.memory_overhead_mib = 0;
        assert!(validate_limits(&policy).is_err());
        policy.memory_overhead_mib = 64;
        policy.limits.runtime_scratch_mib.default = 0;
        assert!(validate_limits(&policy).is_err());
    }
}
