//! Rootless credential admission. No function in this module changes process credentials.

#[cfg(target_os = "linux")]
use std::fs::File;
#[cfg(target_os = "linux")]
use std::io::Read;

use crate::AdmissionError;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Linux's maximum supplementary-group cardinality. Larger observations fail, never truncate.
pub const MAX_SUPPLEMENTARY_GROUPS: usize = 65_536;

// Proc status has unrelated, variable-length fields. Bound the entire observation independently
// of the much smaller sealed-plan budget; decimal group IDs can occupy up to eleven bytes each.
const MAX_STATUS_BYTES: usize = 1024 * 1024;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Exact invoking-user credentials approved for a rootless single-ID user namespace.
///
/// Supplementary groups are retained, not cleared or remapped. They still participate in host
/// permission checks on granted objects. Namespace-local getgroups() is NOT proof of this list:
/// multiple different unmapped host groups may all be reported as the overflow GID.
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialPlan {
    uid: u32,
    gid: u32,
    supplementary_groups: Vec<u32>,
}

struct HostCredentials {
    identity: CredentialPlan,
    // These are checked only at initial admission, not on the namespace child: the child needs
    // namespace-local setup capabilities before the final privilege drop.
    capabilities: [u64; 4],
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl CredentialPlan {
    /// Build a bounded, sorted credential plan without changing group membership.
    ///
    /// This validates structure, not caller authority. The launcher must compare it against live
    /// host-visible credentials before creating a namespace and again before child release.
    pub fn new(uid: u32, gid: u32, groups: &[u32]) -> Result<Self, AdmissionError> {
        if groups.len() > MAX_SUPPLEMENTARY_GROUPS {
            return Err(AdmissionError::CredentialSize);
        }
        if uid == u32::MAX || gid == u32::MAX || groups.contains(&u32::MAX) {
            return Err(AdmissionError::Credentials);
        }
        let mut supplementary_groups = groups.to_vec();
        // Preserve multiplicity. Sorting is representation normalization, not removal of groups.
        supplementary_groups.sort_unstable();
        Ok(Self {
            uid,
            gid,
            supplementary_groups,
        })
    }

    /// Capture the calling Linux thread before namespace creation, rejecting elevated identities.
    #[cfg(target_os = "linux")]
    pub fn capture_current() -> Result<Self, AdmissionError> {
        // thread-self matters: raw credential syscalls can change one thread independently of
        // its process leader. This is trusted procfs inspection, never a tenant-supplied path.
        let file = File::open("/proc/thread-self/status").map_err(|_| AdmissionError::Io)?;
        let mut bytes = Vec::new();
        file.take(MAX_STATUS_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| AdmissionError::Io)?;
        Self::from_invoker_status(&bytes)
    }

    /// Non-Linux hosts cannot admit the Linux rootless credential contract.
    #[cfg(not(target_os = "linux"))]
    pub fn capture_current() -> Result<Self, AdmissionError> {
        Err(AdmissionError::Unsupported)
    }

    /// Admit a status observation taken by trusted code in the invoking user namespace.
    ///
    /// Rejects differing real/effective/saved/filesystem IDs and retained inheritable, permitted,
    /// effective, or ambient capabilities. This prevents set-ID or file-capability launch paths
    /// from being mistaken for the ordinary rootless caller. The bounding set is dropped later.
    pub fn from_invoker_status(status: &[u8]) -> Result<Self, AdmissionError> {
        let observed = parse_status(status)?;
        if observed.capabilities != [0; 4] {
            return Err(AdmissionError::Credentials);
        }
        Ok(observed.identity)
    }

    /// Recheck the calling launcher thread before creating the namespace child.
    pub fn verify_current(&self) -> Result<(), AdmissionError> {
        if Self::capture_current()? != *self {
            return Err(AdmissionError::Credentials);
        }
        Ok(())
    }

    /// Compare an exact child's status as observed from the invoking user namespace.
    ///
    /// The caller must pin the child/process and proc directory and hold the activation barrier.
    /// Do not feed this function a namespace-local status or trust a child-supplied byte string.
    /// Group verification happens outside the child namespace, avoiding overflow-GID aliasing.
    pub fn verify_child_status(&self, status: &[u8]) -> Result<(), AdmissionError> {
        if parse_status(status)?.identity != *self {
            return Err(AdmissionError::Credentials);
        }
        Ok(())
    }

    /// Verify exact single-ID maps and permanently disabled group changes before child release.
    ///
    /// Inputs must come from the same pinned child's proc files in the invoking namespace.
    pub fn verify_namespace_maps(
        &self,
        uid_map: &[u8],
        gid_map: &[u8],
        setgroups: &[u8],
    ) -> Result<(), AdmissionError> {
        check_map(uid_map, self.uid)?;
        check_map(gid_map, self.gid)?;
        if setgroups != b"deny\n" {
            return Err(AdmissionError::Credentials);
        }
        Ok(())
    }

    /// Host UID mapped to namespace-local UID zero.
    pub fn uid(&self) -> u32 {
        self.uid
    }

    /// Host primary GID mapped to namespace-local GID zero.
    pub fn gid(&self) -> u32 {
        self.gid
    }

    /// Exact retained host group list, sorted without deduplication.
    pub fn supplementary_groups(&self) -> &[u32] {
        &self.supplementary_groups
    }

    /// Fixed single-ID UID-map contents, with no tenant-supplied fragments.
    pub fn uid_map(&self) -> String {
        format!("0 {} 1\n", self.uid)
    }

    /// Fixed single-ID GID-map contents. Write `deny` to setgroups before installing this map.
    pub fn gid_map(&self) -> String {
        format!("0 {} 1\n", self.gid)
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl std::fmt::Debug for CredentialPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Credentials belong in controlled attestation storage, not incidental debug logs.
        f.write_str("CredentialPlan { .. }")
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn parse_status(bytes: &[u8]) -> Result<HostCredentials, AdmissionError> {
    if bytes.len() > MAX_STATUS_BYTES {
        return Err(AdmissionError::CredentialSize);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| AdmissionError::Credentials)?;
    let mut uid = None;
    let mut gid = None;
    let mut groups = None;
    let mut capabilities = [None; 4];
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        match key {
            "Uid" => put_once(&mut uid, parse_ids(value)?)?,
            "Gid" => put_once(&mut gid, parse_ids(value)?)?,
            "Groups" => {
                if groups.is_some() {
                    return Err(AdmissionError::Credentials);
                }
                let mut parsed = Vec::new();
                for group in value.split_ascii_whitespace() {
                    if parsed.len() == MAX_SUPPLEMENTARY_GROUPS {
                        return Err(AdmissionError::CredentialSize);
                    }
                    parsed.push(decimal(group)?);
                }
                groups = Some(parsed);
            }
            "CapInh" | "CapPrm" | "CapEff" | "CapAmb" => {
                let index = match key {
                    "CapInh" => 0,
                    "CapPrm" => 1,
                    "CapEff" => 2,
                    _ => 3,
                };
                let hex = value.trim();
                if hex.len() != 16 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return Err(AdmissionError::Credentials);
                }
                put_once(
                    &mut capabilities[index],
                    u64::from_str_radix(hex, 16).map_err(|_| AdmissionError::Credentials)?,
                )?;
            }
            _ => (), // The rest of proc status is deliberately not part of this parser's contract.
        }
    }
    let identity = CredentialPlan::new(
        uid.ok_or(AdmissionError::Credentials)?,
        gid.ok_or(AdmissionError::Credentials)?,
        &groups.ok_or(AdmissionError::Credentials)?,
    )?;
    let mut caps = [0; 4];
    for (out, observed) in caps.iter_mut().zip(capabilities) {
        *out = observed.ok_or(AdmissionError::Credentials)?;
    }
    Ok(HostCredentials {
        identity,
        capabilities: caps,
    })
}

fn put_once<T>(slot: &mut Option<T>, value: T) -> Result<(), AdmissionError> {
    if slot.replace(value).is_some() {
        return Err(AdmissionError::Credentials);
    }
    Ok(())
}

fn decimal(value: &str) -> Result<u32, AdmissionError> {
    if value.is_empty() || !value.bytes().all(|c| c.is_ascii_digit()) {
        return Err(AdmissionError::Credentials);
    }
    value.parse().map_err(|_| AdmissionError::Credentials)
}

fn parse_ids(value: &str) -> Result<u32, AdmissionError> {
    let mut words = value.split_ascii_whitespace();
    let id = decimal(words.next().ok_or(AdmissionError::Credentials)?)?;
    for _ in 0..3 {
        if decimal(words.next().ok_or(AdmissionError::Credentials)?)? != id {
            return Err(AdmissionError::Credentials);
        }
    }
    if words.next().is_some() {
        return Err(AdmissionError::Credentials);
    }
    Ok(id)
}

fn check_map(bytes: &[u8], host_id: u32) -> Result<(), AdmissionError> {
    if bytes.len() > 128 {
        return Err(AdmissionError::CredentialSize);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| AdmissionError::Credentials)?;
    let mut words = text.split_ascii_whitespace();
    for expected in [0, host_id, 1] {
        if decimal(words.next().ok_or(AdmissionError::Credentials)?)? != expected {
            return Err(AdmissionError::Credentials);
        }
    }
    if words.next().is_some() {
        return Err(AdmissionError::Credentials);
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn status(groups: &str) -> String {
        format!(
            "Name:\ttest\nUid:\t1000 1000 1000 1000\nGid:\t1001 1001 1001 1001\nGroups:\t{groups}\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapAmb:\t0000000000000000\n"
        )
    }

    #[test]
    fn retain_groups_without_silently_clearing_or_deduplicating() {
        let plan = CredentialPlan::from_invoker_status(status("27 1001 44 27").as_bytes()).unwrap();
        assert_eq!(plan.supplementary_groups(), &[27, 27, 44, 1001]);
        assert_eq!(plan.uid_map(), "0 1000 1\n");
        assert_eq!(plan.gid_map(), "0 1001 1\n");
        plan.verify_child_status(status("1001 27 27 44").as_bytes())
            .unwrap();
        for groups in ["", "27 44 1001", "27 27 44 1001 900", "27 27 45 1001"] {
            assert_eq!(
                plan.verify_child_status(status(groups).as_bytes()),
                Err(AdmissionError::Credentials)
            );
        }
        assert_eq!(format!("{plan:?}"), "CredentialPlan { .. }");
    }

    #[test]
    fn empty_groups_are_valid_but_never_synthesized() {
        let plan = CredentialPlan::from_invoker_status(status("").as_bytes()).unwrap();
        assert!(plan.supplementary_groups().is_empty());
        assert!(
            CredentialPlan::from_invoker_status(status("").replace("Groups:\t\n", "").as_bytes())
                .is_err()
        );
    }

    #[test]
    fn require_same_real_effective_saved_and_filesystem_ids() {
        for field in ["Uid", "Gid"] {
            for replacement in [
                "0 1000 1000 1000",
                "1000 1000 0 1000",
                "1000 1000 1000 0",
                "1000 1000",
                "+1000 1000 1000 1000",
            ] {
                let input = status("27")
                    .lines()
                    .map(|line| {
                        if line.starts_with(&format!("{field}:")) {
                            format!("{field}: {replacement}")
                        } else {
                            line.to_owned()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                assert!(CredentialPlan::from_invoker_status(input.as_bytes()).is_err());
            }
        }
    }

    #[test]
    fn reject_host_capabilities_but_allow_child_setup_capabilities() {
        let plan = CredentialPlan::from_invoker_status(status("27").as_bytes()).unwrap();
        for field in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
            let input = status("27").replace(
                &format!("{field}:\t0000000000000000"),
                &format!("{field}:\t0000000000000001"),
            );
            assert_eq!(
                CredentialPlan::from_invoker_status(input.as_bytes()),
                Err(AdmissionError::Credentials)
            );
            plan.verify_child_status(input.as_bytes()).unwrap();
        }
    }

    #[test]
    fn reject_duplicate_missing_malformed_and_oversized_observations() {
        for duplicate in [
            "Uid: 1000 1000 1000 1000",
            "Gid: 1001 1001 1001 1001",
            "Groups: 27",
            "CapEff: 0000000000000000",
        ] {
            assert!(
                CredentialPlan::from_invoker_status(
                    format!("{}{duplicate}\n", status("27")).as_bytes()
                )
                .is_err()
            );
        }
        for invalid in ["-1", "+1", "4294967295", "4294967296", "foo"] {
            assert!(CredentialPlan::from_invoker_status(status(invalid).as_bytes()).is_err());
        }
        assert_eq!(
            CredentialPlan::from_invoker_status(&vec![0; MAX_STATUS_BYTES + 1]),
            Err(AdmissionError::CredentialSize)
        );
        assert_eq!(
            CredentialPlan::new(1000, 1000, &vec![1; MAX_SUPPLEMENTARY_GROUPS + 1]),
            Err(AdmissionError::CredentialSize)
        );
        assert_eq!(
            CredentialPlan::from_invoker_status(
                status(&"1 ".repeat(MAX_SUPPLEMENTARY_GROUPS + 1)).as_bytes()
            ),
            Err(AdmissionError::CredentialSize)
        );
    }

    #[test]
    fn require_exact_single_id_mapping_and_denied_group_changes() {
        let plan = CredentialPlan::new(1000, 1001, &[27]).unwrap();
        plan.verify_namespace_maps(
            b"         0       1000          1\n",
            b"0 1001 1\n",
            b"deny\n",
        )
        .unwrap();
        for bad in [
            b"0 1000 2\n".as_slice(),
            b"0 1000 1\n1 1002 1\n",
            b"1 1000 1\n",
            b"0 2000 1\n",
            b"",
        ] {
            assert!(
                plan.verify_namespace_maps(bad, b"0 1001 1\n", b"deny\n")
                    .is_err()
            );
        }
        for bad in [b"allow\n".as_slice(), b"deny\nallow\n", b""] {
            assert!(
                plan.verify_namespace_maps(b"0 1000 1\n", b"0 1001 1\n", bad)
                    .is_err()
            );
        }
    }

    #[test]
    fn overflow_gid_aliases_are_not_accepted_as_host_group_identity() {
        let plan = CredentialPlan::new(1000, 1001, &[27, 44]).unwrap();
        assert_eq!(
            plan.verify_child_status(status("65534 65534").as_bytes()),
            Err(AdmissionError::Credentials)
        );
        assert_eq!(
            plan.verify_child_status(status("0 65534").as_bytes()),
            Err(AdmissionError::Credentials)
        );
    }

    #[test]
    fn current_identity_is_admitted_only_on_linux() {
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            CredentialPlan::capture_current(),
            Err(AdmissionError::Unsupported)
        );
        #[cfg(target_os = "linux")]
        {
            // Some test containers are deliberately privileged; refusing them is the contract.
            let bytes = std::fs::read("/proc/thread-self/status").unwrap();
            let expected = CredentialPlan::from_invoker_status(&bytes);
            assert_eq!(CredentialPlan::capture_current(), expected);
            if let Ok(plan) = expected {
                plan.verify_current().unwrap();
            }
        }
    }
}
