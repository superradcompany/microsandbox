//! Linux x86_64 KVM CPUID consistency checks for guest VM boot workarounds.
//!
//! Host Linux kernels with backported Intel AMX support that predate upstream
//! commit `55cd57b596e8` ("KVM: x86: Filter out XTILE_CFG if XTILE_DATA isn't
//! permitted") can advertise `XFEATURE_MASK_XTILE_CFG` (XCR0 bit 17) without
//! `XFEATURE_MASK_XTILE_DATA` (XCR0 bit 18) in `KVM_GET_SUPPORTED_CPUID` leaf
//! `0xD` subleaf `0`. The guest kernel then executes `XSETBV` with bit 17 set
//! and bit 18 clear, triggering `#GP` -> triple fault -> `KVM_EXIT_SHUTDOWN`.

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::fs::OpenOptions;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::os::fd::{AsRawFd, RawFd};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Guest kernel boot parameter appended when KVM exposes an inconsistent Intel
/// AMX XTILE XCR0 bit pair (XTILECFG without XTILEDATA, or vice versa).
pub(crate) const DISABLE_AMX_KERNEL_CMDLINE: &str = "clearcpuid=amx_tile,amx_int8,amx_bf16";

/// CPUID leaf `0xD` (Processor Extended State Enumeration), subleaf `0`.
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
const CPUID_LEAF_XSTATE: u32 = 0xD;

/// XCR0 bit 17: Intel AMX XTILECFG state component.
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
const XFEATURE_MASK_XTILE_CFG: u32 = 1 << 17;

/// XCR0 bit 18: Intel AMX XTILEDATA state component.
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
const XFEATURE_MASK_XTILE_DATA: u32 = 1 << 18;

/// Combined XTILE XCR0 bitmask; Intel SDM Vol. 3A requires bits 17 and 18 to match.
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
const XFEATURE_MASK_XTILE: u32 = XFEATURE_MASK_XTILE_CFG | XFEATURE_MASK_XTILE_DATA;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Mirrors Linux UAPI `struct kvm_cpuid_entry2` for `KVM_GET_SUPPORTED_CPUID`.
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct KvmCpuidEntry2 {
    pub(crate) function: u32,
    pub(crate) index: u32,
    pub(crate) flags: u32,
    pub(crate) eax: u32,
    pub(crate) ebx: u32,
    pub(crate) ecx: u32,
    pub(crate) edx: u32,
    pub(crate) padding: [u32; 3],
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[repr(C)]
struct KvmCpuid2Buf<const N: usize> {
    nent: u32,
    padding: u32,
    entries: [KvmCpuidEntry2; N],
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl<const N: usize> KvmCpuid2Buf<N> {
    fn boxed() -> Box<Self> {
        Box::new(Self {
            nent: N as u32,
            padding: 0,
            entries: [KvmCpuidEntry2::default(); N],
        })
    }
}

// Verify ABI layout matches Linux UAPI `struct kvm_cpuid_entry2` (40 bytes,
// align 4) and `struct kvm_cpuid2` (header 8 bytes before `entries`).
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
const _: () = {
    assert!(std::mem::size_of::<KvmCpuidEntry2>() == 40);
    assert!(std::mem::align_of::<KvmCpuidEntry2>() == 4);
};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const _: () = {
    assert!(std::mem::offset_of!(KvmCpuid2Buf<1>, nent) == 0);
    assert!(std::mem::offset_of!(KvmCpuid2Buf<1>, padding) == 4);
    assert!(std::mem::offset_of!(KvmCpuid2Buf<1>, entries) == 8);
};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Return the offending XCR0 lower-32 mask if any CPUID leaf `0xD` subleaf `0`
/// entry exposes only one of XTILECFG (bit 17) or XTILEDATA (bit 18).
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
pub(crate) fn inconsistent_xtile_xcr0_low(entries: &[KvmCpuidEntry2]) -> Option<u32> {
    entries.iter().find_map(|entry| {
        if entry.function != CPUID_LEAF_XSTATE || entry.index != 0 {
            return None;
        }
        let xtile = entry.eax & XFEATURE_MASK_XTILE;
        (xtile != 0 && xtile != XFEATURE_MASK_XTILE).then_some(entry.eax)
    })
}

/// Probe `/dev/kvm` on Linux x86_64 and return `true` when KVM reports an
/// inconsistent XTILE XCR0 pair in `KVM_GET_SUPPORTED_CPUID`.
///
/// Fails open (returns `false`) when `/dev/kvm` cannot be opened or queried so
/// normal VM boot and error reporting stay unchanged.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn host_has_inconsistent_xtile_cpuid() -> bool {
    let file = match OpenOptions::new().read(true).open("/dev/kvm") {
        Ok(file) => file,
        Err(err) => {
            tracing::debug!(error = %err, "skipping KVM XTILE CPUID probe: cannot open /dev/kvm");
            return false;
        }
    };

    match query_inconsistent_xtile_from_fd(file.as_raw_fd()) {
        Ok(Some(xcr0_low)) => {
            tracing::warn!(
                xcr0_low = format_args!("{xcr0_low:#x}"),
                cmdline = DISABLE_AMX_KERNEL_CMDLINE,
                "KVM reported inconsistent Intel AMX XTILE CPUID bits; disabling guest AMX features to prevent early-boot XSETBV fault"
            );
            true
        }
        Ok(None) => false,
        Err(err) => {
            tracing::debug!(
                error = %err,
                "skipping KVM XTILE CPUID probe: KVM_GET_SUPPORTED_CPUID ioctl failed"
            );
            false
        }
    }
}

/// Non-Linux or non-x86_64 hosts are unaffected by KVM Intel AMX XTILE CPUID exposure.
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub(crate) fn host_has_inconsistent_xtile_cpuid() -> bool {
    false
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn query_inconsistent_xtile_from_fd(fd: RawFd) -> std::io::Result<Option<u32>> {
    // `_IOWR(0xAE, 0x05, struct kvm_cpuid2)` where `sizeof(struct kvm_cpuid2) == 8`.
    const KVM_GET_SUPPORTED_CPUID: libc::Ioctl = 0xC008_AE05_u32 as libc::Ioctl;
    // Matches Linux `KVM_MAX_CPUID_ENTRIES` (256).
    const KVM_MAX_CPUID_ENTRIES: usize = 256;

    let mut buf = KvmCpuid2Buf::<KVM_MAX_CPUID_ENTRIES>::boxed();
    // SAFETY: `buf` matches Linux UAPI `struct kvm_cpuid2` with `nent = 256`
    // entries of valid writable memory following the 8-byte header.
    let ret = unsafe { libc::ioctl(fd, KVM_GET_SUPPORTED_CPUID, buf.as_mut()) };
    if ret < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let count = (buf.nent as usize).min(KVM_MAX_CPUID_ENTRIES);
    Ok(inconsistent_xtile_xcr0_low(&buf.entries[..count]))
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn xstate_entry(index: u32, eax: u32) -> KvmCpuidEntry2 {
        KvmCpuidEntry2 {
            function: CPUID_LEAF_XSTATE,
            index,
            eax,
            ..Default::default()
        }
    }

    #[test]
    fn detects_xtilecfg_without_xtiledata() {
        // Matches the Xeon Gold 6530 XCR0 failure state (0x200e7 has bit 17 set, bit 18 clear).
        let entries = [
            KvmCpuidEntry2 {
                function: 0x1,
                eax: XFEATURE_MASK_XTILE_CFG,
                ..Default::default()
            },
            xstate_entry(0, 0x0002_00e7),
        ];
        assert_eq!(inconsistent_xtile_xcr0_low(&entries), Some(0x0002_00e7));
    }

    #[test]
    fn detects_xtiledata_without_xtilecfg() {
        let entries = [xstate_entry(0, 0x0004_00e7)];
        assert_eq!(inconsistent_xtile_xcr0_low(&entries), Some(0x0004_00e7));
    }

    #[test]
    fn accepts_both_xtile_bits_enabled() {
        let entries = [xstate_entry(0, 0x0006_00e7)];
        assert_eq!(inconsistent_xtile_xcr0_low(&entries), None);
    }

    #[test]
    fn accepts_neither_xtile_bit_enabled() {
        let entries = [xstate_entry(0, 0x0000_00e7)];
        assert_eq!(inconsistent_xtile_xcr0_low(&entries), None);
    }

    #[test]
    fn ignores_non_zero_subleaf_and_other_leaves() {
        let entries = [
            KvmCpuidEntry2 {
                function: 0x7,
                index: 0,
                eax: XFEATURE_MASK_XTILE_CFG,
                ..Default::default()
            },
            xstate_entry(1, XFEATURE_MASK_XTILE_CFG),
            xstate_entry(0, 0x0000_0007),
        ];
        assert_eq!(inconsistent_xtile_xcr0_low(&entries), None);
    }

    #[test]
    fn returns_none_when_xstate_leaf_is_absent() {
        let entries = [KvmCpuidEntry2 {
            function: 0x0,
            index: 0,
            eax: 0x20,
            ..Default::default()
        }];
        assert_eq!(inconsistent_xtile_xcr0_low(&entries), None);
    }
}
