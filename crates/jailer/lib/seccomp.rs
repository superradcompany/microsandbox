//! Bounded default-kill seccomp compiler and mandatory thread-synchronized installation.
//!
//! Mechanism only: callers must supply a reviewed, bundle-bound architecture/feature policy.
//! No VMM syscall policy is inferred from a trace or enabled by this module.

use std::io;

use sha2::{Digest, Sha256};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const MAX_RULES: usize = 256;
const MAX_CONDITIONS: usize = 6;
const MAX_INSTRUCTIONS: usize = 4096;
const LOAD: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
const EQUAL: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const AND: u16 = 0x54; // BPF_ALU | BPF_AND | BPF_K
const RETURN: u16 = 0x06; // BPF_RET | BPF_K
const KILL: u32 = 0x8000_0000; // SECCOMP_RET_KILL_PROCESS
const ALLOW: u32 = 0x7fff_0000;
const SET_MODE_FILTER: u32 = 1;
const TSYNC: u32 = 1;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// One full-width numeric argument condition. This cannot inspect memory behind a pointer.
#[derive(Debug, Clone, Copy)]
pub struct ArgumentCondition {
    /// Argument position, zero through five.
    pub index: u8,
    /// Bits to compare; use `u64::MAX` for exact equality.
    pub mask: u64,
    /// Required masked value; bits outside the mask must be zero.
    pub value: u64,
}

/// A single allow alternative. Conditions within a rule are ANDed; rules are ORed.
/// All other system calls, wrong architectures and x32 syscall variants kill the whole process.
pub struct SyscallRule {
    /// Native Linux syscall number, not a libc function identifier.
    pub number: u32,
    /// At most six bounded argument comparisons.
    pub conditions: Vec<ArgumentCondition>,
}

/// Compiled native policy. Its stable digest must be bound into the admitted runtime bundle.
pub struct SeccompFilter {
    instructions: Vec<libc::sock_filter>,
    digest: [u8; 32],
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SeccompFilter {
    /// Compile numeric rules into bounded forward-only classic BPF. Unknown calls default to
    /// process termination; there are no logging/errno/trace escape hatches in this compiler.
    pub fn compile(rules: &[SyscallRule]) -> io::Result<Self> {
        Self::compile_inner(rules, false, false)
    }

    /// libc probes clone3 before falling back to scalar clone flags. Pointer
    /// arguments cannot be inspected by cBPF, so never execute clone3 in a VMM.
    /// This one fixed ENOSYS response is not an arbitrary errno-policy facility.
    pub(crate) fn compile_vmm(rules: &[SyscallRule]) -> io::Result<Self> {
        if rules
            .iter()
            .any(|rule| rule.number == libc::SYS_clone3 as u32)
        {
            return Err(invalid());
        }
        Self::compile_inner(rules, true, false)
    }

    pub(crate) fn compile_final_vmm(rules: &[SyscallRule]) -> io::Result<Self> {
        if rules
            .iter()
            .any(|rule| rule.number == libc::SYS_clone3 as u32)
        {
            return Err(invalid());
        }
        Self::compile_inner(rules, true, true)
    }

    fn compile_inner(
        rules: &[SyscallRule],
        unavailable_clone3: bool,
        lifecycle_witness: bool,
    ) -> io::Result<Self> {
        let architecture = native_architecture()?;
        if rules.len() > MAX_RULES {
            return Err(invalid());
        }
        let mut instructions = vec![
            instruction(LOAD, 0, 0, 4), // seccomp_data.arch, not syscall number alone.
            instruction(EQUAL, 1, 0, architecture),
            instruction(RETURN, 0, 0, KILL),
            instruction(LOAD, 0, 0, 0),
            // Reject x32 and all invalid negative-number encodings before any allow rule.
            instruction(0x35, 0, 1, 0x4000_0000), // BPF_JGE
            instruction(RETURN, 0, 0, KILL),
        ];
        if unavailable_clone3 {
            instructions.extend([
                instruction(EQUAL, 0, 1, libc::SYS_clone3 as u32),
                instruction(RETURN, 0, 0, 0x0005_0000 | libc::ENOSYS as u32),
            ]);
        }
        if lifecycle_witness {
            instructions.extend(crate::lifecycle_policy::guard()?);
        }
        for rule in rules {
            if rule.number >= 0x4000_0000 || rule.conditions.len() > MAX_CONDITIONS {
                return Err(invalid());
            }
            let mut block = vec![
                instruction(LOAD, 0, 0, 0),
                instruction(EQUAL, 0, 0, rule.number),
            ];
            let mut misses = vec![1];
            for condition in &rule.conditions {
                if condition.index >= 6
                    || condition.mask == 0
                    || condition.value & !condition.mask != 0
                {
                    return Err(invalid());
                }
                // Both halves matter. Checking only the low word can admit attacker-controlled
                // high bits for flags/offsets or architecture-specific argument interpretation.
                for half in 0..2 {
                    let mask = (condition.mask >> (half * 32)) as u32;
                    if mask == 0 {
                        continue;
                    }
                    let value = (condition.value >> (half * 32)) as u32;
                    block.push(instruction(
                        LOAD,
                        0,
                        0,
                        16 + u32::from(condition.index) * 8 + half * 4,
                    ));
                    block.push(instruction(AND, 0, 0, mask));
                    misses.push(block.len());
                    block.push(instruction(EQUAL, 0, 0, value));
                }
            }
            block.push(instruction(RETURN, 0, 0, ALLOW));
            for index in misses {
                block[index].jf = u8::try_from(block.len() - index - 1).map_err(|_| invalid())?;
            }
            instructions.extend(block);
        }
        instructions.push(instruction(RETURN, 0, 0, KILL));
        if instructions.len() > MAX_INSTRUCTIONS {
            return Err(invalid());
        }
        let mut hash = Sha256::new();
        hash.update(b"msb-seccomp-cbpf-v1\0");
        for entry in &instructions {
            // Hash defined bytes rather than native struct memory/padding.
            hash.update(entry.code.to_le_bytes());
            hash.update([entry.jt, entry.jf]);
            hash.update(entry.k.to_le_bytes());
        }
        Ok(Self {
            instructions,
            digest: hash.finalize().into(),
        })
    }

    /// Exact compiled artifact identity, including the architecture gate and argument checks.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// Install across every existing thread. Future threads inherit the resulting stack.
    /// Requires no-new-privileges to have been set by credential setup first. A failed TSYNC
    /// (including its positive offending-TID result) is an error, never partial readiness.
    /// The caller must terminate an unfinished launch if installation fails.
    pub fn install_tsync(&self) -> io::Result<()> {
        // SAFETY: PR_GET_NO_NEW_PRIVS takes only zero unused arguments and changes no state.
        if unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } != 1 {
            return Err(io::Error::other("seccomp requires no-new-privileges"));
        }
        let program = libc::sock_fprog {
            len: self.instructions.len() as u16,
            filter: self.instructions.as_ptr().cast_mut(),
        };
        // SAFETY: the bounded program buffer remains live during synchronous kernel copying.
        let result = unsafe { libc::syscall(libc::SYS_seccomp, SET_MODE_FILTER, TSYNC, &program) };
        if result == 0 {
            Ok(())
        } else if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Err(io::Error::other(
                "seccomp could not synchronize every thread",
            ))
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn native_architecture() -> io::Result<u32> {
    if cfg!(all(target_arch = "x86_64", target_endian = "little")) {
        Ok(0xc000_003e)
    } else if cfg!(all(target_arch = "aarch64", target_endian = "little")) {
        Ok(0xc000_00b7)
    } else {
        Err(io::Error::other(
            "seccomp policy architecture is unsupported",
        ))
    }
}

fn instruction(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

fn invalid() -> io::Error {
    io::Error::other("seccomp policy exceeds bounds or has invalid argument conditions")
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
#[path = "seccomp_tests.rs"]
mod tests;
