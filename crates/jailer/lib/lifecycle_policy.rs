//! Final-filter protection for the inert lifecycle-lock VMA. The mapping pins the original
//! flock description without leaving a host-file descriptor that the runtime could reopen.

use std::io;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

pub(crate) const ADDRESS: u64 = 1 << 36;
pub(crate) const LENGTH: u64 = 1 << 16;
const LOAD: u16 = 0x20;
const RETURN: u16 = 0x06;
const KILL: u32 = 0x8000_0000;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Label(usize);

struct Program {
    code: Vec<libc::sock_filter>,
    labels: Vec<Option<usize>>,
    branches: Vec<(usize, Label, Label)>,
    jumps: Vec<(usize, Label)>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Program {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: Vec::new(),
            branches: Vec::new(),
            jumps: Vec::new(),
        }
    }

    fn label(&mut self) -> Label {
        let label = Label(self.labels.len());
        self.labels.push(None);
        label
    }

    fn mark(&mut self, label: Label) {
        self.labels[label.0] = Some(self.code.len());
    }

    fn emit(&mut self, code: u16, k: u32) {
        self.code.push(libc::sock_filter {
            code,
            jt: 0,
            jf: 0,
            k,
        });
    }

    fn argument(&mut self, argument: u8, high: bool) {
        self.emit(
            LOAD,
            16 + u32::from(argument) * 8 + if high { 4 } else { 0 },
        );
    }

    fn branch(&mut self, code: u16, k: u32, yes: Label, no: Label) {
        self.branches.push((self.code.len(), yes, no));
        self.emit(code, k);
    }

    fn jump(&mut self, target: Label) {
        self.jumps.push((self.code.len(), target));
        self.emit(0x05, 0); // BPF_JA
    }

    fn finish(mut self) -> io::Result<Vec<libc::sock_filter>> {
        let offset = |pc: usize, label: Label| -> io::Result<usize> {
            self.labels[label.0]
                .and_then(|target| target.checked_sub(pc + 1))
                .ok_or_else(|| io::Error::other("invalid lifecycle filter branch"))
        };
        for (pc, yes, no) in &self.branches {
            self.code[*pc].jt = offset(*pc, *yes)?.try_into().map_err(io::Error::other)?;
            self.code[*pc].jf = offset(*pc, *no)?.try_into().map_err(io::Error::other)?;
        }
        for (pc, target) in &self.jumps {
            self.code[*pc].k = offset(*pc, *target)?.try_into().map_err(io::Error::other)?;
        }
        Ok(self.code)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Kill replacements/removals intersecting the witness. A successful guard falls through to
/// the ordinary syscall allowlist; it never grants a syscall that the final policy denied.
pub(crate) fn guard() -> io::Result<Vec<libc::sock_filter>> {
    let mut output = Vec::new();
    for (syscall, address, length, flag) in [
        (libc::SYS_munmap, 0, 1, None),
        (libc::SYS_mmap, 0, 1, Some((3, libc::MAP_FIXED as u32))),
        (libc::SYS_mremap, 0, 1, None),
        (libc::SYS_mremap, 4, 2, Some((3, libc::MREMAP_FIXED as u32))),
    ] {
        output.extend(range_guard(syscall, address, length, flag)?);
    }
    Ok(output)
}

fn range_guard(
    syscall: i64,
    address: u8,
    length: u8,
    flag: Option<(u8, u32)>,
) -> io::Result<Vec<libc::sock_filter>> {
    let mut p = Program::new();
    let selected = p.label();
    let compare = p.label();
    let same_high = p.label();
    let lower_high = p.label();
    let inside = p.label();
    let zero_length_low = p.label();
    let borrow = p.label();
    let no_borrow = p.label();
    let compare_distance = p.label();
    let compare_distance_low = p.label();
    let compare_distance_high_equal = p.label();
    let kill = p.label();
    let pass = p.label();
    p.emit(LOAD, 0);
    p.branch(0x15, syscall as u32, selected, pass);
    p.mark(selected);
    if let Some((argument, mask)) = flag {
        p.argument(argument, false);
        p.emit(0x54, mask); // AND
        p.branch(0x15, mask, compare, pass);
    }
    p.mark(compare);
    p.argument(address, true);
    p.emit(0x02, 0); // M[0] = address high word.
    let compare_high_equal = p.label();
    p.branch(0x25, (ADDRESS >> 32) as u32, pass, compare_high_equal); // JGT K
    p.mark(compare_high_equal);
    p.branch(0x15, (ADDRESS >> 32) as u32, same_high, lower_high);
    p.mark(same_high);
    p.argument(address, false);
    p.branch(0x35, LENGTH as u32, pass, inside); // JGE K; ADDRESS is 4-GiB aligned.
    p.mark(inside);
    p.argument(length, true);
    p.branch(0x15, 0, zero_length_low, kill);
    p.mark(zero_length_low);
    p.argument(length, false);
    p.branch(0x15, 0, pass, kill);
    p.mark(lower_high);
    // Compute exact unsigned distance ADDRESS - address, including the low-word borrow.
    // No address+length addition can overflow and accidentally turn an overlap into a pass.
    p.emit(0x00, (ADDRESS >> 32) as u32); // LD IMM
    p.emit(0x61, 0); // LDX M[0]
    p.emit(0x1c, 0); // SUB X
    p.emit(0x02, 2); // M[2] = distance high before borrow.
    p.argument(address, false);
    p.branch(0x15, 0, no_borrow, borrow);
    p.mark(borrow);
    p.emit(0x07, 0); // TAX
    p.emit(0x00, 0);
    p.emit(0x1c, 0);
    p.emit(0x02, 1); // M[1] = wrapped negation of low word.
    p.emit(0x60, 2); // LD M[2]
    p.emit(0x14, 1); // SUB K
    p.emit(0x02, 2);
    p.jump(compare_distance);
    p.mark(no_borrow);
    p.emit(0x00, 0);
    p.emit(0x02, 1);
    p.mark(compare_distance);
    p.argument(length, true);
    p.emit(0x61, 2);
    p.branch(0x2d, 0, kill, compare_distance_high_equal); // JGT X
    p.mark(compare_distance_high_equal);
    p.branch(0x1d, 0, compare_distance_low, pass); // JEQ X
    p.mark(compare_distance_low);
    p.argument(length, false);
    p.emit(0x61, 1);
    p.branch(0x2d, 0, kill, pass);
    p.mark(kill);
    p.emit(RETURN, KILL);
    p.mark(pass);
    p.finish()
}
