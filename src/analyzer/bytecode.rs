use std::fmt;

/// Single decoded EVM instruction.
#[derive(Debug, Clone)]
pub struct Instruction {
    pub pc: usize,
    pub opcode: Opcode,
    pub push_data: Vec<u8>,
}

/// Parsed EVM opcode enum (subset relevant for hook analysis).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Opcode {
    Stop,
    Add,
    Mul,
    Sub,
    Div,
    Sdiv,
    And,
    Or,
    Xor,
    Not,
    Lt,
    Gt,
    Slt,
    Sgt,
    Eq,
    Iszero,
    Push(u32),
    Dup(u32),
    Swap(u32),
    Pop,
    Mload,
    Mstore,
    Mstore8,
    Sload,
    Sstore,
    Jump,
    Jumpi,
    Pc,
    Msize,
    Gas,
    Jumpdest,
    Call,
    Callcode,
    DelegateCall,
    StaticCall,
    Return,
    Revert,
    Invalid,
    SelfDestruct,
    Sha3,
    Address,
    Origin,
    Caller,
    Callvalue,
    Calldataload,
    Calldatasize,
    Calldatacopy,
    Codesize,
    Codecopy,
    Returndatasize,
    Returndatacopy,
    Timestamp,
    Number,
    Gaslimit,
    Tload,
    Tstore,
    Mcopy,
    Unknown(u8),
}

impl Opcode {
    fn from_byte(b: u8) -> Self {
        match b {
            0x00 => Opcode::Stop,
            0x01 => Opcode::Add,
            0x02 => Opcode::Mul,
            0x03 => Opcode::Sub,
            0x04 => Opcode::Div,
            0x05 => Opcode::Sdiv,
            0x08 => Opcode::And,
            0x09 => Opcode::Or,
            0x0a => Opcode::Xor,
            0x0b => Opcode::Not,
            0x10 => Opcode::Lt,
            0x11 => Opcode::Gt,
            0x12 => Opcode::Slt,
            0x13 => Opcode::Sgt,
            0x14 => Opcode::Eq,
            0x15 => Opcode::Iszero,
            0x20 => Opcode::Sha3,
            0x30 => Opcode::Address,
            0x32 => Opcode::Origin,
            0x33 => Opcode::Caller,
            0x34 => Opcode::Callvalue,
            0x35 => Opcode::Calldataload,
            0x36 => Opcode::Calldatasize,
            0x37 => Opcode::Calldatacopy,
            0x38 => Opcode::Codesize,
            0x39 => Opcode::Codecopy,
            0x3d => Opcode::Returndatasize,
            0x3e => Opcode::Returndatacopy,
            0x42 => Opcode::Timestamp,
            0x43 => Opcode::Number,
            0x45 => Opcode::Gaslimit,
            0x50 => Opcode::Pop,
            0x51 => Opcode::Mload,
            0x52 => Opcode::Mstore,
            0x53 => Opcode::Mstore8,
            0x54 => Opcode::Sload,
            0x55 => Opcode::Sstore,
            0x56 => Opcode::Jump,
            0x57 => Opcode::Jumpi,
            0x58 => Opcode::Pc,
            0x59 => Opcode::Msize,
            0x5a => Opcode::Gas,
            0x5b => Opcode::Jumpdest,
            0x5c => Opcode::Tload,
            0x5d => Opcode::Tstore,
            0x5e => Opcode::Mcopy,
            0x5f => Opcode::Push(0),
            0xf0 => Opcode::Call,
            0xf1 => Opcode::Callcode,
            0xf2 => Opcode::DelegateCall,
            0xf3 => Opcode::Return,
            0xfa => Opcode::StaticCall,
            0xfd => Opcode::Revert,
            0xfe => Opcode::Invalid,
            0xff => Opcode::SelfDestruct,
            _ => {
                if (0x60..=0x7f).contains(&b) {
                    Opcode::Push((b - 0x60 + 1) as u32)
                } else if (0x80..=0x8f).contains(&b) {
                    Opcode::Dup((b - 0x80 + 1) as u32)
                } else if (0x90..=0x9f).contains(&b) {
                    Opcode::Swap((b - 0x90 + 1) as u32)
                } else {
                    Opcode::Unknown(b)
                }
            }
        }
    }
}

impl fmt::Display for Opcode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Opcode::Stop => write!(f, "STOP"),
            Opcode::Add => write!(f, "ADD"),
            Opcode::Mul => write!(f, "MUL"),
            Opcode::Sub => write!(f, "SUB"),
            Opcode::Div => write!(f, "DIV"),
            Opcode::Sdiv => write!(f, "SDIV"),
            Opcode::And => write!(f, "AND"),
            Opcode::Or => write!(f, "OR"),
            Opcode::Xor => write!(f, "XOR"),
            Opcode::Not => write!(f, "NOT"),
            Opcode::Lt => write!(f, "LT"),
            Opcode::Gt => write!(f, "GT"),
            Opcode::Slt => write!(f, "SLT"),
            Opcode::Sgt => write!(f, "SGT"),
            Opcode::Eq => write!(f, "EQ"),
            Opcode::Iszero => write!(f, "ISZERO"),
            Opcode::Push(n) => write!(f, "PUSH{n}"),
            Opcode::Dup(n) => write!(f, "DUP{n}"),
            Opcode::Swap(n) => write!(f, "SWAP{n}"),
            Opcode::Pop => write!(f, "POP"),
            Opcode::Mload => write!(f, "MLOAD"),
            Opcode::Mstore => write!(f, "MSTORE"),
            Opcode::Mstore8 => write!(f, "MSTORE8"),
            Opcode::Sload => write!(f, "SLOAD"),
            Opcode::Sstore => write!(f, "SSTORE"),
            Opcode::Jump => write!(f, "JUMP"),
            Opcode::Jumpi => write!(f, "JUMPI"),
            Opcode::Pc => write!(f, "PC"),
            Opcode::Msize => write!(f, "MSIZE"),
            Opcode::Gas => write!(f, "GAS"),
            Opcode::Jumpdest => write!(f, "JUMPDEST"),
            Opcode::Tload => write!(f, "TLOAD"),
            Opcode::Tstore => write!(f, "TSTORE"),
            Opcode::Mcopy => write!(f, "MCOPY"),
            Opcode::Call => write!(f, "CALL"),
            Opcode::Callcode => write!(f, "CALLCODE"),
            Opcode::DelegateCall => write!(f, "DELEGATECALL"),
            Opcode::StaticCall => write!(f, "STATICCALL"),
            Opcode::Return => write!(f, "RETURN"),
            Opcode::Revert => write!(f, "REVERT"),
            Opcode::Invalid => write!(f, "INVALID"),
            Opcode::SelfDestruct => write!(f, "SELFDESTRUCT"),
            Opcode::Sha3 => write!(f, "SHA3"),
            Opcode::Address => write!(f, "ADDRESS"),
            Opcode::Origin => write!(f, "ORIGIN"),
            Opcode::Caller => write!(f, "CALLER"),
            Opcode::Callvalue => write!(f, "CALLVALUE"),
            Opcode::Calldataload => write!(f, "CALLDATALOAD"),
            Opcode::Calldatasize => write!(f, "CALLDATASIZE"),
            Opcode::Calldatacopy => write!(f, "CALLDATACOPY"),
            Opcode::Codesize => write!(f, "CODESIZE"),
            Opcode::Codecopy => write!(f, "CODECOPY"),
            Opcode::Returndatasize => write!(f, "RETURNDATASIZE"),
            Opcode::Returndatacopy => write!(f, "RETURNDATACOPY"),
            Opcode::Timestamp => write!(f, "TIMESTAMP"),
            Opcode::Number => write!(f, "NUMBER"),
            Opcode::Gaslimit => write!(f, "GASLIMIT"),
            Opcode::Unknown(b) => write!(f, "UNKNOWN(0x{b:02x})"),
        }
    }
}

/// Parse raw bytecode into a list of instructions.
pub fn disassemble(bytecode: &[u8]) -> Vec<Instruction> {
    let mut instructions = Vec::new();
    let mut pc = 0;

    while pc < bytecode.len() {
        let b = bytecode[pc];
        let opcode = Opcode::from_byte(b);
        let (push_data, advance) = match &opcode {
            Opcode::Push(n) => {
                let n = *n as usize;
                let end = (pc + 1 + n).min(bytecode.len());
                let data = bytecode[(pc + 1)..end].to_vec();
                (data, 1 + n)
            }
            _ => (Vec::new(), 1),
        };

        instructions.push(Instruction {
            pc,
            opcode,
            push_data,
        });
        pc += advance;
    }

    instructions
}

/// Scan for PUSH4 <selector> EQ PUSH1..4 <dest> JUMPI dispatcher patterns.
pub fn find_dispatcher_jumpdests(insns: &[Instruction]) -> Vec<([u8; 4], usize)> {
    let mut results = Vec::new();

    for window in insns.windows(4) {
        if window.len() < 4 {
            continue;
        }
        if let Opcode::Push(4) = &window[0].opcode {
            if window[0].push_data.len() == 4 {
                let sel: [u8; 4] = window[0].push_data[..4].try_into().unwrap();
                if window[1].opcode == Opcode::Eq
                    && matches!(window[2].opcode, Opcode::Push(1..=4))
                    && window[3].opcode == Opcode::Jumpi
                {
                    let dest_bytes = &window[2].push_data;
                    let mut jumpdest: usize = 0;
                    for &byte in dest_bytes {
                        jumpdest = (jumpdest << 8) | (byte as usize);
                    }
                    results.push((sel, jumpdest));
                }
            }
        }
    }

    results
}

/// Check if an opcode is an external call (CALL, STATICCALL, DELEGATECALL).
pub fn is_external_call(op: &Opcode) -> bool {
    matches!(
        op,
        Opcode::Call | Opcode::StaticCall | Opcode::DelegateCall | Opcode::Callcode
    )
}

/// Check if an opcode writes to storage.
pub fn is_storage_write(op: &Opcode) -> bool {
    *op == Opcode::Sstore
}

/// Extract the isolated code path for a specific callback handler.
///
/// Starting from the given jumpdest PC, collect instructions until:
/// - A JUMPDEST that is the known entry point of a *different* selector
/// - A terminator (STOP/RETURN/REVERT/INVALID) that is a real handler exit —
///   i.e. only padding/other terminators follow before the next sibling entry
/// - End of instructions
///
/// Internal terminators that are followed by more real code (e.g. the
/// `REVERT` emitted for `if (x) revert; sstore(...); call(...); return`) do
/// NOT truncate the segment, so operations after them are still analyzed.
/// JUMPDESTs that are not known dispatcher targets (internal branches of the
/// callback itself) do not terminate the segment.
pub fn extract_callback_segment<'a>(
    insns: &'a [Instruction],
    jumpdest: usize,
    current_selector: [u8; 4],
    all_dispatcher_jumpdests: &[([u8; 4], usize)],
) -> &'a [Instruction] {
    // Convert the bytecode PC of the jumpdest into an instruction index.
    let start = match insns.iter().position(|insn| insn.pc == jumpdest) {
        Some(idx) => idx,
        None => return &[],
    };

    // Instruction indices of the entry points of other callbacks.
    let other_entry_indices: Vec<usize> = all_dispatcher_jumpdests
        .iter()
        .filter(|(sel, _)| *sel != current_selector)
        .filter_map(|(_, dest)| insns.iter().position(|insn| insn.pc == *dest))
        .collect();

    let mut i = start;
    while i < insns.len() {
        // A sibling handler entry always ends this segment.
        if other_entry_indices.contains(&i) {
            break;
        }
        let op = &insns[i].opcode;
        // Terminators only end the segment when nothing but padding/other
        // terminators follows before the next sibling entry (a real handler
        // exit). An internal branch-exit terminator with more code after it
        // must not truncate the segment.
        if is_terminator(op) && !has_real_code_after(insns, i, &other_entry_indices) {
            i += 1; // include the terminator
            break;
        }
        i += 1;
    }

    &insns[start..i]
}

/// Return true if any non-terminator instruction lies strictly between `idx`
/// and the next sibling-handler entry (or the end of the instruction list).
/// Used to tell a handler's real exit terminator apart from an internal
/// branch-exit (REVERT/INVALID padding) that still has real code after it.
fn has_real_code_after(insns: &[Instruction], idx: usize, sibling_entries: &[usize]) -> bool {
    let end = sibling_entries
        .iter()
        .filter(|&&s| s > idx)
        .min()
        .copied()
        .unwrap_or(insns.len());
    insns[idx + 1..end]
        .iter()
        .any(|insn| !is_terminator(&insn.opcode))
}

/// Check if an opcode is a terminator (STOP, RETURN, REVERT, INVALID).
pub fn is_terminator(op: &Opcode) -> bool {
    matches!(
        op,
        Opcode::Stop | Opcode::Return | Opcode::Revert | Opcode::Invalid
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a synthetic contract with a dispatcher and two handlers:
    /// sel A handler does SSTORE then STOP; sel B handler just RETURNs.
    /// Handlers are placed AFTER the dispatcher block, with internal
    /// JUMPDESTs in between to prove they do not terminate the segment.
    fn synthetic_contract() -> Vec<u8> {
        let sel_a: [u8; 4] = [0xaa, 0xbb, 0xcc, 0x01];
        let sel_b: [u8; 4] = [0xaa, 0xbb, 0xcc, 0x02];
        // Layout (byte offsets):
        // 0x00: PUSH4 sel_a EQ PUSH2 <dest_a> JUMPI
        // 0x0a: PUSH4 sel_b EQ PUSH2 <dest_b> JUMPI
        // 0x14: PUSH1 0x00 PUSH1 0x00 REVERT  (fallback)
        // dest_a = 0x19: JUMPDEST SSTORE JUMPDEST STOP
        // dest_b = 0x1d: JUMPDEST PUSH1 0x00 RETURN
        let mut code = Vec::new();
        code.extend_from_slice(&[0x63]); // PUSH4
        code.extend_from_slice(&sel_a);
        code.push(0x14); // EQ
        code.push(0x61); // PUSH2
        code.extend_from_slice(&[0x00, 0x19]); // dest_a
        code.push(0x57); // JUMPI

        code.extend_from_slice(&[0x63]);
        code.extend_from_slice(&sel_b);
        code.push(0x14); // EQ
        code.push(0x61); // PUSH2
        code.extend_from_slice(&[0x00, 0x1d]); // dest_b
        code.push(0x57); // JUMPI

        code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xfd]); // PUSH1 0 PUSH1 0 REVERT

        code.extend_from_slice(&[0x5b]); // JUMPDEST @0x19
        code.push(0x55); // SSTORE
        code.extend_from_slice(&[0x5b]); // JUMPDEST (internal branch!)
        code.push(0x00); // STOP

        code.extend_from_slice(&[0x5b]); // JUMPDEST @0x1d
        code.extend_from_slice(&[0x60, 0x00]); // PUSH1 0
        code.push(0xf3); // RETURN

        code
    }

    #[test]
    fn dispatcher_captures_real_jumpdests() {
        let insns = disassemble(&synthetic_contract());
        let matches = find_dispatcher_jumpdests(&insns);
        assert_eq!(matches.len(), 2, "expected 2 dispatcher matches");
        assert_eq!(matches[0].0, [0xaa, 0xbb, 0xcc, 0x01]);
        assert_eq!(matches[0].1, 0x19, "must capture real jumpdest PC, not 0");
        assert_eq!(matches[1].0, [0xaa, 0xbb, 0xcc, 0x02]);
        assert_eq!(matches[1].1, 0x1d);
    }

    #[test]
    fn isolates_callback_segment_to_its_handler() {
        let insns = disassemble(&synthetic_contract());
        let matches = find_dispatcher_jumpdests(&insns);

        let seg_a = extract_callback_segment(&insns, matches[0].1, matches[0].0, &matches);
        assert!(
            seg_a.iter().any(|i| i.opcode == Opcode::Sstore),
            "segment A must contain SSTORE"
        );
        assert!(
            seg_a.iter().any(|i| i.opcode == Opcode::Stop),
            "segment A must contain STOP"
        );
        assert!(
            !seg_a.iter().any(|i| i.opcode == Opcode::Return),
            "segment A must NOT leak into handler B"
        );
        assert!(
            seg_a
                .iter()
                .filter(|i| i.opcode == Opcode::Jumpdest)
                .count()
                >= 2,
            "internal JUMPDESTs must not terminate segment A"
        );

        let seg_b = extract_callback_segment(&insns, matches[1].1, matches[1].0, &matches);
        assert!(
            seg_b.iter().any(|i| i.opcode == Opcode::Return),
            "segment B must contain RETURN"
        );
        assert!(
            !seg_b.iter().any(|i| i.opcode == Opcode::Sstore),
            "segment B must NOT contain handler A's SSTORE"
        );
    }

    #[test]
    fn unknown_jumpdest_pc_returns_empty() {
        let insns = disassemble(&synthetic_contract());
        let seg = extract_callback_segment(&insns, 0x9999, [0; 4], &[]);
        assert!(seg.is_empty(), "unknown PC must yield empty segment");
    }

    #[test]
    fn internal_revert_is_followed_by_more_code() {
        // Handler that mirrors `if (x) revert; sstore(...); call(...); return`:
        // a branch-exit REVERT appears before the real handler body. The segment
        // must NOT stop at the REVERT — SSTORE and CALL after it must be kept so
        // risk analysis does not miss them (false negative).
        // 0x00 JUMPDEST PUSH1 0 REVERT SSTORE CALL RETURN
        let mut code = Vec::new();
        code.push(0x5b); // JUMPDEST @0x00
        code.extend_from_slice(&[0x60, 0x00]); // PUSH1 0
        code.push(0xfd); // REVERT (internal branch-exit)
        code.push(0x55); // SSTORE
        code.push(0xf0); // CALL
        code.push(0xf3); // RETURN

        let insns = disassemble(&code);
        let seg = extract_callback_segment(&insns, 0x00, [0xaa, 0xbb, 0xcc, 0x03], &[]);

        assert!(
            seg.iter().any(|i| i.opcode == Opcode::Sstore),
            "SSTORE following an internal REVERT must be included in the segment"
        );
        assert!(
            seg.iter().any(|i| i.opcode == Opcode::Call),
            "CALL following an internal REVERT must be included in the segment"
        );
        assert!(
            seg.iter().any(|i| i.opcode == Opcode::Revert),
            "the internal REVERT itself should be part of the segment"
        );
        assert!(
            seg.iter().any(|i| i.opcode == Opcode::Return),
            "handler's real exit RETURN must be included"
        );
    }

    #[test]
    fn terminator_followed_only_by_padding_still_ends_segment() {
        // A handler's real exit STOP followed by INVALID contract-end padding
        // must end the segment at the STOP — the padding is not included.
        // 0x00 JUMPDEST SSTORE STOP INVALID INVALID INVALID
        let mut code = Vec::new();
        code.push(0x5b); // JUMPDEST @0x00
        code.push(0x55); // SSTORE
        code.push(0x00); // STOP
        code.push(0xfe); // INVALID padding
        code.push(0xfe);
        code.push(0xfe);

        let insns = disassemble(&code);
        let seg = extract_callback_segment(&insns, 0x00, [0xaa, 0xbb, 0xcc, 0x04], &[]);

        assert!(seg.iter().any(|i| i.opcode == Opcode::Sstore));
        assert!(seg.iter().any(|i| i.opcode == Opcode::Stop));
        assert!(
            seg.iter().filter(|i| i.opcode == Opcode::Invalid).count() == 0,
            "trailing INVALID contract-end padding must be excluded"
        );
    }

    #[test]
    fn disassembles_cancun_and_shanghai_opcodes() {
        let code = vec![0x5c, 0x5d, 0x5e, 0x5f];
        let insns = disassemble(&code);
        assert_eq!(insns.len(), 4);
        assert_eq!(insns[0].opcode, Opcode::Tload);
        assert_eq!(insns[1].opcode, Opcode::Tstore);
        assert_eq!(insns[2].opcode, Opcode::Mcopy);
        assert_eq!(insns[3].opcode, Opcode::Push(0));
    }

    #[test]
    fn dispatcher_captures_push1_and_push3_jumpdests() {
        let sel_a: [u8; 4] = [0x11, 0x22, 0x33, 0x44];
        let sel_b: [u8; 4] = [0x55, 0x66, 0x77, 0x88];
        let mut code = Vec::new();
        // PUSH4 sel_a EQ PUSH1 0x0f JUMPI
        code.extend_from_slice(&[0x63, 0x11, 0x22, 0x33, 0x44, 0x14, 0x60, 0x0f, 0x57]);
        // PUSH4 sel_b EQ PUSH3 0x000102 JUMPI
        code.extend_from_slice(&[
            0x63, 0x55, 0x66, 0x77, 0x88, 0x14, 0x62, 0x00, 0x01, 0x02, 0x57,
        ]);

        let insns = disassemble(&code);
        let matches = find_dispatcher_jumpdests(&insns);
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0], (sel_a, 0x0f));
        assert_eq!(matches[1], (sel_b, 0x000102));
    }
}
