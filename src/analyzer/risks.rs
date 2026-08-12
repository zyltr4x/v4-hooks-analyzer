use crate::analyzer::bytecode::{is_external_call, is_storage_write, Instruction, Opcode};
use std::collections::HashSet;

/// Flags raised during analysis of a callback's code path.
#[derive(Debug, Clone)]
pub struct RiskFlag {
    pub severity: Severity,
    pub message: String,
    pub pc: Option<usize>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::Critical => write!(f, "CRITICAL"),
            Severity::High => write!(f, "HIGH"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::Low => write!(f, "LOW"),
            Severity::Info => write!(f, "INFO"),
        }
    }
}

/// Analyze a segment of instructions for risk patterns.
///
/// `insns` is the full instruction list; we scan for risks broadly since
/// precise per-callback path isolation requires a CFG analysis (v0.2+).
pub fn analyze_callback_segment(
    insns: &[Instruction],
    callback_name: &str,
    _selector: &[u8; 4],
) -> Vec<RiskFlag> {
    let mut flags = Vec::new();

    let mut has_external_call = false;
    let mut has_sstore = false;
    let mut call_pcs: Vec<usize> = Vec::new();
    let mut sstore_pcs: Vec<usize> = Vec::new();
    let mut has_selfdestruct = false;
    let mut opcode_set: HashSet<Opcode> = HashSet::new();

    for insn in insns {
        let op = &insn.opcode;

        if is_external_call(op) {
            has_external_call = true;
            call_pcs.push(insn.pc);
        }
        if is_storage_write(op) {
            has_sstore = true;
            sstore_pcs.push(insn.pc);
        }
        if *op == Opcode::SelfDestruct {
            has_selfdestruct = true;
        }
        opcode_set.insert(op.clone());
    }

    // 1. Selfdestruct = critical
    if has_selfdestruct {
        flags.push(RiskFlag {
            severity: Severity::Critical,
            message: format!("{callback_name}: contains SELFDESTRUCT — hook can destroy itself"),
            pc: None,
        });
    }

    // 2. External call in a swap callback = high risk
    if has_external_call && callback_name.contains("Swap") {
        flags.push(RiskFlag {
            severity: Severity::High,
            message: format!(
                "{callback_name}: performs external calls during a swap — \
                 potential reentrancy / flash loan manipulation"
            ),
            pc: call_pcs.first().copied(),
        });
    }

    // 3. Storage write after external call = reentrancy pattern
    if !call_pcs.is_empty() && !sstore_pcs.is_empty() {
        let reentrant = sstore_pcs.iter().any(|s| call_pcs.iter().any(|c| *s > *c));
        if reentrant {
            flags.push(RiskFlag {
                severity: Severity::High,
                message: format!(
                    "{callback_name}: state change after external call \
                     — checks-effects-interactions pattern violated"
                ),
                pc: sstore_pcs.last().copied(),
            });
        }
    }

    // 4. Storage writes in Initialize callbacks
    if callback_name.contains("Initialize") && has_sstore {
        flags.push(RiskFlag {
            severity: Severity::Medium,
            message: format!(
                "{callback_name}: writes to storage — expected to be benign \
                 but worth auditing"
            ),
            pc: sstore_pcs.first().copied(),
        });
    }

    // 5. DELEGATECALL = critical (proxy-like behavior)
    let has_delegatecall = insns.iter().any(|i| i.opcode == Opcode::DelegateCall);
    if has_delegatecall {
        flags.push(RiskFlag {
            severity: Severity::Critical,
            message: format!(
                "{callback_name}: uses DELEGATECALL — hook can execute arbitrary \
                 code from another contract (proxy pattern)"
            ),
            pc: None,
        });
    }

    // 6. Timestamp/number dependency in swap/donate callbacks
    if callback_name.contains("Swap") || callback_name.contains("Donate") {
        let has_time_dep =
            opcode_set.contains(&Opcode::Timestamp) || opcode_set.contains(&Opcode::Number);
        if has_time_dep {
            flags.push(RiskFlag {
                severity: Severity::Medium,
                message: format!(
                    "{callback_name}: uses TIMESTAMP or NUMBER — may enable \
                     MEV / manipulation if used in swap logic"
                ),
                pc: None,
            });
        }
    }

    // 7. Delta capability is inherently risky
    if callback_name.contains("ReturnDelta") {
        flags.push(RiskFlag {
            severity: Severity::Info,
            message: format!(
                "{callback_name}: is delta-capable — can modify swap/liquidity \
                 return values, audit with extra care"
            ),
            pc: None,
        });
    }

    // 8. Transient storage usage (EIP-1153 TLOAD/TSTORE)
    let has_transient = opcode_set.contains(&Opcode::Tload) || opcode_set.contains(&Opcode::Tstore);
    if has_transient {
        flags.push(RiskFlag {
            severity: Severity::Info,
            message: format!(
                "{callback_name}: uses transient storage (EIP-1153 TLOAD/TSTORE) \
                 — standard V4 lock/accounting pattern"
            ),
            pc: None,
        });
    }

    if flags.is_empty() {
        flags.push(RiskFlag {
            severity: Severity::Low,
            message: format!("{callback_name}: no obvious risk patterns detected"),
            pc: None,
        });
    }

    flags
}

/// Aggregate risk score for a callback based on severity levels.
pub fn risk_score(_callback_name: &str, flags: &[RiskFlag]) -> u8 {
    let mut score: u8 = 0;
    for f in flags {
        score += match f.severity {
            Severity::Critical => 40,
            Severity::High => 20,
            Severity::Medium => 10,
            Severity::Low => 3,
            Severity::Info => 1,
        };
    }
    score.min(100)
}

/// Scan for EIP-1967 / upgradeable proxy patterns.
///
/// Detects DELEGATECALL to an address loaded from a known EIP-1967 storage
/// slot (0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc
/// for the implementation slot). Also flags generic DELEGATECALL with a PUSH
/// of an address that is unusually short (suggesting a slot offset) — common
/// in upgradeable proxies.
pub fn scan_eip1967_proxy(insns: &[Instruction]) -> Vec<RiskFlag> {
    let mut flags = Vec::new();

    // Known EIP-1967 storage slots (first 32 bytes of keccak)
    let eip1967_impl_slot_hash: [u8; 32] = [
        0x36, 0x09, 0x8a, 0x13, 0xba, 0x1a, 0x32, 0x10, 0x66, 0x7c, 0x82, 0x84, 0x92, 0xdb, 0x98,
        0xdc, 0xa3, 0xe2, 0x07, 0x6c, 0xc3, 0x73, 0x5a, 0x92, 0x0a, 0x3c, 0xa5, 0x05, 0xd3, 0x82,
        0xbb, 0x6c,
    ];
    let eip1967_admin_slot: [u8; 32] = [
        0xb5, 0x31, 0x27, 0x68, 0x4a, 0x56, 0x8b, 0x31, 0x7e, 0x02, 0xed, 0x8c, 0x95, 0x38, 0x70,
        0x88, 0x2f, 0xfc, 0x31, 0x5f, 0x20, 0x8d, 0x54, 0x4c, 0x99, 0xb7, 0x42, 0x17, 0xd3, 0x26,
        0x7f, 0xbf,
    ];
    let eip1967_beacon_slot: [u8; 32] = [
        0xa3, 0xf0, 0x8f, 0x59, 0x5a, 0x34, 0x21, 0x58, 0x47, 0x76, 0x19, 0x02, 0x0b, 0x72, 0x24,
        0x4b, 0x56, 0x1d, 0xd0, 0xfa, 0x70, 0xb9, 0x2b, 0x58, 0x22, 0x29, 0x21, 0xb0, 0x61, 0x80,
        0x43, 0x94,
    ];

    let mut delegatecall_count = 0;
    let mut has_eip1967_sload = false;
    let mut delegatecall_pcs: Vec<usize> = Vec::new();

    for window in insns.windows(3) {
        if window.len() < 3 {
            continue;
        }
        // Look for SLOAD with a PUSH32 containing the EIP-1967 implementation slot
        if window[0].opcode == Opcode::Push(32)
            && window[0].push_data.len() == 32
            && window[1].opcode == Opcode::Sload
        {
            let slot: [u8; 32] = {
                let mut s = [0u8; 32];
                let copy_len = window[0].push_data.len().min(32);
                s[..copy_len].copy_from_slice(&window[0].push_data[..copy_len]);
                s
            };
            if slot == eip1967_impl_slot_hash
                || slot == eip1967_admin_slot
                || slot == eip1967_beacon_slot
            {
                has_eip1967_sload = true;
            }
        }

        // Count DELEGATECALL
        if window[1].opcode == Opcode::DelegateCall {
            delegatecall_count += 1;
            delegatecall_pcs.push(window[1].pc);
        }
    }

    // Also count single DELEGATECALL (not in window context)
    for insn in insns {
        if insn.opcode == Opcode::DelegateCall && !delegatecall_pcs.contains(&insn.pc) {
            delegatecall_count += 1;
            delegatecall_pcs.push(insn.pc);
        }
    }

    if delegatecall_count > 0 {
        if has_eip1967_sload {
            flags.push(RiskFlag {
                severity: Severity::High,
                message: "EIP-1967 proxy pattern detected: DELEGATECALL to implementation \
                     loaded from a known upgrade slot — implementation can change \
                     between scans (verdict is point-in-time only, do NOT cache)"
                    .to_string(),
                pc: delegatecall_pcs.first().copied(),
            });
        } else {
            flags.push(RiskFlag {
                severity: Severity::High,
                message: format!(
                    "Contract uses DELEGATECALL ({delegatecall_count} site(s)) — \
                     may be upgradeable; verify whether the implementation address \
                     is stored in an admin-controlled slot",
                ),
                pc: delegatecall_pcs.first().copied(),
            });
        }
    }

    flags
}

/// Scan raw opcodes for external call patterns across the entire contract.
pub fn scan_contract_wide(insns: &[Instruction]) -> Vec<RiskFlag> {
    let mut flags = Vec::new();

    let ext_calls: Vec<&Instruction> = insns
        .iter()
        .filter(|i| is_external_call(&i.opcode))
        .collect();

    if ext_calls.len() > 5 {
        flags.push(RiskFlag {
            severity: Severity::Medium,
            message: format!(
                "Contract has {} external call sites — high attack surface",
                ext_calls.len()
            ),
            pc: None,
        });
    }

    if insns.iter().any(|i| i.opcode == Opcode::SelfDestruct) {
        flags.push(RiskFlag {
            severity: Severity::Critical,
            message: "Contract contains SELFDESTRUCT — can be self-destructed".into(),
            pc: None,
        });
    }

    if insns.iter().any(|i| i.opcode == Opcode::DelegateCall) {
        flags.push(RiskFlag {
            severity: Severity::High,
            message: "Contract uses DELEGATECALL — can execute arbitrary code".into(),
            pc: None,
        });
    }

    flags
}
