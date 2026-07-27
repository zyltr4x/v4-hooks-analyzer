use crate::analyzer::bytecode::{Instruction, Opcode, is_external_call, is_storage_write};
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
/// `segment` is a slice of instructions roughly corresponding to one callback.
pub fn analyze_callback_segment(
    insns: &[Instruction],
    callback_name: &str,
    _selector: &[u8; 4],
) -> Vec<RiskFlag> {
    let mut flags = Vec::new();

    // Track state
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

    // --- Heuristic checks ---

    // 1. Selfdestruct = critical
    if has_selfdestruct {
        flags.push(RiskFlag {
            severity: Severity::Critical,
            message: format!(
                "{callback_name}: contains SELFDESTRUCT — hook can destroy itself"
            ),
            pc: None,
        });
    }

    // 2. External call in a swap callback = high risk (reentrancy / flash loan)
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
        // Check if any SSTORE comes after a CALL
        let reentrant = sstore_pcs.iter().any(|s| {
            call_pcs.iter().any(|c| *s > *c)
        });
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

    // 4. Storage writes in read-only callbacks
    if callback_name.contains("Initialize") || callback_name.contains("Lockdown") {
        if has_sstore {
            flags.push(RiskFlag {
                severity: Severity::Medium,
                message: format!(
                    "{callback_name}: writes to storage — expected to be benign \
                     but worth auditing"
                ),
                pc: sstore_pcs.first().copied(),
            });
        }
    }

    // 5. Check for DELEGATECALL (proxy behavior = high risk)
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

    // 6. Timestamp/number dependency in swap callbacks
    if callback_name.contains("Swap") || callback_name.contains("Donate") {
        let has_time_dep = opcode_set.contains(&Opcode::Timestamp)
            || opcode_set.contains(&Opcode::Number);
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
    let is_delta_callback = callback_name.contains("ReturnDelta");
    if is_delta_callback {
        flags.push(RiskFlag {
            severity: Severity::Info,
            message: format!(
                "{callback_name}: is delta-capable — can modify swap/liquidity \
                 return values, audit with extra care"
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
    // Cap at 100
    score.min(100)
}

/// Scan raw opcodes for external call patterns across the entire contract.
pub fn scan_contract_wide(insns: &[Instruction]) -> Vec<RiskFlag> {
    let mut flags = Vec::new();

    // Count total external calls
    let ext_calls: Vec<&Instruction> = insns
        .iter()
        .filter(|i| is_external_call(&i.opcode))
        .collect();

    if ext_calls.is_empty() {
        return flags;
    }

    // Are there more than 5 external calls?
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

    // Check for SELFDESTRUCT anywhere
    if insns.iter().any(|i| i.opcode == Opcode::SelfDestruct) {
        flags.push(RiskFlag {
            severity: Severity::Critical,
            message: "Contract contains SELFDESTRUCT — can be self-destructed".into(),
            pc: None,
        });
    }

    // Check for DELEGATECALL anywhere
    if insns.iter().any(|i| i.opcode == Opcode::DelegateCall) {
        flags.push(RiskFlag {
            severity: Severity::High,
            message: "Contract uses DELEGATECALL — can execute arbitrary code".into(),
            pc: None,
        });
    }

    flags
}
