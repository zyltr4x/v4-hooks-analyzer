use crate::analyzer::bytecode::{self, find_dispatcher_jumpdests, Instruction};
use crate::analyzer::callbacks::{build_selector_map, HookCallback};
use crate::analyzer::risks::{
    analyze_callback_segment, risk_score, scan_contract_wide, scan_eip1967_proxy, RiskFlag,
    Severity,
};
use serde::Serialize;

#[derive(Serialize)]
pub struct JsonReport {
    pub analyzer_version: String,
    pub target: TargetInfo,
    pub address_flag_callbacks: Vec<String>,
    pub detected_callbacks: Vec<JsonCallbackResult>,
    pub proxy_analysis: Vec<JsonRiskFlag>,
    pub contract_wide_risks: Vec<JsonRiskFlag>,
    pub summary: JsonSummary,
}

#[derive(Serialize)]
pub struct TargetInfo {
    pub address: String,
    pub chain_id: u64,
    pub bytecode_len: usize,
    pub instruction_count: usize,
    pub dispatcher_paths: usize,
}

#[derive(Serialize)]
pub struct JsonCallbackResult {
    pub name: String,
    pub selector: String,
    pub signature: String,
    pub delta_capable: bool,
    pub risk_score: u8,
    pub flags: Vec<JsonRiskFlag>,
}

#[derive(Serialize)]
pub struct JsonRiskFlag {
    pub severity: String,
    pub message: String,
    pub pc: Option<usize>,
}

#[derive(Serialize)]
pub struct JsonSummary {
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub verdict: String,
}

pub fn generate_json_report(
    address: &str,
    chain_id: u64,
    bytecode_len: usize,
    insns: &[Instruction],
    flag_callbacks: &[&HookCallback],
) -> String {
    let sel_map = build_selector_map();
    let dispatcher_matches = find_dispatcher_jumpdests(insns);

    let address_flag_callbacks: Vec<String> =
        flag_callbacks.iter().map(|h| h.name.to_string()).collect();

    // Detect callbacks from bytecode
    let mut detected_callbacks = Vec::new();

    // Pass 1: PUSH4 immediates
    for window in insns.windows(3) {
        let sel: [u8; 4] = match &window[0].opcode {
            crate::analyzer::bytecode::Opcode::Push(4) if window[0].push_data.len() == 4 => {
                window[0].push_data[..4].try_into().unwrap_or([0; 4])
            }
            _ => continue,
        };
        let Some(hook) = sel_map.get(&sel) else {
            continue;
        };
        if detected_callbacks
            .iter()
            .any(|c: &JsonCallbackResult| c.name == hook.name)
        {
            continue;
        }

        let flags = match dispatcher_matches.iter().find(|(s, _)| *s == sel) {
            Some((_, jumpdest)) => {
                let segment =
                    bytecode::extract_callback_segment(insns, *jumpdest, sel, &dispatcher_matches);
                analyze_callback_segment(segment, hook.name, &sel)
            }
            None => {
                let mut f = analyze_callback_segment(insns, hook.name, &sel);
                f.push(RiskFlag {
                    severity: Severity::Info,
                    message: format!(
                        "{}: no dispatcher entry found — whole-contract scan, isolation unverified",
                        hook.name
                    ),
                    pc: Some(window[0].pc),
                });
                f
            }
        };

        let score = risk_score(hook.name, &flags);
        let json_flags: Vec<JsonRiskFlag> = flags
            .iter()
            .map(|f| JsonRiskFlag {
                severity: f.severity.to_string(),
                message: f.message.clone(),
                pc: f.pc,
            })
            .collect();

        detected_callbacks.push(JsonCallbackResult {
            name: hook.name.to_string(),
            selector: format!("0x{}", hex::encode(hook.selector)),
            signature: hook.signature.to_string(),
            delta_capable: hook.delta_capable,
            risk_score: score,
            flags: json_flags,
        });
    }

    // Pass 2: Dispatcher entries
    for (sel, jumpdest) in &dispatcher_matches {
        if let Some(hook) = sel_map.get(sel) {
            if detected_callbacks
                .iter()
                .any(|c: &JsonCallbackResult| c.name == hook.name)
            {
                continue;
            }
            let segment =
                bytecode::extract_callback_segment(insns, *jumpdest, *sel, &dispatcher_matches);
            let flags = analyze_callback_segment(segment, hook.name, sel);
            let score = risk_score(hook.name, &flags);
            let json_flags: Vec<JsonRiskFlag> = flags
                .iter()
                .map(|f| JsonRiskFlag {
                    severity: f.severity.to_string(),
                    message: f.message.clone(),
                    pc: f.pc,
                })
                .collect();

            detected_callbacks.push(JsonCallbackResult {
                name: hook.name.to_string(),
                selector: format!("0x{}", hex::encode(hook.selector)),
                signature: hook.signature.to_string(),
                delta_capable: hook.delta_capable,
                risk_score: score,
                flags: json_flags,
            });
        }
    }

    let proxy_flags = scan_eip1967_proxy(insns);
    let contract_flags = scan_contract_wide(insns);

    let json_proxy_flags: Vec<JsonRiskFlag> = proxy_flags
        .iter()
        .map(|f| JsonRiskFlag {
            severity: f.severity.to_string(),
            message: f.message.clone(),
            pc: f.pc,
        })
        .collect();

    let json_contract_flags: Vec<JsonRiskFlag> = contract_flags
        .iter()
        .map(|f| JsonRiskFlag {
            severity: f.severity.to_string(),
            message: f.message.clone(),
            pc: f.pc,
        })
        .collect();

    let mut critical_count = 0;
    let mut high_count = 0;
    let mut medium_count = 0;
    let mut low_count = 0;

    for cb in &detected_callbacks {
        for f in &cb.flags {
            match f.severity.as_str() {
                "CRITICAL" => critical_count += 1,
                "HIGH" => high_count += 1,
                "MEDIUM" => medium_count += 1,
                "LOW" => low_count += 1,
                _ => {}
            }
        }
    }

    for f in proxy_flags.iter().chain(contract_flags.iter()) {
        match f.severity {
            Severity::Critical => critical_count += 1,
            Severity::High => high_count += 1,
            Severity::Medium => medium_count += 1,
            Severity::Low => low_count += 1,
            Severity::Info => {}
        }
    }

    let verdict = if critical_count > 0 {
        "HIGH_RISK"
    } else if high_count > 0 {
        "ELEVATED_RISK"
    } else {
        "LOW_RISK"
    };

    let report = JsonReport {
        analyzer_version: env!("CARGO_PKG_VERSION").to_string(),
        target: TargetInfo {
            address: address.to_string(),
            chain_id,
            bytecode_len,
            instruction_count: insns.len(),
            dispatcher_paths: dispatcher_matches.len(),
        },
        address_flag_callbacks,
        detected_callbacks,
        proxy_analysis: json_proxy_flags,
        contract_wide_risks: json_contract_flags,
        summary: JsonSummary {
            critical_count,
            high_count,
            medium_count,
            low_count,
            verdict: verdict.to_string(),
        },
    };

    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::bytecode::disassemble;
    use crate::analyzer::callbacks::detect_callbacks_from_address;

    #[test]
    fn json_report_generation_structure() {
        let addr = "0x0000000000000000000000000000000000000080"; // bit 7 = beforeSwap
        let flag_callbacks = detect_callbacks_from_address(addr);
        let code = vec![0x5c, 0x5d, 0x5f]; // TLOAD, TSTORE, PUSH0
        let insns = disassemble(&code);

        let json_str = generate_json_report(addr, 1, code.len(), &insns, &flag_callbacks);
        assert!(json_str.contains("\"analyzer_version\": \"1.0.0\""));
        assert!(json_str.contains("\"address\": \"0x0000000000000000000000000000000000000080\""));
        assert!(json_str.contains("\"chain_id\": 1"));
        assert!(json_str.contains("\"beforeSwap\""));
        assert!(json_str.contains("\"verdict\": \"LOW_RISK\""));
    }
}
