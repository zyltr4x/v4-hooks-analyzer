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

/// Scan for PUSH4 <selector> EQ JUMPI dispatcher patterns.
pub fn find_dispatcher_jumpdests(insns: &[Instruction]) -> Vec<([u8; 4], usize)> {
    let mut results = Vec::new();

    for window in insns.windows(3) {
        if window.len() < 3 {
            continue;
        }
        if let Opcode::Push(4) = &window[0].opcode {
            if window[0].push_data.len() == 4 {
                let sel: [u8; 4] = window[0].push_data[..4].try_into().unwrap();
                if window[1].opcode == Opcode::Eq && window[2].opcode == Opcode::Jumpi {
                    results.push((sel, 0));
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
