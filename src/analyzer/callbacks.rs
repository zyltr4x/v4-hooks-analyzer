use std::collections::HashMap;

/// Known Uniswap V4 hook callbacks, their bit flags, selectors, and risk weights.
///
/// In Uniswap V4, a hook contract indicates which callbacks it implements
/// via the lower 14 bits of its deployed address. This is the definitive
/// source of truth for *which callbacks the hook can execute* — more
/// reliable than bytecode scanning for permission detection.
///
/// ⚠️  **Important**: the address flags tell you what callbacks a hook is
///     *allowed* to run (the PoolManager checks these at initialization).
///     They do NOT tell you what the callback code actually does. A hook
///     with only beforeSwap/afterSwap flags can still be fully malicious
///     within that scope. Always pair flag detection with bytecode analysis.
#[derive(Debug, Clone, PartialEq)]
pub struct HookCallback {
    pub name: &'static str,
    /// Bit mask in the lower 14 bits of the hook address
    pub flag: u16,
    /// 4-byte function selector (keccak256(signature)[:4])
    pub selector: [u8; 4],
    pub signature: &'static str,
    /// Whether the hook can return a delta (modify swap/liquidity results)
    pub delta_capable: bool,
    /// Risk weight (0-10)
    pub risk_weight: u8,
}

/// All V4 hook callbacks, sorted by bit position (high to low).
pub const ALL_HOOKS: &[HookCallback] = &[
    HookCallback {
        name: "beforeInitialize",
        flag: 1 << 13,    // 0x2000
        selector: [0xbf, 0x94, 0x1e, 0x13],
        signature: "beforeInitialize(address,(address,address,uint24,int24,uint160),uint160)",
        delta_capable: false,
        risk_weight: 3,
    },
    HookCallback {
        name: "afterInitialize",
        flag: 1 << 12,    // 0x1000
        selector: [0xd6, 0x49, 0xc8, 0xcb],
        signature: "afterInitialize(address,(address,address,uint24,int24,uint160),uint160,int24)",
        delta_capable: false,
        risk_weight: 3,
    },
    HookCallback {
        name: "beforeAddLiquidity",
        flag: 1 << 11,    // 0x0800
        selector: [0x26, 0xac, 0xa9, 0xb4],
        signature: "beforeAddLiquidity(address,(address,address,uint24,int24,uint160),(address,int24,int24,uint256,uint256),bytes)",
        delta_capable: false,
        risk_weight: 5,
    },
    HookCallback {
        name: "afterAddLiquidity",
        flag: 1 << 10,    // 0x0400
        selector: [0x8f, 0x94, 0x2a, 0xf0],
        signature: "afterAddLiquidity(address,(address,address,uint24,int24,uint160),(address,int24,int24,uint256,uint256),(int128,int128),(int128,int128),bytes)",
        delta_capable: false,
        risk_weight: 5,
    },
    HookCallback {
        name: "beforeRemoveLiquidity",
        flag: 1 << 9,     // 0x0200
        selector: [0x06, 0x52, 0x13, 0x07],
        signature: "beforeRemoveLiquidity(address,(address,address,uint24,int24,uint160),(address,int24,int24,uint256,uint256),bytes)",
        delta_capable: false,
        risk_weight: 5,
    },
    HookCallback {
        name: "afterRemoveLiquidity",
        flag: 1 << 8,     // 0x0100
        selector: [0xf9, 0x6c, 0x4b, 0xbb],
        signature: "afterRemoveLiquidity(address,(address,address,uint24,int24,uint160),(address,int24,int24,uint256,uint256),(int128,int128),(int128,int128),bytes)",
        delta_capable: false,
        risk_weight: 5,
    },
    HookCallback {
        name: "beforeSwap",
        flag: 1 << 7,     // 0x0080
        selector: [0xd0, 0x5f, 0xe2, 0x29],
        signature: "beforeSwap(address,(address,address,uint24,int24,uint160),(address,int24,int256,uint160,bytes),bytes)",
        delta_capable: false,
        risk_weight: 7,
    },
    HookCallback {
        name: "afterSwap",
        flag: 1 << 6,     // 0x0040
        selector: [0x83, 0x0b, 0xb7, 0xc2],
        signature: "afterSwap(address,(address,address,uint24,int24,uint160),(address,int24,int256,uint160,bytes),(int128,int128),bytes)",
        delta_capable: false,
        risk_weight: 8,
    },
    HookCallback {
        name: "beforeDonate",
        flag: 1 << 5,     // 0x0020
        selector: [0x17, 0x50, 0x05, 0xb9],
        signature: "beforeDonate(address,(address,address,uint24,int24,uint160),uint256,uint256,bytes)",
        delta_capable: false,
        risk_weight: 4,
    },
    HookCallback {
        name: "afterDonate",
        flag: 1 << 4,     // 0x0010
        selector: [0x30, 0x3a, 0x28, 0x45],
        signature: "afterDonate(address,(address,address,uint24,int24,uint160),uint256,uint256,bytes)",
        delta_capable: false,
        risk_weight: 4,
    },
    HookCallback {
        name: "beforeSwapReturnDelta",
        flag: 1 << 3,     // 0x0008
        selector: [0x1e, 0x71, 0xed, 0xb5],
        signature: "beforeSwapReturnDelta(address,(address,address,uint24,int24,uint160),(address,int24,int256,uint160,bytes),bytes)",
        delta_capable: true,
        risk_weight: 7,
    },
    HookCallback {
        name: "afterSwapReturnDelta",
        flag: 1 << 2,     // 0x0004
        selector: [0xb2, 0xc6, 0x16, 0xa6],
        signature: "afterSwapReturnDelta(address,(address,address,uint24,int24,uint160),(address,int24,int256,uint160,bytes),(int128,int128),bytes)",
        delta_capable: true,
        risk_weight: 8,
    },
    HookCallback {
        name: "afterAddLiquidityReturnDelta",
        flag: 1 << 1,     // 0x0002
        selector: [0x56, 0x4a, 0xfb, 0x7c],
        signature: "afterAddLiquidityReturnDelta(address,(address,address,uint24,int24,uint160),(address,int24,int24,uint256,uint256),(int128,int128),(int128,int128),bytes)",
        delta_capable: true,
        risk_weight: 6,
    },
    HookCallback {
        name: "afterRemoveLiquidityReturnDelta",
        flag: 1 << 0,     // 0x0001
        selector: [0xc4, 0x58, 0x68, 0x4b],
        signature: "afterRemoveLiquidityReturnDelta(address,(address,address,uint24,int24,uint160),(address,int24,int24,uint256,uint256),(int128,int128),(int128,int128),bytes)",
        delta_capable: true,
        risk_weight: 6,
    },
];

/// Build a map from 4-byte selector → HookCallback for bytecode pattern matching.
pub fn build_selector_map() -> HashMap<[u8; 4], &'static HookCallback> {
    let mut map = HashMap::new();
    for hook in ALL_HOOKS {
        map.insert(hook.selector, hook);
    }
    map
}

/// Parse a hook address and return which callbacks are active via bit flags.
///
/// # Important
///
/// The address flags indicate which callbacks the hook *may* execute (the
/// PoolManager checks these bits at pool initialization). They do NOT tell
/// you what the callback code actually does. A hook with only beforeSwap
/// and afterSwap flags can still be fully malicious within that scope.
pub fn detect_callbacks_from_address(address: &str) -> Vec<&'static HookCallback> {
    let flags = parse_address_flags(address);
    ALL_HOOKS
        .iter()
        .filter(|h| flags & h.flag != 0)
        .collect()
}

/// Get the raw flags value from a hook address.
pub fn get_hook_flags(address: &str) -> u16 {
    parse_address_flags(address)
}

/// Parse the lower 14 bits (hook flags) from an Ethereum address.
///
/// The address is 20 bytes (40 hex chars); we extract only the last 4 hex
/// chars (16 bits) and mask to 14 bits, since u64 can't hold the full address.
fn parse_address_flags(address: &str) -> u16 {
    let addr_hex = address.trim_start_matches("0x");
    // Take only the last 4 hex characters (16 bits — enough for 14-bit flags)
    let tail = if addr_hex.len() > 4 {
        &addr_hex[addr_hex.len() - 4..]
    } else {
        addr_hex
    };
    let low16 = u64::from_str_radix(tail, 16).unwrap_or(0);
    (low16 & 0x3FFF) as u16
}
