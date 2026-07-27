/// Known Uniswap V4 hook callbacks, their bit flags, and risk weights.
///
/// In Uniswap V4, a hook contract indicates which callbacks it implements
/// via the lower 14 bits of its deployed address. This is the definitive
/// source of truth — more reliable than bytecode scanning.
#[derive(Debug, Clone, PartialEq)]
pub struct HookCallback {
    pub name: &'static str,
    /// Bit mask in the lower 14 bits of the hook address
    pub flag: u16,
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
        signature: "beforeInitialize(address,(address,address,uint24,int24,uint160),uint160)",
        delta_capable: false,
        risk_weight: 3,
    },
    HookCallback {
        name: "afterInitialize",
        flag: 1 << 12,    // 0x1000
        signature: "afterInitialize(address,(address,address,uint24,int24,uint160),uint160,int24)",
        delta_capable: false,
        risk_weight: 3,
    },
    HookCallback {
        name: "beforeAddLiquidity",
        flag: 1 << 11,    // 0x0800
        signature: "beforeAddLiquidity(address,(address,address,uint24,int24,uint160),(address,int24,int24,uint256,uint256),bytes)",
        delta_capable: false,
        risk_weight: 5,
    },
    HookCallback {
        name: "afterAddLiquidity",
        flag: 1 << 10,    // 0x0400
        signature: "afterAddLiquidity(address,(address,address,uint24,int24,uint160),(address,int24,int24,uint256,uint256),(int128,int128),(int128,int128),bytes)",
        delta_capable: false,
        risk_weight: 5,
    },
    HookCallback {
        name: "beforeRemoveLiquidity",
        flag: 1 << 9,     // 0x0200
        signature: "beforeRemoveLiquidity(address,(address,address,uint24,int24,uint160),(address,int24,int24,uint256,uint256),bytes)",
        delta_capable: false,
        risk_weight: 5,
    },
    HookCallback {
        name: "afterRemoveLiquidity",
        flag: 1 << 8,     // 0x0100
        signature: "afterRemoveLiquidity(address,(address,address,uint24,int24,uint160),(address,int24,int24,uint256,uint256),(int128,int128),(int128,int128),bytes)",
        delta_capable: false,
        risk_weight: 5,
    },
    HookCallback {
        name: "beforeSwap",
        flag: 1 << 7,     // 0x0080
        signature: "beforeSwap(address,(address,address,uint24,int24,uint160),(address,int24,int256,uint160,bytes),bytes)",
        delta_capable: false,
        risk_weight: 7,
    },
    HookCallback {
        name: "afterSwap",
        flag: 1 << 6,     // 0x0040
        signature: "afterSwap(address,(address,address,uint24,int24,uint160),(address,int24,int256,uint160,bytes),(int128,int128),bytes)",
        delta_capable: false,
        risk_weight: 8,
    },
    HookCallback {
        name: "beforeDonate",
        flag: 1 << 5,     // 0x0020
        signature: "beforeDonate(address,(address,address,uint24,int24,uint160),uint256,uint256,bytes)",
        delta_capable: false,
        risk_weight: 4,
    },
    HookCallback {
        name: "afterDonate",
        flag: 1 << 4,     // 0x0010
        signature: "afterDonate(address,(address,address,uint24,int24,uint160),uint256,uint256,bytes)",
        delta_capable: false,
        risk_weight: 4,
    },
    HookCallback {
        name: "beforeSwapReturnDelta",
        flag: 1 << 3,     // 0x0008
        signature: "beforeSwapReturnDelta(address,(address,address,uint24,int24,uint160),(address,int24,int256,uint160,bytes),bytes)",
        delta_capable: true,
        risk_weight: 7,
    },
    HookCallback {
        name: "afterSwapReturnDelta",
        flag: 1 << 2,     // 0x0004
        signature: "afterSwapReturnDelta(address,(address,address,uint24,int24,uint160),(address,int24,int256,uint160,bytes),(int128,int128),bytes)",
        delta_capable: true,
        risk_weight: 8,
    },
    HookCallback {
        name: "afterAddLiquidityReturnDelta",
        flag: 1 << 1,     // 0x0002
        signature: "afterAddLiquidityReturnDelta(address,(address,address,uint24,int24,uint160),(address,int24,int24,uint256,uint256),(int128,int128),(int128,int128),bytes)",
        delta_capable: true,
        risk_weight: 6,
    },
    HookCallback {
        name: "afterRemoveLiquidityReturnDelta",
        flag: 1 << 0,     // 0x0001
        signature: "afterRemoveLiquidityReturnDelta(address,(address,address,uint24,int24,uint160),(address,int24,int24,uint256,uint256),(int128,int128),(int128,int128),bytes)",
        delta_capable: true,
        risk_weight: 6,
    },
];

/// Parse a hook address and return which callbacks are active via bit flags.
pub fn detect_callbacks_from_address(address: &str) -> Vec<&'static HookCallback> {
    // Parse the address, extract the lower 14 bits
    let addr_hex = address.trim_start_matches("0x");
    let addr_int = u64::from_str_radix(addr_hex, 16).unwrap_or(0);
    let flags = (addr_int & 0x3FFF) as u16; // lower 14 bits

    ALL_HOOKS
        .iter()
        .filter(|h| flags & h.flag != 0)
        .collect()
}

/// Get the raw flags value from a hook address.
pub fn get_hook_flags(address: &str) -> u16 {
    let addr_hex = address.trim_start_matches("0x");
    let addr_int = u64::from_str_radix(addr_hex, 16).unwrap_or(0);
    (addr_int & 0x3FFF) as u16
}
