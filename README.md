# v4-hooks-analyzer 🔍

**CLI security analyzer for Uniswap V4 hook contracts.**

Analyzes deployed hook contracts across Ethereum EVM chains — detects which V4 callbacks are implemented (via both address bit flags **and** bytecode selector matching), disassembles EVM bytecode, flags security risks, and detects upgradeable proxy patterns.

## Features

### v1.0.0 (Final Release)
- **Cancun / Shanghai EVM Opcodes** — native disassembly support for `PUSH0` (0x5f), `TLOAD` (0x5c), `TSTORE` (0x5d), and `MCOPY` (0x5e) used in modern Solidity 0.8.20+ Uniswap V4 hook contracts.
- **Multi-Chain RPC Auto-Resolution** — analyze hooks on Ethereum (1), Optimism (10), Polygon (137), Base (8453), Arbitrum (42161), or Unichain (130) with automatic RPC defaults via `--chain`.
- **JSON Output Mode (`--json`)** — machine-readable structured JSON report output for CI/CD automation, GitHub Actions, and automated contract scanners.
- **Enhanced Dispatcher Isolation** — parses `PUSH1` through `PUSH4` jump destinations (`PUSH4 sel → EQ → PUSH1..4 dest → JUMPI`) for callback isolation.
- **Complete EIP-1967 Proxy Detection** — scans Implementation, Admin, and Beacon storage slots.
- **Transient Storage Security Heuristics** — identifies EIP-1153 `TLOAD`/`TSTORE` usage for V4 lock/accounting patterns.

### v0.3.1
- **No silent callback drop** — PUSH4-found selectors without a PUSH2
  dispatcher entry fall back to a labeled whole-contract scan ("isolation unverified") instead of being discarded.
- **No segment truncation** — `extract_callback_segment` preserves code paths past internal REVERT/INVALID branch exits.
- **Clippy-clean** — zero warnings across codebase.

### v0.3
- **Per-callback bytecode isolation** — each detected callback's risk analysis runs on its isolated code path.
- **Real dispatcher jumpdest capture** — `find_dispatcher_jumpdests` parses dispatcher jump targets dynamically.

### v0.2
- **Dual detection**: address bit flags (`address & 0x3FFF`) **and** bytecode selector scanning (14 keccak256 selectors).
- **EVM disassembly** — identifies CALL, SSTORE, DELEGATECALL, SELFDESTRUCT, TIMESTAMP, NUMBER.
- **7 risk heuristics** per callback.
- **EIP-1967 proxy detection** and color-coded reports.

## Quick Start

```bash
# Analyze a hook on Mainnet
cargo run -- 0x4440854B2d02C57A0Dc5c58b7A884562D875c0c4

# Analyze a hook on Base (chain 8453)
cargo run -- <ADDRESS> -c 8453

# Generate JSON report for CI/automation
cargo run -- <ADDRESS> --chain 42161 --json

# Use custom RPC endpoint
cargo run -- <ADDRESS> -r "https://eth.merkle.io"
```

## How Hook Detection Works

Uniswap V4 hooks encode their implemented callbacks in the **lower 14 bits of their deployed address**. Additionally, the bytecode is scanned for dispatcher patterns matching known 4-byte selectors.

| Bit | Callback | Risk |
|-----|----------|------|
| 13  | beforeInitialize | Low |
| 12  | afterInitialize | Low |
| 11  | beforeAddLiquidity | Medium |
| 10  | afterAddLiquidity | Medium |
| 9   | beforeRemoveLiquidity | Medium |
| 8   | afterRemoveLiquidity | Medium |
| 7   | beforeSwap | High |
| 6   | afterSwap | High |
| 5   | beforeDonate | Medium |
| 4   | afterDonate | Medium |
| 3   | beforeSwapReturnDelta | High |
| 2   | afterSwapReturnDelta | High |
| 1   | afterAddLiquidityReturnDelta | Medium |
| 0   | afterRemoveLiquidityReturnDelta | Medium |

## ⚠️ Important Caveats

**Address flags ≠ code behavior.** The address bits tell you which callbacks a hook *may* execute (checked by PoolManager at initialization). They do NOT tell you what the callback code actually does. A hook with only beforeSwap/afterSwap flags can still be fully malicious within that scope.

**Static analysis is point-in-time.** A hook that limits malicious behaviour based on runtime state (e.g. only after block N, above a balance threshold) may appear clean. For upgradeable hooks (EIP-1967 or similar), the implementation can change between scan and interaction. Treat a clean scan as a starting point, not a guarantee.

## Roadmap

- [x] **v0.1**: Initial release — address flag detection, EVM disassembly, 7 risk heuristics
- [x] **v0.2**: Bytecode selector matching, EIP-1967 proxy detection, dual detection display, user caveats
- [x] **v0.3**: Per-callback bytecode isolation (disassemble only the relevant code paths)
- [x] **v0.4**: ABI integration and selector decoding framework
- [x] **v0.5**: Transient storage accounting & Cancun opcode support (`PUSH0`, `TLOAD`, `TSTORE`, `MCOPY`)
- [x] **v0.6**: JSON output for CI/automation pipelines (`--json`)
- [x] **v1.0**: Multi-chain support (Base, Arbitrum, Optimism, Polygon, Unichain) & Production v1.0.0 Release

## Donate

If this tool saves you from a rugged hook or helps your audit, consider buying me a coffee ☕

```
0x522F1288B68B1B892c81C1D5734ccc355e58896A
```

ETH / ERC-20 on any chain. Every contribution funds more features, more chains, more security research.

## License

MIT
