# v4-hooks-analyzer 🔍

**CLI security analyzer for Uniswap V4 hook contracts.**

Analyzes deployed hook contracts on Ethereum mainnet — detects which V4 callbacks are implemented (via both address bit flags **and** bytecode selector matching), disassembles EVM bytecode, flags security risks, and detects upgradeable proxy patterns.

## Features

### v0.3.1
- **No silent callback drop** — PUSH4-found selectors without a PUSH2
  dispatcher entry now fall back to a labeled whole-contract scan
  ("isolation unverified") instead of being discarded (regression fix)
- **No segment truncation** — `extract_callback_segment` no longer cuts a
  handler at an internal REVERT/INVALID branch-exit followed by real code
- **Clippy-clean** — all `cargo clippy -- -D warnings` errors fixed
- **+4 regression tests** (7 total)

### v0.3
- **Per-callback bytecode isolation** — each detected callback's risk
  analysis now runs on its own isolated code path (from the dispatcher
  JUMPDEST to its terminator) instead of scanning the whole contract.
  Eliminates false positives where one callback's SSTORE/CALL flagged
  unrelated callbacks.
- **Real dispatcher jumpdest capture** — `find_dispatcher_jumpdests`
  now parses the `PUSH4 selector → EQ → PUSH2 dest → JUMPI` pattern and
  records the actual handler entry PC (previously hardcoded to 0).
- **Unit tests** for dispatcher parsing and segment isolation on
  synthetic bytecode.

### v0.2
- **Dual detection**: address bit flags (canonical V4 method — `address & 0x3FFF`)
  **and** bytecode selector scanning (14 real keccak256 selectors)
- **EVM disassembly** — parses ~40 opcodes, identifies CALL, SSTORE, SELFDESTRUCT
- **7 risk heuristics** per callback:
  - Selfdestruct (critical)
  - DELEGATECALL / proxy behavior (critical)
  - Reentrancy (state change after external call)
  - External calls during swap/donate
  - TIMESTAMP/NUMBER dependency (MEV vector)
  - Delta capability warnings
- **EIP-1967 proxy detection** — identifies upgradeable implementation slots
  with separate severity category; flags that scans are **point-in-time only**
- **Clear disclaimers** about:
  - Address flags vs code behavior (flags ≠ code safety)
  - Static analysis limitations (runtime-only malicious paths)
  - Upgradeable proxies (implementation can change post-scan)
- **Color-coded reports** — scores from 0-100 per callback, final verdict

## Quick Start

```bash
# Analyze a hook on mainnet
cargo run -- 0x4440854B2d02C57A0Dc5c58b7A884562D875c0c4 \
  -r "https://ethereum-rpc.publicnode.com"

# Custom RPC
cargo run -- <ADDRESS> -r "https://eth.merkle.io"
```

## How Hook Detection Works

Uniswap V4 hooks encode their implemented callbacks in the **lower 14 bits of their deployed address**. Additionally, the bytecode is scanned for PUSH4+EQ+JUMPI dispatcher patterns matching known 4-byte selectors.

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
- [ ] **v0.4**: ABI integration via Etherscan for signature matching
- [ ] **v0.5**: Flash loan risk analysis + oracle manipulation detection
- [ ] **v0.6**: JSON output for CI/automation pipelines
- [ ] **v1.0**: Multi-chain support (Base, Arbitrum, Optimism, Polygon)

## Donate

If this tool saves you from a rugged hook or helps your audit, consider buying me a coffee ☕

```
0x522F1288B68B1B892c81C1D5734ccc355e58896A
```

ETH / ERC-20 on any chain. Every contribution funds more features, more chains, more security research.

## License

MIT
