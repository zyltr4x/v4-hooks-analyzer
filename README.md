# v4-hooks-analyzer 🔍

**CLI security analyzer for Uniswap V4 hook contracts.**

Analyzes deployed hook contracts on Ethereum mainnet — detects which V4 callbacks are implemented, disassembles bytecode, and flags security risks before you interact with a pool.

## Features

- **Callback detection** via address bit flags (the canonical V4 approach — `address & 0x3FFF`)
- **EVM disassembly** — parses ~40 opcodes, identifies CALL, SSTORE, SELFDESTRUCT
- **Risk heuristics** — 7 pattern checks per callback:
  - Selfdestruct (critical)
  - DELEGATECALL / proxy behavior (critical)
  - Reentrancy (state change after external call)
  - External calls during swap/donate
  - TIMESTAMP/NUMBER dependency (MEV vector)
  - Delta capability warnings
- **Color-coded reports** — scores from 0-100 per callback, final verdict

## Quick Start

```bash
# Analyze a hook on mainnet
cargo run -- 0x4440854B2d02C57A0Dc5c58b7A884562D875c0c4 \
  -r "https://ethereum-rpc.publicnode.com"

# Custom RPC
cargo run -- <ADDRESS> -r "https://eth.merkle.io"
```

## Example Output

```
╔══════════════════════════════════════════════════╗
║      Uniswap V4 Hook Security Analyzer v0.1      ║
╚══════════════════════════════════════════════════╝

📄 Contract Overview
  Address:         0x4440854B2d02C57A0Dc5c58b7A884562D875c0c4
  Code size:       10180 bytes (9.9 KB)
  Instructions:    4386

🔍 Detected Hook Callbacks (via address flags)
  BEFORE_SWAP | AFTER_SWAP | BEFORE_DONATE | ...

⚠️  Contract-Wide Risks
  [MEDIUM] Contract has 13 external call sites

📊 Summary
  ✅ 0 critical severity
  ✅ 0 high severity
  ✅ LOW RISK — No critical or high-severity findings
```

## How Hook Detection Works

Uniswap V4 hooks encode their implemented callbacks in the **lower 14 bits of their deployed address**. This is the canonical detection method used by the PoolManager itself:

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

## Roadmap

- [ ] **v0.2**: Per-callback bytecode isolation (disassemble only the relevant code paths)
- [ ] **v0.3**: ABI integration via Etherscan for signature matching
- [ ] **v0.4**: Flash loan risk analysis + oracle manipulation detection
- [ ] **v0.5**: JSON output for CI/automation pipelines
- [ ] **v1.0**: Multi-chain support (Base, Arbitrum, Optimism, Polygon)

## Donate

If this tool saves you from a rugged hook or helps your audit, consider buying me a coffee ☕

```
0x522F1288B68B1B892c81C1D5734ccc355e58896A
```

ETH / ERC-20 on any chain. Every contribution funds more features, more chains, more security research.

## License

MIT
