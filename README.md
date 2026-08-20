# HookVault — Uniswap v4 Hook Security Testing Harness

> **M2 prototype** · Part of the Uniswap Foundation Grants application (Concept A)
> See `../../docs/uniswap-grant-application.md` for the full application package.

## What this is

HookVault is an open-source, MIT-licensed security testing harness for **Uniswap v4
hooks**. v4 hooks run arbitrary code inside swaps; the ecosystem has discovery tools
(hookrank.io) but no open, standardized *security testing harness*. This is that
harness.

It deploys a real v4 pool (with the hook under test), runs a battery of adversarial
attack scenarios, and produces a structured report of which scenarios the hook
survived.

## Current status (M2)

| Feature | Status |
|---|---|
| Pool setup with any hook (vanity-address flag handling) | ✅ |
| **15 attack scenarios** (was 5 in M1) | ✅ |
| **Per-scenario pool isolation** (fresh pool per scenario) | ✅ |
| **Dynamic price limits** (1% tolerance from current price) | ✅ |
| Scenario reports (survived / failed + summary) | ✅ |
| Example vulnerable hook (reentrancy demo) | ✅ |
| Foundry fuzz integration (`fuzzSwapSequence`) | ✅ deterministic |
| JSON report export (`exportReportsJson`) | ✅ |
| Forge script CLI runner (`RunVault.s.sol`) | ✅ |
| GitHub Actions CI (build + test + lint) | ✅ |
| Foundry test suite | ✅ 8/8 passing |
| On-chain deployment / public reports | ⏳ M3 |
| 10 hook projects onboarded | ⏳ M3 |

## Attack scenarios (15, M2)

| # | Scenario | What it checks |
|---|---|---|
| 1 | Reentrancy | Hook re-enters the pool mid-swap (e.g. calls `manager.unlock` from a callback) |
| 2 | Callback abuse | Hook attempts to call back into PoolManager during a swap |
| 3 | MEV sandwich | Simulated front-run + victim swap + back-run; flags value extraction |
| 4 | Fee manipulation | Swap with hook influence on fees must not corrupt or bypass fee logic |
| 5 | Slippage | Oversized swap must be constrained by the price limit |
| 6 | Donation theft | Hook must not drain donated fees (donate + check balance) |
| 7 | Dynamic fee extreme | Hook must not return absurd dynamic fees |
| 8 | Delta manipulation | Hook `beforeSwapDelta` values must stay within sane bounds |
| 9 | DoS / griefing | Hook must not permanently block add-liquidity or swaps |
| 10 | Liquidity theft | Unauthorized liquidity removal (foreign salt) must revert |
| 11 | Price manipulation | Round-trip buy/sell must not show asymmetric hook pricing |
| 12 | Gas griefing | Callback gas overhead must stay under budget (500k) |
| 13 | Flash loan abuse | Unpaid `unlock`+`take` must be rejected (`CurrencyNotSettled`) |
| 14 | Cross-pool arbitrage | Standard swaps must not leak value to the hook |
| 15 | Hook data injection | Malicious `hookData` must be handled safely |

## Quick start

```bash
# Requires Foundry (https://book.getfoundry.sh/)
forge build
forge test
```

Run the CLI battery (prints a JSON report):

```bash
forge script script/RunVault.s.sol --sig "runDemo()"
```

## Usage pattern

```solidity
HookVault vault = new HookVault();
IHooks myHook = new MyHook(manager);          // your hook under test
vault.setUpPool(myHook, 3000, 60);            // 0.3% fee pool, tick spacing 60
vault.runAllScenarios();                      // run the 15-scenario battery
string memory json = vault.exportReportsJson(); // structured report
```

## Methodology (M2)

- **Isolation**: every scenario runs on a freshly deployed pool (new PoolManager,
  tokens, routers) so results are not corrupted by earlier scenarios' state.
- **Dynamic limits**: price limits are computed from the current `sqrtPriceX96`
  with a 1% tolerance instead of hardcoded MIN/MAX — this makes each scenario
  pass/fail on hook behavior, not on stale pool state.
- **Deterministic fuzz**: `fuzzSwapSequence(iterations, seed)` uses a seed-derived
  PRNG so failures are reproducible.

## Roadmap (M3 → M4)

- **M3**: Public beta — onboard 10 hook projects, publish reports on GitHub, CLI
  installable via foundry tooling
- **M4**: Integrate with the Uniswap Foundation Security Fund (UFSF) audit-subsidy
  pipeline, hook audit pre-screening service

## License

MIT — open source by design (this is a public good for the v4 ecosystem).