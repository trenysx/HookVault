# HookVault — Uniswap v4 Hook Security Testing Harness

> **M1 prototype** · Part of the Uniswap Foundation Grants application (Concept A)
> See `../../docs/uniswap-grant-application.md` for the full application package.

## What this is

HookVault is an open-source, MIT-licensed security testing harness for **Uniswap v4
hooks**. v4 hooks run arbitrary code inside swaps; the ecosystem has discovery tools
(hookrank.io) but no open, standardized *security testing harness*. This is that
harness.

It deploys a real v4 pool (with the hook under test), runs a battery of adversarial
attack scenarios, and produces a structured report of which scenarios the hook
survived.

## Current status (M1)

| Feature | Status |
|---|---|
| Pool setup with any hook (vanity-address flag handling) | ✅ |
| 5 core attack scenarios | ✅ |
| Scenario reports (survived / failed + summary) | ✅ |
| Example vulnerable hook (reentrancy demo) | ✅ |
| Foundry test suite | ✅ 4/4 passing |
| On-chain deployment / CLI reports | ⏳ M2 |
| Fuzz integration (Foundry) | ⏳ M2 |
| 15+ scenarios | ⏳ M2 |

## Attack scenarios (M1)

| # | Scenario | What it checks |
|---|---|---|
| 1 | Reentrancy | Hook re-enters the pool mid-swap (e.g. calls `manager.unlock` from a callback) |
| 2 | Callback abuse | Hook attempts to call back into PoolManager during a swap |
| 3 | MEV sandwich | Simulated front-run + victim swap + back-run; flags value extraction |
| 4 | Fee manipulation | Swap with hook influence on fees must not corrupt or bypass fee logic |
| 5 | Slippage | Oversized swap must be constrained by the price limit |

## Quick start

```bash
# Requires Foundry (https://book.getfoundry.sh/)
forge build
forge test
```

## Usage pattern

```solidity
HookVault vault = new HookVault();
IHooks myHook = new MyHook(manager);          // your hook under test
vault.setUpPool(myHook, 3000, 60);            // 0.3% fee pool, tick spacing 60
vault.runAllScenarios();                      // run the 5-scenario battery
HookVault.ScenarioReport[] memory reports = vault.getReports();
// reports[i].survived == true  => hook passed scenario i
```

## Roadmap (M2 → M4)

- **M2**: Foundry fuzz integration, scenario count 5 → 15+, CI pipeline, JSON report export
- **M3**: Public beta — onboard 10 hook projects, publish reports on GitHub
- **M4**: Integrate with the Uniswap Foundation Security Fund (UFSF) audit-subsidy pipeline

## License

MIT — open source by design (this is a public good for the v4 ecosystem).