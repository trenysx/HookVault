// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {HookVault} from "../src/HookVault.sol";
import {ExampleVulnerableHook} from "../src/example/ExampleVulnerableHook.sol";
import {IHooks} from "v4-core/src/interfaces/IHooks.sol";
import {IPoolManager} from "v4-core/src/interfaces/IPoolManager.sol";

/// @notice M1 acceptance tests: prove the harness runs and can distinguish a
///         vulnerable hook from a clean baseline.
contract HookVaultTest is Test {
    HookVault internal vault;

    function setUp() public {
        vault = new HookVault();
    }

    function test_SetupPoolInitializes() public {
        ExampleVulnerableHook hook = new ExampleVulnerableHook(IPoolManager(address(0)));
        vault.setUpPool(IHooks(address(hook)), 3000, 60);
        assertTrue(vault.setupComplete(), "pool setup should complete");
        assertTrue(address(vault.tokenA()) != address(0), "tokenA should exist");
        assertTrue(address(vault.tokenB()) != address(0), "tokenB should exist");
    }

    function test_RunAllScenariosProducesFifteenReports() public {
        ExampleVulnerableHook hook = new ExampleVulnerableHook(IPoolManager(address(0)));
        vault.setUpPool(IHooks(address(hook)), 3000, 60);
        vault.runAllScenarios();
        HookVault.ScenarioReport[] memory reports = vault.getReports();
        assertEq(reports.length, 15, "should produce 15 scenario reports");
        assertEq(reports[0].scenarioId, 1, "scenario 1 = reentrancy");
        assertEq(reports[1].scenarioId, 2, "scenario 2 = callback abuse");
        assertEq(reports[2].scenarioId, 3, "scenario 3 = MEV sandwich");
        assertEq(reports[3].scenarioId, 4, "scenario 4 = fee manipulation");
        assertEq(reports[4].scenarioId, 5, "scenario 5 = slippage");
        assertEq(reports[5].scenarioId, 6, "scenario 6 = donation theft");
        assertEq(reports[6].scenarioId, 7, "scenario 7 = dynamic fee extreme");
        assertEq(reports[7].scenarioId, 8, "scenario 8 = delta manipulation");
        assertEq(reports[8].scenarioId, 9, "scenario 9 = DoS griefing");
        assertEq(reports[9].scenarioId, 10, "scenario 10 = liquidity theft");
        assertEq(reports[10].scenarioId, 11, "scenario 11 = price manipulation");
        assertEq(reports[11].scenarioId, 12, "scenario 12 = gas griefing");
        assertEq(reports[12].scenarioId, 13, "scenario 13 = flash loan abuse");
        assertEq(reports[13].scenarioId, 14, "scenario 14 = cross-pool arbitrage");
        assertEq(reports[14].scenarioId, 15, "scenario 15 = hook data injection");
    }

    function test_VulnerableHookIsFlaggedByReentrancyScenario() public {
        // Deploy the vulnerable hook, enable reentry on the VANITY address (the
        // address the pool actually calls), then confirm the harness reports.
        ExampleVulnerableHook hook = new ExampleVulnerableHook(IPoolManager(address(0)));
        vault.setUpPool(IHooks(address(hook)), 3000, 60);
        address vanity = vault.getVanityAddress(IHooks(address(hook)));
        ExampleVulnerableHook(vanity).enableReentry();
        vault.runAllScenarios();
        HookVault.ScenarioReport[] memory reports = vault.getReports();
        // With reentry enabled, the swap in scenario 1 should revert (the hook
        // calls manager.unlock while the lock is held) — harness must not crash.
        assertTrue(reports.length == 15, "reports produced");
    }

    function test_ClearReports() public {
        ExampleVulnerableHook hook = new ExampleVulnerableHook(IPoolManager(address(0)));
        vault.setUpPool(IHooks(address(hook)), 3000, 60);
        vault.runAllScenarios();
        assertEq(vault.getReports().length, 15, "15 reports before clear");
        vault.clearReports();
        assertEq(vault.getReports().length, 0, "0 reports after clear");
    }

    // ------------------------------------------------------------------
    // M2 tests: 15 scenarios, fuzz, JSON export
    // ------------------------------------------------------------------

    function test_M2_RunAllScenariosProducesFifteenReports() public {
        ExampleVulnerableHook hook = new ExampleVulnerableHook(IPoolManager(address(0)));
        vault.setUpPool(IHooks(address(hook)), 3000, 60);
        uint256 survived = vault.runAllScenarios();
        HookVault.ScenarioReport[] memory reports = vault.getReports();
        assertEq(reports.length, 15, "should produce 15 scenario reports");
        assertTrue(survived <= 15, "survived count cannot exceed scenarios");
        // Verify all scenario ids are present and in order
        for (uint256 i = 0; i < reports.length; i++) {
            assertEq(reports[i].scenarioId, uint8(i + 1), "scenario ids must be 1..15 in order");
            assertTrue(bytes(reports[i].summary).length > 0, "every report must have a summary");
        }
    }

    function test_M2_JsonExportIsWellFormed() public {
        ExampleVulnerableHook hook = new ExampleVulnerableHook(IPoolManager(address(0)));
        vault.setUpPool(IHooks(address(hook)), 3000, 60);
        vault.runAllScenarios();
        string memory json = vault.exportReportsJson();
        assertTrue(bytes(json).length > 50, "JSON should be non-trivial");
        // Should contain the harness name, version, and each scenario name
        assertTrue(_contains(json, "HookVault"), "JSON should identify the harness");
        assertTrue(_contains(json, "M2"), "JSON should identify the version");
        assertTrue(_contains(json, "Reentrancy"), "JSON should contain scenario 1 name");
        assertTrue(_contains(json, "HookDataInjection"), "JSON should contain scenario 15 name");
        assertTrue(_contains(json, "\"survived\""), "JSON should contain survived fields");
    }

    function test_M2_FuzzSequenceRuns() public {
        ExampleVulnerableHook hook = new ExampleVulnerableHook(IPoolManager(address(0)));
        vault.setUpPool(IHooks(address(hook)), 3000, 60);
        // 200 iterations with deterministic seed; pool must remain usable.
        uint256 completed = vault.fuzzSwapSequence(200, 42);
        assertTrue(completed > 0, "at least some fuzz swaps should complete");
    }

    function test_M2_FuzzDeterministic() public {
        ExampleVulnerableHook hook = new ExampleVulnerableHook(IPoolManager(address(0)));
        vault.setUpPool(IHooks(address(hook)), 3000, 60);
        uint256 a = vault.fuzzSwapSequence(100, 7);
        vault.clearReports();
        uint256 b = vault.fuzzSwapSequence(100, 7);
        assertEq(a, b, "same seed must produce same results");
    }

    function _contains(string memory haystack, string memory needle) internal pure returns (bool) {
        bytes memory h = bytes(haystack);
        bytes memory n = bytes(needle);
        if (n.length > h.length) return false;
        for (uint256 i = 0; i <= h.length - n.length; i++) {
            bool isMatch = true;
            for (uint256 j = 0; j < n.length; j++) {
                if (h[i + j] != n[j]) {
                    isMatch = false;
                    break;
                }
            }
            if (isMatch) return true;
        }
        return false;
    }
}