// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {HookVault} from "../src/HookVault.sol";
import {IHooks} from "v4-core/src/interfaces/IHooks.sol";
import {IPoolManager} from "v4-core/src/interfaces/IPoolManager.sol";
import {ExampleVulnerableHook} from "../src/example/ExampleVulnerableHook.sol";

/// @notice Forge script that runs the full 15-scenario battery against a hook
///         and prints a JSON security report to stdout.
/// @dev Usage:
///   forge script script/RunVault.s.sol -f <RPC_URL> --sig "run(address,uint24,int24)" <HOOK_ADDR> 3000 60
///   forge script script/RunVault.s.sol --sig "runDemo()"   # demo against ExampleVulnerableHook
contract RunVault is Script {
    function runDemo() public {
        // Demo mode: run the battery against the bundled vulnerable hook.
        HookVault vault = new HookVault();
        IPoolManager dummy = IPoolManager(address(0));
        ExampleVulnerableHook hook = new ExampleVulnerableHook(dummy);
        vault.setUpPool(IHooks(address(hook)), 3000, 60);
        uint256 survived = vault.runAllScenarios();
        _emit(vault, survived);
    }

    /// @dev Run against a deployed hook address.
    function run(address hookAddr, uint24 fee, int24 tickSpacing) public {
        HookVault vault = new HookVault();
        vault.setUpPool(IHooks(hookAddr), fee, tickSpacing);
        uint256 survived = vault.runAllScenarios();
        _emit(vault, survived);
    }

    function _emit(HookVault vault, uint256 survived) internal view {
        string memory json = vault.exportReportsJson();
        // forge-std's console can only print strings; we prefix with the survived count.
        console2.log("HookVault result: survived=%d/15", survived);
        console2.log(json);
    }
}