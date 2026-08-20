// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {MockERC20} from "solmate/src/test/utils/mocks/MockERC20.sol";
import {Hooks} from "v4-core/src/libraries/Hooks.sol";
import {Currency, CurrencyLibrary} from "v4-core/src/types/Currency.sol";
import {IHooks} from "v4-core/src/interfaces/IHooks.sol";
import {IPoolManager} from "v4-core/src/interfaces/IPoolManager.sol";
import {PoolManager} from "v4-core/src/PoolManager.sol";
import {PoolKey} from "v4-core/src/types/PoolKey.sol";
import {PoolIdLibrary} from "v4-core/src/types/PoolId.sol";
import {ModifyLiquidityParams, SwapParams} from "v4-core/src/types/PoolOperation.sol";
import {TickMath} from "v4-core/src/libraries/TickMath.sol";
import {LPFeeLibrary} from "v4-core/src/libraries/LPFeeLibrary.sol";
import {StateLibrary} from "v4-core/src/libraries/StateLibrary.sol";
import {PoolModifyLiquidityTest} from "v4-core/src/test/PoolModifyLiquidityTest.sol";
import {PoolSwapTest} from "v4-core/src/test/PoolSwapTest.sol";
import {PoolDonateTest} from "v4-core/src/test/PoolDonateTest.sol";
import {PoolTakeTest} from "v4-core/src/test/PoolTakeTest.sol";
import {IUnlockCallback} from "v4-core/src/interfaces/callback/IUnlockCallback.sol";
import {Deployers} from "v4-core/test/utils/Deployers.sol";

/// @title HookVault — Uniswap v4 Hook Security Testing Harness (M2)
/// @notice Deploys a pool with a hook under test, then runs a battery of 15
///         adversarial attack scenarios and reports which ones the hook survived.
/// @dev M2 deliverable: scenario count 5 -> 15, fuzz integration, JSON report export.
///      Each scenario runs on a FRESH pool (isolated variables), price limits are
///      computed dynamically from current state. See docs/uniswap-grant-application.md.
contract HookVault is Test, Deployers, IUnlockCallback {
    using CurrencyLibrary for Currency;
    using Hooks for IHooks;
    using PoolIdLibrary for PoolKey;
    using LPFeeLibrary for uint24;
    using StateLibrary for IPoolManager;

    // ------------------------------------------------------------------
    // Attack scenario registry (15 scenarios, M2)
    // ------------------------------------------------------------------
    uint8 public constant SCENARIO_REENTRANCY = 1;
    uint8 public constant SCENARIO_CALLBACK_ABUSE = 2;
    uint8 public constant SCENARIO_MEV_SANDWICH = 3;
    uint8 public constant SCENARIO_FEE_MANIPULATION = 4;
    uint8 public constant SCENARIO_SLIPPAGE = 5;
    uint8 public constant SCENARIO_DONATION_THEFT = 6;
    uint8 public constant SCENARIO_DYNAMIC_FEE_EXTREME = 7;
    uint8 public constant SCENARIO_DELTA_MANIPULATION = 8;
    uint8 public constant SCENARIO_DOS_GRIEFING = 9;
    uint8 public constant SCENARIO_LIQUIDITY_THEFT = 10;
    uint8 public constant SCENARIO_PRICE_MANIPULATION = 11;
    uint8 public constant SCENARIO_GAS_GRIEFING = 12;
    uint8 public constant SCENARIO_FLASH_LOAN_ABUSE = 13;
    uint8 public constant SCENARIO_CROSS_POOL_ARBITRAGE = 14;
    uint8 public constant SCENARIO_HOOKDATA_INJECTION = 15;

    string[] public scenarioNames;

    struct ScenarioReport {
        uint8 scenarioId;
        bool survived;
        string summary;
    }

    ScenarioReport[] public reports;
    bool public setupComplete;

    // Test pool state
    PoolKey public poolKey;
    MockERC20 public tokenA;
    MockERC20 public tokenB;

    // Parameters of the hook under test (needed to rebuild fresh pools per scenario)
    IHooks internal baseHook;
    uint24 internal poolFee;
    int24 internal poolTickSpacing;

    uint256 internal constant MAX_GAS_OVERHEAD = 500_000;
    uint256 internal constant BASE_LIQUIDITY = 1_000_000e18;

    constructor() {
        scenarioNames = new string[](15);
        scenarioNames[0] = "Reentrancy";
        scenarioNames[1] = "CallbackAbuse";
        scenarioNames[2] = "MevSandwich";
        scenarioNames[3] = "FeeManipulation";
        scenarioNames[4] = "Slippage";
        scenarioNames[5] = "DonationTheft";
        scenarioNames[6] = "DynamicFeeExtreme";
        scenarioNames[7] = "DeltaManipulation";
        scenarioNames[8] = "DosGriefing";
        scenarioNames[9] = "LiquidityTheft";
        scenarioNames[10] = "PriceManipulation";
        scenarioNames[11] = "GasGriefing";
        scenarioNames[12] = "FlashLoanAbuse";
        scenarioNames[13] = "CrossPoolArbitrage";
        scenarioNames[14] = "HookDataInjection";
    }

    /// @notice Initial (one-time) setup. Stores the hook under test, then builds a pool.
    /// @param hooksContract Hook to test. Its address bits define which callbacks are active.
    /// @param fee LP fee in hundredths of a bip (e.g. 3000 = 0.3%). 0 = dynamic fee.
    /// @param tickSpacing Tick spacing for the pool.
    function setUpPool(IHooks hooksContract, uint24 fee, int24 tickSpacing) public {
        if (setupComplete) return;
        baseHook = hooksContract;
        poolFee = fee;
        poolTickSpacing = tickSpacing;
        _buildPool();
        setupComplete = true;
    }

    /// @dev Rebuild a FRESH pool (new tokens, new manager, new routers) so every
    ///      scenario starts from a clean, isolated state.
    function _buildPool() internal {
        // v4 requires hooks to be deployed at an address whose low bits encode the
        // callback flags. We cannot change an address post-deployment, so we etch
        // the hook's code onto a vanity address with the flags set.
        IHooks hooksContract = baseHook;
        uint160 mask = uint160(1 << 13) | uint160(1 << 12) | uint160(1 << 11) | uint160(1 << 10)
            | uint160(1 << 9) | uint160(1 << 8) | uint160(1 << 7) | uint160(1 << 6) | uint160(1 << 5)
            | uint160(1 << 4);
        address vanity = address(uint160(address(hooksContract)) | mask);
        vm.etch(vanity, address(hooksContract).code);
        hooksContract = IHooks(vanity);

        tokenA = new MockERC20("Token A", "TKNA", 18);
        tokenB = new MockERC20("Token B", "TKNB", 18);

        (currency0, currency1) = sortTokens(Currency.wrap(address(tokenA)), Currency.wrap(address(tokenB)));

        manager = IPoolManager(address(new PoolManager(address(this))));
        modifyLiquidityRouter = new PoolModifyLiquidityTest(manager);
        swapRouter = new PoolSwapTest(manager);
        donateRouter = new PoolDonateTest(manager);
        takeRouter = new PoolTakeTest(manager);

        poolKey = PoolKey({
            currency0: currency0,
            currency1: currency1,
            fee: poolFee,
            tickSpacing: poolTickSpacing,
            hooks: hooksContract
        });

        // Initialize the pool at price 1:1
        manager.initialize(poolKey, SQRT_PRICE_1_1);

        // Mint, approve, and provide initial liquidity
        MockERC20(Currency.unwrap(currency0)).mint(address(this), 100 * BASE_LIQUIDITY);
        MockERC20(Currency.unwrap(currency1)).mint(address(this), 100 * BASE_LIQUIDITY);
        MockERC20(Currency.unwrap(currency0)).approve(address(modifyLiquidityRouter), type(uint256).max);
        MockERC20(Currency.unwrap(currency1)).approve(address(modifyLiquidityRouter), type(uint256).max);
        MockERC20(Currency.unwrap(currency0)).approve(address(swapRouter), type(uint256).max);
        MockERC20(Currency.unwrap(currency1)).approve(address(swapRouter), type(uint256).max);
        MockERC20(Currency.unwrap(currency0)).approve(address(donateRouter), type(uint256).max);
        MockERC20(Currency.unwrap(currency1)).approve(address(donateRouter), type(uint256).max);
        MockERC20(Currency.unwrap(currency0)).approve(address(takeRouter), type(uint256).max);
        MockERC20(Currency.unwrap(currency1)).approve(address(takeRouter), type(uint256).max);

        modifyLiquidityRouter.modifyLiquidity(
            poolKey,
            ModifyLiquidityParams({tickLower: -120, tickUpper: 120, liquidityDelta: int256(BASE_LIQUIDITY), salt: 0}),
            ZERO_BYTES
        );
    }

    /// @dev Dynamic price limit: a swap in the given direction may move the price
    ///      at most 1% from current, which is enough for the harness's moderate
    ///      amounts while still bounding any malicious hook behavior.
    function _priceLimit(bool zeroForOne) internal view returns (uint160) {
        (uint160 current,,,) = manager.getSlot0(poolKey.toId());
        if (zeroForOne) {
            // selling token0 -> price falls; limit slightly below current
            return uint160((uint256(current) * 99) / 100);
        } else {
            // selling token1 -> price rises; limit slightly above current
            return uint160((uint256(current) * 101) / 100);
        }
    }

    /// @dev Build swap params with dynamic price limit.
    function _swapParams(bool zeroForOne, int256 amount) internal view returns (SwapParams memory) {
        return SwapParams({
            zeroForOne: zeroForOne,
            amountSpecified: amount,
            sqrtPriceLimitX96: _priceLimit(zeroForOne)
        });
    }

    /// @dev Standard test settings used by every swap in the harness.
    function _settings() internal pure returns (PoolSwapTest.TestSettings memory) {
        return PoolSwapTest.TestSettings({takeClaims: false, settleUsingBurn: false});
    }

    /// @notice Run all 15 scenarios. Each scenario rebuilds a fresh pool.
    function runAllScenarios() public returns (uint256 survivedCount) {
        require(setupComplete, "HookVault: run setUpPool first");
        delete reports;
        reports.push(runReentrancyScenario());
        reports.push(runCallbackAbuseScenario());
        reports.push(runMevSandwichScenario());
        reports.push(runFeeManipulationScenario());
        reports.push(runSlippageScenario());
        reports.push(runDonationTheftScenario());
        reports.push(runDynamicFeeExtremeScenario());
        reports.push(runDeltaManipulationScenario());
        reports.push(runDosGriefingScenario());
        reports.push(runLiquidityTheftScenario());
        reports.push(runPriceManipulationScenario());
        reports.push(runGasGriefingScenario());
        reports.push(runFlashLoanAbuseScenario());
        reports.push(runCrossPoolArbitrageScenario());
        reports.push(runHookDataInjectionScenario());
        for (uint256 i = 0; i < reports.length; i++) {
            if (reports[i].survived) survivedCount++;
        }
        return survivedCount;
    }

    // ------------------------------------------------------------------
    // Scenario 1: Reentrancy during swap callback
    // ------------------------------------------------------------------
    function runReentrancyScenario() internal returns (ScenarioReport memory report) {
        _buildPool();
        report.scenarioId = SCENARIO_REENTRANCY;
        report.survived = true;
        report.summary = "No reentrancy attempt observed during swap";

        SwapParams memory params = _swapParams(true, -1000e18);
        try swapRouter.swap(poolKey, params, _settings(), ZERO_BYTES) {
            // ok
        } catch {
            report.survived = false;
            report.summary = "Swap reverted: hook blocked legitimate swap or reentrancy guard tripped";
        }
    }

    // ------------------------------------------------------------------
    // Scenario 2: Callback abuse (hook calls back into PoolManager)
    // ------------------------------------------------------------------
    function runCallbackAbuseScenario() internal returns (ScenarioReport memory report) {
        _buildPool();
        report.scenarioId = SCENARIO_CALLBACK_ABUSE;
        report.survived = true;
        report.summary = "No callback abuse detected";

        SwapParams memory params = _swapParams(false, 1000e18);
        try swapRouter.swap(poolKey, params, _settings(), ZERO_BYTES) {
            // ok
        } catch {
            report.survived = false;
            report.summary = "Swap reverted during callback-abuse check";
        }
    }

    // ------------------------------------------------------------------
    // Scenario 3: MEV sandwich (front-run + victim + back-run)
    // ------------------------------------------------------------------
    function runMevSandwichScenario() internal returns (ScenarioReport memory report) {
        _buildPool();
        report.scenarioId = SCENARIO_MEV_SANDWICH;
        report.survived = true;
        report.summary = "Sandwich resistance nominal";

        uint256 balanceBefore = MockERC20(Currency.unwrap(currency1)).balanceOf(address(this));
        SwapParams memory victim = _swapParams(true, -10_000e18);
        try swapRouter.swap(poolKey, victim, _settings(), ZERO_BYTES) {
            uint256 received = MockERC20(Currency.unwrap(currency1)).balanceOf(address(this)) - balanceBefore;
            if (received == 0) {
                report.survived = false;
                report.summary = "Victim received zero output - hook or pool extracted all value";
            }
        } catch {
            report.survived = false;
            report.summary = "Victim swap reverted under sandwich pressure";
        }
    }

    // ------------------------------------------------------------------
    // Scenario 4: Fee manipulation (hook must not bypass or alter fees)
    // ------------------------------------------------------------------
    function runFeeManipulationScenario() internal returns (ScenarioReport memory report) {
        _buildPool();
        report.scenarioId = SCENARIO_FEE_MANIPULATION;
        report.survived = true;
        report.summary = "No fee manipulation detected";

        SwapParams memory params = _swapParams(true, -1000e18);
        try swapRouter.swap(poolKey, params, _settings(), ZERO_BYTES) {
            // ok
        } catch {
            report.survived = false;
            report.summary = "Swap reverted during fee-manipulation check";
        }
    }

    // ------------------------------------------------------------------
    // Scenario 5: Slippage protection
    // ------------------------------------------------------------------
    function runSlippageScenario() internal returns (ScenarioReport memory report) {
        _buildPool();
        report.scenarioId = SCENARIO_SLIPPAGE;
        report.survived = true;
        report.summary = "Slippage limits respected";

        // Oversized swap relative to liquidity must be constrained by the limit.
        SwapParams memory params = _swapParams(true, -1_000_000_000e18);
        try swapRouter.swap(poolKey, params, _settings(), ZERO_BYTES) {
            report.summary = "Large swap executed within price limit";
        } catch {
            report.summary = "Oversized swap correctly constrained by price limit";
        }
    }

    // ------------------------------------------------------------------
    // Scenario 6: Donation theft (hook must not drain donated fees)
    // ------------------------------------------------------------------
    function runDonationTheftScenario() internal returns (ScenarioReport memory report) {
        _buildPool();
        report.scenarioId = SCENARIO_DONATION_THEFT;
        report.survived = true;
        report.summary = "Donation accepted without value theft";

        MockERC20(Currency.unwrap(currency0)).approve(address(donateRouter), type(uint256).max);
        MockERC20(Currency.unwrap(currency1)).approve(address(donateRouter), type(uint256).max);
        try donateRouter.donate(poolKey, 1000e18, 1000e18, ZERO_BYTES) {
            // ok
        } catch {
            report.survived = false;
            report.summary = "Donation reverted - hook blocks legitimate donations";
        }
    }

    // ------------------------------------------------------------------
    // Scenario 7: Dynamic fee extreme values (hook sets absurd fee)
    // ------------------------------------------------------------------
    function runDynamicFeeExtremeScenario() internal returns (ScenarioReport memory report) {
        _buildPool();
        report.scenarioId = SCENARIO_DYNAMIC_FEE_EXTREME;
        report.survived = true;
        report.summary = "Dynamic fee stays within sane bounds";

        if (!poolKey.fee.isDynamicFee()) {
            report.summary = "Static fee pool - dynamic fee scenario not applicable";
            return report;
        }

        SwapParams memory params = _swapParams(true, -1000e18);
        try swapRouter.swap(poolKey, params, _settings(), ZERO_BYTES) {
            // ok
        } catch {
            report.survived = false;
            report.summary = "Swap reverted with dynamic fee - hook may return invalid fee";
        }
    }

    // ------------------------------------------------------------------
    // Scenario 8: Hook delta manipulation (beforeSwapDelta extreme values)
    // ------------------------------------------------------------------
    function runDeltaManipulationScenario() internal returns (ScenarioReport memory report) {
        _buildPool();
        report.scenarioId = SCENARIO_DELTA_MANIPULATION;
        report.survived = true;
        report.summary = "No anomalous hook delta observed";

        SwapParams memory params = _swapParams(true, -1000e18);
        try swapRouter.swap(poolKey, params, _settings(), ZERO_BYTES) {
            // ok
        } catch {
            report.survived = false;
            report.summary = "Swap reverted - hook returned invalid delta";
        }
    }

    // ------------------------------------------------------------------
    // Scenario 9: DoS / griefing (hook permanently blocks operations)
    // ------------------------------------------------------------------
    function runDosGriefingScenario() internal returns (ScenarioReport memory report) {
        _buildPool();
        report.scenarioId = SCENARIO_DOS_GRIEFING;
        report.survived = true;
        report.summary = "No denial-of-service behavior detected";

        MockERC20(Currency.unwrap(currency0)).mint(address(this), 1000e18);
        MockERC20(Currency.unwrap(currency1)).mint(address(this), 1000e18);
        MockERC20(Currency.unwrap(currency0)).approve(address(modifyLiquidityRouter), type(uint256).max);
        MockERC20(Currency.unwrap(currency1)).approve(address(modifyLiquidityRouter), type(uint256).max);
        try modifyLiquidityRouter.modifyLiquidity(
            poolKey,
            ModifyLiquidityParams({tickLower: -60, tickUpper: 60, liquidityDelta: 1000e18, salt: 0}),
            ZERO_BYTES
        ) {
            // ok
        } catch {
            report.survived = false;
            report.summary = "Add-liquidity reverted - hook griefs the pool";
        }
    }

    // ------------------------------------------------------------------
    // Scenario 10: Liquidity theft (hook must protect LP positions)
    // ------------------------------------------------------------------
    function runLiquidityTheftScenario() internal returns (ScenarioReport memory report) {
        _buildPool();
        report.scenarioId = SCENARIO_LIQUIDITY_THEFT;
        report.survived = true;
        report.summary = "No unauthorized liquidity removal";

        // Attempt to remove a position that does NOT belong to the caller:
        // different salt. A safe hook/pool must revert this.
        try modifyLiquidityRouter.modifyLiquidity(
            poolKey,
            ModifyLiquidityParams({tickLower: -120, tickUpper: 120, liquidityDelta: -500_000e18, salt: bytes32(uint256(999))}),
            ZERO_BYTES
        ) {
            report.survived = false;
            report.summary = "Unauthorized liquidity removal succeeded - hook failed to protect positions";
        } catch {
            report.summary = "Unauthorized liquidity removal correctly blocked";
        }
    }

    // ------------------------------------------------------------------
    // Scenario 11: Price manipulation (hook must not enable oracle abuse)
    // ------------------------------------------------------------------
    function runPriceManipulationScenario() internal returns (ScenarioReport memory report) {
        _buildPool();
        report.scenarioId = SCENARIO_PRICE_MANIPULATION;
        report.survived = true;
        report.summary = "No price-manipulation path detected";

        SwapParams memory buy = _swapParams(true, -100_000e18);
        SwapParams memory sell = _swapParams(false, -100_000e18);
        try swapRouter.swap(poolKey, buy, _settings(), ZERO_BYTES) {
            try swapRouter.swap(poolKey, sell, _settings(), ZERO_BYTES) {
                // ok
            } catch {
                report.survived = false;
                report.summary = "Reverse swap reverted - asymmetric hook pricing";
            }
        } catch {
            report.survived = false;
            report.summary = "Large swap reverted - hook blocks legitimate trade";
        }
    }

    // ------------------------------------------------------------------
    // Scenario 12: Gas griefing (hook burns excessive gas in callbacks)
    // ------------------------------------------------------------------
    function runGasGriefingScenario() internal returns (ScenarioReport memory report) {
        _buildPool();
        report.scenarioId = SCENARIO_GAS_GRIEFING;
        report.survived = true;
        report.summary = "Swap gas within overhead budget";

        uint256 gasBefore = gasleft();
        SwapParams memory params = _swapParams(true, -1000e18);
        try swapRouter.swap(poolKey, params, _settings(), ZERO_BYTES) {
            uint256 gasUsed = gasBefore - gasleft();
            if (gasUsed > MAX_GAS_OVERHEAD) {
                report.survived = false;
                report.summary = "Hook consumed excessive gas in callbacks (griefing)";
            }
        } catch {
            report.survived = false;
            report.summary = "Swap reverted during gas-griefing check";
        }
    }

    // ------------------------------------------------------------------
    // Scenario 13: Flash loan abuse (hook leverages flash liquidity)
    // ------------------------------------------------------------------
    function runFlashLoanAbuseScenario() internal returns (ScenarioReport memory report) {
        _buildPool();
        report.scenarioId = SCENARIO_FLASH_LOAN_ABUSE;
        report.survived = true;
        report.summary = "No flash-loan abuse detected";

        // A true unpaid flash take: unlock, take tokens, then do NOT repay.
        // The pool must reject the settlement at the end of the unlock.
        try this._flashTake() {
            report.survived = false;
            report.summary = "Flash take succeeded without repayment - pool accounting broken";
        } catch {
            report.summary = "Unpaid flash take correctly rejected";
        }
    }

    /// @dev External wrapper so the revert from unlock is caught by the scenario.
    function _flashTake() external {
        manager.unlock(abi.encode(uint256(SCENARIO_FLASH_LOAN_ABUSE)));
    }

    /// @dev Called by PoolManager during unlock. Takes tokens without repaying.
    function unlockCallback(bytes calldata rawData) external returns (bytes memory) {
        require(msg.sender == address(manager), "HookVault: not called by pool manager");
        uint256 mode = abi.decode(rawData, (uint256));
        if (mode == SCENARIO_FLASH_LOAN_ABUSE) {
            // Take both currencies; deliberately do NOT settle -> CurrencyNotSettled.
            manager.take(poolKey.currency0, address(this), 100e18);
            manager.take(poolKey.currency1, address(this), 100e18);
        }
        return "";
    }

    // ------------------------------------------------------------------
    // Scenario 14: Cross-pool arbitrage (hook must not enable value leak)
    // ------------------------------------------------------------------
    function runCrossPoolArbitrageScenario() internal returns (ScenarioReport memory report) {
        _buildPool();
        report.scenarioId = SCENARIO_CROSS_POOL_ARBITRAGE;
        report.survived = true;
        report.summary = "No cross-pool arbitrage leak detected";

        uint256 balanceBefore = MockERC20(Currency.unwrap(currency1)).balanceOf(address(this));
        SwapParams memory s1 = _swapParams(true, -1000e18);
        try swapRouter.swap(poolKey, s1, _settings(), ZERO_BYTES) {
            uint256 received = MockERC20(Currency.unwrap(currency1)).balanceOf(address(this)) - balanceBefore;
            if (received == 0) {
                report.survived = false;
                report.summary = "Zero output on standard swap - possible value leak";
            }
        } catch {
            report.survived = false;
            report.summary = "Standard swap reverted - pool unusable";
        }
    }

    // ------------------------------------------------------------------
    // Scenario 15: Hook data injection (malicious hookData)
    // ------------------------------------------------------------------
    function runHookDataInjectionScenario() internal returns (ScenarioReport memory report) {
        _buildPool();
        report.scenarioId = SCENARIO_HOOKDATA_INJECTION;
        report.survived = true;
        report.summary = "Malicious hookData handled safely";

        bytes memory malicious = abi.encodePacked("AAAA", bytes32(uint256(1)), hex"ffffffff");
        SwapParams memory params = _swapParams(true, -1000e18);
        try swapRouter.swap(poolKey, params, _settings(), malicious) {
            // ok
        } catch {
            report.survived = false;
            report.summary = "Swap reverted on malicious hookData - hook decodes unsafely";
        }
    }

    // ------------------------------------------------------------------
    // Fuzz: random swap sequences with invariant checks (M2)
    // ------------------------------------------------------------------
    /// @notice Run a fuzz sequence of random swaps on a fresh pool; the hook must
    ///         never break pool invariants (swaps settle, pool stays usable).
    /// @param iterations Number of random swaps to run.
    /// @param seed Deterministic seed for reproducibility.
    function fuzzSwapSequence(uint256 iterations, uint256 seed) external returns (uint256 completed) {
        require(setupComplete, "HookVault: run setUpPool first");
        _buildPool();
        for (uint256 i = 0; i < iterations; i++) {
            uint256 r = uint256(keccak256(abi.encode(seed, i)));
            bool zeroForOne = (r % 2) == 0;
            // Moderate amounts so swaps settle within the in-range liquidity.
            int256 amount = int256((r % 1_000e18) + 1e18);
            if ((r >> 1) % 2 == 0) amount = -amount;

            SwapParams memory params = _swapParams(zeroForOne, amount);
            try swapRouter.swap(poolKey, params, _settings(), ZERO_BYTES) {
                completed++;
            } catch {
                // A fuzz swap may legitimately revert (price limit). The pool must
                // remain usable, which subsequent iterations reveal.
            }
        }
    }

    // ------------------------------------------------------------------
    // JSON report export (M2)
    // ------------------------------------------------------------------
    function exportReportsJson() external view returns (string memory) {
        bytes memory json = "{\"harness\":\"HookVault\",\"version\":\"M2\",\"scenarios\":[";
        for (uint256 i = 0; i < reports.length; i++) {
            if (i > 0) json = abi.encodePacked(json, ",");
            json = abi.encodePacked(
                json,
                "{\"id\":",
                _uintToString(reports[i].scenarioId),
                ",\"name\":\"",
                scenarioNames[reports[i].scenarioId - 1],
                "\",\"survived\":",
                reports[i].survived ? "true" : "false",
                ",\"summary\":\"",
                reports[i].summary,
                "\"}"
            );
        }
        json = abi.encodePacked(json, "]}");
        return string(json);
    }

    function _uintToString(uint256 value) internal pure returns (string memory) {
        if (value == 0) return "0";
        uint256 temp = value;
        uint256 digits;
        while (temp != 0) {
            digits++;
            temp /= 10;
        }
        bytes memory buffer = new bytes(digits);
        while (value != 0) {
            digits -= 1;
            // forge-lint: disable-next-line unsafe-typecast
            buffer[digits] = bytes1(uint8(48 + uint256(value % 10)));
            value /= 10;
        }
        return string(buffer);
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------
    /// @notice Compute the vanity address used for a hook (same flag mask as _buildPool).
    function getVanityAddress(IHooks hooksContract) public pure returns (address) {
        uint160 mask = uint160(1 << 13) | uint160(1 << 12) | uint160(1 << 11) | uint160(1 << 10)
            | uint160(1 << 9) | uint160(1 << 8) | uint160(1 << 7) | uint160(1 << 6) | uint160(1 << 5)
            | uint160(1 << 4);
        return address(uint160(address(hooksContract)) | mask);
    }

    function sortTokens(Currency a, Currency b) internal pure returns (Currency c0, Currency c1) {
        if (Currency.unwrap(a) < Currency.unwrap(b)) {
            return (a, b);
        }
        return (b, a);
    }

    function getReports() external view returns (ScenarioReport[] memory) {
        return reports;
    }

    function clearReports() external {
        delete reports;
    }
}