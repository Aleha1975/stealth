// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Script, console} from "forge-std/Script.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {StealthPayV5} from "../src/StealthPayV5.sol";

/// @notice Deploys StealthPay v5 (constructor: announcer, token): v4 with the freshness latch keyed by (stealth, payer)
///         (docs/stealthpay-v5.md). SIMULATION ONLY BY DEFAULT: with --broadcast the script refuses to run unless
///         V5_DEPLOY_CONFIRM equals "deploy-v5-<chainid>" (e.g. deploy-v5-8453), set by the owner by hand.
/// Env:
///   ANNOUNCER          ERC-5564 announcer (0x55649E01B5Df198D18D95b5cc5051630cfD45564 on Base and Robinhood Chain)
///   TOKEN              the one token of this deployment (USDC on Base 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, USDG on rh)
///   EXPECT_CHAIN_ID    8453 or 4663: refuses any other chain (wrong --rpc-url protection)
///   DEPLOYER_KEY       optional, read from env only (never argv). Unset = `--sender <addr>` simulation.
///   V5_DEPLOY_CONFIRM  required only with --broadcast (see above)
/// Simulate (sends nothing):
///   ANNOUNCER=0x55649E01B5Df198D18D95b5cc5051630cfD45564 TOKEN=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 EXPECT_CHAIN_ID=8453 \
///   forge script script/DeployStealthPayV5.s.sol --fork-url https://mainnet.base.org --sender 0x000000000000000000000000000000000000dEaD
contract DeployStealthPayV5 is Script {
    function run() external returns (StealthPayV5 pay) {
        address announcer = vm.envAddress("ANNOUNCER");
        address token = vm.envAddress("TOKEN");
        uint256 expect = vm.envUint("EXPECT_CHAIN_ID");
        require(block.chainid == expect, "DeployStealthPayV5: wrong chain id");
        require(announcer.code.length > 0, "DeployStealthPayV5: no code at ANNOUNCER");
        require(token.code.length > 0, "DeployStealthPayV5: no code at TOKEN");
        if (vm.isContext(VmSafe.ForgeContext.ScriptBroadcast) || vm.isContext(VmSafe.ForgeContext.ScriptResume)) {
            string memory want = string.concat("deploy-v5-", vm.toString(block.chainid));
            require(keccak256(bytes(vm.envOr("V5_DEPLOY_CONFIRM", string("")))) == keccak256(bytes(want)),
                "DeployStealthPayV5: broadcast needs V5_DEPLOY_CONFIRM=deploy-v5-<chainid> (simulation only by default)");
        }
        uint256 pk = vm.envOr("DEPLOYER_KEY", uint256(0));
        if (pk != 0) vm.startBroadcast(pk); else vm.startBroadcast();
        pay = new StealthPayV5(announcer, token);
        vm.stopBroadcast();
        require(address(pay.ANNOUNCER()) == announcer && pay.TOKEN() == token, "DeployStealthPayV5: constructor mismatch");
        require(pay.VERSION() == 5 && pay.SCHEME_ID() == 1 && pay.PQ_SCHEME_ID() == 0x4C5051, "DeployStealthPayV5: not v5");
        console.log("chainid", block.chainid);
        console.log(vm.isContext(VmSafe.ForgeContext.ScriptBroadcast) ? "StealthPay v5 deployed at" : "SIMULATION, would deploy at", address(pay));
        console.log("announcer", announcer);
        console.log("token", token);
    }
}
