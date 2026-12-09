// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {DeployStealthPayV5} from "../script/DeployStealthPayV5.s.sol";

/// audit 1305 L-4 / L-6: the deploy script refuses an env DEPLOYER_KEY and refuses Robinhood Chain (4663).
contract DeployStealthPayV5Test is Test {
    address constant ANN = 0x55649E01B5Df198D18D95b5cc5051630cfD45564;
    address constant USDC_BASE = 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913;
    DeployStealthPayV5 d;

    function setUp() public {
        d = new DeployStealthPayV5();
        vm.etch(ANN, hex"00"); vm.etch(USDC_BASE, hex"00");
        vm.setEnv("ANNOUNCER", vm.toString(ANN)); vm.setEnv("TOKEN", vm.toString(USDC_BASE)); vm.setEnv("EXPECT_CHAIN_ID", "8453");
    }

    function test_tokenFor_base_only() public {
        assertEq(d.tokenFor(8453), USDC_BASE);
        vm.expectRevert(bytes("DeployStealthPayV5: Robinhood Chain (4663) is refused until the USDG fork test of docs/stealthpay-v5.md section 8 passes (audit 1305 L-6)"));
        d.tokenFor(4663);
        vm.expectRevert(bytes("DeployStealthPayV5: unsupported chain (only 8453 Base and 4663 Robinhood Chain)"));
        d.tokenFor(1);
    }

    function test_run_refuses_env_deployer_key() public {
        vm.chainId(8453);
        vm.setEnv("DEPLOYER_KEY", "0x01");
        vm.expectRevert(bytes("DeployStealthPayV5: DEPLOYER_KEY is set in the environment (or a project .env): unset it and pick the signer on the command line (ops/deploy_v5.sh)"));
        d.run();
    }

    function test_run_refuses_4663() public {
        vm.chainId(4663);
        vm.expectRevert();
        d.run();
    }
}
