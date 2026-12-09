// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
import "forge-std/Test.sol";
import {StealthPay} from "../src/StealthPay.sol";
import {StealthPayV5} from "../src/StealthPayV5.sol";
interface IUSDC { function DOMAIN_SEPARATOR() external view returns (bytes32); function balanceOf(address) external view returns (uint256); function approve(address, uint256) external returns (bool); }

/// v5 on a fork of Base with the real Announcer and real USDC (EIP-3009). Run: BASE_RPC=https://mainnet.base.org forge test --match-contract ForkV5
contract ForkV5Test is Test {
    address constant ANNOUNCER = 0x55649E01B5Df198D18D95b5cc5051630cfD45564;
    address constant USDC = 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913;
    bytes32 constant RECEIVE_TYPEHASH = 0xd099cc98ef71107a616c4f0f941f04c322d8e254fe26b3c6668db87aae413de8;
    uint256 constant PQ = 0x4C5051;
    uint256 constant PAYER_PK = 0xBADA55;
    address constant RELAYER = address(0x7E1A);
    address constant GRIEFER = address(0xBAD);
    event Announcement(uint256 indexed schemeId, address indexed stealthAddress, address indexed caller, bytes ephemeralPubKey, bytes metadata);

    function _pqBlob(uint256 memoLen) internal pure returns (bytes memory b) {
        b = new bytes(1121 + memoLen);
        for (uint256 i; i < b.length; i++) b[i] = bytes1(uint8(uint256(keccak256(abi.encode(i)))));
        b[0] = 0x02;
    }

    function test_v5_dust_front_run_does_not_block_real_usdc_payments_on_base() public {
        vm.createSelectFork(vm.envString("BASE_RPC"));
        assertEq(block.chainid, 8453);
        StealthPayV5 pay = new StealthPayV5(ANNOUNCER, USDC);
        address payer = vm.addr(PAYER_PK);
        deal(USDC, payer, 100e6); vm.deal(GRIEFER, 1 ether); vm.deal(payer, 1 ether);
        bytes memory k = _pqBlob(144);

        // 1. gasless: griefer sees the relayed request and dusts X first with the copied blob
        address x = address(uint160(uint256(keccak256("v5 fork auth"))));
        uint256 fee = 0.05e6;
        bytes32 nonce = pay.paymentNonce(USDC, x, k, 0x2a, fee, RELAYER);
        StealthPayV5.Authorization memory a;
        a.from = payer; a.validBefore = block.timestamp + 1 hours;
        (a.v, a.r, a.s) = vm.sign(PAYER_PK, keccak256(abi.encodePacked("\x19\x01", IUSDC(USDC).DOMAIN_SEPARATOR(), keccak256(abi.encode(RECEIVE_TYPEHASH, a.from, address(pay), uint256(10e6), a.validAfter, a.validBefore, nonce)))));
        vm.prank(GRIEFER); pay.payETH{value: 1}(x, k, 0x2a);
        vm.expectEmit(true, true, true, true, ANNOUNCER);
        emit Announcement(PQ, x, address(pay), k, abi.encodePacked(bytes1(0x2a), bytes4(0xa9059cbb), USDC, uint256(10e6 - fee)));
        vm.prank(RELAYER); pay.payWithAuthorization(USDC, 10e6, x, k, 0x2a, fee, RELAYER, a);
        assertEq(IUSDC(USDC).balanceOf(x), 10e6 - fee); assertEq(IUSDC(USDC).balanceOf(RELAYER), fee); assertEq(IUSDC(USDC).balanceOf(address(pay)), 0);

        // 2. own gas, token: griefer dusts with 1 wei ETH, the real payToken goes through
        address y = address(uint160(uint256(keccak256("v5 fork token"))));
        vm.prank(GRIEFER); pay.payETH{value: 1}(y, k, 0x01);
        vm.startPrank(payer); IUSDC(USDC).approve(address(pay), 5e6); pay.payToken(USDC, 5e6, y, k, 0x01); vm.stopPrank();
        assertEq(IUSDC(USDC).balanceOf(y), 5e6);

        // 3. own gas, ETH
        address z = address(uint160(uint256(keccak256("v5 fork eth"))));
        vm.prank(GRIEFER); pay.payETH{value: 1}(z, k, 0x01);
        vm.prank(payer); pay.payETH{value: 0.01 ether}(z, k, 0x01);
        assertEq(z.balance, 0.01 ether + 1);

        // the same payer still cannot reuse an address
        vm.prank(payer); vm.expectRevert(abi.encodeWithSelector(StealthPayV5.NotFresh.selector, z)); pay.payETH{value: 1}(z, k, 0x01);
    }

    /// v4 on the same fork, same attack: the real payment reverts (the bug v5 fixes).
    function test_v4_same_attack_blocks_on_base() public {
        vm.createSelectFork(vm.envString("BASE_RPC"));
        StealthPay v4 = new StealthPay(ANNOUNCER, USDC);
        address payer = vm.addr(PAYER_PK); deal(USDC, payer, 100e6); vm.deal(GRIEFER, 1 ether);
        address y = address(uint160(uint256(keccak256("v4 fork token"))));
        vm.prank(GRIEFER); v4.payETH{value: 1}(y, hex"021111111111111111111111111111111111111111111111111111111111111111", 0x01);
        vm.startPrank(payer); IUSDC(USDC).approve(address(v4), 5e6);
        vm.expectRevert(abi.encodeWithSelector(StealthPay.NotFresh.selector, y));
        v4.payToken(USDC, 5e6, y, hex"021111111111111111111111111111111111111111111111111111111111111111", 0x01);
        vm.stopPrank();
    }
}
