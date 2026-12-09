// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
import "forge-std/Test.sol";
import {StealthPay} from "../src/StealthPay.sol";
import {StealthPayV5} from "../src/StealthPayV5.sol";
import {MockAnnouncer, Tok} from "./StealthPay.t.sol";
import {Tok3009} from "./PayWithAuthorization.t.sol";
import {EventAnnouncer} from "./StealthPayPQ.t.sol";

/// v5: the freshness latch is keyed by (stealth address, payer). Audit 1161 M-1 / 1295 M-1: a dust payment by a third party to a
/// pending stealth address no longer blocks the real payment, on any of the three entry points, whichever entry point the dust uses.
contract StealthPayV5Test is Test {
    MockAnnouncer ann; StealthPayV5 pay; Tok tok; Tok3009 tok3;  StealthPayV5 pay3;   // pay: Tok (payToken/payETH); pay3: Tok3009 (authorization)
    uint256 pk = 0xA11CE; address payer; address relayer = address(0x7E1A);
    uint256 gpk = 0xBAD; address griefer;
    bytes key = hex"02" hex"1111111111111111111111111111111111111111111111111111111111111111";
    uint256 constant PQ = 0x4C5051;

    function setUp() public {
        vm.warp(1_800_000_000);
        payer = vm.addr(pk); griefer = vm.addr(gpk);
        ann = new MockAnnouncer(); tok = new Tok(); tok3 = new Tok3009();
        pay = new StealthPayV5(address(ann), address(tok)); pay3 = new StealthPayV5(address(ann), address(tok3));
        tok.mint(payer, 1_000e6); vm.prank(payer); tok.approve(address(pay), type(uint256).max); vm.deal(payer, 10 ether);
        tok.mint(griefer, 1_000e6); vm.prank(griefer); tok.approve(address(pay), type(uint256).max); vm.deal(griefer, 10 ether);
        tok3.mint(payer, 1_000e6); tok3.mint(griefer, 1_000e6);
    }

    function _pq(uint256 memoLen) internal pure returns (bytes memory b) {
        b = new bytes(33 + 1088 + memoLen);
        for (uint256 i; i < b.length; i++) b[i] = bytes1(uint8(0x11 + (i % 200)));
        b[0] = 0x03;
    }
    function _auth(StealthPayV5 p, uint256 signer, uint256 amount, address s, bytes memory k, bytes1 tag, uint256 fee, address feeTo)
        internal view returns (StealthPayV5.Authorization memory a)
    {
        bytes32 nonce = p.paymentNonce(address(tok3), s, k, tag, fee, feeTo);
        a.from = vm.addr(signer); a.validAfter = 0; a.validBefore = 2_000_000_000;
        bytes32 d = keccak256(abi.encodePacked("\x19\x01", tok3.DOMAIN_SEPARATOR(), keccak256(abi.encode(tok3.RECEIVE_TYPEHASH(), a.from, address(p), amount, uint256(0), uint256(2_000_000_000), nonce))));
        (a.v, a.r, a.s) = vm.sign(signer, d);
    }

    // ---- unchanged behaviour
    function test_version_and_constants() public view {
        assertEq(pay.VERSION(), 5); assertEq(pay.SCHEME_ID(), 1); assertEq(pay.PQ_SCHEME_ID(), PQ);
        assertEq(pay.ETH(), 0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE); assertEq(pay.TOKEN(), address(tok)); assertEq(address(pay.ANNOUNCER()), address(ann));
    }
    function test_constructor_checks() public {
        vm.expectRevert(StealthPayV5.NoAnnouncer.selector); new StealthPayV5(address(0xA11CE), address(tok));
        vm.expectRevert(abi.encodeWithSelector(StealthPayV5.NotAToken.selector, address(0xA11CE))); new StealthPayV5(address(ann), address(0xA11CE));
    }
    function test_payToken_announcement_identical_to_v4() public {
        address s = address(0xBEEF00);
        vm.prank(payer); pay.payToken(address(tok), 250e6, s, key, 0xAB);
        assertEq(tok.balanceOf(s), 250e6); assertEq(tok.balanceOf(address(pay)), 0);
        assertEq(ann.lastScheme(), 1); assertEq(ann.lastStealth(), s); assertEq(ann.lastKey(), key); assertEq(ann.lastCaller(), address(pay));
        assertEq(ann.lastMeta(), abi.encodePacked(bytes1(0xAB), bytes4(0xa9059cbb), address(tok), uint256(250e6)));
        assertTrue(pay.usedBy(s, payer)); assertFalse(pay.usedBy(s, griefer));
    }
    function test_payETH_pq_announcement_identical_to_v4() public {
        address s = address(0xBEEF04); bytes memory k = _pq(80);
        vm.prank(payer); pay.payETH{value: 1 ether}(s, k, 0x01);
        assertEq(s.balance, 1 ether); assertEq(ann.lastScheme(), PQ); assertEq(ann.lastKey(), k);
        assertEq(ann.lastMeta(), abi.encodePacked(bytes1(0x01), bytes4(0xeeeeeeee), pay.ETH(), uint256(1 ether)));
    }
    function test_payWithAuthorization_latches_signer_not_submitter() public {
        address s = address(0xBEEF00);
        StealthPayV5.Authorization memory a = _auth(pay3, pk, 100e6, s, key, 0x2a, 0.05e6, relayer);
        vm.prank(relayer); pay3.payWithAuthorization(address(tok3), 100e6, s, key, 0x2a, 0.05e6, relayer, a);
        assertEq(tok3.balanceOf(s), 99.95e6); assertEq(tok3.balanceOf(relayer), 0.05e6); assertEq(tok3.balanceOf(address(pay3)), 0);
        assertEq(ann.lastMeta(), abi.encodePacked(bytes1(0x2a), bytes4(0xa9059cbb), address(tok3), uint256(99.95e6)));
        assertTrue(pay3.usedBy(s, payer)); assertFalse(pay3.usedBy(s, relayer));
    }
    function test_paymentNonce_formula_same_as_v4_for_the_same_address() public {
        // the formula includes address(this); deploy v4 and v5 at addresses whose nonces we compute the v4 way
        bytes32 expect = keccak256(abi.encode(keccak256("StealthPay.payWithAuthorization"), block.chainid, address(pay3), address(tok3), address(0xBEEF00), keccak256(key), bytes1(0x01), uint256(3), relayer));
        assertEq(pay3.paymentNonce(address(tok3), address(0xBEEF00), key, 0x01, 3, relayer), expect);
        StealthPay v4 = new StealthPay(address(ann), address(tok3));
        assertTrue(v4.paymentNonce(address(tok3), address(0xBEEF00), key, 0x01, 3, relayer) != expect, "a v4 signature is useless on v5");
    }

    // ---- the same payer still cannot pay the same address twice, on any path (honest-client reuse guard)
    function test_same_payer_twice_refused_on_every_path() public {
        address s = address(0xBEEF00);
        vm.startPrank(payer);
        pay.payToken(address(tok), 1e6, s, key, 0x00);
        vm.expectRevert(abi.encodeWithSelector(StealthPayV5.NotFresh.selector, s)); pay.payToken(address(tok), 1e6, s, key, 0x00);
        vm.expectRevert(abi.encodeWithSelector(StealthPayV5.NotFresh.selector, s)); pay.payETH{value: 1}(s, _pq(0), 0x00);
        vm.stopPrank();
        address s2 = address(0xBEEF01);
        StealthPayV5.Authorization memory a = _auth(pay3, pk, 10e6, s2, key, 0x01, 0, address(0));
        pay3.payWithAuthorization(address(tok3), 10e6, s2, key, 0x01, 0, address(0), a);
        StealthPayV5.Authorization memory b = _auth(pay3, pk, 5e6, s2, key, 0x01, 1, relayer);   // another signature, same payer, same address
        vm.expectRevert(abi.encodeWithSelector(StealthPayV5.NotFresh.selector, s2)); pay3.payWithAuthorization(address(tok3), 5e6, s2, key, 0x01, 1, relayer, b);
        vm.prank(payer);
        vm.expectRevert(abi.encodeWithSelector(StealthPayV5.NotFresh.selector, s2)); pay3.payETH{value: 1}(s2, key, 0x00);   // ETH after the authorization, same payer
    }
    function test_replay_of_authorization_refused() public {
        address s = address(0xBEEF00);
        StealthPayV5.Authorization memory a = _auth(pay3, pk, 10e6, s, key, 0x01, 0, address(0));
        pay3.payWithAuthorization(address(tok3), 10e6, s, key, 0x01, 0, address(0), a);
        vm.expectRevert(abi.encodeWithSelector(StealthPayV5.NotFresh.selector, s)); pay3.payWithAuthorization(address(tok3), 10e6, s, key, 0x01, 0, address(0), a);
    }
    function test_bad_signature_does_not_latch() public {
        address s = address(0xBEEF00);
        StealthPayV5.Authorization memory a = _auth(pay3, gpk, 10e6, s, key, 0x01, 0, address(0));
        a.from = payer;                                                     // griefer's signature claiming to be the payer
        vm.expectRevert(bytes("bad signature")); pay3.payWithAuthorization(address(tok3), 10e6, s, key, 0x01, 0, address(0), a);
        assertFalse(pay3.usedBy(s, payer));
    }

    // ---- audit 1161 M-1 / 1295 M-1: dust front-run, every (dust path) x (real path) pair
    // dust: 0 = payETH{1 wei}, 1 = payToken(1 unit), 2 = payWithAuthorization(1 unit, griefer's own signature), 3 = the relayer's own payETH{1}
    function _dust(StealthPayV5 p, uint8 how, address s, bytes memory k) internal {
        if (how == 0) { vm.prank(griefer); p.payETH{value: 1}(s, k, 0x00); }
        else if (how == 1) { tok.mint(griefer, 1); vm.prank(griefer); tok.approve(address(p), type(uint256).max); vm.prank(griefer); p.payToken(address(tok), 1, s, k, 0x00); }
        else if (how == 2) { StealthPayV5.Authorization memory a = _auth(p, gpk, 1, s, k, 0x00, 0, address(0)); vm.prank(griefer); p.payWithAuthorization(address(tok3), 1, s, k, 0x00, 0, address(0), a); }
        else { vm.deal(relayer, 1); vm.prank(relayer); p.payETH{value: 1}(s, k, 0x00); }
    }
    function _real(uint8 how, address s, bytes memory k) internal {
        if (how == 0) { vm.prank(payer); pay.payETH{value: 1 ether}(s, k, 0x07); assertEq(s.balance >= 1 ether, true); }
        else if (how == 1) { vm.prank(payer); pay.payToken(address(tok), 100e6, s, k, 0x07); assertEq(tok.balanceOf(s) >= 100e6, true); }
        else {
            StealthPayV5.Authorization memory a = _auth(pay3, pk, 100e6, s, k, 0x07, 0.05e6, relayer);
            vm.prank(relayer); pay3.payWithAuthorization(address(tok3), 100e6, s, k, 0x07, 0.05e6, relayer, a);
            assertEq(tok3.balanceOf(s) >= 99.95e6, true);
        }
        assertEq(ann.lastStealth(), s); assertEq(ann.lastKey(), k);
    }
    function test_dust_front_run_no_longer_blocks_any_entry_point() public {
        bytes memory k = _pq(144);                                         // the griefer copies the victim's PQ blob, note included
        for (uint8 real = 0; real < 3; real++) {
            for (uint8 dust = 0; dust < 4; dust++) {
                // payToken dust exists only on the plain-token deployment, authorization dust only on the EIP-3009 one
                if ((real == 2 && dust == 1) || (real != 2 && dust == 2)) continue;
                address s = address(uint160(0xF00000 + uint256(real) * 16 + dust));
                _dust(real == 2 ? pay3 : pay, dust, s, k);
                uint256 n0 = ann.n();
                _real(real, s, k);
                assertEq(ann.n(), n0 + 1, "real payment announced");
            }
        }
    }
    /// The exact v4 attack (test_griefing_front_run_only_costs_a_retry) now lets the real payment through.
    function test_v4_griefing_scenario_now_passes() public {
        address s = address(0xBEEF00);
        vm.prank(griefer); pay.payToken(address(tok), 1, s, key, 0x00);
        vm.prank(payer); pay.payToken(address(tok), 100e6, s, key, 0x00);
        assertEq(tok.balanceOf(s), 100e6 + 1); assertEq(tok.balanceOf(payer), 900e6);
    }
    /// A relayer (or anyone) that front-runs with the victim's OWN signed authorization just executes the payment as signed.
    function test_submitting_the_victims_authorization_first_pays_as_signed() public {
        address s = address(0xBEEF00);
        StealthPayV5.Authorization memory a = _auth(pay3, pk, 100e6, s, key, 0x07, 0.05e6, relayer);
        vm.prank(griefer); pay3.payWithAuthorization(address(tok3), 100e6, s, key, 0x07, 0.05e6, relayer, a);
        assertEq(tok3.balanceOf(s), 99.95e6); assertEq(tok3.balanceOf(relayer), 0.05e6); assertEq(tok3.balanceOf(griefer), 1_000e6);
        vm.prank(relayer); vm.expectRevert(abi.encodeWithSelector(StealthPayV5.NotFresh.selector, s));
        pay3.payWithAuthorization(address(tok3), 100e6, s, key, 0x07, 0.05e6, relayer, a);
    }
    /// Payer self-griefing (residual, documented): the payer can still block its own relayed authorization.
    function test_payer_can_still_block_its_own_relay_residual() public {
        address s = address(0xBEEF00);
        StealthPayV5.Authorization memory a = _auth(pay3, pk, 100e6, s, key, 0x07, 0.05e6, relayer);
        vm.prank(payer); pay3.payETH{value: 1}(s, key, 0x00);
        vm.prank(relayer); vm.expectRevert(abi.encodeWithSelector(StealthPayV5.NotFresh.selector, s));
        pay3.payWithAuthorization(address(tok3), 100e6, s, key, 0x07, 0.05e6, relayer, a);
    }
    function testFuzz_dust_never_blocks(uint160 sraw, uint160 graw, uint96 dustAmt, uint8 dustPath, uint8 realPath, bool pqKey) public {
        address s = address(uint160(bound(sraw, 0x10000, type(uint160).max)));
        address g = address(uint160(bound(graw, 1, type(uint160).max)));
        vm.assume(s.code.length == 0 && s != payer && s != relayer && s != g && g != payer && g.code.length == 0 && s != address(pay) && s != address(pay3));
        vm.assume(g != address(pay) && g != address(pay3) && g != address(tok) && g != address(tok3) && g != address(ann) && uint160(g) > 0xFF);
        dustAmt = uint96(bound(dustAmt, 1, 1e18)); dustPath = dustPath % 2; realPath = realPath % 3;
        bytes memory k = pqKey ? _pq(0) : key;
        StealthPayV5 target = realPath == 2 ? pay3 : pay;
        if (dustPath == 0) { vm.deal(g, dustAmt); vm.prank(g); target.payETH{value: dustAmt}(s, k, 0x00); }
        else if (realPath == 2) { StealthPayV5.Authorization memory a = _auth(pay3, uint256(keccak256(abi.encode(g))) % 1e70 + 1, 1, s, k, 0x01, 0, address(0)); tok3.mint(a.from, 1); vm.prank(g); pay3.payWithAuthorization(address(tok3), 1, s, k, 0x01, 0, address(0), a); g = a.from; }
        else { tok.mint(g, dustAmt); vm.prank(g); tok.approve(address(pay), dustAmt); vm.prank(g); pay.payToken(address(tok), dustAmt, s, k, 0x00); }
        _real(realPath, s, k);
        assertTrue(target.usedBy(s, payer)); assertTrue(target.usedBy(s, g)); assertFalse(target.usedBy(s, relayer));
    }

    // ---- the other freshness rules are unchanged
    function test_contract_and_low_addresses_still_refused() public {
        vm.prank(payer); vm.expectRevert(abi.encodeWithSelector(StealthPayV5.NotFresh.selector, address(tok))); pay.payToken(address(tok), 1e6, address(tok), key, 0x00);
        vm.prank(payer); vm.expectRevert(abi.encodeWithSelector(StealthPayV5.NotFresh.selector, address(0xFFFF))); pay.payETH{value: 1}(address(0xFFFF), key, 0x00);
        vm.prank(payer); vm.expectRevert(abi.encodeWithSelector(StealthPayV5.NotFresh.selector, address(pay))); pay.payETH{value: 1}(address(pay), key, 0x00);
    }
    function test_key_length_rules_unchanged(uint16 n, bool odd) public {
        n = uint16(bound(n, 1, 1500));
        bytes memory k = new bytes(n); k[0] = odd ? bytes1(0x03) : bytes1(0x02);
        bool okLen = n == 33 || n == 1121 || (n >= 1121 + 17 && n <= 1121 + 272);
        vm.prank(payer);
        if (!okLen) vm.expectRevert(StealthPayV5.BadKey.selector);
        pay.payToken(address(tok), 1, address(uint160(0xC0000 + n)), k, 0x00);
        if (okLen) assertEq(ann.lastScheme(), n == 33 ? 1 : PQ);
    }
    function test_zero_amount_bad_fee_wrong_token() public {
        vm.startPrank(payer);
        vm.expectRevert(StealthPayV5.ZeroAmount.selector); pay.payToken(address(tok), 0, address(0xBEEF00), key, 0x00);
        vm.expectRevert(StealthPayV5.ZeroAmount.selector); pay.payETH{value: 0}(address(0xBEEF00), key, 0x00);
        vm.expectRevert(abi.encodeWithSelector(StealthPayV5.UnsupportedToken.selector, address(tok3))); pay.payToken(address(tok3), 1, address(0xBEEF00), key, 0x00);
        vm.stopPrank();
        StealthPayV5.Authorization memory a = _auth(pay3, pk, 10e6, address(0xBEEF00), key, 0x01, 10e6, relayer);
        vm.expectRevert(StealthPayV5.BadFee.selector); pay3.payWithAuthorization(address(tok3), 10e6, address(0xBEEF00), key, 0x01, 10e6, relayer, a);
        vm.expectRevert(StealthPayV5.BadFee.selector); pay3.payWithAuthorization(address(tok3), 10e6, address(0xBEEF00), key, 0x01, 1, address(pay3), a);
        // audit 1302 L-10: the fee may not go to the stealth address itself (the announcement would show less than it received)
        StealthPayV5.Authorization memory a2 = _auth(pay3, pk, 10e6, address(0xBEEF00), key, 0x01, 1e6, address(0xBEEF00));
        vm.expectRevert(StealthPayV5.BadFee.selector); pay3.payWithAuthorization(address(tok3), 10e6, address(0xBEEF00), key, 0x01, 1e6, address(0xBEEF00), a2);
        assertFalse(pay3.usedBy(address(0xBEEF00), vm.addr(pk)));
    }
    function test_reentry_refused() public {
        address s2 = address(0xBEE2); address s = address(0xBEEF00);
        StealthPayV5.Authorization memory a = _auth(pay3, pk, 10e6, s, key, 0x01, 0, address(0));
        tok3.setHook(address(pay3), abi.encodeCall(StealthPayV5.payETH, (s2, key, bytes1(0x01))), false);
        pay3.payWithAuthorization(address(tok3), 10e6, s, key, 0x01, 0, address(0), a);
        assertFalse(tok3.hookOk()); assertFalse(pay3.usedBy(s2, address(tok3)));
    }
    function test_short_delivery_reverts_and_does_not_latch() public {
        address s = address(0xBEEF00);
        StealthPayV5.Authorization memory a = _auth(pay3, pk, 100e6, s, key, 0x2a, 0.05e6, relayer);
        tok3.setTransferSkim(s, 1);
        vm.prank(relayer); vm.expectRevert(StealthPayV5.AmountMismatch.selector);
        pay3.payWithAuthorization(address(tok3), 100e6, s, key, 0x2a, 0.05e6, relayer, a);
        assertFalse(pay3.usedBy(s, payer)); assertEq(tok3.balanceOf(payer), 1_000e6);
    }

    function _coolAll(address p) internal { vm.cool(p); vm.cool(address(tok)); vm.cool(address(tok3)); }
    function _gasToken(address p, address s, bytes memory k) internal returns (uint256 used) {
        _coolAll(p); vm.prank(payer); uint256 g0 = gasleft(); StealthPayV5(p).payToken(address(tok), 1e6, s, k, 0x00); used = g0 - gasleft();
    }
    function _gasEth(address p, address s, bytes memory k) internal returns (uint256 used) {
        _coolAll(p); vm.prank(payer); uint256 g0 = gasleft(); StealthPayV5(p).payETH{value: 1e15}(s, k, 0x00); used = g0 - gasleft();
    }
    // ---- gas: v4 vs v5, same announcer (event only, like the real 0x5564...5564), same fresh-address conditions
    function test_gas_v4_vs_v5() public {
        EventAnnouncer ea = new EventAnnouncer();
        StealthPay v4 = new StealthPay(address(ea), address(tok)); StealthPayV5 v5 = new StealthPayV5(address(ea), address(tok));
        StealthPay v4a = new StealthPay(address(ea), address(tok3)); StealthPayV5 v5a = new StealthPayV5(address(ea), address(tok3));
        vm.startPrank(payer); tok.approve(address(v4), type(uint256).max); tok.approve(address(v5), type(uint256).max); vm.stopPrank();
        bytes memory k = _pq(144);
        uint256[6] memory g;
        tok3.mint(relayer, 1);                                              // fee recipient balance non-zero for both
        // warm-up: both deployments have paid once (lock slot and payer balance non-zero, as in production)
        vm.prank(payer); v4.payToken(address(tok), 1, address(0xD0000), key, 0x00);
        vm.prank(payer); v5.payToken(address(tok), 1, address(0xD0001), key, 0x00);
        g[0] = _gasToken(address(v4), address(0xD1000), k); g[1] = _gasToken(address(v5), address(0xD1001), k);
        g[2] = _gasEth(address(v4), address(0xD2000), k); g[3] = _gasEth(address(v5), address(0xD2001), k);
        {
            bytes32 n4 = v4a.paymentNonce(address(tok3), address(0xD3000), k, 0x00, 0.05e6, relayer);
            StealthPay.Authorization memory a4; a4.from = payer; a4.validBefore = 2_000_000_000;
            (a4.v, a4.r, a4.s) = vm.sign(pk, keccak256(abi.encodePacked("\x19\x01", tok3.DOMAIN_SEPARATOR(), keccak256(abi.encode(tok3.RECEIVE_TYPEHASH(), payer, address(v4a), uint256(10e6), uint256(0), uint256(2_000_000_000), n4)))));
            StealthPayV5.Authorization memory a5 = _auth(v5a, pk, 10e6, address(0xD3001), k, 0x00, 0.05e6, relayer);
            _coolAll(address(v4a));
            vm.prank(relayer); uint256 g0 = gasleft(); v4a.payWithAuthorization(address(tok3), 10e6, address(0xD3000), k, 0x00, 0.05e6, relayer, a4); g[4] = g0 - gasleft();
            _coolAll(address(v5a));
            vm.prank(relayer); g0 = gasleft(); v5a.payWithAuthorization(address(tok3), 10e6, address(0xD3001), k, 0x00, 0.05e6, relayer, a5); g[5] = g0 - gasleft();
        }
        console.log("execution gas, PQ blob with 128-byte note (excl. calldata/intrinsic):");
        console.log("  payToken             v4", g[0], "v5", g[1]);
        console.log("  payETH               v4", g[2], "v5", g[3]);
        console.log("  payWithAuthorization v4", g[4], "v5", g[5]);
        for (uint256 i; i < 6; i += 2) assertLt(g[i + 1], g[i] + 500, "v5 latch costs at most a few hundred gas more");
    }
}
