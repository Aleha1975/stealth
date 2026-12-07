// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
import "forge-std/Test.sol";
import {StealthPay} from "../src/StealthPay.sol";
import {MockAnnouncer, Tok} from "./StealthPay.t.sol";
import {Tok3009} from "./PayWithAuthorization.t.sol";

/// Same event and storage-free behaviour as the shared ERC-5564 Announcer (0x5564...5564), for gas numbers.
contract EventAnnouncer {
    event Announcement(uint256 indexed schemeId, address indexed stealthAddress, address indexed caller, bytes ephemeralPubKey, bytes metadata);
    function announce(uint256 s, address a, bytes memory k, bytes memory m) external { emit Announcement(s, a, msg.sender, k, m); }
}

/// v4: the hybrid post-quantum scheme (PQ_SCHEME_ID) next to scheme 1.
contract StealthPayPQTest is Test {
    MockAnnouncer ann; StealthPay pay; Tok tok; address payer = address(0xA11CE);
    bytes key = hex"02" hex"1111111111111111111111111111111111111111111111111111111111111111";
    uint256 constant PQ = 0x4C5051;

    function setUp() public {
        ann = new MockAnnouncer(); tok = new Tok(); pay = new StealthPay(address(ann), address(tok));
        tok.mint(payer, 1_000e6); vm.prank(payer); tok.approve(address(pay), type(uint256).max); vm.deal(payer, 10 ether);
    }

    /// ephPub(33) || ct(1088) || memo(memoLen), filled with non-zero bytes
    function _blob(bytes1 prefix, uint256 ctLen, uint256 memoLen) internal pure returns (bytes memory b) {
        b = new bytes(33 + ctLen + memoLen);
        for (uint256 i; i < b.length; i++) b[i] = bytes1(uint8(0x11 + (i % 200)));
        b[0] = prefix;
    }
    function _pq(uint256 memoLen) internal pure returns (bytes memory) { return _blob(0x03, 1088, memoLen); }

    function test_scheme_id_constants() public view {
        assertEq(pay.SCHEME_ID(), 1); assertEq(pay.PQ_SCHEME_ID(), PQ); assertEq(PQ, 5001297);
        assertEq(bytes3(uint24(PQ)), bytes3("LPQ"));
    }
    function test_v1_key_still_announced_as_scheme_1() public {
        vm.prank(payer); pay.payToken(address(tok), 1e6, address(0xBEEF00), key, 0xAB);
        assertEq(ann.lastScheme(), 1); assertEq(ann.lastKey(), key);
    }
    function test_pq_payToken_without_memo() public {
        bytes memory k = _pq(0); address s = address(0xBEEF01);
        vm.prank(payer); pay.payToken(address(tok), 7e6, s, k, 0x5A);
        assertEq(k.length, 1121);
        assertEq(ann.lastScheme(), PQ); assertEq(ann.lastKey(), k); assertEq(ann.lastStealth(), s);
        assertEq(ann.lastMeta(), abi.encodePacked(bytes1(0x5A), bytes4(0xa9059cbb), address(tok), uint256(7e6)), "metadata layout unchanged");
        assertEq(tok.balanceOf(s), 7e6); assertTrue(pay.used(s));
    }
    function test_pq_payToken_with_memo_min_and_max() public {
        vm.startPrank(payer);
        pay.payToken(address(tok), 1e6, address(0xBEEF02), _pq(17), 0x00);
        assertEq(ann.lastScheme(), PQ); assertEq(ann.lastKey().length, 1121 + 17);
        pay.payToken(address(tok), 1e6, address(0xBEEF03), _pq(272), 0x00);
        assertEq(ann.lastScheme(), PQ); assertEq(ann.lastKey().length, 1121 + 272);
        vm.stopPrank();
    }
    function test_pq_payETH() public {
        bytes memory k = _pq(80); address s = address(0xBEEF04);
        vm.prank(payer); pay.payETH{value: 1 ether}(s, k, 0x01);
        assertEq(s.balance, 1 ether); assertEq(ann.lastScheme(), PQ); assertEq(ann.lastKey(), k);
        assertEq(ann.lastMeta(), abi.encodePacked(bytes1(0x01), bytes4(0xeeeeeeee), pay.ETH(), uint256(1 ether)));
    }
    function test_bad_lengths_and_prefixes_are_refused() public {
        bytes[] memory bad = new bytes[](11);
        bad[0] = ""; bad[1] = hex"02"; bad[2] = _blob(0x02, 0, 1);                       // 0, 1, 34 bytes
        bad[3] = _blob(0x02, 0, 0); bad[3][0] = 0x04;                                   // 33 bytes, uncompressed prefix
        bad[4] = _blob(0x02, 1087, 0);                                                  // ct one short (1120)
        bad[5] = _blob(0x02, 1088, 1);                                                  // memo shorter than the AEAD tag + 1
        bad[6] = _blob(0x02, 1088, 16);                                                 // memo = bare tag (empty note) is refused: send no memo instead
        bad[7] = _blob(0x02, 1088, 273);                                                // memo too long
        bad[8] = _blob(0x04, 1088, 0);                                                  // PQ length, uncompressed prefix
        bad[9] = _blob(0x00, 1088, 100);
        bad[10] = new bytes(5000);
        vm.startPrank(payer);
        for (uint256 i; i < bad.length; i++) {
            vm.expectRevert(StealthPay.BadKey.selector); pay.payToken(address(tok), 1e6, address(0xBEEF10), bad[i], 0x00);
            vm.expectRevert(StealthPay.BadKey.selector); pay.payETH{value: 1}(address(0xBEEF10), bad[i], 0x00);
        }
        vm.stopPrank();
        assertEq(ann.n(), 0); assertFalse(pay.used(address(0xBEEF10)));
    }
    function testFuzz_length_rule(uint16 n, bool odd) public {
        n = uint16(bound(n, 1, 1500));
        bytes memory k = new bytes(n); k[0] = odd ? bytes1(0x03) : bytes1(0x02);
        bool okLen = n == 33 || n == 1121 || (n >= 1121 + 17 && n <= 1121 + 272);
        address s = address(uint160(0xC0000 + n));
        vm.prank(payer);
        if (!okLen) vm.expectRevert(StealthPay.BadKey.selector);
        pay.payToken(address(tok), 1, s, k, 0x00);
        if (okLen) assertEq(ann.lastScheme(), n == 33 ? 1 : PQ);
    }
    function test_pq_stealth_address_cannot_be_reused_by_either_scheme() public {
        address s = address(0xBEEF05);
        vm.startPrank(payer);
        pay.payToken(address(tok), 1e6, s, _pq(0), 0x00);
        vm.expectRevert(abi.encodeWithSelector(StealthPay.NotFresh.selector, s)); pay.payToken(address(tok), 1e6, s, key, 0x00);
        vm.expectRevert(abi.encodeWithSelector(StealthPay.NotFresh.selector, s)); pay.payETH{value: 1}(s, _pq(0), 0x00);
        vm.stopPrank();
    }

    // ---- payWithAuthorization with a PQ blob: the signature commits to the whole blob (ciphertext and memo)
    function _auth(StealthPay p, Tok3009 t, uint256 pk, uint256 amount, address s, bytes memory k, uint256 fee, address feeTo) internal view returns (StealthPay.Authorization memory a) {
        bytes32 nonce = p.paymentNonce(address(t), s, k, 0x2a, fee, feeTo);
        a.from = vm.addr(pk); a.validAfter = 0; a.validBefore = 2_000_000_000;
        bytes32 d = keccak256(abi.encodePacked("\x19\x01", t.DOMAIN_SEPARATOR(), keccak256(abi.encode(t.RECEIVE_TYPEHASH(), a.from, address(p), amount, uint256(0), uint256(2_000_000_000), nonce))));
        (a.v, a.r, a.s) = vm.sign(pk, d);
    }
    function test_pq_payWithAuthorization_and_memo_cannot_be_stripped_or_swapped() public {
        vm.warp(1_800_000_000);
        Tok3009 t = new Tok3009(); StealthPay p = new StealthPay(address(ann), address(t));
        uint256 pk = 0xB0B; t.mint(vm.addr(pk), 100e6);
        address s = address(0xBEEF06); address relayer = address(0x7E1A);
        bytes memory k = _pq(144);
        StealthPay.Authorization memory a = _auth(p, t, pk, 10e6, s, k, 0.05e6, relayer);
        // relayer strips the memo, or swaps the ciphertext: different paymentNonce -> the token rejects the signature
        vm.prank(relayer); vm.expectRevert(); p.payWithAuthorization(address(t), 10e6, s, _pq(0), 0x2a, 0.05e6, relayer, a);
        bytes memory k2 = _pq(144); k2[500] = 0x00;
        vm.prank(relayer); vm.expectRevert(); p.payWithAuthorization(address(t), 10e6, s, k2, 0x2a, 0.05e6, relayer, a);
        vm.prank(relayer); p.payWithAuthorization(address(t), 10e6, s, k, 0x2a, 0.05e6, relayer, a);
        assertEq(t.balanceOf(s), 10e6 - 0.05e6); assertEq(t.balanceOf(relayer), 0.05e6); assertEq(t.balanceOf(address(p)), 0);
        assertEq(ann.lastScheme(), PQ); assertEq(ann.lastKey(), k);
        assertEq(ann.lastMeta(), abi.encodePacked(bytes1(0x2a), bytes4(0xa9059cbb), address(t), uint256(10e6 - 0.05e6)));
    }

    // ---- gas with an announcer that only emits (like the real one). Printed, and bounded so regressions show.
    function test_gas_v1_vs_pq() public {
        EventAnnouncer ea = new EventAnnouncer(); StealthPay p = new StealthPay(address(ea), address(tok));
        vm.prank(payer); tok.approve(address(p), type(uint256).max);
        // warm the payer's balance slot identically for all runs
        vm.prank(payer); p.payToken(address(tok), 1, address(0xD0000), key, 0x00);
        uint256[4] memory g; bytes[4] memory ks = [key, _pq(0), _pq(144), _pq(272)];
        for (uint256 i; i < 4; i++) {
            address s = address(uint160(0xD0001 + i));
            vm.prank(payer); uint256 g0 = gasleft(); p.payToken(address(tok), 1e6, s, ks[i], 0x00); g[i] = g0 - gasleft();
        }
        console.log("payToken execution gas (excl. calldata): v1", g[0]);
        console.log("  pq no memo", g[1]); console.log("  pq memo 128", g[2]); console.log("  pq memo 256", g[3]);
        assertLt(g[1] - g[0], 20_000, "PQ adds only log/copy cost");
    }
}
