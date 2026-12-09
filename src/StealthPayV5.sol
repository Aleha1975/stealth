// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

/// @title StealthPay v5
/// @dev Same as StealthPay v4 (src/StealthPay.sol, Base 0x110D64f51bA58EA3d8b32a7c104df12Dbe6EBEcf) except the freshness latch,
///      which closes the dust front-run of audits 1161 M-1 / 1295 M-1 (rationale: docs/stealthpay-v5.md).
///      v4 latched a stealth address on its first payment through the contract (`used[stealth]`), whoever paid it. Anyone who
///      saw a pending payment to X (a relayer, anyone shown the signed request, the sequencer) could send payETH{value: 1}(X, ...)
///      first and the real payment reverted with NotFresh; a gasless signature was lost for good.
///      v5 latches the pair (stealth address, payer): `usedBy[stealth][payer]`. The payer is the account whose money moves:
///      msg.sender for payToken and payETH, auth.from for payWithAuthorization (the relayer that submits it is not the payer).
///      A third party can only latch pairs with itself as payer: it cannot move another account's tokens or ETH and cannot
///      produce another account's EIP-3009 signature, so it can no longer block anyone else's payment to X.
///      What the latch still does: the same payer cannot pay the same stealth address twice through this contract (an honest
///      client that reuses a one-time address by mistake is stopped, as in v4).
///      What it no longer does: guarantee one payment per stealth address. A party that knows X can add its own payment to
///      X (as it always could with a plain transfer outside this contract); the receiver then sees two announcements for X
///      and its scanner must list both. Linking itself to X tells that party nothing it did not know (it already knew X).
///      Unchanged from v4: ABI of the three pay functions, the paymentNonce formula, the Announcement and Paid events, the
///      scheme rule (33 bytes = scheme 1, PQ blob = PQ_SCHEME_ID), one TOKEN per deployment, the exact-amount checks.
///      The v4 view `used(address)` is replaced by `usedBy(address stealth, address payer)` (another selector: an old client
///      that calls used(address) on v5 fails loudly instead of reading a wrong answer).
///      Residuals: (1) the payer itself can still make its own relayed call revert (cancel the authorization, move the
///      tokens away, or pay the same X from the same account first); (2) a rebasing or blocklisting TOKEN can still revert a
///      payment (nothing is lost); (3) TOKEN is trusted to behave as the chosen real token (USDC/USDG); (4) audit 1302 L-6:
///      "payer" is msg.sender, so everyone who pays through one SHARED caller contract (e.g. Multicall3) is one payer and can
///      latch the pair for the others: a payer must call this contract from an account only it controls; batching integrators
///      must use payWithAuthorization (keyed on auth.from). Tokens sent to this contract directly cannot be recovered (no rescue
///      function), and an issuer block of this address stops the token paths for everyone (audit 1302 I-3).
/// @notice Pay an ERC-20 or ETH to a one-time (ERC-5564) stealth address and publish the announcement in the same
///         transaction. No owner, no upgrade, no protocol fee, no balance kept. The announcement follows the ERC-5564
///         metadata layout: view tag (1 byte) | function selector (4) | token (20) | amount (32); for ETH the token is
///         0xEeee...EEeE. Scheme 1: ephemeralPubKey = 33-byte compressed secp256k1 key. PQ_SCHEME_ID (hybrid secp256k1 +
///         ML-KEM-768): ephPub(33) || ML-KEM-768 ciphertext(1088) || optional encrypted memo (0 or 17..272 bytes). The
///         PQ scheme protects the link between a payment and its receiver against an attacker who starts from the public
///         link and the chain data; funds stay under ordinary ECDSA keys.
interface IAnnouncer {
    function announce(uint256 schemeId, address stealthAddress, bytes memory ephemeralPubKey, bytes memory metadata) external;
}
interface IERC20 {
    function transferFrom(address from, address to, uint256 value) external returns (bool);
    function transfer(address to, uint256 value) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}
/// EIP-3009 (USDC, USDG): only `to` may submit a receive authorization, so nobody can take a signed one and send it elsewhere.
interface IERC3009 {
    function receiveWithAuthorization(address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s) external;
}

contract StealthPayV5 {
    uint256 public constant VERSION = 5;
    uint256 public constant SCHEME_ID = 1;                       // ERC-5564 secp256k1 with view tags
    /// Hybrid secp256k1 ECDH + ML-KEM-768 (Loophole "pq/v1"), custom id = ASCII "LPQ", same as v4.
    uint256 public constant PQ_SCHEME_ID = 0x4C5051;
    uint256 private constant PQ_KEY_LEN = 33 + 1088;             // ephPub || ML-KEM-768 ciphertext
    uint256 private constant PQ_MEMO_MIN = 1 + 16;               // XChaCha20-Poly1305: >= 1 byte + 16-byte tag
    uint256 private constant PQ_MEMO_MAX = 256 + 16;
    address public constant ETH = 0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE;
    bytes4 private constant SEL_TRANSFER = 0xa9059cbb;
    bytes4 private constant SEL_ETH = 0xeeeeeeee;
    IAnnouncer public immutable ANNOUNCER;
    address public immutable TOKEN;                              // the one ERC-20 served by this deployment

    /// The payer's EIP-3009 signature fields; grouped to keep the call within the stack limit without via-IR.
    struct Authorization { address from; uint256 validAfter; uint256 validBefore; uint8 v; bytes32 r; bytes32 s; }

    /// stealth address => payer => already paid by this payer through this contract.
    mapping(address => mapping(address => bool)) public usedBy;
    uint256 private _lock;

    event Paid(address indexed stealthAddress, address indexed token, uint256 amount);

    error Reentrancy();
    error ZeroAmount();
    error NotFresh(address stealthAddress);
    error BadKey();
    error TransferFailed();
    error EthFailed();
    error NotAToken(address token);
    error UnsupportedToken(address token);
    error NoAnnouncer();
    error BadFee();
    error AmountMismatch();

    constructor(address announcer, address token) {
        if (announcer.code.length == 0) revert NoAnnouncer();
        if (token.code.length == 0) revert NotAToken(token);
        ANNOUNCER = IAnnouncer(announcer);
        TOKEN = token;
    }

    modifier lock() { if (_lock != 0) revert Reentrancy(); _lock = 1; _; _lock = 0; }

    /// @notice Pay `amount` of `token` from the caller to `stealthAddress` and announce it. Latches (stealthAddress, msg.sender).
    function payToken(address token, uint256 amount, address stealthAddress, bytes calldata ephemeralPubKey, bytes1 viewTag) external lock {
        if (amount == 0) revert ZeroAmount();
        if (token != TOKEN) revert UnsupportedToken(token);
        _fresh(stealthAddress, msg.sender, ephemeralPubKey);
        _pull(token, stealthAddress, amount);
        ANNOUNCER.announce(_scheme(ephemeralPubKey), stealthAddress, ephemeralPubKey, abi.encodePacked(viewTag, SEL_TRANSFER, token, amount));
        emit Paid(stealthAddress, token, amount);
    }

    /// @notice Gasless payment with ONE payer signature (EIP-3009 ReceiveWithAuthorization to this contract, nonce =
    ///         paymentNonce(...), so the signature commits to destination, key, tag, fee and fee recipient). Anyone may submit
    ///         it. Latches (stealthAddress, auth.from): the signer, not the submitter, is the payer, so neither the relayer nor
    ///         a third party that front-runs with its own payment to the same address can block it.
    /// @param fee part of `amount` paid to `feeRecipient` for the gas (0 allowed); the stealth address gets amount - fee
    function payWithAuthorization(
        address token, uint256 amount, address stealthAddress, bytes calldata ephemeralPubKey, bytes1 viewTag,
        uint256 fee, address feeRecipient, Authorization calldata auth
    ) external lock {
        if (amount == 0) revert ZeroAmount();
        // audit 1302 L-10: feeRecipient == stealthAddress would make X receive `amount` while the announcement says amount - fee
        if (fee >= amount || (fee != 0 && (feeRecipient == address(0) || feeRecipient == address(this) || feeRecipient == stealthAddress))) revert BadFee();
        if (token != TOKEN) revert UnsupportedToken(token);
        // auth.from is proven by the token (signature of `from`, from != 0) inside _receive; a wrong one reverts the whole
        // call, latch included.
        _fresh(stealthAddress, auth.from, ephemeralPubKey);
        _receive(token, amount, paymentNonce(token, stealthAddress, ephemeralPubKey, viewTag, fee, feeRecipient), auth);
        if (fee != 0) _send(token, feeRecipient, fee);
        _deliver(token, stealthAddress, ephemeralPubKey, viewTag, amount - fee);
    }

    /// @notice The EIP-3009 nonce a payer signs for payWithAuthorization (same formula as v4; bound to this chain and this
    ///         contract, so a signature for v4 or another chain is useless here and vice versa).
    function paymentNonce(address token, address stealthAddress, bytes calldata ephemeralPubKey, bytes1 viewTag, uint256 fee, address feeRecipient)
        public view returns (bytes32)
    {
        return keccak256(abi.encode(keccak256("StealthPay.payWithAuthorization"), block.chainid, address(this), token, stealthAddress, keccak256(ephemeralPubKey), viewTag, fee, feeRecipient));
    }

    /// @notice Pay the attached ETH to `stealthAddress` and announce it. Latches (stealthAddress, msg.sender).
    function payETH(address stealthAddress, bytes calldata ephemeralPubKey, bytes1 viewTag) external payable lock {
        if (msg.value == 0) revert ZeroAmount();
        _fresh(stealthAddress, msg.sender, ephemeralPubKey);
        (bool ok, ) = stealthAddress.call{value: msg.value}("");
        if (!ok) revert EthFailed();
        ANNOUNCER.announce(_scheme(ephemeralPubKey), stealthAddress, ephemeralPubKey, abi.encodePacked(viewTag, SEL_ETH, ETH, msg.value));
        emit Paid(stealthAddress, ETH, msg.value);
    }

    function _receive(address token, uint256 amount, bytes32 nonce, Authorization calldata a) private {
        uint256 before = IERC20(token).balanceOf(address(this));
        IERC3009(token).receiveWithAuthorization(a.from, address(this), amount, a.validAfter, a.validBefore, nonce, a.v, a.r, a.s);
        if (IERC20(token).balanceOf(address(this)) - before != amount) revert AmountMismatch();
    }

    function _deliver(address token, address stealthAddress, bytes calldata ephemeralPubKey, bytes1 viewTag, uint256 net) private {
        _send(token, stealthAddress, net);
        ANNOUNCER.announce(_scheme(ephemeralPubKey), stealthAddress, ephemeralPubKey, abi.encodePacked(viewTag, SEL_TRANSFER, token, net));
        emit Paid(stealthAddress, token, net);
    }

    function _pull(address token, address stealthAddress, uint256 amount) private {
        uint256 before = IERC20(token).balanceOf(stealthAddress);
        (bool ok, bytes memory r) = token.call(abi.encodeWithSelector(IERC20.transferFrom.selector, msg.sender, stealthAddress, amount));
        if (!ok || (r.length != 0 && !abi.decode(r, (bool)))) revert TransferFailed();
        if (IERC20(token).balanceOf(stealthAddress) - before != amount) revert AmountMismatch();
    }

    function _send(address token, address to, uint256 value) private {
        uint256 before = IERC20(token).balanceOf(to);
        (bool ok, bytes memory r) = token.call(abi.encodeWithSelector(IERC20.transfer.selector, to, value));
        if (!ok || (r.length != 0 && !abi.decode(r, (bool)))) revert TransferFailed();
        if (IERC20(token).balanceOf(to) - before != value) revert AmountMismatch();
    }

    /// @dev The only logic change from v4: the latch key is (stealthAddress, payer) instead of stealthAddress alone.
    function _fresh(address stealthAddress, address payer, bytes calldata ephemeralPubKey) private {
        if (uint160(stealthAddress) < 0x10000 || stealthAddress == address(this) || stealthAddress.code.length != 0 || usedBy[stealthAddress][payer]) revert NotFresh(stealthAddress);
        uint256 n = ephemeralPubKey.length;
        if (n != 33 && (n < PQ_KEY_LEN || n > PQ_KEY_LEN + PQ_MEMO_MAX || (n != PQ_KEY_LEN && n < PQ_KEY_LEN + PQ_MEMO_MIN))) revert BadKey();
        if (ephemeralPubKey[0] != 0x02 && ephemeralPubKey[0] != 0x03) revert BadKey();
        usedBy[stealthAddress][payer] = true;
    }

    /// @dev Scheme announced for an ephemeralPubKey that passed _fresh: 33 bytes = scheme 1, anything else = PQ.
    function _scheme(bytes calldata ephemeralPubKey) private pure returns (uint256) {
        return ephemeralPubKey.length == 33 ? SCHEME_ID : PQ_SCHEME_ID;
    }
}
