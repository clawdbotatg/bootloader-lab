// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {ERC7739Utils} from "@openzeppelin/contracts/utils/cryptography/draft-ERC7739Utils.sol";
import {ERC7913WebAuthnVerifier} from "@openzeppelin/contracts/utils/cryptography/verifiers/ERC7913WebAuthnVerifier.sol";
import {Bootloader} from "bootloader/Bootloader.sol";
import {BootloaderFactory} from "bootloader/BootloaderFactory.sol";
import {BATCH_OPDATA_MODE} from "bootloader/Constants.sol";
import {Call} from "bootloader/IPortableAccount.sol";
import {Signer} from "bootloader/auth/Signer.sol";
import {AccountUpdates} from "bootloader/examples/AccountUpdates.sol";
import {Secp256k1Verifier} from "bootloader/examples/Verifiers.sol";
import {InstantAccount} from "../src/InstantAccount.sol";

contract Target {
    uint256 public hits;
    address public last;

    function hit() external payable {
        ++hits;
        last = msg.sender;
    }

    function fail() external pure {
        revert("nope");
    }
}

contract InstantAccountTest is Test {
    uint256 constant N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    uint256 constant HALF_N = 0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8;
    uint256 constant PASSKEY = 0x5ec2e7;
    uint256 constant ECDSA_KEY = 0xb0b;
    address constant RELAY = address(0xbeef);

    BootloaderFactory factory;
    address bootloader;
    InstantAccount v1;
    InstantAccount v2;
    IERC7913SignatureVerifier webauthn;
    IERC7913SignatureVerifier ecdsa;
    Target target;
    address account;
    InstantAccount wallet;

    function setUp() public {
        factory = new BootloaderFactory();
        bootloader = address(factory.bootloader());
        v1 = new InstantAccount();
        v2 = new InstantAccount();
        webauthn = new ERC7913WebAuthnVerifier();
        ecdsa = new Secp256k1Verifier();
        target = new Target();
        account = factory.getAddress(_list(_passkey()), 0);
        wallet = InstantAccount(payable(account));
        vm.deal(account, 10 ether);
        vm.warp(1_800_000_000);
    }

    // ------------------------------------------------------------ keys

    function _passkey() internal view returns (Signer memory) {
        (uint256 x, uint256 y) = vm.publicKeyP256(PASSKEY);
        return Signer(webauthn, abi.encodePacked(bytes32(x), bytes32(y)));
    }

    function _ecdsa() internal view returns (Signer memory) {
        return Signer(ecdsa, abi.encodePacked(vm.addr(ECDSA_KEY)));
    }

    function _list(Signer memory a) internal pure returns (Signer[] memory l) {
        l = new Signer[](1);
        l[0] = a;
    }

    function _list(Signer memory a, Signer memory b) internal pure returns (Signer[] memory l) {
        l = new Signer[](2);
        (l[0], l[1]) = (a, b);
    }

    /// A WebAuthn assertion the way a browser makes one: the challenge is the digest, base64url.
    function _webauthn(bytes32 digest) internal view returns (bytes memory) {
        bytes memory authData = abi.encodePacked(keccak256("instantwallet.io"), bytes1(0x05), bytes4(0));
        string memory clientData = string.concat(
            '{"type":"webauthn.get","challenge":"',
            Base64.encodeURL(abi.encodePacked(digest)),
            '","origin":"https://instantwallet.io","crossOrigin":false}'
        );
        bytes32 h = sha256(abi.encodePacked(authData, sha256(bytes(clientData))));
        (bytes32 r, bytes32 s) = vm.signP256(PASSKEY, h);
        if (uint256(s) > HALF_N) s = bytes32(N - uint256(s)); // browsers don't do this; the wallet must
        // OpenZeppelin reads the struct's fields from the first byte: no leading tuple offset.
        return abi.encode(r, s, uint256(23), uint256(1), authData, clientData);
    }

    function _ecdsaRaw(bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ECDSA_KEY, digest);
        return abi.encodePacked(r, s, v);
    }

    function _frame(bytes memory a) internal pure returns (bytes memory) {
        return abi.encodePacked(uint16(a.length), a);
    }

    function _frame(bytes memory a, bytes memory b) internal pure returns (bytes memory) {
        return abi.encodePacked(uint16(a.length), a, uint16(b.length), b);
    }

    // ------------------------------------------------------------ flows

    function _domain(address verifyingContract, string memory name) internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(name)),
                keccak256("1"),
                block.chainid,
                verifyingContract
            )
        );
    }

    /// First use: the relay deploys the proxy and moves it from Bootloader to InstantAccount in one transaction.
    function _install() internal {
        bytes[] memory updates = new bytes[](1);
        updates[0] = abi.encodeCall(Bootloader.migrate, (address(v1), abi.encodeCall(InstantAccount.activate, ())));
        bytes32 state = keccak256(abi.encode(bootloader, uint256(0), _list(_passkey())));
        bytes32 structHash = keccak256(
            abi.encode(
                keccak256("Execute(bytes32 state,address route,bytes[] calls)"),
                state,
                RELAY,
                keccak256(abi.encode(keccak256(updates[0])))
            )
        );
        bytes32 digest = MessageHashUtils.toTypedDataHash(_domain(account, "Bootloader"), structHash);
        bytes memory sig = _frame(_webauthn(digest));
        Signer[] memory initial = _list(_passkey());
        vm.prank(RELAY);
        factory.createAndMigrateWithSig(initial, 0, updates, sig);
    }

    function _send(Call[] memory calls, bytes[] memory updates, bytes memory signatures, uint256 n, uint256 deadline)
        internal
    {
        bytes memory auth = abi.encodePacked(n, deadline, signatures);
        bytes memory data = abi.encode(calls, abi.encode(address(0), updates, auth));
        vm.prank(RELAY);
        wallet.execute(BATCH_OPDATA_MODE, data);
    }

    function _signedSend(Call[] memory calls, bytes[] memory updates) internal {
        uint256 n = wallet.nonce();
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = wallet.executeHash(address(0), updates, calls, n, deadline);
        _send(calls, updates, _frame(_webauthn(digest)), n, deadline);
    }

    function _pay(address to, uint256 amount) internal pure returns (Call[] memory calls) {
        calls = new Call[](1);
        calls[0] = Call(to, amount, "");
    }

    function _none() internal pure returns (bytes[] memory) {
        return new bytes[](0);
    }

    function _personal(bytes32 appHash) internal view returns (bytes32) {
        return MessageHashUtils.toTypedDataHash(
            _domain(account, "InstantAccount"), ERC7739Utils.personalSignStructHash(appHash)
        );
    }

    // ------------------------------------------------------------ tests

    function testInstallKeepsTheAddressAndTheKey() public {
        assertEq(account.code.length, 0);
        _install();
        assertEq(wallet.signerHash(), keccak256(abi.encode(_list(_passkey()))));
        assertEq(wallet.updateNonce(), 1);
        assertEq(wallet.nonce(), 0);
        assertEq(account.balance, 10 ether);
    }

    function testPlainSendNeedsNoUpdateOrModule() public {
        _install();
        address bob = address(0xb0b);
        _signedSend(_pay(bob, 1 ether), _none());
        assertEq(bob.balance, 1 ether);
        assertEq(wallet.nonce(), 1);
        assertEq(wallet.updateNonce(), 1, "a send is not an account change");

        Call[] memory calls = new Call[](2);
        calls[0] = Call(address(target), 0.5 ether, abi.encodeCall(Target.hit, ()));
        calls[1] = Call(RELAY, 0.01 ether, ""); // the relay's fee rides in the same batch
        _signedSend(calls, _none());
        assertEq(target.hits(), 1);
        assertEq(target.last(), account);
        assertEq(RELAY.balance, 0.01 ether);
    }

    function testReplayWrongKeyExpiryAndSelfCallsFail() public {
        _install();
        Call[] memory calls = _pay(address(0xb0b), 1 ether);
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _frame(_webauthn(wallet.executeHash(address(0), _none(), calls, 0, deadline)));
        _send(calls, _none(), sig, 0, deadline);
        vm.expectRevert(AccountUpdates.BadNonce.selector);
        _send(calls, _none(), sig, 0, deadline);

        bytes memory wrong = _frame(_ecdsaRaw(wallet.executeHash(address(0), _none(), calls, 1, deadline)));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        _send(calls, _none(), wrong, 1, deadline);

        uint256 when = 1_800_000_000; // setUp's time
        bytes memory late = _frame(_webauthn(wallet.executeHash(address(0), _none(), calls, 1, when)));
        vm.warp(when + 1);
        vm.expectRevert(AccountUpdates.Expired.selector);
        _send(calls, _none(), late, 1, when);

        Call[] memory self = _pay(account, 0);
        bytes memory selfSig = _frame(_webauthn(wallet.executeHash(address(0), _none(), self, 1, deadline)));
        vm.expectRevert(InstantAccount.InvalidCall.selector);
        _send(self, _none(), selfSig, 1, deadline);
    }

    function testAFailedCallUndoesTheBatchAndKeepsTheNonce() public {
        _install();
        Call[] memory calls = new Call[](2);
        calls[0] = Call(address(0xb0b), 1 ether, "");
        calls[1] = Call(address(target), 0, abi.encodeCall(Target.fail, ()));
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _frame(_webauthn(wallet.executeHash(address(0), _none(), calls, 0, deadline)));
        vm.expectRevert(bytes("nope"));
        _send(calls, _none(), sig, 0, deadline);
        assertEq(address(0xb0b).balance, 0);
        assertEq(wallet.nonce(), 0);
    }

    function testSignInWorksForAnyCaller() public {
        _install();
        bytes32 appHash = MessageHashUtils.toEthSignedMessageHash(bytes("Sign in to example.com"));
        bytes memory sig = _frame(_webauthn(_personal(appHash)));
        assertEq(wallet.isValidSignature(appHash, sig), IERC1271.isValidSignature.selector);
        vm.prank(address(0xdead));
        assertEq(wallet.isValidSignature(appHash, sig), IERC1271.isValidSignature.selector);
        assertEq(wallet.isValidSignature(keccak256("other"), sig), bytes4(0xffffffff));
    }

    function testTypedDataKeepsTheAppDomain() public {
        _install();
        bytes32 appSeparator = _domain(address(0xa99), "Permit2");
        string memory contentsDescr = "Permit(address spender,uint256 amount)";
        bytes32 contentsHash =
            keccak256(abi.encode(keccak256("Permit(address spender,uint256 amount)"), address(0x5bed), 100));
        bytes32 appHash = MessageHashUtils.toTypedDataHash(appSeparator, contentsHash);
        bytes32 signed = MessageHashUtils.toTypedDataHash(
            appSeparator,
            keccak256(
                abi.encodePacked(
                    keccak256(
                        "TypedDataSign(Permit contents,string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)Permit(address spender,uint256 amount)"
                    ),
                    contentsHash,
                    abi.encode(keccak256("InstantAccount"), keccak256("1"), block.chainid, account, bytes32(0))
                )
            )
        );
        bytes memory sig =
            ERC7739Utils.encodeTypedDataSig(_frame(_webauthn(signed)), appSeparator, contentsHash, contentsDescr);
        vm.prank(address(0xa99));
        assertEq(wallet.isValidSignature(appHash, sig), IERC1271.isValidSignature.selector);
    }

    function testSignaturesSurviveSwitchingVersionsButNotChangingKeys() public {
        _install();
        bytes32 appHash = MessageHashUtils.toEthSignedMessageHash(bytes("open order"));
        bytes memory sig = _frame(_webauthn(_personal(appHash)));

        bytes[] memory toV2 = new bytes[](1);
        toV2[0] = abi.encodeCall(AccountUpdates.updateImplementation, (address(v2), ""));
        _signedSend(new Call[](0), toV2);
        assertEq(wallet.updateNonce(), 2);
        assertEq(wallet.isValidSignature(appHash, sig), IERC1271.isValidSignature.selector, "valid on V2");

        bytes[] memory toV1 = new bytes[](1);
        toV1[0] = abi.encodeCall(AccountUpdates.updateImplementation, (address(v1), ""));
        _signedSend(new Call[](0), toV1);
        assertEq(wallet.isValidSignature(appHash, sig), IERC1271.isValidSignature.selector, "valid back on V1");

        // Add a second key. The new key proves it is held; the kept passkey passes an empty proof.
        Signer[] memory next = _list(_passkey(), _ecdsa());
        bytes[] memory proofs = new bytes[](2);
        proofs[1] = _ecdsaRaw(wallet.keyProofHash(keccak256(abi.encode(next)), 1));
        bytes[] memory rotate = new bytes[](1);
        rotate[0] = abi.encodeCall(AccountUpdates.updateSigners, (next, proofs));
        _signedSend(new Call[](0), rotate);
        assertEq(wallet.isValidSignature(appHash, sig), bytes4(0xffffffff), "keys changed: old signature dead");

        // Both keys now sign everything, in order.
        bytes32 digest = _personal(appHash);
        assertEq(
            wallet.isValidSignature(appHash, _frame(_webauthn(digest), _ecdsaRaw(digest))),
            IERC1271.isValidSignature.selector
        );
        Call[] memory calls = _pay(address(0xb0b), 1 ether);
        uint256 n = wallet.nonce();
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 d = wallet.executeHash(address(0), _none(), calls, n, deadline);
        bytes memory passkeyOnly = _frame(_webauthn(d));
        bytes memory both = _frame(_webauthn(d), _ecdsaRaw(d));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        _send(calls, _none(), passkeyOnly, n, deadline);
        _send(calls, _none(), both, n, deadline);
        assertEq(address(0xb0b).balance, 1 ether);
    }

    function testAnUpdateAndApplicationCallsCannotMixAMigration() public {
        _install();
        bytes[] memory toV2 = new bytes[](1);
        toV2[0] = abi.encodeCall(AccountUpdates.updateImplementation, (address(v2), ""));
        Call[] memory calls = _pay(address(0xb0b), 1 ether);
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _frame(_webauthn(wallet.executeHash(address(0), toV2, calls, 0, deadline)));
        vm.expectRevert(AccountUpdates.InvalidUpdates.selector);
        _send(calls, toV2, sig, 0, deadline);
    }

    function testOnlyTheAccountRunsAtomicBatches() public {
        _install();
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        wallet.execute(bytes32(bytes1(0x01)), abi.encode(_pay(address(0xb0b), 1 ether)));
    }

    function testGas() public {
        uint256 g = gasleft();
        _install();
        emit log_named_uint("create + install (WebAuthn)", g - gasleft());
        Call[] memory calls = _pay(address(0xb0b), 1 ether);
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _frame(_webauthn(wallet.executeHash(address(0), _none(), calls, 0, deadline)));
        bytes memory data = abi.encode(calls, abi.encode(address(0), _none(), abi.encodePacked(uint256(0), deadline, sig)));
        vm.prank(RELAY);
        g = gasleft();
        wallet.execute(BATCH_OPDATA_MODE, data);
        emit log_named_uint("send ETH (WebAuthn)", g - gasleft());
        emit log_named_uint("signature bytes", sig.length);
    }
}
