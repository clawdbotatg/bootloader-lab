// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ERC7739} from "@openzeppelin/contracts/utils/cryptography/signers/draft-ERC7739.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";
import {BATCH_OPDATA_MODE} from "bootloader/Constants.sol";
import {Call, UpdateExecution} from "bootloader/IPortableAccount.sol";
import {SignerLib} from "bootloader/auth/Signer.sol";
import {AccountUpdates} from "bootloader/examples/AccountUpdates.sol";

/// @notice A plain wallet for leekt/Bootloader. Every current signer signs, in order. A relayer submits.
///
/// - Sends: `execute(BATCH_OPDATA_MODE, abi.encode(calls, abi.encode(route, updates, authorization)))`, the
///   portable shape. `authorization = uint256 nonce || uint256 deadline || framed signatures`. Plain sends need no
///   update and no module.
/// - Account changes (rotate signers, switch implementation) ride in `updates`, using Bootloader's own rules.
/// - ERC-1271 through ERC-7739: any contract can check a signature, sites keep their readable typed data, and a
///   signature stays good until the signers change.
contract InstantAccount is AccountUpdates, ERC7739, IERC7821 {
    bytes32 internal constant ATOMIC_BATCH_MODE = bytes32(bytes1(0x01));

    bytes32 public constant CALL_TYPEHASH = keccak256("Call(address target,uint256 value,bytes data)");
    bytes32 public constant EXECUTE_TYPEHASH = keccak256(
        "Execute(bytes32 signers,address route,bytes[] updates,Call[] calls,uint256 nonce,uint256 deadline)"
        "Call(address target,uint256 value,bytes data)"
    );

    /// @custom:storage-location erc7201:instantaccount.storage.Main
    struct Main {
        uint256 nonce;
    }

    // keccak256(abi.encode(uint256(keccak256("instantaccount.storage.Main")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant MAIN_SLOT = 0x76de100ac0e416e949aeb144245116e28feeaff37e2d29ed2261c425754b0800;

    error InvalidCall();

    event Executed(uint256 indexed nonce, bytes32 digest);

    constructor() EIP712("InstantAccount", "1") {}

    function _main() private pure returns (Main storage m) {
        bytes32 slot = MAIN_SLOT;
        assembly ("memory-safe") { m.slot := slot }
    }

    /// @notice Bootloader.migrate(thisImplementation, abi.encodeCall(activate, ())). Nothing to set up.
    function activate() external {
        require(msg.sender == address(this) && ERC1967Utils.getImplementation() == SELF, Unauthorized());
    }

    /// @notice The next nonce a signed execution must use.
    function nonce() external view returns (uint256) {
        return _main().nonce;
    }

    function supportsExecutionMode(bytes32 mode) public pure returns (bool) {
        return mode == ATOMIC_BATCH_MODE || mode == BATCH_OPDATA_MODE;
    }

    function execute(bytes32 mode, bytes calldata executionData) external payable {
        if (mode == BATCH_OPDATA_MODE) {
            _executeSigned(executionData);
            return;
        }
        require(mode == ATOMIC_BATCH_MODE && msg.sender == address(this), Unauthorized());
        _run(abi.decode(executionData, (Call[])));
    }

    /// @notice What every signer signs for a relayed execution.
    function executeHash(
        address route,
        bytes[] calldata updates,
        Call[] calldata calls,
        uint256 nonce_,
        uint256 deadline
    ) public view returns (bytes32) {
        bytes32[] memory changes = new bytes32[](updates.length);
        for (uint256 i; i < updates.length; ++i) {
            changes[i] = keccak256(updates[i]);
        }
        bytes32[] memory actions = new bytes32[](calls.length);
        for (uint256 i; i < calls.length; ++i) {
            actions[i] = keccak256(abi.encode(CALL_TYPEHASH, calls[i].target, calls[i].value, keccak256(calls[i].data)));
        }
        return _hashTypedDataV4(
            keccak256(
                abi.encode(
                    EXECUTE_TYPEHASH,
                    signerHash(),
                    route,
                    keccak256(abi.encodePacked(changes)),
                    keccak256(abi.encodePacked(actions)),
                    nonce_,
                    deadline
                )
            )
        );
    }

    function _executeSigned(bytes calldata executionData) private {
        require(ERC1967Utils.getImplementation() == SELF, Unauthorized());
        (Call[] calldata calls, UpdateExecution.OpData calldata op) = UpdateExecution.decode(executionData);
        require(op.route == address(0) || op.route == msg.sender, Unauthorized());
        bytes calldata auth = op.authorization;
        require(auth.length >= 64, InvalidSignature());
        uint256 n = uint256(bytes32(auth[:32]));
        uint256 deadline = uint256(bytes32(auth[32:64]));
        require(block.timestamp <= deadline, Expired());
        Main storage m = _main();
        require(n == m.nonce, BadNonce());
        m.nonce = n + 1;
        bytes32 digest = executeHash(op.route, op.updates, calls, n, deadline);
        require(SignerLib.validate(_signers(), digest, auth[64:]), InvalidSignature());
        // A change of code ends the execution: no application calls after a migration.
        if (op.updates.length != 0) _runUpdates(op.updates, calls.length == 0);
        Call[] memory batch = calls;
        for (uint256 i; i < batch.length; ++i) {
            require(batch[i].target != address(0) && batch[i].target != address(this), InvalidCall());
        }
        _run(batch);
        emit Executed(n, digest);
    }

    function _run(Call[] memory calls) private {
        for (uint256 i; i < calls.length; ++i) {
            Call memory c = calls[i];
            if (!LowLevelCall.callNoReturn(c.target, c.value, c.data)) LowLevelCall.bubbleRevert();
        }
    }

    /// @dev ERC-7739 hands us the final digest. Every current signer, in order.
    function _rawSignatureValidation(bytes32 hash, bytes calldata signature) internal view override returns (bool) {
        return SignerLib.validate(_signers(), hash, signature);
    }

    // Token callbacks, so safe transfers of NFTs and ERC-1155 coins arrive.
    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC721Received.selector;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external
        pure
        returns (bytes4)
    {
        return this.onERC1155BatchReceived.selector;
    }
}
