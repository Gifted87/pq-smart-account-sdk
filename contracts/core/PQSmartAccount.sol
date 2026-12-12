// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPQVerifier} from "../interfaces/IPQVerifier.sol";
import {IEIP8141Frame} from "../interfaces/IEIP8141Frame.sol";
import {IAccount, IERC1271, PackedUserOperation} from "../interfaces/IERC4337Account.sol";
import {CalldataDecompressor} from "./CalldataDecompressor.sol";

/**
 * @title PQSmartAccount
 * @notice Modular Post-Quantum Smart Account supporting:
 *         - EIP-8141 Frame Transactions (validateFrame / APPROVE semantics)
 *         - ERC-4337 Account Abstraction (validateUserOp)
 *         - ERC-1271 dApp signature verification (isValidSignature)
 *         - On-chain signature decompression & hot-swappable PQ verifiers
 */
contract PQSmartAccount is IEIP8141Frame, IAccount, IERC1271 {
    bytes4 public constant override APPROVE_MAGIC = bytes4(keccak256("APPROVE(uint8)"));
    bytes4 private constant ERC1271_MAGIC = 0x1626ba7e;
    bytes4 private constant ERC1271_INVALID = 0xffffffff;

    IPQVerifier public verifier;
    bytes public publicKey;
    address public entryPoint;
    address public frameRouter;
    uint256 public nonce;
    bool private _initialized;

    event VerifierRotated(address indexed oldVerifier, address indexed newVerifier, bytes32 newPubKeyHash);
    event FrameApproved(bytes32 indexed txDigest, uint8 scope);
    event Executed(address indexed target, uint256 value, bytes data);

    error AlreadyInitialized();
    error Unauthorized();
    error InvalidVerifier();
    error ExecutionFailed(bytes returnData);
    error ArrayLengthMismatch();

    modifier onlyAuthorizedExecutor() {
        if (msg.sender != entryPoint && msg.sender != frameRouter && msg.sender != address(this)) {
            revert Unauthorized();
        }
        _;
    }

    modifier onlySelf() {
        if (msg.sender != address(this)) revert Unauthorized();
        _;
    }

    receive() external payable {}

    function initialize(
        address _verifier,
        bytes calldata _publicKey,
        address _entryPoint,
        address _frameRouter
    ) external {
        if (_initialized) revert AlreadyInitialized();
        if (_verifier == address(0) || _publicKey.length == 0) revert InvalidVerifier();
        _initialized = true;
        verifier = IPQVerifier(_verifier);
        publicKey = _publicKey;
        entryPoint = _entryPoint;
        frameRouter = _frameRouter;
    }

    /**
     * @notice EIP-8141 Frame Validation hook.
     * @dev Decompresses the PQ signature, verifies against txDigest, and returns APPROVE_MAGIC().
     */
    function validateFrame(
        bytes32 txDigest,
        bytes calldata signature,
        uint8 scope
    ) external override returns (bytes4 magicValue) {
        if (msg.sender != frameRouter && msg.sender != address(this)) {
            revert Unauthorized();
        }

        bytes memory rawSig = CalldataDecompressor.decompress(signature);
        if (!_verifyRaw(txDigest, rawSig)) {
            return bytes4(0);
        }

        nonce++;
        emit FrameApproved(txDigest, scope);
        return APPROVE_MAGIC;
    }

    /**
     * @notice ERC-4337 EntryPoint validation hook.
     */
    function validateUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external override returns (uint256 validationData) {
        if (msg.sender != entryPoint) revert Unauthorized();

        bytes memory rawSig = CalldataDecompressor.decompress(userOp.signature);
        bool ok = _verifyRaw(userOpHash, rawSig);

        if (missingAccountFunds > 0) {
            (bool sent,) = payable(msg.sender).call{value: missingAccountFunds}("");
            // Ignore return value per ERC-4337 spec (EntryPoint checks deposit)
            sent;
        }

        if (!ok) {
            return 1; // SIG_VALIDATION_FAILED
        }

        nonce++;
        return 0;
    }

    /**
     * @notice ERC-1271 off-chain / dApp signature verification.
     */
    function isValidSignature(
        bytes32 hash,
        bytes calldata signature
    ) external view override returns (bytes4 magicValue) {
        bytes memory rawSig = CalldataDecompressor.decompress(signature);
        return _verifyRaw(hash, rawSig) ? ERC1271_MAGIC : ERC1271_INVALID;
    }

    /**
     * @notice Execute a single call from an authorized frame or UserOp.
     */
    function execute(
        address target,
        uint256 value,
        bytes calldata data
    ) external onlyAuthorizedExecutor returns (bytes memory result) {
        (bool success, bytes memory ret) = target.call{value: value}(data);
        if (!success) revert ExecutionFailed(ret);
        emit Executed(target, value, data);
        return ret;
    }

    /**
     * @notice Execute a batch of calls atomically.
     */
    function executeBatch(
        address[] calldata targets,
        uint256[] calldata values,
        bytes[] calldata datas
    ) external onlyAuthorizedExecutor returns (bytes[] memory results) {
        if (targets.length != values.length || targets.length != datas.length) {
            revert ArrayLengthMismatch();
        }
        results = new bytes[](targets.length);
        for (uint256 i = 0; i < targets.length; i++) {
            (bool success, bytes memory ret) = targets[i].call{value: values[i]}(datas[i]);
            if (!success) revert ExecutionFailed(ret);
            emit Executed(targets[i], values[i], datas[i]);
            results[i] = ret;
        }
    }

    /**
     * @notice Hot-swap the PQ verifier and/or public key (must be called via authenticated self-call).
     */
    function rotateVerifier(address newVerifier, bytes calldata newPublicKey) external onlySelf {
        if (newVerifier == address(0) || newPublicKey.length == 0) revert InvalidVerifier();
        address old = address(verifier);
        verifier = IPQVerifier(newVerifier);
        publicKey = newPublicKey;
        emit VerifierRotated(old, newVerifier, keccak256(newPublicKey));
    }

    function _verifyRaw(bytes32 digest, bytes memory rawSig) internal view returns (bool) {
        // IPQVerifier.verify takes calldata; external staticcall to verifier
        return verifier.verify(digest, rawSig, publicKey);
    }
}
