// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEIP8141Frame} from "../interfaces/IEIP8141Frame.sol";
import {IAccount, PackedUserOperation} from "../interfaces/IERC4337Account.sol";

/**
 * @title FrameEntryPointSim
 * @notice Local simulator for both EIP-8141 Frame Transactions (Type 0x06)
 *         and ERC-4337 PackedUserOperations.
 * @dev Allows testing frame-based validation -> approval -> execution flows
 *      on standard EVM / Hardhat before Hegotá native EIP-8141 devnets.
 */
contract FrameEntryPointSim {
    bytes4 private constant APPROVE_MAGIC = bytes4(keccak256("APPROVE(uint8)"));

    event FrameTxExecuted(address indexed sender, bytes32 indexed txDigest, uint256 framesExecuted);
    event UserOpExecuted(address indexed sender, bytes32 indexed userOpHash, bool success);

    error ValidationNotApproved();
    error FrameExecutionFailed(uint256 frameIndex, bytes reason);
    error UserOpValidationFailed(uint256 validationData);

    /**
     * @notice Simulates an EIP-8141 Frame Transaction:
     *         1. Executes the VERIFY frame (must return APPROVE_MAGIC).
     *         2. Executes all subsequent SENDER / DEFAULT execution frames.
     */
    function simulateFrameTx(
        address sender,
        bytes32 txDigest,
        bytes calldata signature,
        uint8 scope,
        IEIP8141Frame.Frame[] calldata execFrames
    ) external returns (bytes[] memory results) {
        bytes4 magic = IEIP8141Frame(sender).validateFrame(txDigest, signature, scope);
        if (magic != APPROVE_MAGIC) {
            revert ValidationNotApproved();
        }

        results = new bytes[](execFrames.length);
        for (uint256 i = 0; i < execFrames.length; i++) {
            (bool ok, bytes memory ret) = execFrames[i].target.call{gas: execFrames[i].gasLimit}(
                execFrames[i].data
            );
            if (!ok) {
                revert FrameExecutionFailed(i, ret);
            }
            results[i] = ret;
        }

        emit FrameTxExecuted(sender, txDigest, execFrames.length + 1);
    }

    /**
     * @notice Simulates an ERC-4337 EntryPoint.handleOps call for a single UserOp.
     */
    function handleUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash
    ) external returns (bool success) {
        uint256 validationData = IAccount(userOp.sender).validateUserOp(userOp, userOpHash, 0);
        if (validationData != 0) {
            revert UserOpValidationFailed(validationData);
        }

        (bool ok, bytes memory ret) = userOp.sender.call(userOp.callData);
        if (!ok) {
            revert FrameExecutionFailed(0, ret);
        }
        emit UserOpExecuted(userOp.sender, userOpHash, true);
        return true;
    }

    receive() external payable {}
}
