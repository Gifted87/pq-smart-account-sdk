// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/**
 * @title IEIP8141Frame
 * @notice Interface modeling EIP-8141 Frame Transaction semantics (Type 0x06).
 * @dev Separates authorization/validation frames (calling APPROVE) from execution frames.
 */
interface IEIP8141Frame {
    enum FrameMode {
        DEFAULT,
        VERIFY,
        SENDER
    }

    struct Frame {
        FrameMode mode;
        address target;
        uint256 gasLimit;
        bytes data;
    }

    /// @notice Magic value returned by validateFrame when authorization succeeds (mirrors APPROVE).
    /// @dev bytes4(keccak256("APPROVE(uint8)"))
    function APPROVE_MAGIC() external pure returns (bytes4);

    /**
     * @notice Validates a frame transaction digest using the account's PQ verifier.
     * @param txDigest The EIP-8141 signature hash of the frame transaction.
     * @param signature The (optionally compressed) PQ signature.
     * @param scope Approval scope (0 = execution, 1 = payment, 2 = execution + payment).
     * @return magicValue Must return APPROVE_MAGIC() on success.
     */
    function validateFrame(
        bytes32 txDigest,
        bytes calldata signature,
        uint8 scope
    ) external returns (bytes4 magicValue);
}
