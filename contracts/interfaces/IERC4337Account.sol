// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/**
 * @title IERC4337Account
 * @notice Minimal ERC-4337 v0.7 IAccount and ERC-1271 interfaces for bundler & dApp compatibility.
 */
struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}

interface IAccount {
    /**
     * @notice Validates user's signature and nonce.
     * @param userOp The packed user operation.
     * @param userOpHash Hash of the userOp (excluding signature), used as the signing digest.
     * @param missingAccountFunds Missing funds on the EntryPoint to pay for gas.
     * @return validationData 0 for valid signature, 1 for signature failure.
     */
    function validateUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external returns (uint256 validationData);
}

interface IERC1271 {
    /**
     * @notice Verifies whether a signature is valid for the given hash.
     * @return magicValue 0x1626ba7e when valid, 0xffffffff otherwise.
     */
    function isValidSignature(
        bytes32 hash,
        bytes calldata signature
    ) external view returns (bytes4 magicValue);
}
