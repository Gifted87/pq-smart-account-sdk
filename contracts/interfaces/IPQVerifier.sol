// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/**
 * @title IPQVerifier
 * @notice Standard plug-and-play interface for Post-Quantum signature verifiers.
 * @dev Wallet teams can swap verifiers (e.g., LeanSPHINCS, Lattice/ML-DSA, Hybrid)
 *      without redeploying the smart account.
 */
interface IPQVerifier {
    /**
     * @notice Verifies a post-quantum signature against a 32-byte digest and public key.
     * @param digest The 32-byte message/transaction hash being signed.
     * @param signature The raw (uncompressed) signature bytes.
     * @param publicKey The public key bytes for this scheme.
     * @return valid True if the signature is valid for the digest and public key.
     */
    function verify(
        bytes32 digest,
        bytes calldata signature,
        bytes calldata publicKey
    ) external view returns (bool valid);

    /**
     * @notice Human-readable identifier of the signature scheme.
     */
    function schemeName() external view returns (string memory);

    /**
     * @notice Expected public key byte length (0 if variable-length).
     */
    function expectedPublicKeySize() external view returns (uint256);
}
