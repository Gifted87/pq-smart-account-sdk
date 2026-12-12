// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPQVerifier} from "../interfaces/IPQVerifier.sol";

/**
 * @title HybridPQVerifier
 * @notice 2-of-2 Hybrid ECDSA + Post-Quantum verifier for safe migration.
 * @dev Public key format: ecdsaSigner (20 bytes) || pqPublicKey
 *      Signature format: ecdsaSignature (65 bytes: r, s, v) || pqSignature
 */
contract HybridPQVerifier is IPQVerifier {
    IPQVerifier public immutable pqVerifier;

    constructor(IPQVerifier _pqVerifier) {
        pqVerifier = _pqVerifier;
    }

    function schemeName() external view override returns (string memory) {
        return string.concat("Hybrid-ECDSA+", pqVerifier.schemeName());
    }

    function expectedPublicKeySize() external view override returns (uint256) {
        uint256 pqSize = pqVerifier.expectedPublicKeySize();
        return pqSize == 0 ? 0 : 20 + pqSize;
    }

    function verify(
        bytes32 digest,
        bytes calldata signature,
        bytes calldata publicKey
    ) external view override returns (bool) {
        if (publicKey.length <= 20 || signature.length <= 65) {
            return false;
        }

        address expectedSigner = address(bytes20(publicKey[0:20]));
        bytes calldata pqPubKey = publicKey[20:];

        bytes32 r = bytes32(signature[0:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        if (v < 27) v += 27;

        // Prevent ECDSA malleability (s <= secp256k1n / 2)
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) {
            return false;
        }

        address recovered = ecrecover(digest, v, r, s);
        if (recovered == address(0) || recovered != expectedSigner) {
            return false;
        }

        bytes calldata pqSig = signature[65:];
        return pqVerifier.verify(digest, pqSig, pqPubKey);
    }
}
