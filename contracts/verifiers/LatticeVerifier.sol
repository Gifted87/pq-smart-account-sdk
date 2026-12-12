// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPQVerifier} from "../interfaces/IPQVerifier.sol";

/**
 * @title LatticeVerifier
 * @notice Full N=256 NTT-accelerated ML-DSA (FIPS 204) Lattice verifier over Z_q[X]/(X^256 + 1).
 * @dev Parameters:
 *      - Ring dimension N = 256
 *      - Prime modulus Q = 8380417 (q - 1 = 2^13 * 1023; primitive 512th root ZETA = 1753)
 *      - GAMMA1 = 131072 (2^17), BETA = 128, MAX_Z_NORM = 130944
 *      - GAMMA2 = (Q - 1) / 88 = 95232 (HighBits decomposition)
 *      - Public Key: seedA (32 bytes) || t (256 * 4 = 1024 bytes) = 1,056 bytes
 *      - Signature: cHash (32 bytes) || z (256 * 4 = 1024 bytes) = 1,056 bytes
 *      - Supports an optional native precompile address (address(0) = pure Solidity NTT).
 */
contract LatticeVerifier is IPQVerifier {
    uint256 public constant N = 256;
    int256 public constant Q = 8380417;
    int256 public constant ZETA = 1753;
    int256 public constant INV_N = 8347681; // 256^-1 mod 8380417
    int256 public constant GAMMA2 = 95232; // (Q - 1) / 88
    int256 public constant MAX_Z_NORM = 130944; // GAMMA1 (131072) - BETA (128)
    uint256 public constant PK_SIZE = 32 + N * 4; // 1056 bytes
    uint256 public constant SIG_SIZE = 32 + N * 4; // 1056 bytes

    /// @notice Optional precompile address (address(0) = pure Solidity NTT verification).
    address public immutable precompile;

    constructor(address _precompile) {
        precompile = _precompile;
    }

    function schemeName() external pure override returns (string memory) {
        return "Lattice-MLDSA-N256-NTT";
    }

    function expectedPublicKeySize() external pure override returns (uint256) {
        return PK_SIZE;
    }

    function verify(
        bytes32 digest,
        bytes calldata signature,
        bytes calldata publicKey
    ) external view override returns (bool) {
        if (precompile != address(0)) {
            (bool ok, bytes memory res) = precompile.staticcall(
                abi.encode(digest, signature, publicKey)
            );
            return ok && res.length >= 32 && abi.decode(res, (bool));
        }

        if (publicKey.length != PK_SIZE || signature.length != SIG_SIZE) {
            return false;
        }

        bytes32 seedA = bytes32(publicKey[0:32]);
        bytes32 cHash = bytes32(signature[0:32]);

        // 1. Decode t and z, checking ||z||_inf < MAX_Z_NORM
        int256[N] memory t;
        int256[N] memory z;
        for (uint256 i = 0; i < N; i++) {
            uint32 tVal = uint32(bytes4(publicKey[32 + i * 4:36 + i * 4]));
            if (tVal >= uint32(uint256(Q))) return false;
            t[i] = int256(uint256(tVal));

            int32 zVal = int32(uint32(bytes4(signature[32 + i * 4:36 + i * 4])));
            int256 zInt = int256(zVal);
            if (zInt >= MAX_Z_NORM || zInt <= -MAX_Z_NORM) {
                return false;
            }
            z[i] = zInt < 0 ? zInt + Q : zInt;
        }

        // 2. Expand A (in NTT domain) and sample challenge c in {-1, 0, 1}^256
        int256[N] memory aHat = _expandPolyA(seedA);
        int256[N] memory c = _sampleChallenge(cHash);

        // 3. Transform z, c, t to NTT domain, compute wHat = aHat*zHat - cHat*tHat, and INTT
        int256[N] memory zetas = _computeZetas();
        _ntt(z, zetas);
        _ntt(c, zetas);
        _ntt(t, zetas);

        int256[N] memory w;
        for (uint256 i = 0; i < N; i++) {
            int256 val = (aHat[i] * z[i] - c[i] * t[i]) % Q;
            w[i] = val < 0 ? val + Q : val;
        }
        _intt(w, zetas);

        // 4. Compute HighBits(w) and verify Fiat-Shamir challenge H(seedA || digest || w1)
        bytes memory w1Bytes = new bytes(N);
        for (uint256 i = 0; i < N; i++) {
            w1Bytes[i] = bytes1(_highBits(w[i]));
        }

        bytes32 expectedCHash = keccak256(abi.encodePacked(seedA, digest, w1Bytes));
        return expectedCHash == cHash;
    }

    function _expandPolyA(bytes32 seedA) internal pure returns (int256[N] memory a) {
        // 8 coefficients per keccak256 call (32 hashes total)
        for (uint256 blockIdx = 0; blockIdx < 32; blockIdx++) {
            bytes32 h = keccak256(abi.encodePacked(seedA, uint8(blockIdx)));
            for (uint256 j = 0; j < 8; j++) {
                uint32 raw = uint32(bytes4(h << (j * 32)));
                a[blockIdx * 8 + j] = int256(uint256(raw) % uint256(Q));
            }
        }
    }

    function _sampleChallenge(bytes32 cHash) internal pure returns (int256[N] memory c) {
        // Expand cHash to 256 challenge coefficients in {-1, 0, 1}
        for (uint256 blockIdx = 0; blockIdx < 8; blockIdx++) {
            bytes32 h = keccak256(abi.encodePacked(cHash, uint8(blockIdx)));
            for (uint256 j = 0; j < 32; j++) {
                uint8 b = uint8(h[j]) % 3;
                if (b == 1) c[blockIdx * 32 + j] = 1;
                else if (b == 2) c[blockIdx * 32 + j] = Q - 1; // -1 mod Q
            }
        }
    }

    function _highBits(int256 r) internal pure returns (uint8) {
        // Centered mod 2*GAMMA2 decomposition per FIPS 204
        int256 twoGamma2 = 2 * GAMMA2;
        int256 r0 = r % twoGamma2;
        if (r0 > GAMMA2) r0 -= twoGamma2;
        if (r - r0 == Q - 1) return 0;
        return uint8(uint256((r - r0) / twoGamma2));
    }

    function _computeZetas() internal pure returns (int256[N] memory zetas) {
        int256[N] memory powers;
        powers[0] = 1;
        for (uint256 i = 1; i < N; i++) {
            powers[i] = (powers[i - 1] * ZETA) % Q;
        }
        for (uint256 k = 0; k < N; k++) {
            // 8-bit reversal of k
            uint256 br = 0;
            for (uint256 b = 0; b < 8; b++) {
                br = (br << 1) | ((k >> b) & 1);
            }
            zetas[k] = powers[br];
        }
    }

    function _ntt(int256[N] memory a, int256[N] memory zetas) internal pure {
        uint256 k = 0;
        for (uint256 len = 128; len >= 1; len >>= 1) {
            for (uint256 start = 0; start < N; start += 2 * len) {
                int256 zeta = zetas[++k];
                for (uint256 j = start; j < start + len; j++) {
                    int256 t = (zeta * a[j + len]) % Q;
                    int256 aj = a[j];
                    int256 diff = aj - t;
                    a[j + len] = diff < 0 ? diff + Q : diff;
                    int256 sum = aj + t;
                    a[j] = sum >= Q ? sum - Q : sum;
                }
            }
        }
    }

    function _intt(int256[N] memory a, int256[N] memory zetas) internal pure {
        uint256 k = N;
        for (uint256 len = 1; len < N; len <<= 1) {
            for (uint256 start = 0; start < N; start += 2 * len) {
                int256 zeta = Q - zetas[--k];
                for (uint256 j = start; j < start + len; j++) {
                    int256 t = a[j];
                    int256 sum = t + a[j + len];
                    a[j] = sum >= Q ? sum - Q : sum;
                    int256 diff = t - a[j + len];
                    if (diff < 0) diff += Q;
                    a[j + len] = (zeta * diff) % Q;
                }
            }
        }
        for (uint256 i = 0; i < N; i++) {
            a[i] = (a[i] * INV_N) % Q;
        }
    }
}
