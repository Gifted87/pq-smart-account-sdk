// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPQVerifier} from "../interfaces/IPQVerifier.sol";

/**
 * @title LeanSPHINCSVerifier
 * @notice Keccak-256 stateless hash-based post-quantum signature verifier
 *         modeled on Ethereum's leanSPHINCS (32-byte pubkey, FORS + 2-layer WOTS+C Hypertree).
 * @dev Parameters:
 *      - Hash: Keccak-256 (32-byte nodes)
 *      - FORS: K = 6 trees, A = 4 height (16 leaves per tree)
 *      - Hypertree: D = 2 layers, each height H = 4 (256 total WOTS+ leaf keypairs)
 *      - WOTS+: W = 16 (64 digest nibbles + 3 checksum nibbles = 67 chains)
 *      - Public Key: 32 bytes = keccak256(pkSeed || topRoot)
 *      - Signature: 5,568 bytes = R (32) || pkSeed (32) || FORS (960) || Layer0 (2272) || Layer1 (2272)
 */
contract LeanSPHINCSVerifier is IPQVerifier {
    uint256 public constant N = 32;
    uint256 public constant FORS_K = 6;
    uint256 public constant FORS_A = 4;
    uint256 public constant WOTS_LEN = 67;
    uint256 public constant TREE_H = 4;
    uint256 public constant HYPERTREE_D = 2;
    uint256 public constant PK_SIZE = 32;
    uint256 public constant SIG_SIZE =
        64 + (FORS_K * (1 + FORS_A) * N) + (HYPERTREE_D * ((WOTS_LEN + TREE_H) * N)); // 5568 bytes

    function schemeName() external pure override returns (string memory) {
        return "LeanSPHINCS-Hypertree-Keccak256";
    }

    function expectedPublicKeySize() external pure override returns (uint256) {
        return PK_SIZE;
    }

    function verify(
        bytes32 digest,
        bytes calldata signature,
        bytes calldata publicKey
    ) external pure override returns (bool) {
        if (publicKey.length != PK_SIZE || signature.length != SIG_SIZE) {
            return false;
        }

        bytes32 pkCommitment = bytes32(publicKey[0:32]);
        bytes32 r = bytes32(signature[0:32]);
        bytes32 pkSeed = bytes32(signature[32:64]);

        // 1. Randomized message digest
        bytes32 hMsg = keccak256(abi.encodePacked(r, pkSeed, pkCommitment, digest));
        uint32 treeIdx0 = uint32(bytes4(hMsg)) % uint32(1 << TREE_H);
        uint32 treeIdx1 = uint32(bytes4(hMsg << 32)) % uint32(1 << TREE_H);

        // 2. Verify FORS (6 trees of height 4)
        uint256 offset = 64;
        bytes32[FORS_K] memory forsRoots;
        for (uint256 i = 0; i < FORS_K; i++) {
            uint8 forsIdx = uint8(hMsg[8 + i]) & 0x0F;
            bytes32 skVal = bytes32(signature[offset:offset + 32]);
            offset += 32;

            bytes32 node = keccak256(
                abi.encodePacked(uint8(0x01), pkSeed, uint8(0), treeIdx0, uint8(i), forsIdx, skVal)
            );

            uint256 idx = forsIdx;
            for (uint256 lvl = 0; lvl < FORS_A; lvl++) {
                bytes32 auth = bytes32(signature[offset:offset + 32]);
                offset += 32;
                if ((idx & 1) == 0) {
                    node = keccak256(abi.encodePacked(uint8(0x02), pkSeed, uint8(i), uint8(lvl), node, auth));
                } else {
                    node = keccak256(abi.encodePacked(uint8(0x02), pkSeed, uint8(i), uint8(lvl), auth, node));
                }
                idx >>= 1;
            }
            forsRoots[i] = node;
        }

        bytes32 currentMsg = keccak256(
            abi.encodePacked(
                uint8(0x03),
                pkSeed,
                forsRoots[0],
                forsRoots[1],
                forsRoots[2],
                forsRoots[3],
                forsRoots[4],
                forsRoots[5]
            )
        );

        // 3. Verify 2-layer Hypertree (WOTS+C + Merkle auth path per layer)
        for (uint8 layer = 0; layer < HYPERTREE_D; layer++) {
            uint32 tIdx = layer == 0 ? treeIdx0 : treeIdx1;
            bytes32 wotsLeaf = _verifyWotsLeaf(pkSeed, layer, tIdx, currentMsg, signature[offset:offset + (WOTS_LEN * N)]);
            offset += WOTS_LEN * N;

            bytes32 nodeLeaf = wotsLeaf;
            uint256 mIdx = tIdx;
            for (uint256 lvl = 0; lvl < TREE_H; lvl++) {
                bytes32 auth = bytes32(signature[offset:offset + 32]);
                offset += 32;
                if ((mIdx & 1) == 0) {
                    nodeLeaf = keccak256(abi.encodePacked(uint8(0x06), pkSeed, layer, uint8(lvl), nodeLeaf, auth));
                } else {
                    nodeLeaf = keccak256(abi.encodePacked(uint8(0x06), pkSeed, layer, uint8(lvl), auth, nodeLeaf));
                }
                mIdx >>= 1;
            }
            currentMsg = nodeLeaf;
        }

        return keccak256(abi.encodePacked(pkSeed, currentMsg)) == pkCommitment;
    }

    function _verifyWotsLeaf(
        bytes32 pkSeed,
        uint8 layer,
        uint32 treeIdx,
        bytes32 msgHash,
        bytes calldata wotsSig
    ) internal pure returns (bytes32) {
        uint8[WOTS_LEN] memory msgNibbles;
        uint256 csum = 0;
        for (uint256 j = 0; j < 32; j++) {
            uint8 b = uint8(msgHash[j]);
            uint8 hi = b >> 4;
            uint8 lo = b & 0x0F;
            msgNibbles[2 * j] = hi;
            msgNibbles[2 * j + 1] = lo;
            csum += (15 - hi) + (15 - lo);
        }
        msgNibbles[64] = uint8((csum >> 8) & 0x0F);
        msgNibbles[65] = uint8((csum >> 4) & 0x0F);
        msgNibbles[66] = uint8(csum & 0x0F);

        bytes memory wotsPkParts = new bytes(WOTS_LEN * N);
        for (uint256 k = 0; k < WOTS_LEN; k++) {
            bytes32 val = bytes32(wotsSig[k * 32:(k + 1) * 32]);
            uint8 startStep = msgNibbles[k];
            for (uint8 s = startStep; s < 15; s++) {
                val = keccak256(abi.encodePacked(uint8(0x04), pkSeed, layer, treeIdx, uint8(k), s, val));
            }
            assembly {
                mstore(add(add(wotsPkParts, 32), mul(k, 32)), val)
            }
        }

        return keccak256(abi.encodePacked(uint8(0x05), pkSeed, layer, treeIdx, wotsPkParts));
    }
}
