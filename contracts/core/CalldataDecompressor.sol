// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/**
 * @title CalldataDecompressor
 * @notice On-chain signature decompression library for minimizing PQ signature calldata gas.
 * @dev Format:
 *      - Prefix 0x00: Uncompressed raw payload (payload = data[1:]).
 *      - Prefix 0x01: Zero-RLE compressed payload. Each 0x00 byte is followed by a
 *        uint8 run length (1..255) representing that many 0x00 bytes.
 */
library CalldataDecompressor {
    error InvalidCompressedData();

    function decompress(bytes calldata data) internal pure returns (bytes memory out) {
        if (data.length == 0) revert InvalidCompressedData();

        uint8 mode = uint8(data[0]);
        if (mode == 0x00) {
            out = data[1:];
            return out;
        }
        if (mode != 0x01) revert InvalidCompressedData();

        // First pass: compute exact output length
        uint256 outLen = 0;
        uint256 i = 1;
        uint256 len = data.length;
        while (i < len) {
            uint8 b = uint8(data[i]);
            if (b == 0x00) {
                if (i + 1 >= len) revert InvalidCompressedData();
                uint8 count = uint8(data[i + 1]);
                if (count == 0) revert InvalidCompressedData();
                outLen += count;
                i += 2;
            } else {
                outLen += 1;
                i += 1;
            }
        }

        // Second pass: decode
        out = new bytes(outLen);
        uint256 outIdx = 0;
        i = 1;
        while (i < len) {
            uint8 b = uint8(data[i]);
            if (b == 0x00) {
                uint8 count = uint8(data[i + 1]);
                // out is already zero-initialized
                outIdx += count;
                i += 2;
            } else {
                out[outIdx] = bytes1(b);
                outIdx += 1;
                i += 1;
            }
        }
    }
}
