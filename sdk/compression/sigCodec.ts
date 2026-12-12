/**
 * On-chain compatible Zero-RLE signature compression codec.
 * Matches CalldataDecompressor.sol:
 * - Prefix 0x00: Uncompressed raw bytes
 * - Prefix 0x01: Zero-RLE where each 0x00 is followed by uint8 run length (1..255)
 */
export function compressSignature(raw: Uint8Array): Uint8Array {
  const compressed: number[] = [0x01];
  let i = 0;

  while (i < raw.length) {
    if (raw[i] === 0x00) {
      let run = 0;
      while (i + run < raw.length && raw[i + run] === 0x00 && run < 255) {
        run++;
      }
      compressed.push(0x00, run);
      i += run;
    } else {
      compressed.push(raw[i]);
      i++;
    }
  }

  // Only use compressed encoding if it actually saves bytes
  if (compressed.length < raw.length + 1) {
    return new Uint8Array(compressed);
  }

  const fallback = new Uint8Array(raw.length + 1);
  fallback[0] = 0x00;
  fallback.set(raw, 1);
  return fallback;
}

export function decompressSignature(encoded: Uint8Array): Uint8Array {
  if (encoded.length === 0) {
    throw new Error("Empty compressed signature");
  }

  const mode = encoded[0];
  if (mode === 0x00) {
    return encoded.slice(1);
  }
  if (mode !== 0x01) {
    throw new Error(`Unsupported compression mode: ${mode}`);
  }

  const out: number[] = [];
  let i = 1;
  while (i < encoded.length) {
    const b = encoded[i];
    if (b === 0x00) {
      if (i + 1 >= encoded.length) {
        throw new Error("Truncated Zero-RLE run");
      }
      const count = encoded[i + 1];
      if (count === 0) {
        throw new Error("Zero-length run in compressed signature");
      }
      for (let k = 0; k < count; k++) {
        out.push(0x00);
      }
      i += 2;
    } else {
      out.push(b);
      i++;
    }
  }

  return new Uint8Array(out);
}
