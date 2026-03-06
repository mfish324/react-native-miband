/**
 * Huami 2021 chunked BLE protocol encoder/decoder.
 *
 * Mi Band 7 uses a chunked transfer protocol over characteristics
 * 0x0016 (write) and 0x0017 (read).
 *
 * Wire format (matching Gadgetbridge's Huami2021ChunkedEncoder):
 *
 *   First chunk:        [0x03][flags][0x00][handle][count=0][len LE 4B][type LE 2B][data…]
 *   Continuation chunk: [0x03][flags][0x00][handle][count  ][data…]
 *
 *   - 0x03:   fixed magic byte
 *   - flags:  bit 0 = first chunk, bit 1 = last chunk, bit 2 = needs ack, bit 3 = encrypted
 *   - 0x00:   reserved byte (always zero in 2021 extended mode)
 *   - handle: auto-incrementing 8-bit ID per message
 *   - count:  0 for first chunk, increments for subsequent chunks
 *   - len:    total payload length (only in first chunk, 4 bytes LE)
 *   - type:   endpoint ID, e.g. 0x0082 for auth (only in first chunk, 2 bytes LE)
 */

// Header sizes (2021 extended mode — includes reserved byte at position 2)
const FIRST_CHUNK_HEADER = 11; // [0x03][flags][0x00][handle][count][len 4B][type 2B]
const CONT_CHUNK_HEADER = 5;   // [0x03][flags][0x00][handle][count]

// Flag bits
const FLAG_FIRST = 0x01;
const FLAG_LAST  = 0x02;
const FLAG_ACK   = 0x04;
const FLAG_ENCRYPTED = 0x08;

// ── Encoder ──────────────────────────────────────────────────────────────

export class Huami2021ChunkedEncoder {
  private handle = 0;

  constructor(private mtu: number = 185) {}

  /**
   * Returns the handle that will be used for the NEXT encode call.
   * Needed for Huami 2021 encryption where key = sessionKey XOR handle.
   */
  peekNextHandle(): number {
    return (this.handle + 1) & 0xff;
  }

  /**
   * Encode a payload for a given endpoint type (unencrypted).
   */
  encode(type: number, data: Uint8Array): Uint8Array[] {
    return this._encode(type, data, false);
  }

  /**
   * Encode a payload with AES-ECB encryption using the session key.
   * Data is padded to 16-byte boundary before encryption.
   */
  encodeEncrypted(type: number, data: Uint8Array, sessionKey: Uint8Array): Uint8Array[] {
    const encrypted = aesEcbEncrypt(data, sessionKey);
    return this._encode(type, encrypted, true);
  }

  /**
   * Encode pre-encrypted (or raw) data with the encrypted flag.
   * Use when encryption is done externally (e.g., native AES).
   */
  encodeRaw(type: number, data: Uint8Array, encrypted: boolean): Uint8Array[] {
    return this._encode(type, data, encrypted);
  }

  /**
   * Encode pre-encrypted data with a custom payload length in the header.
   * Gadgetbridge sets the length to the ORIGINAL unencrypted size,
   * while the actual data is the encrypted (padded) version.
   */
  encodeRawWithLength(type: number, data: Uint8Array, encrypted: boolean, originalLength: number): Uint8Array[] {
    return this._encodeWithLength(type, data, encrypted, originalLength);
  }

  private _encodeWithLength(type: number, data: Uint8Array, encrypted: boolean, headerLength: number): Uint8Array[] {
    this.handle = (this.handle + 1) & 0xff;
    const handle = this.handle;

    const chunks: Uint8Array[] = [];
    const dataLen = data.length;
    let offset = 0;
    let count = 0;

    while (offset < dataLen || count === 0) {
      const isFirst = count === 0;
      const headerSize = isFirst ? FIRST_CHUNK_HEADER : CONT_CHUNK_HEADER;
      const maxData = this.mtu - 3 - headerSize;
      const remaining = dataLen - offset;
      const chunkDataLen = Math.min(remaining, maxData);
      const isLast = (offset + chunkDataLen) >= dataLen;

      const chunk = new Uint8Array(headerSize + chunkDataLen);
      let pos = 0;

      chunk[pos++] = 0x03;

      let flags = 0;
      if (isFirst) flags |= FLAG_FIRST;
      if (isLast) flags |= FLAG_LAST | FLAG_ACK;
      if (encrypted) flags |= FLAG_ENCRYPTED;
      chunk[pos++] = flags;

      chunk[pos++] = 0x00;
      chunk[pos++] = handle & 0xff;
      chunk[pos++] = count & 0xff;

      if (isFirst) {
        // Use the provided headerLength (original unencrypted size)
        chunk[pos++] = headerLength & 0xff;
        chunk[pos++] = (headerLength >>> 8) & 0xff;
        chunk[pos++] = (headerLength >>> 16) & 0xff;
        chunk[pos++] = (headerLength >>> 24) & 0xff;
        chunk[pos++] = type & 0xff;
        chunk[pos++] = (type >>> 8) & 0xff;
      }

      for (let i = 0; i < chunkDataLen; i++) {
        chunk[pos++] = data[offset + i];
      }

      chunks.push(chunk);
      offset += chunkDataLen;
      count++;

      if (dataLen === 0) break;
    }

    return chunks;
  }

  private _encode(type: number, data: Uint8Array, encrypted: boolean): Uint8Array[] {
    this.handle = (this.handle + 1) & 0xff;
    const handle = this.handle;

    const chunks: Uint8Array[] = [];
    const payloadLen = data.length;
    let offset = 0;
    let count = 0;

    while (offset < payloadLen || count === 0) {
      const isFirst = count === 0;
      const headerSize = isFirst ? FIRST_CHUNK_HEADER : CONT_CHUNK_HEADER;
      const maxData = this.mtu - 3 - headerSize; // 3 bytes BLE ATT overhead
      const remaining = payloadLen - offset;
      const chunkDataLen = Math.min(remaining, maxData);
      const isLast = (offset + chunkDataLen) >= payloadLen;

      const chunk = new Uint8Array(headerSize + chunkDataLen);
      let pos = 0;

      // Byte 0: Magic
      chunk[pos++] = 0x03;

      // Byte 1: Flags
      let flags = 0;
      if (isFirst) flags |= FLAG_FIRST;
      if (isLast) flags |= FLAG_LAST | FLAG_ACK;
      if (encrypted) flags |= FLAG_ENCRYPTED;
      chunk[pos++] = flags;

      // Byte 2: Reserved (always 0x00 in 2021 extended mode)
      chunk[pos++] = 0x00;

      // Byte 3: Handle (1 byte)
      chunk[pos++] = handle & 0xff;

      // Byte 4: Count
      chunk[pos++] = count & 0xff;

      if (isFirst) {
        // Total payload length (4 bytes LE)
        chunk[pos++] = payloadLen & 0xff;
        chunk[pos++] = (payloadLen >>> 8) & 0xff;
        chunk[pos++] = (payloadLen >>> 16) & 0xff;
        chunk[pos++] = (payloadLen >>> 24) & 0xff;
        // Endpoint type (2 bytes LE)
        chunk[pos++] = type & 0xff;
        chunk[pos++] = (type >>> 8) & 0xff;
      }

      // Copy data slice
      for (let i = 0; i < chunkDataLen; i++) {
        chunk[pos++] = data[offset + i];
      }

      chunks.push(chunk);
      offset += chunkDataLen;
      count++;

      // Edge case: empty payload still produces one chunk
      if (payloadLen === 0) break;
    }

    return chunks;
  }

  reset(): void {
    this.handle = 0;
  }
}

// ── Minimal AES-128-ECB ──────────────────────────────────────────────────
// Pure TypeScript implementation for encrypting chunked command payloads.
// Only needs encrypt (not decrypt). Data is PKCS7-padded to 16-byte blocks.

function aesEcbEncrypt(data: Uint8Array, key: Uint8Array): Uint8Array {
  // Zero-pad to 16-byte boundary (matching Gadgetbridge's NoPadding approach)
  const paddedLen = data.length === 0 ? 16 : Math.ceil(data.length / 16) * 16;
  const padded = new Uint8Array(paddedLen); // initialized to zeros
  padded.set(data);

  const result = new Uint8Array(padded.length);
  for (let i = 0; i < padded.length; i += 16) {
    const block = padded.subarray(i, i + 16);
    const encrypted = aes128EncryptBlock(block, key);
    result.set(encrypted, i);
  }
  return result;
}

// AES-128 single block encryption/decryption (Rijndael) — exported for use in chunked protocol
export { aes128EncryptBlock, aes128DecryptBlock };
const SBOX = new Uint8Array([
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]);

const RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36];

function aes128EncryptBlock(input: Uint8Array, key: Uint8Array): Uint8Array {
  // Key expansion: 16 bytes → 176 bytes (11 round keys)
  const w = new Uint8Array(176);
  w.set(key);
  for (let i = 16; i < 176; i += 4) {
    let t0 = w[i-4], t1 = w[i-3], t2 = w[i-2], t3 = w[i-1];
    if (i % 16 === 0) {
      const tmp = t0;
      t0 = SBOX[t1] ^ RCON[i/16 - 1];
      t1 = SBOX[t2];
      t2 = SBOX[t3];
      t3 = SBOX[tmp];
    }
    w[i]   = w[i-16] ^ t0;
    w[i+1] = w[i-15] ^ t1;
    w[i+2] = w[i-14] ^ t2;
    w[i+3] = w[i-13] ^ t3;
  }

  // State = input XOR first round key
  const s = new Uint8Array(16);
  for (let i = 0; i < 16; i++) s[i] = input[i] ^ w[i];

  // 10 rounds
  for (let round = 1; round <= 10; round++) {
    // SubBytes
    for (let i = 0; i < 16; i++) s[i] = SBOX[s[i]];

    // ShiftRows
    let t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
    t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
    t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;

    // MixColumns (skip in last round)
    if (round < 10) {
      for (let c = 0; c < 4; c++) {
        const i = c * 4;
        const a0 = s[i], a1 = s[i+1], a2 = s[i+2], a3 = s[i+3];
        s[i]   = gfMul2(a0) ^ gfMul3(a1) ^ a2 ^ a3;
        s[i+1] = a0 ^ gfMul2(a1) ^ gfMul3(a2) ^ a3;
        s[i+2] = a0 ^ a1 ^ gfMul2(a2) ^ gfMul3(a3);
        s[i+3] = gfMul3(a0) ^ a1 ^ a2 ^ gfMul2(a3);
      }
    }

    // AddRoundKey
    const rk = round * 16;
    for (let i = 0; i < 16; i++) s[i] ^= w[rk + i];
  }

  return s;
}

function gfMul2(x: number): number {
  return ((x << 1) ^ ((x & 0x80) ? 0x1b : 0)) & 0xff;
}

function gfMul3(x: number): number {
  return gfMul2(x) ^ x;
}

// ── AES-128 Decryption ────────────────────────────────────────────────────

const INV_SBOX = new Uint8Array([
  0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
  0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
  0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
  0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
  0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
  0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
  0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
  0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
  0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
  0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
  0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
  0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
  0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
  0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
  0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
  0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d,
]);

function gfMul9(x: number): number {
  return gfMul2(gfMul2(gfMul2(x))) ^ x;
}
function gfMul11(x: number): number {
  return gfMul2(gfMul2(gfMul2(x)) ^ x) ^ x;
}
function gfMul13(x: number): number {
  return gfMul2(gfMul2(gfMul2(x) ^ x)) ^ x;
}
function gfMul14(x: number): number {
  return gfMul2(gfMul2(gfMul2(x) ^ x) ^ x);
}

function aes128DecryptBlock(input: Uint8Array, key: Uint8Array): Uint8Array {
  // Key expansion (same as encrypt)
  const w = new Uint8Array(176);
  w.set(key);
  for (let i = 16; i < 176; i += 4) {
    let t0 = w[i-4], t1 = w[i-3], t2 = w[i-2], t3 = w[i-1];
    if (i % 16 === 0) {
      const tmp = t0;
      t0 = SBOX[t1] ^ RCON[i/16 - 1];
      t1 = SBOX[t2];
      t2 = SBOX[t3];
      t3 = SBOX[tmp];
    }
    w[i]   = w[i-16] ^ t0;
    w[i+1] = w[i-15] ^ t1;
    w[i+2] = w[i-14] ^ t2;
    w[i+3] = w[i-13] ^ t3;
  }

  // State = input XOR last round key
  const s = new Uint8Array(16);
  for (let i = 0; i < 16; i++) s[i] = input[i] ^ w[160 + i];

  // 10 rounds in reverse
  for (let round = 9; round >= 0; round--) {
    // InvShiftRows
    let t = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
    t = s[10]; s[10] = s[2]; s[2] = t; t = s[14]; s[14] = s[6]; s[6] = t;
    t = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;

    // InvSubBytes
    for (let i = 0; i < 16; i++) s[i] = INV_SBOX[s[i]];

    // AddRoundKey
    const rk = round * 16;
    for (let i = 0; i < 16; i++) s[i] ^= w[rk + i];

    // InvMixColumns (skip in first round, i.e. round 0)
    if (round > 0) {
      for (let c = 0; c < 4; c++) {
        const i = c * 4;
        const a0 = s[i], a1 = s[i+1], a2 = s[i+2], a3 = s[i+3];
        s[i]   = gfMul14(a0) ^ gfMul11(a1) ^ gfMul13(a2) ^ gfMul9(a3);
        s[i+1] = gfMul9(a0) ^ gfMul14(a1) ^ gfMul11(a2) ^ gfMul13(a3);
        s[i+2] = gfMul13(a0) ^ gfMul9(a1) ^ gfMul14(a2) ^ gfMul11(a3);
        s[i+3] = gfMul11(a0) ^ gfMul13(a1) ^ gfMul9(a2) ^ gfMul14(a3);
      }
    }
  }

  return s;
}

// ── Decoder ──────────────────────────────────────────────────────────────

export interface DecodedPayload {
  type: number;
  data: Uint8Array;
  handle: number;
  encrypted: boolean;
  needsAck: boolean;
  originalLength: number;  // Declared payload length from header (before encryption padding)
}

export type PayloadHandler = (payload: DecodedPayload) => void;

export class Huami2021ChunkedDecoder {
  private reassemblyBuffer: Uint8Array | null = null;
  private reassemblyOffset = 0;
  private expectedLength = 0;    // Original (unencrypted) payload length from header
  private encryptedLength = 0;   // Actual buffer size (larger for encrypted payloads)
  private currentType = 0;
  private currentHandle: number | null = null;
  private currentNeedsAck = false;
  private currentEncrypted = false;

  constructor(private onPayload: PayloadHandler) {}

  /**
   * Feed a raw notification from characteristic 0x0017.
   */
  decode(data: Uint8Array): void {
    if (data.length < CONT_CHUNK_HEADER) {
      console.warn('Huami2021Chunked: Chunk too short:', data.length, '(need', CONT_CHUNK_HEADER, ')');
      return;
    }

    if (data[0] !== 0x03) {
      console.warn('Huami2021Chunked: Not a chunked frame (first byte:', data[0].toString(16), ')');
      return;
    }

    let pos = 1;
    // Flags
    const flags = data[pos++];
    const isEncrypted = (flags & 0x08) !== 0;
    // Reserved byte (always 0x00 in 2021 extended mode)
    pos++; // skip reserved
    // Handle (1 byte)
    const handle = data[pos++] & 0xff;
    // Count
    const count = data[pos++];

    const isFirst = (flags & FLAG_FIRST) !== 0;
    const needsAck = (flags & FLAG_ACK) !== 0;

    if (isFirst) {
      if (data.length < FIRST_CHUNK_HEADER) {
        console.warn('Huami2021Chunked: First chunk too short:', data.length);
        return;
      }

      // Total payload length (4 bytes LE)
      this.expectedLength =
        (data[pos] & 0xff) |
        ((data[pos + 1] & 0xff) << 8) |
        ((data[pos + 2] & 0xff) << 16) |
        ((data[pos + 3] & 0xff) << 24);
      pos += 4;

      // Endpoint type (2 bytes LE)
      this.currentType = (data[pos] & 0xff) | ((data[pos + 1] & 0xff) << 8);
      pos += 2;

      this.currentEncrypted = isEncrypted;
      // For encrypted payloads, the header declares the ORIGINAL unencrypted size,
      // but the actual data is encrypted: ceil((original + 8) / 16) * 16 bytes.
      // We need the full encrypted data for decryption.
      if (isEncrypted) {
        const paddedLen = this.expectedLength + 8; // data + seqNr(4) + CRC32(4)
        this.encryptedLength = paddedLen % 16 === 0 ? paddedLen : paddedLen + (16 - (paddedLen % 16));
      } else {
        this.encryptedLength = this.expectedLength;
      }
      this.reassemblyBuffer = new Uint8Array(this.encryptedLength);
      this.reassemblyOffset = 0;
      this.currentHandle = handle;
      this.currentNeedsAck = false;
    } else {
      // Validate handle matches
      if (this.currentHandle !== null && this.currentHandle !== handle) {
        console.warn(`Huami2021Chunked: Handle mismatch ${handle} vs ${this.currentHandle}`);
        return;
      }
    }

    if (!this.reassemblyBuffer) {
      console.warn('Huami2021Chunked: Continuation without first chunk');
      return;
    }

    // Track if any chunk in this message requests ACK
    if (needsAck) {
      this.currentNeedsAck = true;
    }

    // Copy remaining data into buffer
    const dataSlice = data.subarray(pos);
    const copyLen = Math.min(dataSlice.length, this.reassemblyBuffer.length - this.reassemblyOffset);
    this.reassemblyBuffer.set(dataSlice.subarray(0, copyLen), this.reassemblyOffset);
    this.reassemblyOffset += copyLen;

    // Check if we've received the complete payload
    if (this.reassemblyOffset >= this.encryptedLength) {
      const payload: DecodedPayload = {
        type: this.currentType,
        data: this.reassemblyBuffer,
        handle: this.currentHandle ?? handle,
        encrypted: this.currentEncrypted,
        needsAck: this.currentNeedsAck,
        originalLength: this.expectedLength,
      };
      this.reset();
      this.onPayload(payload);
    }
  }

  reset(): void {
    this.reassemblyBuffer = null;
    this.reassemblyOffset = 0;
    this.expectedLength = 0;
    this.encryptedLength = 0;
    this.currentHandle = null;
    this.currentType = 0;
    this.currentNeedsAck = false;
    this.currentEncrypted = false;
  }
}
