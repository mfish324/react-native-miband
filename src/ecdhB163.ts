/**
 * ECDH key exchange on the NIST B-163 binary elliptic curve.
 *
 * Pure TypeScript port of Gadgetbridge's ECDH_B163.java, which itself is a
 * port of tiny-ECDH-c.  All arithmetic is over GF(2^163) using 6-word
 * (32-bit) bitvectors.  Because JavaScript numbers are IEEE-754 doubles and
 * bitwise ops are defined on signed 32-bit ints, every intermediate result
 * is kept in the signed-int range with `| 0` and unsigned comparisons use
 * `>>> 0`.
 */

// ── Constants ────────────────────────────────────────────────────────────

const CURVE_DEGREE = 163;
const BITVEC_NWORDS = 6; // ceil((163 + 3) / 32)
const BITVEC_NBYTES = 24; // 4 * BITVEC_NWORDS

export const ECC_PRV_KEY_SIZE = 24;
export const ECC_PUB_KEY_SIZE = 48;

type BV = Int32Array; // always length BITVEC_NWORDS

// NIST B-163 irreducible polynomial  x^163 + x^7 + x^6 + x^3 + 1
const polynomial: BV = new Int32Array([0x000000c9, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000008]);

// Coefficient b of the curve  y^2 + xy = x^3 + x^2 + b
const coeff_b: BV = new Int32Array([0x4a3205fd, 0x512f7874, 0x1481eb10, 0xb8c953ca, 0x0a601907, 0x00000002]);

// Base point G
const base_x: BV = new Int32Array([0xe8343e36, 0xd4994637, 0xa0991168, 0x86a2d57e, 0xf0eba162, 0x00000003]);
const base_y: BV = new Int32Array([0x797324f1, 0xb11c5c0c, 0xa2cdd545, 0x71a0094f, 0xd51fbc6c, 0x00000000]);

// Order of the base point
const base_order: BV = new Int32Array([0xa4234c33, 0x77e70c12, 0x000292fe, 0x00000000, 0x00000000, 0x00000004]);

// ── Bitvector primitives ─────────────────────────────────────────────────

function bvNew(): BV {
  return new Int32Array(BITVEC_NWORDS);
}

function bitvec_get_bit(x: BV, idx: number): number {
  return ((x[idx >>> 5] >>> (idx & 31)) & 1);
}

function bitvec_clr_bit(x: BV, idx: number): void {
  x[idx >>> 5] &= ~(1 << (idx & 31));
}

function bitvec_set_zero(x: BV): void {
  for (let i = 0; i < BITVEC_NWORDS; i++) x[i] = 0;
}

function bitvec_copy(dst: BV, src: BV): void {
  for (let i = 0; i < BITVEC_NWORDS; i++) dst[i] = src[i];
}

function bitvec_swap(x: BV, y: BV): void {
  const tmp = bvNew();
  bitvec_copy(tmp, x);
  bitvec_copy(x, y);
  bitvec_copy(y, tmp);
}

function bitvec_is_zero(x: BV): boolean {
  for (let i = 0; i < BITVEC_NWORDS; i++) {
    if (x[i] !== 0) return false;
  }
  return true;
}

function bitvec_equal(x: BV, y: BV): boolean {
  for (let i = 0; i < BITVEC_NWORDS; i++) {
    if (x[i] !== y[i]) return false;
  }
  return true;
}

function bitvec_degree(x: BV): number {
  let i = BITVEC_NWORDS * 32;
  let y = BITVEC_NWORDS;
  while (i > 0 && x[--y] === 0) {
    i -= 32;
  }
  if (i !== 0) {
    let u32mask = (1 << 31);
    while ((x[y] & u32mask) === 0) {
      u32mask = (u32mask >>> 1);
      i -= 1;
    }
  }
  return i;
}

function bitvec_lshift(x: BV, y: BV, nbits: number): void {
  const nwords = (nbits >>> 5); // nbits / 32
  let i: number;
  let j: number;
  for (i = 0; i < nwords; i++) {
    x[i] = 0;
  }
  j = 0;
  while (i < BITVEC_NWORDS) {
    x[i] = y[j];
    i++;
    j++;
  }
  nbits &= 31;
  if (nbits !== 0) {
    for (i = BITVEC_NWORDS - 1; i > 0; i--) {
      x[i] = ((x[i] << nbits) | ((x[i - 1] >>> 0) >>> (32 - nbits))) | 0;
    }
    x[0] = (x[0] << nbits) | 0;
  }
}

// ── GF(2^163) field operations ───────────────────────────────────────────

function gf2field_set_one(x: BV): void {
  x[0] = 1;
  for (let i = 1; i < BITVEC_NWORDS; i++) x[i] = 0;
}

function gf2field_is_one(x: BV): boolean {
  if (x[0] !== 1) return false;
  for (let i = 1; i < BITVEC_NWORDS; i++) {
    if (x[i] !== 0) return false;
  }
  return true;
}

function gf2field_add(z: BV, x: BV, y: BV): void {
  for (let i = 0; i < BITVEC_NWORDS; i++) {
    z[i] = (x[i] ^ y[i]) | 0;
  }
}

function gf2field_inc(x: BV): void {
  x[0] ^= 1;
}

function gf2field_mul(z: BV, x: BV, y: BV): void {
  const tmp = bvNew();
  bitvec_copy(tmp, x);

  if (bitvec_get_bit(y, 0) !== 0) {
    bitvec_copy(z, x);
  } else {
    bitvec_set_zero(z);
  }

  for (let i = 1; i < CURVE_DEGREE; i++) {
    bitvec_lshift(tmp, tmp, 1);
    if (bitvec_get_bit(tmp, CURVE_DEGREE) !== 0) {
      gf2field_add(tmp, tmp, polynomial);
    }
    if (bitvec_get_bit(y, i) !== 0) {
      gf2field_add(z, z, tmp);
    }
  }
}

function gf2field_inv(z: BV, x: BV): void {
  const u = bvNew();
  const v = bvNew();
  const g = bvNew();
  const h = bvNew();

  bitvec_copy(u, x);
  bitvec_copy(v, polynomial);
  bitvec_set_zero(g);
  gf2field_set_one(z);

  while (!gf2field_is_one(u)) {
    let i = bitvec_degree(u) - bitvec_degree(v);
    if (i < 0) {
      bitvec_swap(u, v);
      bitvec_swap(g, z);
      i = -i;
    }
    bitvec_lshift(h, v, i);
    gf2field_add(u, u, h);
    bitvec_lshift(h, g, i);
    gf2field_add(z, z, h);
  }
}

// ── Elliptic curve point operations ──────────────────────────────────────

function gf2point_set_zero(x: BV, y: BV): void {
  bitvec_set_zero(x);
  bitvec_set_zero(y);
}

function gf2point_is_zero(x: BV, y: BV): boolean {
  return bitvec_is_zero(x) && bitvec_is_zero(y);
}

function gf2point_copy(x1: BV, y1: BV, x2: BV, y2: BV): void {
  bitvec_copy(x1, x2);
  bitvec_copy(y1, y2);
}

function gf2point_on_curve(x: BV, y: BV): boolean {
  const a = bvNew();
  const b = bvNew();

  if (gf2point_is_zero(x, y)) return false;

  // Check: x^3 + x^2 + b  ==  y^2 + x*y
  gf2field_mul(a, x, x);       // a = x^2
  gf2field_mul(b, a, x);       // b = x^3
  gf2field_add(a, a, b);       // a = x^2 + x^3
  gf2field_add(a, a, coeff_b); // a = x^3 + x^2 + b
  gf2field_mul(b, y, y);       // b = y^2
  gf2field_add(a, a, b);       // a = x^3 + x^2 + b + y^2
  gf2field_mul(b, x, y);       // b = x*y

  return bitvec_equal(a, b);
}

function gf2point_double(x: BV, y: BV): void {
  if (bitvec_is_zero(x)) {
    bitvec_set_zero(y);
  } else {
    const l = bvNew();
    gf2field_inv(l, x);
    gf2field_mul(l, l, y);
    gf2field_add(l, l, x);
    gf2field_mul(y, x, x);
    gf2field_mul(x, l, l);
    gf2field_inc(l);
    gf2field_add(x, x, l);
    gf2field_mul(l, l, x);
    gf2field_add(y, y, l);
  }
}

function gf2point_add(x1: BV, y1: BV, x2: BV, y2: BV): void {
  if (gf2point_is_zero(x2, y2)) return;

  if (gf2point_is_zero(x1, y1)) {
    gf2point_copy(x1, y1, x2, y2);
    return;
  }

  if (bitvec_equal(x1, x2)) {
    if (bitvec_equal(y1, y2)) {
      gf2point_double(x1, y1);
    } else {
      gf2point_set_zero(x1, y1);
    }
    return;
  }

  const a = bvNew();
  const b = bvNew();
  const c = bvNew();
  const d = bvNew();

  gf2field_add(a, y1, y2);
  gf2field_add(b, x1, x2);
  gf2field_inv(c, b);
  gf2field_mul(c, c, a);
  gf2field_mul(d, c, c);
  gf2field_add(d, d, c);
  gf2field_add(d, d, b);
  gf2field_inc(d);
  gf2field_add(x1, x1, d);
  gf2field_mul(a, x1, c);
  gf2field_add(a, a, d);
  gf2field_add(y1, y1, a);
  bitvec_copy(x1, d);
}

function gf2point_mul(x: BV, y: BV, exp: BV): void {
  const tmpx = bvNew();
  const tmpy = bvNew();
  const nbits = bitvec_degree(exp);

  gf2point_set_zero(tmpx, tmpy);

  for (let i = nbits - 1; i >= 0; i--) {
    gf2point_double(tmpx, tmpy);
    if (bitvec_get_bit(exp, i) !== 0) {
      gf2point_add(tmpx, tmpy, x, y);
    }
  }

  gf2point_copy(x, y, tmpx, tmpy);
}

// ── Byte / int32 conversion ──────────────────────────────────────────────

function bytesToInt32(bytes: Uint8Array, offset: number): BV {
  const v = bvNew();
  let p = offset;
  for (let i = 0; i < BITVEC_NWORDS; i++) {
    v[i] = (
      (bytes[p] & 0xff) |
      ((bytes[p + 1] & 0xff) << 8) |
      ((bytes[p + 2] & 0xff) << 16) |
      ((bytes[p + 3] & 0xff) << 24)
    ) | 0;
    p += 4;
  }
  return v;
}

function int32ToBytes(dst: Uint8Array, src: BV, offset: number): void {
  let p = offset;
  for (let i = 0; i < BITVEC_NWORDS; i++) {
    dst[p++] = src[i] & 0xff;
    dst[p++] = (src[i] >>> 8) & 0xff;
    dst[p++] = (src[i] >>> 16) & 0xff;
    dst[p++] = (src[i] >>> 24) & 0xff;
  }
}

// ── Core ECDH operations ─────────────────────────────────────────────────

function ecdhGenerateKeys(publicKey: Uint8Array, privateKey: Uint8Array): boolean {
  const privInt = bytesToInt32(privateKey, 0);
  const pubX = bytesToInt32(publicKey, 0);
  const pubY = bytesToInt32(publicKey, BITVEC_NBYTES);

  gf2point_copy(pubX, pubY, base_x, base_y);

  if (bitvec_degree(privInt) < (CURVE_DEGREE / 2)) {
    return false;
  }

  const nbits = bitvec_degree(base_order);
  for (let i = nbits - 1; i < BITVEC_NWORDS * 32; i++) {
    bitvec_clr_bit(privInt, i);
  }

  gf2point_mul(pubX, pubY, privInt);

  int32ToBytes(publicKey, pubX, 0);
  int32ToBytes(publicKey, pubY, BITVEC_NBYTES);
  return true;
}

function ecdhSharedSecret(privateKey: Uint8Array, othersPub: Uint8Array, output: Uint8Array): boolean {
  const privInt = bytesToInt32(privateKey, 0);
  const otherX = bytesToInt32(othersPub, 0);
  const otherY = bytesToInt32(othersPub, BITVEC_NBYTES);

  if (gf2point_is_zero(otherX, otherY) || !gf2point_on_curve(otherX, otherY)) {
    return false;
  }

  for (let i = 0; i < BITVEC_NBYTES * 2; i++) {
    output[i] = othersPub[i];
  }

  const nbits = bitvec_degree(base_order);
  for (let i = nbits - 1; i < BITVEC_NWORDS * 32; i++) {
    bitvec_clr_bit(privInt, i);
  }

  const outX = bytesToInt32(output, 0);
  const outY = bytesToInt32(output, BITVEC_NBYTES);
  gf2point_mul(outX, outY, privInt);
  int32ToBytes(output, outX, 0);
  int32ToBytes(output, outY, BITVEC_NBYTES);
  return true;
}

// ── Public API ───────────────────────────────────────────────────────────

/**
 * Derive the 48-byte public key from a 24-byte private key.
 * Returns null if the private key has too few bits.
 */
export function ecdhGeneratePublic(privateKey: Uint8Array): Uint8Array | null {
  const pubKey = new Uint8Array(ECC_PUB_KEY_SIZE);
  if (ecdhGenerateKeys(pubKey, privateKey)) {
    return pubKey;
  }
  return null;
}

/**
 * Compute the 48-byte shared secret from our private key and the
 * remote party's public key.  Returns null if the remote key is invalid.
 */
export function ecdhGenerateShared(privateKey: Uint8Array, remotePublic: Uint8Array): Uint8Array | null {
  const shared = new Uint8Array(ECC_PUB_KEY_SIZE);
  if (ecdhSharedSecret(privateKey, remotePublic, shared)) {
    return shared;
  }
  return null;
}
