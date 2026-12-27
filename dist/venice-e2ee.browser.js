// @ts-nocheck

// node_modules/@noble/secp256k1/index.js
var freeze = Object.freeze;
var P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
var N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
var Gx = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
var Gy = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
var secp256k1_CURVE = freeze({
  p: P,
  n: N,
  h: 1n,
  a: 0n,
  b: 7n,
  Gx,
  Gy
});
var L = 32;
var isBytes = (a) => {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && a.BYTES_PER_ELEMENT === 1;
};
var abytes = (value, length, title = "") => {
  if (isBytes(value) && (length === void 0 || value.length === length))
    return value;
  const bytes = isBytes(value);
  const ofLen = length !== void 0 ? ` of length ${length}` : "";
  const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
  const message = (title ? `"${title}" ` : "") + "expected Uint8Array" + ofLen + ", got " + got;
  if (!bytes)
    throw new TypeError(message);
  throw new RangeError(message);
};
var abool = (value, title) => {
  if (typeof value !== "boolean")
    throw new TypeError(`"${title}" expected boolean, got type=${typeof value}`);
  return value;
};
var cloneBytes = (value) => Uint8Array.from(value);
var snapshotBytes = (value, title, length) => cloneBytes(abytes(value, length, title));
var padh = (n, pad) => n.toString(16).padStart(pad, "0");
var hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => padh(i, 2));
var bytesToHex = (bytes) => {
  const batch = [];
  let hex = "";
  for (const byte of abytes(bytes)) {
    batch.push(hexes[byte]);
    if (batch.length === 4096) {
      hex += batch.join("");
      batch.length = 0;
    }
  }
  return hex + batch.join("");
};
var hexToBytes = (hex) => {
  const e = "hex invalid";
  if (typeof hex !== "string")
    throw new TypeError(e);
  if (hex.length % 2 || !/^[\da-f]*$/i.test(hex))
    throw new RangeError(e);
  const array = new Uint8Array(hex.length / 2);
  for (let ai = 0, hi = 0; ai < array.length; ai++, hi += 2) {
    const n1 = hex.charCodeAt(hi);
    const n2 = hex.charCodeAt(hi + 1);
    array[ai] = ((n1 & 15) + (n1 >> 6) * 9) * 16 + (n2 & 15) + (n2 >> 6) * 9;
  }
  return array;
};
var subtle = () => {
  const s = globalThis?.crypto?.subtle;
  if (s)
    return s;
  throw new Error("crypto.subtle must be defined, consider polyfill");
};
var concatBytes = (...arrays) => {
  let sum = 0;
  for (const a of arrays)
    sum += abytes(a).length;
  const res = new Uint8Array(sum);
  let pad = 0;
  for (const a of arrays) {
    res.set(a, pad);
    pad += a.length;
  }
  return res;
};
var randomBytes = (len = L) => {
  if (typeof len !== "number")
    throw new TypeError('"len" expected number, got ' + typeof len);
  if (!Number.isSafeInteger(len) || len < 0)
    throw new RangeError('"len" expected non-negative safe integer, got ' + len);
  const c = globalThis?.crypto;
  if (typeof c?.getRandomValues !== "function")
    throw new Error("crypto.getRandomValues must be defined, consider polyfill");
  return c.getRandomValues(new Uint8Array(len));
};
var big = BigInt;
var arange = (n, min, max, msg = "bad number: out of range") => {
  if (typeof n !== "bigint")
    throw new TypeError("bad number: expected bigint, got " + typeof n);
  if (min <= n && n < max)
    return n;
  throw new RangeError(msg);
};
var M = (a, b = P) => (a %= b) >= 0n ? a : b + a;
var modN = (a) => M(a, N);
var invert = (number, modulo) => {
  if (number === 0n)
    throw new Error("invert: expected non-zero number");
  if (modulo <= 1n)
    throw new Error("invert: expected modulus > 1, got " + modulo);
  let a = M(number, modulo);
  let b = modulo;
  let x = 0n, u = 1n;
  while (a !== 0n) {
    const q = b / a;
    const r = b - a * q;
    const m = x - u * q;
    b = a, a = r, x = u, u = m;
  }
  const gcd = b;
  if (gcd !== 1n)
    throw new Error("invert: does not exist");
  return M(x, modulo);
};
var _hash = (name) => {
  const fn = hashes[name];
  if (typeof fn !== "function")
    throw new Error("hashes." + name + " not set");
  return fn;
};
var callHash = (name, a, b) => abytes(_hash(name)(a, b), L, "digest");
var callHashAsync = async (name, a, b) => abytes(await _hash(name)(a, b), L, "digest");
var apoint = (p) => {
  if (p instanceof Point)
    return p;
  throw new TypeError("Point expected");
};
var E_BADPOINT = "bad point: not on curve";
var koblitz = (x) => M(M(x * x) * x + 7n);
var FpIsValid = (n) => arange(n, 0n, P);
var FpIsValidNot0 = (n) => arange(n, 1n, P);
var FnIsValidNot0 = (n) => arange(n, 1n, N);
var isEven = (y) => !(y & 1n);
var getPrefix = (y) => Uint8Array.of(isEven(y) ? 2 : 3);
var lift_x = (x) => {
  const c = koblitz(FpIsValidNot0(x));
  let r = 1n;
  for (let num = c, e = (P + 1n) / 4n; e > 0n; e >>= 1n) {
    if (e & 1n)
      r = r * num % P;
    num = num * num % P;
  }
  if (M(r * r) !== c)
    throw new Error("sqrt invalid");
  return new Point(x, isEven(r) ? r : M(-r), 1n);
};
var Point = class _Point {
  static BASE;
  static ZERO;
  X;
  Y;
  Z;
  constructor(X, Y, Z) {
    this.X = FpIsValid(X);
    this.Y = FpIsValidNot0(Y);
    this.Z = FpIsValid(Z);
    freeze(this);
  }
  /** Returns the shared curve metadata object by reference.
   * It is readonly only at type level, and mutating it won't retarget arithmetic,
   * which already uses module-load snapshots. */
  static CURVE() {
    return secp256k1_CURVE;
  }
  /** Create 3d xyz point from 2d xy. (0, 0) => (0, 1, 0), not (0, 0, 1) */
  static fromAffine(ap) {
    const { x, y } = ap;
    return x === 0n && y === 0n ? I : new _Point(x, y, 1n);
  }
  /** Convert Uint8Array or hex string to Point. */
  static fromBytes(bytes) {
    abytes(bytes);
    const length = bytes.length;
    const head = bytes[0];
    const x = sliceBytesNumBE(bytes, 1, 33);
    try {
      if (length === 33 && (head === 2 || head === 3)) {
        const p = lift_x(x);
        return head === 3 ? p.negate() : p;
      }
      if (length === 65 && head === 4)
        return new _Point(x, sliceBytesNumBE(bytes, 33, 65), 1n).assertValidity();
    } catch (error) {
      throw new Error(E_BADPOINT);
    }
    throw new Error(E_BADPOINT);
  }
  static fromHex(hex) {
    return _Point.fromBytes(hexToBytes(hex));
  }
  get x() {
    return this.toAffine().x;
  }
  get y() {
    return this.toAffine().y;
  }
  /** Equality check: compare points P&Q. */
  equals(other) {
    const { X: X1, Y: Y1, Z: Z1 } = this;
    const { X: X2, Y: Y2, Z: Z2 } = apoint(other);
    return M(X1 * Z2) === M(X2 * Z1) && M(Y1 * Z2) === M(Y2 * Z1);
  }
  is0() {
    return this.Z === 0n;
  }
  /** Flip point over y coordinate. */
  negate() {
    return new _Point(this.X, M(-this.Y), this.Z);
  }
  /** Point doubling: P+P, complete formula. */
  double() {
    return this.add(this);
  }
  /**
   * Point addition: P+Q, complete, exception-free formula
   * (Renes-Costello-Batina, algo 1 of [2015/1060](https://eprint.iacr.org/2015/1060)).
   * Cost: `12M + 0S + 3*a + 3*b3 + 23add`.
   */
  // prettier-ignore
  add(other) {
    const { X: X1, Y: Y1, Z: Z1 } = this;
    const { X: X2, Y: Y2, Z: Z2 } = apoint(other);
    const a = 0n;
    const b = 7n;
    let X3 = 0n, Y3 = 0n, Z3 = 0n;
    const b3 = M(b * 3n);
    let t0 = M(X1 * X2), t1 = M(Y1 * Y2), t2 = M(Z1 * Z2), t3 = M(X1 + Y1);
    let t4 = M(X2 + Y2);
    t3 = M(t3 * t4);
    t4 = M(t0 + t1);
    t3 = M(t3 - t4);
    t4 = M(X1 + Z1);
    let t5 = M(X2 + Z2);
    t4 = M(t4 * t5);
    t5 = M(t0 + t2);
    t4 = M(t4 - t5);
    t5 = M(Y1 + Z1);
    X3 = M(Y2 + Z2);
    t5 = M(t5 * X3);
    X3 = M(t1 + t2);
    t5 = M(t5 - X3);
    Z3 = M(a * t4);
    X3 = M(b3 * t2);
    Z3 = M(X3 + Z3);
    X3 = M(t1 - Z3);
    Z3 = M(t1 + Z3);
    Y3 = M(X3 * Z3);
    t1 = M(t0 + t0);
    t1 = M(t1 + t0);
    t2 = M(a * t2);
    t4 = M(b3 * t4);
    t1 = M(t1 + t2);
    t2 = M(t0 - t2);
    t2 = M(a * t2);
    t4 = M(t4 + t2);
    t0 = M(t1 * t4);
    Y3 = M(Y3 + t0);
    t0 = M(t5 * t4);
    X3 = M(t3 * X3);
    X3 = M(X3 - t0);
    t0 = M(t3 * t1);
    Z3 = M(t5 * Z3);
    Z3 = M(Z3 + t0);
    return new _Point(X3, Y3, Z3);
  }
  subtract(other) {
    return this.add(apoint(other).negate());
  }
  /**
   * Point-by-scalar multiplication. Scalar must be in range 1 <= n < CURVE.n.
   * Uses {@link wNAF} for base point.
   * Uses fake point to mitigate leakage shape in JS, not as a hard constant-time guarantee.
   * @param n scalar by which point is multiplied
   * @param safe safe mode guards against timing attacks; unsafe mode is faster
   */
  multiply(n, safe = true) {
    abool(safe, "safe");
    if (!safe && n === 0n)
      return I;
    FnIsValidNot0(n);
    if (n === 1n)
      return this;
    if (this.equals(G))
      return wNAF(n).p;
    let p = I;
    let f = I;
    let d = this;
    for (let i = 0; safe ? i < 256 : n > 0n; i++) {
      if (n & 1n)
        p = p.add(d);
      else if (safe)
        f = f.add(d);
      d = d.double();
      n >>= 1n;
    }
    return p;
  }
  multiplyUnsafe(scalar) {
    return this.multiply(scalar, false);
  }
  /** Convert point to 2d xy affine point. (X, Y, Z) ∋ (x=X/Z, y=Y/Z) */
  toAffine() {
    const { X: x, Y: y, Z: z } = this;
    if (z === 0n)
      return { x: 0n, y: 0n };
    if (z === 1n)
      return { x, y };
    const iz = invert(z, P);
    if (M(z * iz) !== 1n)
      throw new Error("inverse invalid");
    return { x: M(x * iz), y: M(y * iz) };
  }
  /** Checks if the point is valid and on-curve. */
  assertValidity() {
    if (this.is0())
      throw new RangeError("bad point: ZERO");
    const { x, y } = this.toAffine();
    FpIsValidNot0(x);
    FpIsValidNot0(y);
    if (M(y * y) !== koblitz(x))
      throw new RangeError(E_BADPOINT);
    return this;
  }
  /** Converts point to 33/65-byte Uint8Array. */
  toBytes(isCompressed = true) {
    abool(isCompressed, "isCompressed");
    const { x, y } = this.assertValidity().toAffine();
    const x32b = numTo32b(x);
    if (isCompressed)
      return concatBytes(getPrefix(y), x32b);
    return concatBytes(Uint8Array.of(4), x32b, numTo32b(y));
  }
  toHex(isCompressed) {
    return bytesToHex(this.toBytes(isCompressed));
  }
};
var G = new Point(Gx, Gy, 1n);
var I = new Point(0n, 1n, 0n);
Point.BASE = G;
Point.ZERO = I;
var doubleScalarMulUns = (R, u1, u2) => {
  return G.multiply(u1, false).add(R.multiply(u2, false)).assertValidity();
};
var bytesToNumBE = (b) => big("0x" + (bytesToHex(b) || "0"));
var sliceBytesNumBE = (b, from, to) => bytesToNumBE(b.subarray(from, to));
var numTo32b = (num) => hexToBytes(padh(arange(num, 0n, 2n ** 256n), L * 2));
var secretKeyToScalar = (secretKey) => {
  const num = bytesToNumBE(abytes(secretKey, L, "secret key"));
  return arange(num, 1n, N, "invalid secret key: outside of range");
};
var highS = (n) => n > N >> 1n;
var getRecoveryBit = (x, y, r) => (x === r ? 0 : 2) | Number(y & 1n);
var getPublicKey = (privKey, isCompressed = true) => {
  return G.multiply(secretKeyToScalar(privKey)).toBytes(isCompressed);
};
var isValidSecretKey = (secretKey) => {
  try {
    return !!secretKeyToScalar(secretKey);
  } catch (error) {
    return false;
  }
};
var isValidPublicKey = (publicKey, isCompressed) => {
  if (isCompressed !== void 0)
    abool(isCompressed, "isCompressed");
  try {
    const l = publicKey.length;
    if (isCompressed === true && l !== 33)
      return false;
    if (isCompressed === false && l !== 65)
      return false;
    return !!Point.fromBytes(publicKey);
  } catch (error) {
    return false;
  }
};
var assertRecoveryBit = (recovery) => {
  if (recovery != null && [0, 1, 2, 3].includes(recovery))
    return recovery;
  throw new Error("invalid recovery id");
};
var assertSigFormat = (format) => {
  if (format === void 0)
    return;
  if (typeof format !== "string")
    throw new TypeError('"format" expected string, got type=' + typeof format);
  if (format === "der")
    throw new RangeError('Signature format "der" is not supported: switch to noble-curves');
  if (format !== SIG_COMPACT && format !== SIG_RECOVERED)
    throw new RangeError("Signature format must be one of: compact, recovered, der");
};
var assertSigLength = (sig, format = SIG_COMPACT) => {
  assertSigFormat(format);
  if (sig instanceof Signature)
    throw new TypeError("Signature must be in Uint8Array, use .toBytes()");
  return abytes(sig, 64 + Number(format === SIG_RECOVERED), "signature");
};
var Signature = class _Signature {
  r;
  s;
  recovery;
  constructor(r, s, recovery) {
    this.r = FnIsValidNot0(r);
    this.s = FnIsValidNot0(s);
    if (recovery != null)
      this.recovery = assertRecoveryBit(recovery);
    freeze(this);
  }
  static fromBytes(b, format = SIG_COMPACT) {
    b = assertSigLength(b, format);
    let rec;
    if (format === SIG_RECOVERED) {
      rec = b[0];
      b = b.subarray(1);
    }
    const r = sliceBytesNumBE(b, 0, L);
    const s = sliceBytesNumBE(b, L, 64);
    return new _Signature(r, s, rec);
  }
  addRecoveryBit(bit) {
    return new _Signature(this.r, this.s, bit);
  }
  hasHighS() {
    return highS(this.s);
  }
  toBytes(format = SIG_COMPACT) {
    assertSigFormat(format);
    const { r, s, recovery } = this;
    const res = concatBytes(numTo32b(r), numTo32b(s));
    if (format === SIG_RECOVERED) {
      return concatBytes(Uint8Array.of(assertRecoveryBit(recovery)), res);
    }
    return res;
  }
};
var MAX_PREHASHED_BYTES = 8192;
var E_MSGBIG = "input is too large";
var oversizedMsg = (bytes, prehash) => !prehash && bytes.length > MAX_PREHASHED_BYTES;
var bits2int = (bytes) => {
  if (oversizedMsg(bytes))
    throw new Error(E_MSGBIG);
  const delta = bytes.length * 8 - 256;
  const num = bytesToNumBE(bytes);
  return delta > 0 ? num >> big(delta) : num;
};
var bits2int_modN = (bytes) => modN(bits2int(abytes(bytes)));
var SIG_COMPACT = "compact";
var SIG_RECOVERED = "recovered";
var _sha = "SHA-256";
var hashes = {
  hmacSha256Async: async (key, message) => {
    abytes(key, void 0, "key");
    const s = subtle();
    const m = snapshotBytes(message, "message");
    try {
      const algo = { name: "HMAC", hash: _sha, length: key.length * 8 };
      const k = await s.importKey("raw", key, algo, false, ["sign"]);
      return new Uint8Array(await s.sign("HMAC", k, m));
    } finally {
      m.fill(0);
    }
  },
  hmacSha256: void 0,
  sha256Async: async (msg) => new Uint8Array(await subtle().digest(_sha, abytes(msg, void 0, "message"))),
  sha256: void 0
};
var prepMsg = (msg, prehash, async_) => {
  const message = abytes(msg, void 0, "message");
  if (!prehash)
    return message;
  return async_ ? callHashAsync("sha256Async", message) : callHash("sha256", message);
};
var _verify = (sig, messageHash, publicKey, opts) => {
  const [lowS, , format] = opts;
  assertSigLength(sig, format);
  abytes(publicKey, void 0, "publicKey");
  try {
    const { r, s, recovery } = Signature.fromBytes(sig, format);
    const h = bits2int_modN(messageHash);
    const Q = Point.fromBytes(publicKey);
    if (lowS && highS(s))
      return false;
    const is = invert(s, N);
    const { x, y } = doubleScalarMulUns(Q, modN(h * is), modN(r * is)).toAffine();
    if (modN(x) !== r)
      return false;
    return format !== SIG_RECOVERED || recovery === getRecoveryBit(x, y, r);
  } catch (error) {
    return false;
  }
};
var hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
var getOption = (opts, key) => {
  if (hasOwn(opts, key))
    return opts[key];
  if (!(key in opts))
    return void 0;
  for (let p = Object.getPrototypeOf(opts); p !== null; p = Object.getPrototypeOf(p)) {
    if (!hasOwn(p, key))
      continue;
    if (p === Object.prototype)
      return void 0;
    throw new TypeError(`"${key}" option must be an own property`);
  }
  return void 0;
};
var boolOption = (opts, key) => {
  const value = getOption(opts, key);
  return value === void 0 ? true : abool(value, key);
};
var setDefaults = (opts, own = false) => {
  if (typeof opts !== "object" || opts === null || Array.isArray(opts) || ArrayBuffer.isView(opts) || Object.prototype.toString.call(opts) !== "[object Object]")
    throw new TypeError("expected valid options object");
  const e = getOption(opts, "extraEntropy");
  const format = getOption(opts, "format");
  assertSigFormat(format);
  return [
    boolOption(opts, "lowS"),
    boolOption(opts, "prehash"),
    format ?? SIG_COMPACT,
    own && e !== void 0 && typeof e !== "boolean" ? snapshotBytes(e, "extraEntropy") : e
  ];
};
var verify = (signature, message, publicKey, opts = {}) => {
  const o = setDefaults(opts);
  const msg = prepMsg(message, o[1], false);
  return _verify(signature, msg, publicKey, o);
};
var _recover = (signature, messageHash, isCompressed) => {
  const { r, s, recovery: rec } = Signature.fromBytes(signature, "recovered");
  const recovery = assertRecoveryBit(rec);
  const h = bits2int_modN(messageHash);
  const radj = recovery > 1 ? r + N : r;
  FpIsValidNot0(radj);
  const ir = invert(radj, N);
  const R = Point.fromBytes(concatBytes(getPrefix(big(recovery)), numTo32b(radj)));
  return doubleScalarMulUns(R, modN(-h * ir), modN(s * ir)).toBytes(isCompressed);
};
var recoverPublicKey = (signature, message, opts = {}) => {
  const prehash = setDefaults(opts)[1];
  const isCompressed = boolOption(opts, "isCompressed");
  const msg = prepMsg(message, prehash, false);
  return _recover(signature, msg, isCompressed);
};
var getSharedSecret = (secretKeyA, publicKeyB, isCompressed = true) => {
  return Point.fromBytes(publicKeyB).multiply(secretKeyToScalar(secretKeyA)).toBytes(isCompressed);
};
var randomSecretKey = (seed) => {
  seed = seed === void 0 ? randomBytes(48) : seed;
  abytes(seed);
  if (seed.length < 48 || seed.length > 1024)
    throw new RangeError("expected 48-1024b");
  const num = M(bytesToNumBE(seed), N - 1n);
  return numTo32b(num + 1n);
};
var utils = /* @__PURE__ */ freeze({
  isValidSecretKey,
  isValidPublicKey,
  randomSecretKey
});
var precompute = () => {
  const points = [];
  let p = G;
  let b = p;
  for (let w = 0; w < 33; w++) {
    b = p;
    points.push(b);
    for (let i = 1; i < 128; i++) {
      b = b.add(p);
      points.push(b);
    }
    p = b.double();
  }
  return points;
};
var Gpows = void 0;
var ctneg = (cnd, p) => {
  const n = p.negate();
  return cnd ? n : p;
};
var wNAF = (n) => {
  const comp = Gpows || (Gpows = precompute());
  let p = I;
  let f = G;
  for (let w = 0; w < 33; w++) {
    let wbits = Number(n & 255n);
    n >>= 8n;
    if (wbits > 128) {
      wbits -= 256;
      n += 1n;
    }
    const off = w * 128;
    const offP = off + Math.abs(wbits) - 1;
    const isOddW = w % 2 !== 0;
    const isNeg = wbits < 0;
    if (wbits === 0) {
      f = f.add(ctneg(isOddW, comp[off]));
    } else {
      p = p.add(ctneg(isNeg, comp[offP]));
    }
  }
  if (n !== 0n)
    throw new Error("invalid wnaf");
  return { p, f };
};

// src/crypto.ts
function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
function fromHex(hex) {
  if (hex.length % 2 !== 0) throw new Error("Invalid hex: odd length");
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    const pair = hex.substring(i, i + 2);
    if (!/^[0-9a-f]{2}$/i.test(pair)) throw new Error(`Invalid hex character at position ${i}`);
    bytes[i / 2] = parseInt(pair, 16);
  }
  return bytes;
}
function generateKeypair() {
  const privateKey = utils.randomSecretKey();
  const publicKey = getPublicKey(privateKey, false);
  const pubKeyHex = toHex(publicKey);
  return { privateKey, publicKey, pubKeyHex };
}
function normalizePublicKeyHex(hex) {
  let clean2 = hex.trim();
  if (clean2.startsWith("0x") || clean2.startsWith("0X")) clean2 = clean2.slice(2);
  if (clean2.length === 128) clean2 = "04" + clean2;
  return clean2;
}
async function deriveAESKey(myPrivateKey, theirPublicKeyHex) {
  const sharedPoint = getSharedSecret(
    myPrivateKey,
    fromHex(normalizePublicKeyHex(theirPublicKeyHex)),
    false
  );
  const xCoord = sharedPoint.slice(1, 33);
  try {
    const hkdfKey = await crypto.subtle.importKey(
      "raw",
      xCoord,
      "HKDF",
      false,
      ["deriveKey"]
    );
    return await crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: new Uint8Array(0),
        info: new TextEncoder().encode("ecdsa_encryption")
      },
      hkdfKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  } finally {
    sharedPoint.fill(0);
    xCoord.fill(0);
  }
}
async function encryptMessage(aesKey, clientPubKeyBytes, plaintext) {
  if (clientPubKeyBytes.length !== 65 || clientPubKeyBytes[0] !== 4) {
    throw new Error("Client public key must be 65 uncompressed bytes starting with 0x04");
  }
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    aesKey,
    new TextEncoder().encode(plaintext)
  );
  const out = new Uint8Array(65 + 12 + ct.byteLength);
  out.set(clientPubKeyBytes, 0);
  out.set(iv, 65);
  out.set(new Uint8Array(ct), 77);
  return toHex(out);
}
async function decryptChunk(clientPrivateKey, hexString, allowPlaintext = false) {
  if (typeof hexString !== "string") {
    throw new TypeError("Encrypted response content must be a string");
  }
  if (!hexString || /^\s+$/.test(hexString)) {
    return hexString;
  }
  const encrypted = hexString.length >= 186 && hexString.length % 2 === 0 && /^[0-9a-f]+$/i.test(hexString);
  if (!encrypted) {
    if (allowPlaintext) return hexString;
    throw new Error("Venice E2EE response contained unencrypted content");
  }
  const raw = fromHex(hexString);
  if (raw[0] !== 4) {
    if (allowPlaintext) return hexString;
    throw new Error("Venice E2EE response has an invalid ephemeral public key");
  }
  const serverEphemeralPubKey = toHex(raw.slice(0, 65));
  const iv = raw.slice(65, 77);
  const ciphertext = raw.slice(77);
  const chunkKey = await deriveAESKey(clientPrivateKey, serverEphemeralPubKey);
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    chunkKey,
    ciphertext
  );
  return new TextDecoder().decode(pt);
}

// src/stream.ts
var VeniceStreamError = class extends Error {
  /** Venice's error code, e.g. `stream_inactivity_timeout`, when provided. */
  code;
  /** Venice's error type, e.g. `api_error`, when provided. */
  type;
  /** The `error` value exactly as received. */
  error;
  constructor(error) {
    const obj = error && typeof error === "object" ? error : {};
    const message = typeof obj.message === "string" && obj.message ? obj.message : typeof error === "string" && error ? error : "unknown error";
    super(`Venice stream reported an error: ${message}`);
    this.name = "VeniceStreamError";
    this.code = typeof obj.code === "string" || typeof obj.code === "number" ? obj.code : null;
    this.type = typeof obj.type === "string" ? obj.type : null;
    this.error = error;
  }
};
var MAX_LINE_BUFFER_CHARS = 16 * 1024 * 1024;
async function* decryptSSEStream(body, privateKey, allowPlaintextResponses = false) {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  const streamKey = new Uint8Array(privateKey);
  let buffer = "";
  let streamDone = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) streamDone = true;
      buffer += done ? decoder.decode() : decoder.decode(value, { stream: true });
      if (buffer.length > MAX_LINE_BUFFER_CHARS) {
        throw new Error("Venice stream exceeded maximum SSE line buffer size");
      }
      const lines = buffer.split("\n");
      buffer = done ? "" : lines.pop();
      for (const line of lines) {
        if (!line.startsWith("data:")) continue;
        const rawPayload = line.startsWith("data: ") ? line.slice(6) : line.slice(5);
        const data = rawPayload.trim();
        if (data === "[DONE]") return;
        let parsed;
        try {
          parsed = JSON.parse(data);
        } catch {
          throw new Error("Venice stream contained a malformed event; the response is incomplete");
        }
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          throw new Error("Venice stream contained a malformed event; the response is incomplete");
        }
        const event = parsed;
        if (event.error !== void 0 && event.error !== null) {
          throw new VeniceStreamError(event.error);
        }
        const content = event.choices?.[0]?.delta?.content;
        if (content === void 0 || content === null) continue;
        try {
          yield await decryptChunk(streamKey, content, allowPlaintextResponses);
        } catch (e) {
          if ((e instanceof DOMException || e instanceof Error) && e.name === "OperationError") {
            throw new Error(
              "E2EE decryption failed \u2014 session may be stale. Clear the session and retry.",
              { cause: e }
            );
          }
          throw e;
        }
      }
      if (done) break;
    }
    throw new Error("Venice stream ended without [DONE]; the response is truncated");
  } finally {
    streamKey.fill(0);
    if (!streamDone) {
      await reader.cancel().catch(() => {
      });
    }
    reader.releaseLock();
  }
}

// src/tools.ts
function flattenMessageContent(content) {
  if (typeof content === "string") return content;
  if (content === null || content === void 0) return "";
  if (!Array.isArray(content)) {
    if (typeof content === "object") {
      throw new TypeError(
        "Unsupported message content object: Venice E2EE models accept text or text content parts only."
      );
    }
    return String(content);
  }
  return content.map((part) => {
    if (typeof part === "string") return part;
    if (part?.type === "text" || part?.type === "input_text" || part?.type === "output_text") {
      return part.text ?? "";
    }
    if (part?.type === "refusal") return "";
    throw new Error(
      `Unsupported message content part "${part?.type}": Venice E2EE models accept text only.`
    );
  }).join("");
}
var TOOL_CALL_OPEN = "<tool_call>";
var TOOL_CALL_CLOSE = "</tool_call>";
var TOOL_RESPONSE_OPEN = "<tool_response>";
var TOOL_RESPONSE_CLOSE = "</tool_response>";
var TOOL_CALL_TAGS = [
  { open: TOOL_CALL_OPEN, close: TOOL_CALL_CLOSE },
  { open: "<function_call>", close: "</function_call>" },
  { open: "<|tool_call|>", close: "<|/tool_call|>" }
];
var UNTAGGED_HOLD_LIMIT = 64 * 1024;
function generateToolCallId() {
  const bytes = crypto.getRandomValues(new Uint8Array(12));
  return `call_${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}
function buildToolSystemPrompt(tools, toolChoice = "auto") {
  if (!tools || tools.length === 0) return null;
  if (toolChoice === "none") return null;
  const schemas = tools.filter((t) => t && t.function).map((t) => JSON.stringify(t.function)).join("\n");
  if (!schemas) return null;
  let instruction;
  if (typeof toolChoice === "object" && toolChoice?.function?.name) {
    instruction = `You MUST call the function \`${toolChoice.function.name}\` now. Emit only the tool call block.`;
  } else if (toolChoice === "required") {
    instruction = "You MUST call at least one of the functions above. Emit only tool call blocks.";
  } else {
    instruction = "Call a function only when it helps answer the request. Otherwise reply normally without a tool call block.";
  }
  return `# Tools

You have access to the following functions, described as JSON schemas:

<tools>
${schemas}
</tools>

To call a function, emit a block in exactly this format:

${TOOL_CALL_OPEN}
{"name": "<function-name>", "arguments": {<json-arguments>}}
${TOOL_CALL_CLOSE}

Rules:
- \`arguments\` must be a JSON object matching the function's parameter schema,
  even when the function takes a single parameter.
- Emit the block on its own, with no surrounding prose or markdown fences.
- To call several functions, emit several blocks in a row.
- Never emit the JSON payload on its own \u2014 without the surrounding tags it is
  read as an ordinary answer and the function is not called.

Results come back as:

${TOOL_RESPONSE_OPEN}
{"id": "<id-of-the-call>", "name": "<function-name>", "result": <result>}
${TOOL_RESPONSE_CLOSE}

Match \`id\` against the call it answers when several calls are outstanding.

${instruction}`;
}
function parseArgumentsToJsonString(raw, fn) {
  let value = raw;
  if (typeof raw === "string") {
    try {
      value = JSON.parse(raw);
    } catch {
      value = raw;
    }
  }
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    return JSON.stringify(value);
  }
  if (value === void 0 || value === null || value === "") return "{}";
  const properties = fn?.parameters?.properties;
  const keys = properties && typeof properties === "object" ? Object.keys(properties) : [];
  if (keys.length === 1) return JSON.stringify({ [keys[0]]: value });
  return JSON.stringify(value);
}
function renderToolCall(tc) {
  let args = {};
  try {
    args = tc.function?.arguments ? JSON.parse(tc.function.arguments) : {};
  } catch {
    args = tc.function?.arguments ?? {};
  }
  const payload = JSON.stringify({
    ...tc.id ? { id: tc.id } : {},
    name: tc.function?.name,
    arguments: args
  });
  return `${TOOL_CALL_OPEN}
${payload}
${TOOL_CALL_CLOSE}`;
}
function renderToolMessages(messages) {
  const callNames = /* @__PURE__ */ new Map();
  for (const msg of messages) {
    if (Array.isArray(msg.tool_calls)) {
      for (const tc of msg.tool_calls) {
        if (tc?.id && tc.function?.name) callNames.set(tc.id, tc.function.name);
      }
    }
  }
  return messages.map((msg) => {
    const text = flattenMessageContent(msg.content);
    if (msg.role === "assistant" && Array.isArray(msg.tool_calls) && msg.tool_calls.length > 0) {
      const blocks = msg.tool_calls.map(renderToolCall).join("\n");
      return { role: "assistant", content: text ? `${text}
${blocks}` : blocks };
    }
    if (msg.role === "tool") {
      const name = msg.tool_call_id && callNames.get(msg.tool_call_id) || msg.name;
      const payload = name || msg.tool_call_id ? JSON.stringify({
        ...msg.tool_call_id ? { id: msg.tool_call_id } : {},
        ...name ? { name } : {},
        result: text
      }) : text;
      return {
        role: "tool",
        content: `${TOOL_RESPONSE_OPEN}
${payload}
${TOOL_RESPONSE_CLOSE}`,
        ...msg.tool_call_id ? { tool_call_id: msg.tool_call_id } : {}
      };
    }
    return { role: msg.role, content: text };
  });
}
function partialTagSuffixLength(text, tag) {
  const max = Math.min(text.length, tag.length - 1);
  for (let n = max; n > 0; n--) {
    if (text.endsWith(tag.slice(0, n))) return n;
  }
  return 0;
}
function stripFences(block) {
  const trimmed = block.trim();
  const fenced = /^```(?:json)?\s*([\s\S]*?)\s*```$/i.exec(trimmed);
  return fenced ? fenced[1].trim() : trimmed;
}
function findTagOutsideJsonString(text, tag) {
  let inString = false;
  let escaped = false;
  for (let i = 0; i <= text.length - tag.length; i++) {
    const ch = text[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    else if (text.startsWith(tag, i)) return i;
  }
  return -1;
}
function firstJsonValueSpan(text, fromIndex = 0) {
  const objectAt = text.indexOf("{", fromIndex);
  const arrayAt = text.indexOf("[", fromIndex);
  const start = objectAt === -1 ? arrayAt : arrayAt === -1 ? objectAt : Math.min(objectAt, arrayAt);
  if (start === -1) return null;
  const openCh = text[start];
  const closeCh = openCh === "{" ? "}" : "]";
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = start; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    else if (ch === openCh) depth++;
    else if (ch === closeCh && --depth === 0) {
      return { value: text.slice(start, i + 1), start, end: i + 1 };
    }
  }
  return null;
}
function jsonSpanAtStart(text, from) {
  let pos = from;
  while (pos < text.length && /\s/.test(text[pos])) pos++;
  let fenced = false;
  if (text.startsWith("```", pos)) {
    fenced = true;
    pos += 3;
    if (text.slice(pos, pos + 4).toLowerCase() === "json") pos += 4;
    while (pos < text.length && /\s/.test(text[pos])) pos++;
  }
  if (pos >= text.length || text[pos] !== "{" && text[pos] !== "[") return null;
  const span = firstJsonValueSpan(text, pos);
  if (!span || span.start !== pos) return null;
  let end = span.end;
  if (fenced) {
    let ws = end;
    while (ws < text.length && /\s/.test(text[ws])) ws++;
    if (text.startsWith("```", ws)) end = ws + 3;
  }
  return { value: span.value, end };
}
function firstJsonValue(text) {
  return firstJsonValueSpan(text)?.value ?? null;
}
function escapeJsonControlChars(text) {
  const named = {
    "\n": "\\n",
    "\r": "\\r",
    "	": "\\t",
    "\b": "\\b",
    "\f": "\\f"
  };
  let out = "";
  let inString = false;
  let escaped = false;
  for (const ch of text) {
    if (inString) {
      if (escaped) {
        escaped = false;
        out += ch;
      } else if (ch === "\\") {
        escaped = true;
        out += ch;
      } else if (ch === '"') {
        inString = false;
        out += ch;
      } else if (named[ch]) {
        out += named[ch];
      } else if (ch < " ") {
        out += `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`;
      } else {
        out += ch;
      }
      continue;
    }
    if (ch === '"') inString = true;
    out += ch;
  }
  return out;
}
function parseJsonLoose(text) {
  const variants = [text];
  const repaired = escapeJsonControlChars(text);
  if (repaired !== text) variants.push(repaired);
  for (const variant of variants) {
    try {
      return JSON.parse(variant);
    } catch {
      const candidate = firstJsonValue(variant);
      if (candidate !== null) {
        try {
          return JSON.parse(candidate);
        } catch {
        }
      }
    }
  }
  return void 0;
}
function firstString(...values) {
  for (const value of values) {
    if (typeof value === "string" && value) return value;
  }
  return void 0;
}
function firstDefined(...values) {
  for (const value of values) {
    if (value !== void 0) return value;
  }
  return void 0;
}
function toToolCalls(value, lookup) {
  if (Array.isArray(value)) {
    return value.flatMap((entry) => toToolCalls(entry, lookup));
  }
  if (!value || typeof value !== "object") return [];
  const obj = value;
  for (const key of ["tool_calls", "calls", "invocations"]) {
    if (Array.isArray(obj[key])) {
      return obj[key].flatMap((entry) => toToolCalls(entry, lookup));
    }
  }
  const fn = obj.function;
  const fnObj = fn && typeof fn === "object" ? fn : void 0;
  const name = firstString(
    obj.name,
    obj.tool_name,
    obj.tool,
    typeof fn === "string" ? fn : void 0,
    fnObj?.name
  );
  if (!name) return [];
  const rawArgs = firstDefined(
    obj.arguments,
    obj.parameters,
    obj.args,
    obj.input,
    fnObj?.arguments,
    fnObj?.parameters
  );
  return [
    {
      id: generateToolCallId(),
      type: "function",
      function: { name, arguments: parseArgumentsToJsonString(rawArgs, lookup?.get(name)) }
    }
  ];
}
function parseArgValue(raw) {
  const trimmed = raw.trim();
  try {
    return JSON.parse(trimmed);
  } catch {
    return trimmed.length > 1 && trimmed.startsWith('"') && !trimmed.endsWith('"') ? trimmed.slice(1) : trimmed;
  }
}
var ARG_VALUE_CLOSE = "</arg_value>";
var ARG_VALUE_OPEN = "<arg_value>";
var ARG_KEY_OPEN = "<arg_key>";
var ANY_ARG_TAG = /<\/?arg_(?:key|value)>/;
var FUNCTION_NAME = /^[A-Za-z_][\w.-]*$/;
function setOwnArg(target, key, value) {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    configurable: true,
    writable: true
  });
}
var KEY_ASSIGNMENT = /^["'\s]*([A-Za-z_][\w.-]*)["'\]\s]*[:=]\s*/;
function declaredProperties(fn) {
  const properties = fn?.parameters?.properties;
  if (!properties || typeof properties !== "object") return null;
  return new Set(Object.keys(properties));
}
function parseArgKeyValueBody(text, lookup) {
  const argTag = /<\/?arg_(?:key|value)>/g;
  const firstTag = argTag.exec(text);
  if (!firstTag) return [];
  const name = text.slice(0, firstTag.index).trim();
  if (!FUNCTION_NAME.test(name)) return [];
  const declared = declaredProperties(lookup?.get(name));
  const args = {};
  let pendingKey = null;
  const cleanKey = (key) => key.trim().replace(/^"|"$/g, "");
  const takeKey = (segment) => {
    const trimmed = segment.trim();
    if (!trimmed) return;
    const assigned = KEY_ASSIGNMENT.exec(trimmed);
    if (assigned) {
      setOwnArg(args, assigned[1], parseArgValue(trimmed.slice(assigned[0].length)));
      pendingKey = null;
      return;
    }
    const gap = trimmed.search(/\s/);
    if (gap !== -1) {
      setOwnArg(args, cleanKey(trimmed.slice(0, gap)), parseArgValue(trimmed.slice(gap + 1)));
      pendingKey = null;
      return;
    }
    pendingKey = cleanKey(trimmed);
  };
  argTag.lastIndex = firstTag.index;
  for (let tag = argTag.exec(text); tag !== null; ) {
    const start = argTag.lastIndex;
    const next = argTag.exec(text);
    const segment = text.slice(start, next ? next.index : text.length);
    if (tag[0] === "<arg_value>") {
      if (pendingKey !== null) {
        const rest = text.slice(start);
        const nextKeyAt = rest.indexOf(ARG_KEY_OPEN);
        const window = nextKeyAt === -1 ? rest : rest.slice(0, nextKeyAt);
        const closes = window.split(ARG_VALUE_CLOSE).length - 1;
        const reopens = window.split(ARG_VALUE_OPEN).length - 1;
        if (reopens > 0 || closes > 1 || closes === 0 && nextKeyAt !== -1) return [];
        const close = window.indexOf(ARG_VALUE_CLOSE);
        setOwnArg(args, pendingKey, parseArgValue(close === -1 ? window : window.slice(0, close)));
        pendingKey = null;
        argTag.lastIndex = start + (close === -1 ? window.length : close);
        tag = argTag.exec(text);
        continue;
      } else {
        const assigned = KEY_ASSIGNMENT.exec(segment.trim());
        if (!assigned || !declared?.has(assigned[1])) {
        } else if (ANY_ARG_TAG.test(segment.slice(assigned[0].length))) {
          return [];
        } else {
          takeKey(segment);
        }
      }
    } else if (tag[0] === "<arg_key>" || pendingKey === null) {
      takeKey(segment);
    }
    tag = next;
  }
  if (Object.keys(args).length === 0) return [];
  return [
    {
      id: generateToolCallId(),
      type: "function",
      function: { name, arguments: parseArgumentsToJsonString(args, lookup?.get(name)) }
    }
  ];
}
var ONLY_ARG_TAGS = /^(?:<\/?arg_(?:key|value)>)+$/;
var LEADING_ARG_TAGS = /^(?:<\/?arg_(?:key|value)>)+/;
function quoteBareKeys(text) {
  const keyPattern = /([A-Za-z_][\w.-]*)(\s*:)/y;
  let out = "";
  let inString = false;
  let escaped = false;
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (inString) {
      out += ch;
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      i++;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      i++;
      continue;
    }
    keyPattern.lastIndex = i;
    const key = keyPattern.exec(text);
    if (key && /[{,[]\s*$/.test(out)) {
      out += `"${key[1]}"${key[2]}`;
      i += key[0].length;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}
function parseNameThenJsonBody(text, lookup) {
  if (!lookup || lookup.size === 0) return [];
  const body = text.trim();
  const name = [...lookup.keys()].sort((a, b) => b.length - a.length).find((candidate) => body.startsWith(candidate));
  if (!name) return [];
  const rest = body.slice(name.length).trim();
  const inner = rest.startsWith("(") ? rest.replace(/^\(/, "").replace(/\)\s*$/, "") : rest.startsWith("{") ? rest.replace(/^\{/, "").replace(/\}\s*$/, "") : null;
  if (inner === null) return [];
  const parsed = parseJsonLoose(quoteBareKeys(`{${inner}}`));
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return [];
  return [
    {
      id: generateToolCallId(),
      type: "function",
      function: {
        name,
        arguments: parseArgumentsToJsonString(parsed, lookup.get(name))
      }
    }
  ];
}
function parseLineDelimitedBody(text, lookup) {
  if (!lookup || lookup.size === 0) return [];
  const lines = text.split("\n").map((line) => line.trim()).filter(Boolean);
  while (lines.length > 0 && ONLY_ARG_TAGS.test(lines[lines.length - 1])) lines.pop();
  if (lines.length < 3) return [];
  const name = lines[0];
  const fn = lookup.get(name);
  if (!fn) return [];
  const rest = lines.slice(1);
  if (rest.length % 2 !== 0) return [];
  const properties = fn.parameters?.properties;
  if (!properties || typeof properties !== "object") return [];
  const declared = new Set(Object.keys(properties));
  const args = {};
  for (let i = 0; i < rest.length; i += 2) {
    const key = rest[i].replace(LEADING_ARG_TAGS, "");
    if (!declared.has(key)) return [];
    setOwnArg(args, key, parseArgValue(rest[i + 1]));
  }
  return [
    {
      id: generateToolCallId(),
      type: "function",
      function: { name, arguments: parseArgumentsToJsonString(args, fn) }
    }
  ];
}
function looksLikeJsonStart(text) {
  const trimmed = text.trimStart();
  if (!trimmed) return true;
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) return true;
  if (!trimmed.startsWith("`")) return false;
  if (trimmed.length < 3) return "```".startsWith(trimmed);
  if (!trimmed.startsWith("```")) return false;
  const afterTicks = trimmed.slice(3);
  const lower = afterTicks.toLowerCase();
  if ("json".startsWith(lower)) return true;
  const body = lower.startsWith("json") ? afterTicks.slice(4) : afterTicks;
  const afterWs = body.trimStart();
  if (body.length === afterWs.length) return false;
  return afterWs.length === 0 || afterWs.startsWith("{") || afterWs.startsWith("[");
}
var ToolCallStreamParser = class {
  buffer = "";
  /** The tag pair that opened the block being accumulated, if any. */
  openTag = null;
  calls = [];
  lookup = /* @__PURE__ */ new Map();
  /** Content withheld while it might still turn out to be an untagged call. */
  held = "";
  /** Once open, content streams straight through with no further inspection. */
  gateOpen;
  constructor(options = {}) {
    for (const tool of options.tools ?? []) {
      if (tool?.function?.name) this.lookup.set(tool.function.name, tool.function);
    }
    this.gateOpen = this.lookup.size === 0;
  }
  /** Feed the next decrypted text chunk. */
  push(chunk) {
    this.buffer += chunk;
    let raw = "";
    const toolCalls = [];
    for (; ; ) {
      if (!this.openTag) {
        const opened = findFirst(this.buffer, (tag) => this.buffer.indexOf(tag.open));
        if (!opened) {
          const hold = maxPartialTagSuffix(this.buffer);
          raw += this.buffer.slice(0, this.buffer.length - hold);
          this.buffer = hold ? this.buffer.slice(this.buffer.length - hold) : "";
          break;
        }
        raw += this.buffer.slice(0, opened.index);
        this.buffer = this.buffer.slice(opened.index + opened.tag.open.length);
        this.openTag = opened.tag;
      } else {
        const close = findTagOutsideJsonString(this.buffer, this.openTag.close);
        const chainedOpen = findFirst(
          this.buffer,
          (tag) => findTagOutsideJsonString(this.buffer, tag.open)
        );
        const nextOpen = chainedOpen ? chainedOpen.index : -1;
        const closesFirst = close !== -1 && (nextOpen === -1 || close <= nextOpen);
        if (!closesFirst && nextOpen === -1) break;
        const end = closesFirst ? close : nextOpen;
        const skip = closesFirst ? this.openTag.close.length : chainedOpen.tag.open.length;
        const block = this.buffer.slice(0, end);
        const consumed = this.openTag;
        this.buffer = this.buffer.slice(end + skip);
        this.openTag = closesFirst ? null : chainedOpen.tag;
        const calls = this.parseBlocks(block);
        if (calls.length > 0) {
          toolCalls.push(...calls);
          this.calls.push(...calls);
        } else {
          raw += consumed.open + block + (closesFirst ? consumed.close : "");
        }
      }
    }
    const gated = this.gate(raw, toolCalls.length > 0, false);
    return { content: gated.content, toolCalls: [...toolCalls, ...gated.toolCalls] };
  }
  /**
   * Finish the stream. Returns any trailing content still held back, plus tool
   * calls recovered from an unterminated block if the model omitted the closing
   * tag (some models stop right after the JSON).
   */
  flush() {
    const toolCalls = [];
    let content = "";
    let plainMode = false;
    let cursor = 0;
    for (; ; ) {
      let raw = "";
      let remainder = "";
      const callsBefore = toolCalls.length;
      if (plainMode && !this.openTag) {
        const opened = findFirst(this.buffer, (tag) => this.buffer.indexOf(tag.open, cursor));
        if (!opened) {
          raw = this.buffer.slice(cursor);
          this.buffer = "";
          cursor = 0;
          const gated2 = this.gate(raw, false, true);
          content += gated2.content;
          toolCalls.push(...gated2.toolCalls);
          break;
        }
        if (opened.index > cursor) {
          const gated2 = this.gate(this.buffer.slice(cursor, opened.index), false, false);
          content += gated2.content;
          toolCalls.push(...gated2.toolCalls);
        }
        this.openTag = opened.tag;
        cursor = opened.index + opened.tag.open.length;
      }
      if (this.openTag) {
        const leadingJson = jsonSpanAtStart(this.buffer, cursor);
        if (leadingJson) {
          const jsonCalls = this.parseBlocks(leadingJson.value);
          if (jsonCalls.length > 0) {
            toolCalls.push(...jsonCalls);
            this.calls.push(...jsonCalls);
            const closeAfter = this.buffer.indexOf(this.openTag.close, leadingJson.end);
            const openAfter = findFirst(
              this.buffer,
              (tag) => this.buffer.indexOf(tag.open, leadingJson.end)
            );
            const nextOpenIdx = openAfter ? openAfter.index : -1;
            let after;
            let nextOpenTag = null;
            if (closeAfter !== -1 && (nextOpenIdx === -1 || closeAfter <= nextOpenIdx)) {
              after = closeAfter + this.openTag.close.length;
            } else if (nextOpenIdx !== -1) {
              after = nextOpenIdx + openAfter.tag.open.length;
              nextOpenTag = openAfter.tag;
            } else {
              after = this.buffer.length;
            }
            if (plainMode) {
              cursor = after;
              this.openTag = nextOpenTag;
              const gatedHead = this.gate("", true, false);
              content += gatedHead.content;
              toolCalls.push(...gatedHead.toolCalls);
              if (cursor < this.buffer.length || this.openTag) continue;
              this.buffer = "";
              cursor = 0;
              const gatedEnd2 = this.gate("", false, true);
              content += gatedEnd2.content;
              toolCalls.push(...gatedEnd2.toolCalls);
              break;
            }
            remainder = nextOpenTag ? nextOpenTag.open + this.buffer.slice(after) : this.buffer.slice(after);
            this.buffer = "";
            this.openTag = null;
            cursor = 0;
            if (remainder) {
              const gatedHead = this.gate("", true, false);
              content += gatedHead.content;
              toolCalls.push(...gatedHead.toolCalls);
              const pushedTail = this.push(remainder);
              content += pushedTail.content;
              toolCalls.push(...pushedTail.toolCalls);
              if (this.openTag) plainMode = true;
              continue;
            }
            const gatedEnd = this.gate("", true, true);
            content += gatedEnd.content;
            toolCalls.push(...gatedEnd.toolCalls);
            break;
          }
        }
        const plainClose = this.buffer.indexOf(this.openTag.close, cursor);
        const chainedOpen = findFirst(this.buffer, (tag) => this.buffer.indexOf(tag.open, cursor));
        const nextOpen = chainedOpen ? chainedOpen.index : -1;
        const closesFirst = plainClose !== -1 && (nextOpen === -1 || plainClose <= nextOpen);
        const hasTerminator = closesFirst || nextOpen !== -1;
        const end = closesFirst ? plainClose : nextOpen;
        const block = hasTerminator ? this.buffer.slice(cursor, end) : this.buffer.slice(cursor);
        const calls = this.parseBlocks(block);
        if (calls.length > 0) {
          toolCalls.push(...calls);
          this.calls.push(...calls);
          if (hasTerminator) {
            if (plainMode) {
              if (closesFirst) {
                cursor = plainClose + this.openTag.close.length;
                this.openTag = null;
              } else {
                cursor = nextOpen + chainedOpen.tag.open.length;
                this.openTag = chainedOpen.tag;
              }
              const gatedHead = this.gate("", true, false);
              content += gatedHead.content;
              toolCalls.push(...gatedHead.toolCalls);
              if (cursor < this.buffer.length || this.openTag) continue;
              this.buffer = "";
              cursor = 0;
              const gatedEnd = this.gate("", false, true);
              content += gatedEnd.content;
              toolCalls.push(...gatedEnd.toolCalls);
              break;
            }
            remainder = closesFirst ? this.buffer.slice(plainClose + this.openTag.close.length) : this.buffer.slice(nextOpen);
          }
        } else if (plainMode && hasTerminator) {
          const surfaced = this.openTag.open + block + (closesFirst ? this.openTag.close : "");
          if (closesFirst) {
            cursor = plainClose + this.openTag.close.length;
            this.openTag = null;
          } else {
            cursor = nextOpen + chainedOpen.tag.open.length;
            this.openTag = chainedOpen.tag;
          }
          const doneAfter = cursor >= this.buffer.length && !this.openTag;
          const gatedRaw = this.gate(surfaced, false, doneAfter);
          content += gatedRaw.content;
          toolCalls.push(...gatedRaw.toolCalls);
          if (!doneAfter) continue;
          this.buffer = "";
          cursor = 0;
          break;
        } else {
          raw = this.openTag.open + this.buffer.slice(cursor);
        }
      } else {
        raw = this.buffer.slice(cursor);
      }
      this.buffer = "";
      this.openTag = null;
      cursor = 0;
      if (remainder) {
        const gatedHead = this.gate(raw, toolCalls.length > callsBefore, false);
        content += gatedHead.content;
        toolCalls.push(...gatedHead.toolCalls);
        const pushedTail = this.push(remainder);
        content += pushedTail.content;
        toolCalls.push(...pushedTail.toolCalls);
        if (this.openTag) plainMode = true;
        continue;
      }
      const gated = this.gate(raw, toolCalls.length > callsBefore, true);
      content += gated.content;
      toolCalls.push(...gated.toolCalls);
      break;
    }
    return { content, toolCalls };
  }
  /** Every tool call parsed so far. */
  get toolCalls() {
    return this.calls;
  }
  /** True once any tool call has been parsed (drives `finish_reason`). */
  get sawToolCall() {
    return this.calls.length > 0;
  }
  /**
   * Decide how much plain content may be released.
   *
   * A model that ignores the tag format and answers with the raw JSON payload is
   * the most common way prompt-driven tool calling fails, so content that starts
   * like JSON is withheld until it either completes into a call to a declared
   * tool or proves to be something else. Everything else opens the gate on the
   * first chunk and streams normally from then on.
   */
  gate(text, sawTaggedCall, atEnd) {
    if (this.gateOpen) return { content: text, toolCalls: [] };
    if (sawTaggedCall) {
      this.gateOpen = true;
      const content = this.held + text;
      this.held = "";
      return { content, toolCalls: [] };
    }
    this.held += text;
    const release = () => {
      this.gateOpen = true;
      const content = this.held;
      this.held = "";
      return { content, toolCalls: [] };
    };
    if (!looksLikeJsonStart(this.held)) return release();
    if (this.held.length > UNTAGGED_HOLD_LIMIT) return release();
    const trimmedStart = this.held.trimStart();
    const isFenced = trimmedStart.startsWith("```");
    let consumedEnd = this.held.length;
    let jsonCandidate = null;
    if (isFenced) {
      const openFence = /^\s*```(?:json)?\s*/i.exec(this.held);
      const bodyStart = openFence ? openFence[0].length : 0;
      const span = firstJsonValueSpan(this.held.slice(bodyStart));
      if (!span) return atEnd ? release() : { content: "", toolCalls: [] };
      jsonCandidate = span.value;
      const jsonEnd = bodyStart + span.end;
      const afterJson = this.held.slice(jsonEnd);
      const closeFence = /^\s*```/.exec(afterJson);
      if (closeFence) {
        consumedEnd = jsonEnd + closeFence[0].length;
      } else if (!atEnd && /^\s*`{0,2}$/.test(afterJson)) {
        return { content: "", toolCalls: [] };
      } else {
        consumedEnd = jsonEnd;
      }
    } else {
      const span = firstJsonValueSpan(this.held);
      if (!span) return atEnd ? release() : { content: "", toolCalls: [] };
      jsonCandidate = span.value;
      consumedEnd = span.end;
    }
    const calls = this.parseBlocks(jsonCandidate).filter(
      (call) => this.lookup.has(call.function.name)
    );
    if (calls.length === 0) return release();
    const trailing = this.held.slice(consumedEnd);
    this.gateOpen = true;
    this.held = "";
    this.calls.push(...calls);
    return { content: trailing, toolCalls: calls };
  }
  parseBlocks(block) {
    const text = stripFences(block);
    if (!text) return [];
    const value = parseJsonLoose(text);
    if (value !== void 0) {
      const calls = toToolCalls(value, this.lookup);
      if (calls.length > 0) return calls;
    }
    const tagged = parseArgKeyValueBody(text, this.lookup);
    if (tagged.length > 0) return tagged;
    const jsonBody = parseNameThenJsonBody(text, this.lookup);
    if (jsonBody.length > 0) return jsonBody;
    return parseLineDelimitedBody(text, this.lookup);
  }
};
function findFirst(text, locate) {
  let best = null;
  for (const tag of TOOL_CALL_TAGS) {
    const index = locate(tag);
    if (index !== -1 && (best === null || index < best.index)) best = { index, tag };
  }
  return best;
}
function maxPartialTagSuffix(text) {
  let longest = 0;
  for (const tag of TOOL_CALL_TAGS) {
    longest = Math.max(longest, partialTagSuffixLength(text, tag.open));
  }
  return longest;
}
function parseToolCalls(text, options = {}) {
  const parser = new ToolCallStreamParser(options);
  const a = parser.push(text);
  const b = parser.flush();
  return {
    content: a.content + b.content,
    toolCalls: [...a.toolCalls, ...b.toolCalls]
  };
}

// src/url.ts
function stripTrailingSlashes(value) {
  let end = value.length;
  while (end > 0 && value[end - 1] === "/") end--;
  return value.slice(0, end);
}

// node_modules/@noble/hashes/_u64.js
var U32_MASK64 = /* @__PURE__ */ (() => BigInt(2 ** 32 - 1))();
var _32n = /* @__PURE__ */ BigInt(32);
function fromBig(n, le = false) {
  if (le)
    return { h: Number(n & U32_MASK64), l: Number(n >> _32n & U32_MASK64) };
  return { h: Number(n >> _32n & U32_MASK64) | 0, l: Number(n & U32_MASK64) | 0 };
}
function split(lst, le = false) {
  const len = lst.length;
  let Ah = new Uint32Array(len);
  let Al = new Uint32Array(len);
  for (let i = 0; i < len; i++) {
    const { h, l } = fromBig(lst[i], le);
    [Ah[i], Al[i]] = [h, l];
  }
  return [Ah, Al];
}
var fromNumH = (n) => n / 2 ** 32 | 0;
var fromNumL = (n) => n >>> 0;
function setU64FromNum(view, byteOffset, n, isLE2) {
  const h = fromNumH(n);
  const l = fromNumL(n);
  view.setUint32(byteOffset, isLE2 ? l : h, isLE2);
  view.setUint32(byteOffset + 4, isLE2 ? h : l, isLE2);
}

// node_modules/@noble/hashes/utils.js
function isBytes2(a) {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
}
var atitle = (title) => title ? `"${title}" ` : "";
function anumber(n, title = "") {
  if (typeof n !== "number")
    throw new TypeError(atitle(title) + "expected number, got " + typeof n);
  if (!Number.isSafeInteger(n) || n < 0)
    throw new RangeError(atitle(title) + "expected integer >= 0, got " + n);
  return n;
}
function abool2(value, title = "") {
  if (typeof value !== "boolean")
    throw new TypeError(atitle(title) + "expected boolean, got type=" + typeof value);
  return value;
}
function abytes2(value, length, title = "") {
  if (isBytes2(value) && (length === void 0 || value.length === length))
    return value;
  if (length !== void 0)
    anumber(length, "length");
  const bytes = isBytes2(value);
  const ofLen = length !== void 0 ? ` of length ${length}` : "";
  const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
  const message = atitle(title) + "expected Uint8Array" + ofLen + ", got " + got;
  if (!bytes)
    throw new TypeError(message);
  throw new RangeError(message);
}
var aobject = (value, label) => {
  if (value === null || typeof value !== "object" || Array.isArray(value))
    throw new TypeError((label === "object" ? "" : `"${label}" `) + "expected object, got type=" + typeof value);
};
var aopts = (value, label) => {
  aobject(value, label);
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null)
    throw new TypeError(`"${label}" expected plain object`);
  if (Object.hasOwn(value, "__proto__"))
    throw new TypeError(`"${label}.__proto__" is not allowed`);
};
function aexists(instance, checkFinished = true) {
  if (instance.destroyed)
    throw new Error("hash was destroyed");
  if (checkFinished && instance.finished)
    throw new Error("digest() was already called");
}
function aoutput(out, instance) {
  abytes2(out, void 0, "output");
  const min = instance.outputLen;
  if (!(out.length >= min)) {
    throw new RangeError('"output" expected length >= ' + min);
  }
}
function u32(arr) {
  return new Uint32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
}
function clean(...arrays) {
  for (let i = 0; i < arrays.length; i++) {
    arrays[i].fill(0);
  }
}
function createView(arr) {
  return new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
}
function rotr(word, shift) {
  return word << 32 - shift | word >>> shift;
}
var isLE = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
function byteSwap(word) {
  return word << 24 & 4278190080 | word << 8 & 16711680 | word >>> 8 & 65280 | word >>> 24 & 255;
}
function byteSwap32(arr) {
  for (let i = 0; i < arr.length; i++) {
    arr[i] = byteSwap(arr[i]);
  }
  return arr;
}
var swap32IfBE = isLE ? (u) => u : byteSwap32;
function checkOpts(defaults, opts, title = "opts") {
  aopts(defaults, "defaults");
  if (opts !== void 0)
    aopts(opts, title);
  const merged = Object.assign(/* @__PURE__ */ Object.create(null), defaults, opts);
  return merged;
}
function createHasher(hashCons, info = {}) {
  if (typeof hashCons !== "function")
    throw new TypeError('"hashCons" expected function, got type=' + typeof hashCons);
  info = checkOpts({}, info, "info");
  const hashC = (msg, opts) => hashCons(opts).update(msg).digest();
  const tmp = hashCons(void 0);
  hashC.outputLen = tmp.outputLen;
  hashC.blockLen = tmp.blockLen;
  hashC.canXOF = tmp.canXOF;
  hashC.create = (opts) => hashCons(opts);
  Object.assign(hashC, info);
  return Object.freeze(hashC);
}
var oidNist = (suffix) => ({
  // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
  // Larger suffix values would need base-128 OID encoding and a different length byte.
  oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, suffix])
});

// node_modules/@noble/hashes/sha3.js
var _0n = BigInt(0);
var _1n = BigInt(1);
var _2n = BigInt(2);
var _7n = BigInt(7);
var _256n = BigInt(256);
var _0x71n = BigInt(113);
var SHA3_PI = [];
var SHA3_ROTL = [];
var _SHA3_IOTA = [];
for (let round = 0, R = _1n, x = 1, y = 0; round < 24; round++) {
  [x, y] = [y, (2 * x + 3 * y) % 5];
  SHA3_PI.push(2 * (5 * y + x));
  SHA3_ROTL.push((round + 1) * (round + 2) / 2 % 64);
  let t = _0n;
  for (let j = 0; j < 7; j++) {
    R = (R << _1n ^ (R >> _7n) * _0x71n) % _256n;
    if (R & _2n)
      t ^= _1n << (_1n << BigInt(j)) - _1n;
  }
  _SHA3_IOTA.push(t);
}
var IOTAS = split(_SHA3_IOTA, true);
var SHA3_IOTA_H = IOTAS[0];
var SHA3_IOTA_L = IOTAS[1];
var rotlSH = (h, l, s) => h << s | l >>> 32 - s;
var rotlSL = (h, l, s) => l << s | h >>> 32 - s;
var rotlBH = (h, l, s) => l << s - 32 | h >>> 64 - s;
var rotlBL = (h, l, s) => h << s - 32 | l >>> 64 - s;
var rotlH = (h, l, s) => s > 32 ? rotlBH(h, l, s) : rotlSH(h, l, s);
var rotlL = (h, l, s) => s > 32 ? rotlBL(h, l, s) : rotlSL(h, l, s);
var B = new Uint32Array(5 * 2);
function keccakP(s, rounds = 24) {
  if (!(s instanceof Uint32Array))
    throw new TypeError('"s" expected Uint32Array(50), got type=' + typeof s);
  if (s.length !== 50)
    throw new RangeError('"s" expected Uint32Array(50), got length=' + s.length);
  anumber(rounds, "rounds");
  if (rounds < 1 || rounds > 24)
    throw new Error('"rounds" expected integer 1..24');
  for (let round = 24 - rounds; round < 24; round++) {
    for (let x = 0; x < 10; x++)
      B[x] = s[x] ^ s[x + 10] ^ s[x + 20] ^ s[x + 30] ^ s[x + 40];
    for (let x = 0; x < 10; x += 2) {
      const idx1 = (x + 8) % 10;
      const idx0 = (x + 2) % 10;
      const B0 = B[idx0];
      const B1 = B[idx0 + 1];
      const Th = rotlH(B0, B1, 1) ^ B[idx1];
      const Tl = rotlL(B0, B1, 1) ^ B[idx1 + 1];
      for (let y = 0; y < 50; y += 10) {
        s[x + y] ^= Th;
        s[x + y + 1] ^= Tl;
      }
    }
    let curH = s[2];
    let curL = s[3];
    for (let t = 0; t < 24; t++) {
      const shift = SHA3_ROTL[t];
      const Th = rotlH(curH, curL, shift);
      const Tl = rotlL(curH, curL, shift);
      const PI = SHA3_PI[t];
      curH = s[PI];
      curL = s[PI + 1];
      s[PI] = Th;
      s[PI + 1] = Tl;
    }
    for (let y = 0; y < 50; y += 10) {
      const b0 = s[y], b1 = s[y + 1], b2 = s[y + 2], b3 = s[y + 3];
      s[y] ^= ~s[y + 2] & s[y + 4];
      s[y + 1] ^= ~s[y + 3] & s[y + 5];
      s[y + 2] ^= ~s[y + 4] & s[y + 6];
      s[y + 3] ^= ~s[y + 5] & s[y + 7];
      s[y + 4] ^= ~s[y + 6] & s[y + 8];
      s[y + 5] ^= ~s[y + 7] & s[y + 9];
      s[y + 6] ^= ~s[y + 8] & b0;
      s[y + 7] ^= ~s[y + 9] & b1;
      s[y + 8] ^= ~b0 & b2;
      s[y + 9] ^= ~b1 & b3;
    }
    s[0] ^= SHA3_IOTA_H[round];
    s[1] ^= SHA3_IOTA_L[round];
  }
  clean(B);
}
var Keccak = class _Keccak {
  state;
  pos = 0;
  posOut = 0;
  finished = false;
  state32;
  destroyed = false;
  blockLen;
  suffix;
  outputLen;
  canXOF;
  enableXOF = false;
  rounds;
  // NOTE: we accept arguments in bytes instead of bits here.
  constructor(blockLen, suffix, outputLen, enableXOF = false, rounds = 24) {
    anumber(blockLen, "blockLen");
    anumber(suffix, "suffix");
    anumber(rounds, "rounds");
    abool2(enableXOF, "enableXOF");
    this.blockLen = blockLen;
    this.suffix = suffix;
    this.outputLen = outputLen;
    this.enableXOF = enableXOF;
    this.canXOF = enableXOF;
    this.rounds = rounds;
    anumber(outputLen, "outputLen");
    if (!(0 < blockLen && blockLen < 200))
      throw new Error('"blockLen" must be 1..199');
    this.state = new Uint8Array(200);
    this.state32 = u32(this.state);
  }
  clone() {
    return this._cloneInto();
  }
  keccak() {
    swap32IfBE(this.state32);
    keccakP(this.state32, this.rounds);
    swap32IfBE(this.state32);
    this.posOut = 0;
    this.pos = 0;
  }
  update(data) {
    aexists(this);
    abytes2(data);
    const { blockLen, state, state32 } = this;
    const len = data.length;
    const canUseU32 = blockLen % 4 === 0 && data.byteOffset % 4 === 0;
    const blockLen32 = blockLen / 4;
    const data32 = canUseU32 && len >= blockLen ? u32(data) : void 0;
    for (let pos = 0; pos < len; ) {
      if (data32 !== void 0 && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
        for (let i = 0, o = pos / 4; i < blockLen32; i++)
          state32[i] ^= data32[o + i];
        pos += blockLen;
        this.pos = blockLen;
        this.keccak();
        continue;
      }
      const take = Math.min(blockLen - this.pos, len - pos);
      for (let i = 0; i < take; i++)
        state[this.pos++] ^= data[pos++];
      if (this.pos === blockLen)
        this.keccak();
    }
    return this;
  }
  finish() {
    if (this.finished)
      return;
    this.finished = true;
    const { state, suffix, pos, blockLen } = this;
    state[pos] ^= suffix;
    if ((suffix & 128) !== 0 && pos === blockLen - 1)
      this.keccak();
    state[blockLen - 1] ^= 128;
    this.keccak();
  }
  writeInto(out) {
    aexists(this, false);
    abytes2(out);
    this.finish();
    const bufferOut = this.state;
    const { blockLen } = this;
    for (let pos = 0, len = out.length; pos < len; ) {
      if (this.posOut >= blockLen)
        this.keccak();
      const take = Math.min(blockLen - this.posOut, len - pos);
      out.set(bufferOut.subarray(this.posOut, this.posOut + take), pos);
      this.posOut += take;
      pos += take;
    }
    return out;
  }
  xofInto(out) {
    if (!this.enableXOF)
      throw new Error("XOF is not enabled");
    return this.writeInto(out);
  }
  xof(bytes) {
    anumber(bytes);
    return this.xofInto(new Uint8Array(bytes));
  }
  digestInto(out) {
    aoutput(out, this);
    if (this.finished)
      throw new Error("digest() was already called");
    this.writeInto(out.length === this.outputLen ? out : out.subarray(0, this.outputLen));
    this.destroy();
  }
  digest() {
    const out = new Uint8Array(this.outputLen);
    this.digestInto(out);
    return out;
  }
  destroy() {
    this.destroyed = true;
    clean(this.state);
  }
  _cloneInto(to) {
    const { blockLen, suffix, outputLen, rounds, enableXOF } = this;
    to ||= new _Keccak(blockLen, suffix, outputLen, enableXOF, rounds);
    to.blockLen = blockLen;
    to.state32.set(this.state32);
    to.pos = this.pos;
    to.posOut = this.posOut;
    to.finished = this.finished;
    to.rounds = rounds;
    to.suffix = suffix;
    to.outputLen = outputLen;
    to.enableXOF = enableXOF;
    to.canXOF = this.canXOF;
    to.destroyed = this.destroyed;
    return to;
  }
};
var genKeccak = (suffix, blockLen, outputLen, info = {}) => createHasher(() => new Keccak(blockLen, suffix, outputLen), info);
var keccak_256 = /* @__PURE__ */ genKeccak(1, 136, 32);

// src/attestation.ts
var TDX_HEADER_LEN = 48;
var TDX_V5_BODY_HEADER_LEN = 6;
var TDX_V4_BODY_OFFSET = TDX_HEADER_LEN;
var TDX_V5_BODY_OFFSET = TDX_HEADER_LEN + TDX_V5_BODY_HEADER_LEN;
var TD_ATTRIBUTES_BODY_OFFSET = 120;
var TD_ATTRIBUTES_LEN = 8;
var REPORT_DATA_BODY_OFFSET = 520;
var REPORT_DATA_LEN = 64;
var MIN_TD10_BODY_LEN = REPORT_DATA_BODY_OFFSET + REPORT_DATA_LEN;
var MIN_TD15_BODY_LEN = 648;
var MIN_QUOTE_LEN = TDX_V4_BODY_OFFSET + MIN_TD10_BODY_LEN;
var MEASUREMENT_LAYOUT = [
  ["mrSeam", 16],
  ["mrSignerSeam", 64],
  ["mrTd", 136],
  ["mrConfigId", 184],
  ["mrOwner", 232],
  ["mrOwnerConfig", 280],
  ["rtMr0", 328],
  ["rtMr1", 376],
  ["rtMr2", 424],
  ["rtMr3", 472]
];
var TDX_TEE_TYPE = 129;
function deriveEthAddress(pubKeyHex) {
  let hex = pubKeyHex.startsWith("0x") ? pubKeyHex.slice(2) : pubKeyHex;
  if (hex.length === 128) hex = "04" + hex;
  if (hex.length !== 130 || !hex.startsWith("04")) {
    throw new Error(
      `Invalid uncompressed secp256k1 public key (got ${hex.length} hex chars)`
    );
  }
  const keyBytes = fromHex(hex.slice(2));
  const hash = keccak_256(keyBytes);
  return hash.slice(12);
}
function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}
function decodeQuote(quote) {
  const trimmed = quote.trim();
  const hexCandidate = trimmed.startsWith("0x") || trimmed.startsWith("0X") ? trimmed.slice(2) : trimmed;
  if (hexCandidate.length > 0 && hexCandidate.length % 2 === 0 && /^[0-9a-f]+$/i.test(hexCandidate)) {
    return fromHex(hexCandidate);
  }
  try {
    const compact = trimmed.replace(/\s+/g, "");
    const normalized = compact.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "=");
    const binary = atob(padded);
    return Uint8Array.from(binary, (char) => char.charCodeAt(0));
  } catch {
    throw new Error("TDX quote is neither valid hex nor base64");
  }
}
function parseTdxQuote(quote) {
  const bytes = decodeQuote(quote);
  if (bytes.length < MIN_QUOTE_LEN) {
    throw new Error(
      `TDX quote too short: ${bytes.length} bytes (need >= ${MIN_QUOTE_LEN})`
    );
  }
  const version = bytes[0] | bytes[1] << 8;
  const teeType = (bytes[4] | bytes[5] << 8 | bytes[6] << 16 | bytes[7] << 24) >>> 0;
  if (teeType !== TDX_TEE_TYPE) {
    throw new Error(
      `Not a TDX quote: teeType=0x${teeType.toString(16)} (expected 0x81)`
    );
  }
  let bodyOffset;
  if (version === 4) {
    bodyOffset = TDX_V4_BODY_OFFSET;
  } else if (version === 5) {
    const bodyType = bytes[TDX_HEADER_LEN] | bytes[TDX_HEADER_LEN + 1] << 8;
    const bodySize = (bytes[TDX_HEADER_LEN + 2] | bytes[TDX_HEADER_LEN + 3] << 8 | bytes[TDX_HEADER_LEN + 4] << 16 | bytes[TDX_HEADER_LEN + 5] << 24) >>> 0;
    const minBodyLen = bodyType === 2 ? MIN_TD10_BODY_LEN : bodyType === 3 ? MIN_TD15_BODY_LEN : null;
    if (minBodyLen === null) {
      throw new Error(`Unsupported TDX v5 quote body type: ${bodyType} (expected 2 or 3)`);
    }
    if (bodySize < minBodyLen || TDX_V5_BODY_OFFSET + bodySize > bytes.length) {
      throw new Error(
        `Invalid TDX v5 quote body size: ${bodySize} bytes (quote length ${bytes.length})`
      );
    }
    bodyOffset = TDX_V5_BODY_OFFSET;
  } else {
    throw new Error(`Unsupported TDX quote version: ${version} (expected 4 or 5)`);
  }
  if (bytes.length < bodyOffset + MIN_TD10_BODY_LEN) {
    throw new Error(
      `TDX quote too short: ${bytes.length} bytes (need >= ${bodyOffset + MIN_TD10_BODY_LEN})`
    );
  }
  return {
    bytes,
    tdAttributes: bytes.slice(
      bodyOffset + TD_ATTRIBUTES_BODY_OFFSET,
      bodyOffset + TD_ATTRIBUTES_BODY_OFFSET + TD_ATTRIBUTES_LEN
    ),
    reportData: bytes.slice(
      bodyOffset + REPORT_DATA_BODY_OFFSET,
      bodyOffset + REPORT_DATA_BODY_OFFSET + REPORT_DATA_LEN
    ),
    measurements: Object.fromEntries(
      MEASUREMENT_LAYOUT.map(([name, offset]) => [
        name,
        toHex(bytes.slice(bodyOffset + offset, bodyOffset + offset + 48))
      ])
    )
  };
}
function normalizeMeasurement(value) {
  return value.toLowerCase().replace(/^0x/, "");
}
function verifyMeasurements(actual, expected, errors) {
  let checked = 0;
  let matched = true;
  for (const [name, allowedValue] of Object.entries(expected)) {
    const rawValues = Array.isArray(allowedValue) ? allowedValue : [allowedValue];
    const allowed = rawValues.filter((v) => typeof v === "string" && v.trim().length > 0).map(normalizeMeasurement);
    checked += 1;
    if (allowed.length === 0) {
      matched = false;
      errors.push(`Invalid expected TDX measurement value: ${name}`);
      continue;
    }
    const actualValue = Object.hasOwn(actual, name) ? actual[name] : void 0;
    if (!actualValue || !allowed.includes(normalizeMeasurement(actualValue))) {
      matched = false;
      errors.push(`TDX measurement mismatch: ${name}`);
    }
  }
  if (checked === 0) {
    errors.push("Expected measurement policy is empty");
    return false;
  }
  return matched;
}
async function verifyAttestation(response, clientNonce, verifierOrOptions) {
  const options = typeof verifierOrOptions === "function" ? { dcapVerifier: verifierOrOptions } : verifierOrOptions ?? {};
  const {
    dcapVerifier,
    requireDcap = false,
    gpuVerifier,
    requireGpu = false,
    expectedMeasurements,
    expectedModelId
  } = options;
  const errors = [];
  let nonceVerified = false;
  let signingKeyBound = false;
  let debugMode = false;
  let serverTdxValid = null;
  let serverVerified = response.verified ?? null;
  let dcap;
  let dcapVerified = false;
  let measurements;
  let measurementsVerified = null;
  let gpu;
  let gpuVerified = false;
  const result = () => {
    const bindingOk = nonceVerified && signingKeyBound && !debugMode;
    return {
      nonceVerified,
      signingKeyBound,
      debugMode,
      serverTdxValid,
      serverVerified,
      dcap,
      dcapVerified,
      gpu,
      gpuVerified,
      measurements,
      measurementsVerified,
      verificationLevel: bindingOk ? dcapVerified ? measurementsVerified === true ? "measured" : "dcap" : "binding" : "none",
      errors
    };
  };
  if (clientNonce.length !== 32) {
    errors.push(`Invalid client nonce length: ${clientNonce.length} (expected 32)`);
    return result();
  }
  const clientNonceHex = toHex(clientNonce);
  if (response.nonce !== void 0 && response.nonce !== "") {
    if (typeof response.nonce !== "string" || normalizeMeasurement(response.nonce) !== clientNonceHex) {
      errors.push("Attestation response nonce does not match the requested nonce");
    }
  }
  if (expectedModelId && response.model !== expectedModelId) {
    errors.push(`Attestation model mismatch: expected ${expectedModelId}, received ${response.model || "missing"}`);
  }
  if (response.verified === false) {
    errors.push("Venice reported that server-side attestation verification failed");
  }
  const signingKey = response.signing_key || response.signing_public_key;
  if (!signingKey) {
    errors.push("No signing key in attestation response");
    return result();
  }
  if (response.server_verification) {
    const sv = response.server_verification;
    serverTdxValid = sv.tdx?.valid ?? null;
    if (sv.tdx && !sv.tdx.valid) {
      errors.push(
        `Server TDX verification failed: ${sv.tdx.error || "unknown reason"}`
      );
    }
    if (sv.tdx?.signatureValid === false) {
      errors.push("Venice reported an invalid TDX quote signature");
    }
    if (sv.tdx?.certificateChainValid === false) {
      errors.push("Venice reported an invalid TDX certificate chain");
    }
    if (sv.tdx?.attestationKeyMatch === false) {
      errors.push("Venice reported a TDX attestation-key mismatch");
    }
    if (sv.nvidia && !sv.nvidia.valid) {
      errors.push(`Venice reported failed NVIDIA attestation: ${sv.nvidia.error || "unknown reason"}`);
    }
  }
  if (!response.intel_quote) {
    errors.push("No intel_quote in attestation response \u2014 cannot verify client-side");
    return result();
  }
  let reportData;
  let tdAttributes;
  let quoteBytes;
  try {
    ({ bytes: quoteBytes, reportData, tdAttributes, measurements } = parseTdxQuote(response.intel_quote));
  } catch (e) {
    errors.push(`Failed to parse TDX quote: ${e.message}`);
    return result();
  }
  debugMode = (tdAttributes[0] & 1) !== 0;
  if (debugMode) {
    errors.push("TEE is running in DEBUG mode \u2014 attestation cannot be trusted");
  }
  const nonceInReport = reportData.slice(32, 64);
  if (constantTimeEqual(nonceInReport, clientNonce)) {
    nonceVerified = true;
  } else {
    const hashInput = new ArrayBuffer(clientNonce.byteLength);
    new Uint8Array(hashInput).set(clientNonce);
    const hashedNonce = new Uint8Array(
      await crypto.subtle.digest("SHA-256", hashInput)
    );
    if (constantTimeEqual(nonceInReport, hashedNonce)) {
      nonceVerified = true;
    } else {
      errors.push(
        "Nonce verification failed: client nonce not found in REPORTDATA"
      );
    }
  }
  try {
    const expectedAddress = deriveEthAddress(signingKey);
    const addressInReport = reportData.slice(0, 20);
    signingKeyBound = constantTimeEqual(addressInReport, expectedAddress);
    if (!signingKeyBound) {
      errors.push(
        "Signing key not bound to TEE: Ethereum address mismatch in REPORTDATA"
      );
    }
    if (response.signing_address !== void 0) {
      const expectedHex = toHex(expectedAddress);
      if (typeof response.signing_address !== "string" || normalizeMeasurement(response.signing_address.trim()) !== expectedHex) {
        signingKeyBound = false;
        errors.push(
          "Attestation signing_address does not match the Ethereum address derived from signing_key"
        );
      }
    }
  } catch (e) {
    errors.push(
      `Failed to verify signing key binding: ${e.message}`
    );
  }
  if (response.server_verification?.signingAddressBinding) {
    const sab = response.server_verification.signingAddressBinding;
    if (signingKeyBound !== sab.bound) {
      errors.push(
        `Signing key binding inconsistency: client=${signingKeyBound}, server=${sab.bound}`
      );
    }
  }
  if (response.server_verification?.nonceBinding) {
    const nb = response.server_verification.nonceBinding;
    if (nonceVerified !== nb.bound) {
      errors.push(
        `Nonce binding inconsistency: client=${nonceVerified}, server=${nb.bound}`
      );
    }
  }
  if (expectedMeasurements) {
    measurementsVerified = verifyMeasurements(measurements, expectedMeasurements, errors);
  }
  if (dcapVerifier) {
    try {
      dcap = await dcapVerifier(quoteBytes);
      const status = dcap.status;
      const acceptedStatuses = /* @__PURE__ */ new Set([
        "UpToDate",
        "SWHardeningNeeded",
        "ConfigurationNeeded",
        "ConfigurationAndSWHardeningNeeded"
      ]);
      if (acceptedStatuses.has(status)) {
        dcapVerified = true;
      } else {
        errors.push(`DCAP verification: unacceptable TCB status ${status || "Unknown"}`);
      }
    } catch (e) {
      errors.push(`DCAP verification failed: ${e.message}`);
    }
  }
  if (gpuVerifier && response.nvidia_payload) {
    const errorsBeforeGpu = errors.length;
    try {
      gpu = await gpuVerifier(response.nvidia_payload);
      if (!gpu.overallResult) {
        errors.push("NVIDIA did not vouch for the GPU evidence (overall attestation result false)");
      }
      if (gpu.eatNonce === null) {
        errors.push("NVIDIA attestation token carries no eat_nonce to bind it to this request");
      } else if (normalizeMeasurement(gpu.eatNonce) !== clientNonceHex) {
        errors.push(
          "NVIDIA attestation token eat_nonce does not match the nonce sent \u2014 the GPU evidence describes some other request"
        );
      }
      for (const [name, claims] of Object.entries(gpu.gpus)) {
        if (claims.debugStatus !== "disabled") {
          errors.push(
            `GPU ${name} did not assert debug mode disabled (dbgstat=${claims.debugStatus ?? "missing"})`
          );
        }
        if (claims.secureBoot !== true) {
          errors.push(
            `GPU ${name} did not assert secure boot enabled (secboot=${claims.secureBoot ?? "missing"})`
          );
        }
        if (claims.measurementResult !== "success") {
          errors.push(
            `GPU ${name} did not assert measurements matched NVIDIA's reference values (measres=${claims.measurementResult ?? "missing"})`
          );
        }
        if (claims.reportNonceMatch !== true) {
          errors.push(
            `GPU ${name} did not assert that its attestation report echoed the submitted nonce (nonce-match=${claims.reportNonceMatch ?? "missing"})`
          );
        }
        if (claims.eatNonce === null) {
          errors.push(`GPU ${name} token carries no eat_nonce to bind it to this request`);
        } else if (normalizeMeasurement(claims.eatNonce) !== clientNonceHex) {
          errors.push(`GPU ${name} token eat_nonce does not match the nonce sent`);
        }
      }
      if (Object.keys(gpu.gpus).length === 0) {
        errors.push("NVIDIA returned no per-GPU claims to check");
      }
      gpuVerified = errors.length === errorsBeforeGpu;
    } catch (e) {
      errors.push(`GPU attestation failed: ${e.message}`);
    }
  }
  if (requireGpu && !gpuVerified) {
    if (!gpuVerifier) {
      errors.push("GPU attestation is required but no gpuVerifier was provided");
    } else if (!response.nvidia_payload) {
      errors.push("GPU attestation is required but the response carried no GPU evidence");
    } else {
      errors.push("GPU attestation did not complete successfully");
    }
  }
  if (requireDcap && !dcapVerified) {
    errors.push(dcapVerifier ? "Full DCAP verification did not complete successfully" : "Full DCAP verification is required but no dcapVerifier was provided");
  }
  if (measurementsVerified === true && !dcapVerified) {
    errors.push("Measurement allowlist requires successful DCAP verification of the quote");
  }
  return result();
}

// node_modules/@noble/hashes/_md.js
function Chi(a, b, c) {
  return a & b ^ ~a & c;
}
function Maj(a, b, c) {
  return a & b ^ a & c ^ b & c;
}
var HashMD = class {
  blockLen;
  outputLen;
  canXOF = false;
  padOffset;
  isLE;
  // For partial updates less than block size
  buffer;
  view;
  finished = false;
  length = 0;
  pos = 0;
  destroyed = false;
  constructor(blockLen, outputLen, padOffset, isLE2) {
    this.blockLen = blockLen;
    this.outputLen = outputLen;
    this.padOffset = padOffset;
    this.isLE = isLE2;
    this.buffer = new Uint8Array(blockLen);
    this.view = createView(this.buffer);
  }
  update(data) {
    aexists(this);
    abytes2(data);
    const { view, buffer, blockLen } = this;
    const len = data.length;
    let processed = false;
    for (let pos = 0; pos < len; ) {
      const take = Math.min(blockLen - this.pos, len - pos);
      if (take === blockLen) {
        const dataView = createView(data);
        for (; blockLen <= len - pos; pos += blockLen)
          this.process(dataView, pos);
        processed = true;
        continue;
      }
      buffer.set(pos === 0 && take === len ? data : data.subarray(pos, pos + take), this.pos);
      this.pos += take;
      pos += take;
      if (this.pos === blockLen) {
        this.process(view, 0);
        this.pos = 0;
        processed = true;
      }
    }
    this.length += data.length;
    if (processed)
      this.roundClean();
    return this;
  }
  digestInto(out) {
    aexists(this);
    aoutput(out, this);
    this.finished = true;
    const { buffer, view, blockLen, isLE: isLE2 } = this;
    let { pos } = this;
    buffer[pos++] = 128;
    buffer.fill(0, pos);
    if (this.padOffset > blockLen - pos) {
      this.process(view, 0);
      buffer.fill(0);
    }
    setU64FromNum(view, blockLen - 8, this.length * 8, isLE2);
    this.process(view, 0);
    this.roundClean();
    const oview = out === buffer ? view : createView(out);
    const len = this.outputLen;
    const outLen = len / 4;
    const state = this.get();
    if (len % 4 || outLen > state.length)
      throw new Error("invalid outputLen");
    for (let i = 0; i < outLen; i++)
      oview.setUint32(4 * i, state[i], isLE2);
  }
  digest() {
    const { buffer, outputLen } = this;
    this.digestInto(buffer);
    const res = buffer.slice(0, outputLen);
    this.destroy();
    return res;
  }
  _cloneIntoMeta(to) {
    const { buffer, length, finished, destroyed, pos } = this;
    to.destroyed = destroyed;
    to.finished = finished;
    to.length = length;
    to.pos = pos;
    if (pos)
      to.buffer.set(buffer);
    return to;
  }
  clone() {
    return this._cloneInto();
  }
};
var SHA256_IV = /* @__PURE__ */ Uint32Array.from([
  1779033703,
  3144134277,
  1013904242,
  2773480762,
  1359893119,
  2600822924,
  528734635,
  1541459225
]);

// node_modules/@noble/hashes/sha2.js
var SHA256_K = /* @__PURE__ */ Uint32Array.from([
  1116352408,
  1899447441,
  3049323471,
  3921009573,
  961987163,
  1508970993,
  2453635748,
  2870763221,
  3624381080,
  310598401,
  607225278,
  1426881987,
  1925078388,
  2162078206,
  2614888103,
  3248222580,
  3835390401,
  4022224774,
  264347078,
  604807628,
  770255983,
  1249150122,
  1555081692,
  1996064986,
  2554220882,
  2821834349,
  2952996808,
  3210313671,
  3336571891,
  3584528711,
  113926993,
  338241895,
  666307205,
  773529912,
  1294757372,
  1396182291,
  1695183700,
  1986661051,
  2177026350,
  2456956037,
  2730485921,
  2820302411,
  3259730800,
  3345764771,
  3516065817,
  3600352804,
  4094571909,
  275423344,
  430227734,
  506948616,
  659060556,
  883997877,
  958139571,
  1322822218,
  1537002063,
  1747873779,
  1955562222,
  2024104815,
  2227730452,
  2361852424,
  2428436474,
  2756734187,
  3204031479,
  3329325298
]);
var SHA256_W = /* @__PURE__ */ new Uint32Array(64);
var SHA2_32B = class extends HashMD {
  // We cannot use array here since array allows indexing by variable
  // which means optimizer/compiler cannot use registers.
  // Numeric initializers matter: starting the fields as `undefined` changes
  // V8's field representation and makes sha256 3x slower (measured).
  A = 0;
  B = 0;
  C = 0;
  D = 0;
  E = 0;
  F = 0;
  G = 0;
  H = 0;
  constructor(outputLen, IV) {
    super(64, outputLen, 8, false);
    this.A = IV[0] | 0;
    this.B = IV[1] | 0;
    this.C = IV[2] | 0;
    this.D = IV[3] | 0;
    this.E = IV[4] | 0;
    this.F = IV[5] | 0;
    this.G = IV[6] | 0;
    this.H = IV[7] | 0;
  }
  get() {
    const { A, B: B2, C, D, E, F, G: G2, H } = this;
    return [A, B2, C, D, E, F, G2, H];
  }
  // prettier-ignore
  set(A, B2, C, D, E, F, G2, H) {
    this.A = A | 0;
    this.B = B2 | 0;
    this.C = C | 0;
    this.D = D | 0;
    this.E = E | 0;
    this.F = F | 0;
    this.G = G2 | 0;
    this.H = H | 0;
  }
  _cloneInto(to) {
    (to ||= new this.constructor()).set(...this.get());
    return this._cloneIntoMeta(to);
  }
  process(view, offset) {
    for (let i = 0; i < 16; i++, offset += 4)
      SHA256_W[i] = view.getUint32(offset, false);
    for (let i = 16; i < 64; i++) {
      const W15 = SHA256_W[i - 15];
      const W2 = SHA256_W[i - 2];
      const s0 = rotr(W15, 7) ^ rotr(W15, 18) ^ W15 >>> 3;
      const s1 = rotr(W2, 17) ^ rotr(W2, 19) ^ W2 >>> 10;
      SHA256_W[i] = s1 + SHA256_W[i - 7] + s0 + SHA256_W[i - 16] | 0;
    }
    let { A, B: B2, C, D, E, F, G: G2, H } = this;
    for (let i = 0; i < 64; i++) {
      const sigma1 = rotr(E, 6) ^ rotr(E, 11) ^ rotr(E, 25);
      const T1 = H + sigma1 + Chi(E, F, G2) + SHA256_K[i] + SHA256_W[i] | 0;
      const sigma0 = rotr(A, 2) ^ rotr(A, 13) ^ rotr(A, 22);
      const T2 = sigma0 + Maj(A, B2, C) | 0;
      H = G2;
      G2 = F;
      F = E;
      E = D + T1 | 0;
      D = C;
      C = B2;
      B2 = A;
      A = T1 + T2 | 0;
    }
    A = A + this.A | 0;
    B2 = B2 + this.B | 0;
    C = C + this.C | 0;
    D = D + this.D | 0;
    E = E + this.E | 0;
    F = F + this.F | 0;
    G2 = G2 + this.G | 0;
    H = H + this.H | 0;
    this.set(A, B2, C, D, E, F, G2, H);
  }
  roundClean() {
    clean(SHA256_W);
  }
  destroy() {
    this.destroyed = true;
    this.set(0, 0, 0, 0, 0, 0, 0, 0);
    clean(this.buffer);
  }
};
var _SHA256 = class extends SHA2_32B {
  constructor() {
    super(32, SHA256_IV);
  }
};
var sha256 = /* @__PURE__ */ createHasher(
  () => new _SHA256(),
  /* @__PURE__ */ oidNist(1)
);

// src/receipt.ts
var BODY_BINDING_CHECKS = [
  "request_body_hash_matches",
  "response_body_hash_matches"
];
function jcsStringify(value) {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isInteger(value)) {
      throw new TypeError(`JCS: ACI restricts numbers to integers, got ${value}`);
    }
    return Object.is(value, -0) ? "0" : String(value);
  }
  if (typeof value !== "object") {
    throw new TypeError(`JCS: unsupported type ${typeof value}`);
  }
  if (Array.isArray(value)) return `[${value.map((item) => jcsStringify(item)).join(",")}]`;
  const entries = Object.keys(value).filter((key) => value[key] !== void 0).sort().map((key) => `${JSON.stringify(key)}:${jcsStringify(value[key])}`);
  return `{${entries.join(",")}}`;
}
function sha256Prefixed(text) {
  return hashReceiptBody(text);
}
function hashReceiptBody(body) {
  if (typeof body !== "string" && !(body instanceof Uint8Array)) {
    throw new TypeError("Receipt body must be a string or Uint8Array");
  }
  const bytes = typeof body === "string" ? new TextEncoder().encode(body) : body;
  return `sha256:${toHex(sha256(bytes))}`;
}
function computeWorkloadId(publicKey) {
  return sha256Prefixed(
    jcsStringify({ algo: publicKey.algo, public_key: publicKey.public_key })
  );
}
function computeWorkloadKeysetDigest(keyset) {
  return sha256Prefixed(jcsStringify(keyset));
}
function receiptSigningBytes(receipt) {
  const { value: _omitted, ...signatureWithoutValue } = receipt.signature;
  const forSigning = {
    ...receipt,
    signature: signatureWithoutValue
  };
  return new TextEncoder().encode(jcsStringify(forSigning));
}
function fromHexBytes(hex) {
  const clean2 = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean2.length === 0 || clean2.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(clean2)) {
    throw new TypeError("Expected non-empty, even-length hexadecimal bytes");
  }
  const out = new Uint8Array(clean2.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean2.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
async function verifyEd25519(publicKey, signature, message) {
  const key = await crypto.subtle.importKey("raw", publicKey, "Ed25519", false, [
    "verify"
  ]);
  return crypto.subtle.verify(
    "Ed25519",
    key,
    signature,
    message
  );
}
function recoverReceiptSigner(text, signatureHex) {
  const clean2 = signatureHex.startsWith("0x") ? signatureHex.slice(2) : signatureHex;
  if (clean2.length !== 130 || !/^[0-9a-f]+$/i.test(clean2)) {
    throw new TypeError("Receipt signature must be 65 recoverable bytes of hex");
  }
  let recovery = Number.parseInt(clean2.slice(128, 130), 16);
  if (recovery === 27 || recovery === 28) recovery -= 27;
  if (recovery !== 0 && recovery !== 1) {
    throw new TypeError(`Unsupported recovery id ${clean2.slice(128, 130)}`);
  }
  const message = new TextEncoder().encode(text);
  const prefix = new TextEncoder().encode(`Ethereum Signed Message:
${message.length}`);
  const digest = keccak_256(new Uint8Array([...prefix, ...message]));
  const signature = new Signature(
    BigInt(`0x${clean2.slice(0, 64)}`),
    BigInt(`0x${clean2.slice(64, 128)}`),
    recovery
  );
  const publicKey = recoverPublicKey(signature.toBytes("recovered"), digest, {
    prehash: false,
    isCompressed: false
  });
  return `0x${toHex(deriveEthAddress(toHex(publicKey)))}`;
}
function signedTextForReceipt(receipt, responseHashField) {
  const request = exactlyOneEvent(receipt, "request.received")?.body_hash;
  const response = exactlyOneEvent(receipt, "response.returned")?.[responseHashField];
  if (typeof request !== "string" || typeof response !== "string") return null;
  const strip = (hash) => hash.replace(/^sha256:/, "");
  return `${strip(request)}:${strip(response)}`;
}
function exactlyOneEvent(receipt, type) {
  const matches = receipt.event_log.filter(
    (event) => event && typeof event === "object" && event.type === type
  );
  return matches.length === 1 ? matches[0] : void 0;
}
function isReceiptBody(value) {
  return typeof value === "string" || value instanceof Uint8Array;
}
function normalizeEthAddress(address) {
  const clean2 = address.trim().toLowerCase().replace(/^0x/, "");
  return `0x${clean2}`;
}
function resolveAttestedAddress(attestation) {
  const rawAddress = attestation.signing_address;
  const normalizedRaw = typeof rawAddress === "string" && rawAddress.trim().length > 0 ? normalizeEthAddress(rawAddress) : void 0;
  const signingKey = attestation.signing_key || attestation.signing_public_key;
  if (signingKey !== void 0) {
    if (typeof signingKey !== "string") {
      return { error: "attestation signing_key is not a string" };
    }
    let derived;
    try {
      derived = `0x${toHex(deriveEthAddress(signingKey))}`;
    } catch (error) {
      return {
        error: `failed to derive attested signing address from signing_key: ${error instanceof Error ? error.message : String(error)}`
      };
    }
    if (normalizedRaw !== void 0 && normalizedRaw !== derived) {
      return {
        error: `attestation signing_address ${normalizedRaw} does not match signing_key address ${derived}`
      };
    }
    return { address: derived };
  }
  return { address: normalizedRaw };
}
async function verifyReceipt(signatureResponse, attestation, options) {
  const checks = [];
  const add = (name, ok, detail) => {
    checks.push(detail === void 0 ? { name, ok } : { name, ok, detail });
  };
  const receipt = signatureResponse?.receipt;
  if (!receipt || !receipt.signature || !Array.isArray(receipt.event_log)) {
    add("receipt_present", false, "signature response carried no complete receipt");
    return { verified: false, checks };
  }
  if (!options || typeof options !== "object") {
    add("verification_context_present", false, "trust anchor and request/response context required");
    return { verified: false, checks };
  }
  const { trustAnchor, requestId, requestBody, responseBody, responseHashField } = options;
  const contextComplete = Boolean(
    trustAnchor?.workloadId && trustAnchor?.workloadKeysetDigest && requestId && isReceiptBody(requestBody) && isReceiptBody(responseBody) && (responseHashField === "wire_hash" || responseHashField === "cleartext_hash")
  );
  add(
    "verification_context_present",
    contextComplete,
    contextComplete ? void 0 : "trustAnchor, requestId, requestBody, responseBody, and responseHashField are required"
  );
  if (!contextComplete) return { verified: false, checks };
  const unsupportedVersions = [
    receipt.api_version === "aci/1" ? void 0 : `receipt "${receipt.api_version}"`,
    signatureResponse.api_version === void 0 || signatureResponse.api_version === "aci/1" ? void 0 : `signature response "${signatureResponse.api_version}"`,
    attestation?.api_version === void 0 || attestation.api_version === "aci/1" ? void 0 : `attestation "${attestation.api_version}"`
  ].filter((value) => value !== void 0);
  add(
    "api_version_supported",
    unsupportedVersions.length === 0,
    unsupportedVersions.length === 0 ? void 0 : `unsupported api_version: ${unsupportedVersions.join(", ")}`
  );
  const keyset = attestation?.attestation?.workload_keyset;
  if (!keyset) {
    add("keyset_present", false, "attestation carried no workload_keyset");
    return { verified: false, checks };
  }
  const identityKey = keyset.workload_identity?.public_key;
  const signingKeys = keyset.receipt_signing_keys;
  const keysetShapeValid = Boolean(
    identityKey && typeof identityKey.algo === "string" && typeof identityKey.public_key === "string" && Array.isArray(signingKeys) && signingKeys.every(
      (key) => key && typeof key === "object" && typeof key.key_id === "string" && typeof key.algo === "string" && typeof key.public_key === "string"
    )
  );
  if (!keysetShapeValid) {
    add("keyset_well_formed", false, "workload identity or receipt signing keys are malformed");
    return { verified: false, checks };
  }
  let keysetDigest;
  let workloadId;
  try {
    keysetDigest = computeWorkloadKeysetDigest(keyset);
    workloadId = computeWorkloadId(identityKey);
  } catch (error) {
    add(
      "keyset_well_formed",
      false,
      `invalid workload keyset: ${error instanceof Error ? error.message : String(error)}`
    );
    return { verified: false, checks };
  }
  add("keyset_well_formed", true);
  add(
    "keyset_digest_matches_trust_anchor",
    keysetDigest === trustAnchor.workloadKeysetDigest,
    keysetDigest === trustAnchor.workloadKeysetDigest ? void 0 : `computed ${keysetDigest}, trusted ${trustAnchor.workloadKeysetDigest}`
  );
  add(
    "attestation_keyset_digest_matches_trust_anchor",
    attestation.workload_keyset_digest === trustAnchor.workloadKeysetDigest,
    attestation.workload_keyset_digest === trustAnchor.workloadKeysetDigest ? void 0 : `attestation says ${attestation.workload_keyset_digest ?? "missing"}`
  );
  add(
    "receipt_keyset_digest_matches_trust_anchor",
    receipt.workload_keyset_digest === trustAnchor.workloadKeysetDigest,
    receipt.workload_keyset_digest === trustAnchor.workloadKeysetDigest ? void 0 : `receipt says ${receipt.workload_keyset_digest}`
  );
  add(
    "workload_id_matches_trust_anchor",
    workloadId === trustAnchor.workloadId && attestation.workload_id === trustAnchor.workloadId && receipt.workload_id === trustAnchor.workloadId,
    workloadId === trustAnchor.workloadId && attestation.workload_id === trustAnchor.workloadId && receipt.workload_id === trustAnchor.workloadId ? void 0 : `computed ${workloadId}, attestation ${attestation.workload_id ?? "missing"}, receipt ${receipt.workload_id ?? "missing"}, trusted ${trustAnchor.workloadId}`
  );
  const entry = signingKeys.find(
    (key) => key.key_id === receipt.signature.key_id
  );
  add(
    "key_in_trusted_keyset",
    Boolean(entry),
    entry ? void 0 : `key_id "${receipt.signature.key_id}" is not in receipt_signing_keys`
  );
  if (entry) {
    const algoMatches = entry.algo === receipt.signature.algo;
    add(
      "key_algo_matches",
      algoMatches,
      algoMatches ? void 0 : `receipt says ${receipt.signature.algo}, keyset says ${entry.algo}`
    );
    if (algoMatches && entry.algo === "ed25519") {
      try {
        const ok = await verifyEd25519(
          fromHexBytes(entry.public_key),
          fromHexBytes(receipt.signature.value),
          receiptSigningBytes(receipt)
        );
        add("receipt_signature", ok, ok ? void 0 : "Ed25519 verification failed");
      } catch (error) {
        add(
          "receipt_signature",
          false,
          `Ed25519 unavailable or input rejected: ${error instanceof Error ? error.message : String(error)}`
        );
      }
    } else if (algoMatches) {
      add("receipt_signature", false, `unsupported receipt signing algorithm "${entry.algo}"`);
    }
  }
  add(
    "chat_id_matches_request",
    receipt.chat_id === requestId,
    receipt.chat_id === requestId ? void 0 : `receipt is for ${receipt.chat_id}, expected ${requestId}`
  );
  const requestEvent = exactlyOneEvent(receipt, "request.received");
  const requestHash = hashReceiptBody(requestBody);
  add(
    "request_body_hash_matches",
    requestEvent?.body_hash === requestHash,
    requestEvent?.body_hash === requestHash ? void 0 : `computed ${requestHash}, receipt says ${requestEvent?.body_hash ?? "missing or ambiguous event"}`
  );
  const responseEvent = exactlyOneEvent(receipt, "response.returned");
  const responseHash = hashReceiptBody(responseBody);
  const receiptResponseHash = responseEvent?.[responseHashField];
  add(
    "response_body_hash_matches",
    receiptResponseHash === responseHash,
    receiptResponseHash === responseHash ? void 0 : `computed ${responseHash}, receipt ${responseHashField} says ${typeof receiptResponseHash === "string" ? receiptResponseHash : "missing or ambiguous event"}`
  );
  const rawAttestationAddress = attestation.signing_address;
  const rawSignatureAddress = signatureResponse.signing_address;
  const resolvedAttestation = resolveAttestedAddress(attestation);
  const attestationAddress = resolvedAttestation.address;
  const signatureAddress = typeof rawSignatureAddress === "string" && rawSignatureAddress.trim().length > 0 ? normalizeEthAddress(rawSignatureAddress) : void 0;
  if (resolvedAttestation.error || rawAttestationAddress !== void 0 || rawSignatureAddress !== void 0) {
    const crossCheckOk = Boolean(
      !resolvedAttestation.error && attestationAddress && signatureAddress && attestationAddress === signatureAddress
    );
    add(
      "signing_address_cross_check",
      crossCheckOk,
      crossCheckOk ? void 0 : resolvedAttestation.error ?? `${signatureAddress ?? "missing"} vs attestation ${attestationAddress ?? "missing"}`
    );
  }
  const signedText = signatureResponse.text;
  const topLevelSignature = signatureResponse.signature;
  if (signedText !== void 0 || topLevelSignature !== void 0) {
    const complete = typeof signedText === "string" && typeof topLevelSignature === "string";
    add(
      "top_level_signature_complete",
      complete,
      complete ? void 0 : "top-level receipt signature requires both text and signature strings"
    );
    if (!complete) {
      return { verified: false, checks };
    }
    const expectedText = signedTextForReceipt(receipt, responseHashField);
    add(
      "signed_text_matches_receipt_hashes",
      expectedText !== null && expectedText === signedText,
      expectedText === null ? "receipt has no unambiguous request/response hash pair to compare" : expectedText === signedText ? void 0 : `signature covers "${signedText}", receipt hashes give "${expectedText}"`
    );
    if (resolvedAttestation.error) {
      add("signature_recovers_to_attested_key", false, resolvedAttestation.error);
    } else if (!attestationAddress) {
      add(
        "signature_recovers_to_attested_key",
        false,
        "attestation carried no signing address to compare with the recovered signer"
      );
    } else {
      try {
        const recovered = recoverReceiptSigner(signedText, topLevelSignature).toLowerCase();
        add(
          "signature_recovers_to_attested_key",
          recovered === attestationAddress,
          recovered === attestationAddress ? void 0 : `recovered ${recovered}, attestation binds ${attestationAddress}`
        );
      } catch (error) {
        add(
          "signature_recovers_to_attested_key",
          false,
          error instanceof Error ? error.message : String(error)
        );
      }
    }
  }
  return { verified: checks.length > 0 && checks.every((check) => check.ok), checks };
}

// src/aci.ts
var ACI_REPORT_DATA_PURPOSE = "aci.report_data.v1";
var ACI_KEYSET_ENDORSEMENT_PURPOSE = "aci.keyset.endorsement.v1";
var ACI_ATTESTATION_PATH = "/v1/aci/attestation";
function aciReportDataStatement(workloadId, workloadKeysetDigest, nonce) {
  return new TextEncoder().encode(
    jcsStringify({
      purpose: ACI_REPORT_DATA_PURPOSE,
      workload_id: workloadId,
      workload_keyset_digest: workloadKeysetDigest,
      nonce
    })
  );
}
function aciReportData(workloadId, workloadKeysetDigest, nonce) {
  return sha256(aciReportDataStatement(workloadId, workloadKeysetDigest, nonce));
}
function aciKeysetEndorsementPayload(workloadKeysetDigest) {
  return new TextEncoder().encode(
    jcsStringify({
      purpose: ACI_KEYSET_ENDORSEMENT_PURPOSE,
      workload_keyset_digest: workloadKeysetDigest
    })
  );
}
function constantTimeEqual2(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
async function fetchAciAttestation(baseUrl, nonce, fetchImpl = fetch) {
  const url = `${stripTrailingSlashes(baseUrl)}${ACI_ATTESTATION_PATH}?nonce=${encodeURIComponent(nonce)}`;
  const res = await fetchImpl(url);
  if (!res.ok) {
    throw new Error(`ACI attestation fetch failed (${res.status}) from ${baseUrl}`);
  }
  return await res.json();
}
function generateAciNonce() {
  return toHex(crypto.getRandomValues(new Uint8Array(32)));
}
async function verifyAciAttestation(report, nonce, options = {}) {
  return runAciChecks(report, nonce, options);
}
async function verifyRelayedAciAttestation(report, options = {}) {
  const result = await runAciChecks(report, void 0, options);
  return { ...result, anchor: null };
}
async function runAciChecks(report, nonce, options = {}) {
  const {
    dcapVerifier,
    requireDcap = true,
    expectedMeasurements,
    clockSkewSeconds = 60,
    now = () => Math.floor(Date.now() / 1e3)
  } = options;
  const checks = [];
  const add = (name, ok, detail) => {
    checks.push(detail === void 0 ? { name, ok } : { name, ok, detail });
  };
  let measurements;
  let dcap;
  const attestation = report?.attestation;
  const keyset = attestation?.workload_keyset;
  const quote = attestation?.evidence?.quote;
  const workloadId = report?.workload_id;
  const keysetDigest = report?.workload_keyset_digest;
  const rawStaleAfter = attestation?.freshness?.stale_after;
  const staleAfter = typeof rawStaleAfter === "number" && Number.isFinite(rawStaleAfter) ? rawStaleAfter : null;
  const sourceCommit = typeof attestation?.source_provenance?.repo_commit === "string" ? attestation.source_provenance.repo_commit : null;
  let nonceBound = false;
  const fail = () => ({
    verified: false,
    nonceBound,
    anchor: null,
    checks,
    measurements,
    dcap,
    staleAfter,
    sourceCommit
  });
  if (!keyset || !quote || !workloadId || !keysetDigest) {
    add(
      "report_well_formed",
      false,
      "report needs workload_id, workload_keyset_digest, attestation.workload_keyset and evidence.quote"
    );
    return fail();
  }
  add("report_well_formed", true);
  add(
    "api_version_supported",
    report.api_version === void 0 || report.api_version === "aci/1",
    report.api_version === void 0 || report.api_version === "aci/1" ? void 0 : `unsupported api_version "${report.api_version}"`
  );
  const identityKey = keyset.workload_identity?.public_key;
  if (!identityKey || typeof identityKey.algo !== "string" || typeof identityKey.public_key !== "string") {
    add("keyset_recomputes", false, "workload_keyset is missing a valid workload_identity.public_key");
    return fail();
  }
  let computedDigest;
  let computedWorkloadId;
  try {
    computedDigest = computeWorkloadKeysetDigest(keyset);
    computedWorkloadId = computeWorkloadId(identityKey);
  } catch (error) {
    add(
      "keyset_recomputes",
      false,
      `could not canonicalize keyset: ${error instanceof Error ? error.message : String(error)}`
    );
    return fail();
  }
  add(
    "keyset_digest_recomputes",
    computedDigest === keysetDigest,
    computedDigest === keysetDigest ? void 0 : `computed ${computedDigest}, report says ${keysetDigest}`
  );
  add(
    "workload_id_recomputes",
    computedWorkloadId === workloadId,
    computedWorkloadId === workloadId ? void 0 : `computed ${computedWorkloadId}, report says ${workloadId}`
  );
  let reportData;
  let tdAttributes;
  let quoteBytes;
  try {
    ({ bytes: quoteBytes, reportData, tdAttributes, measurements } = parseTdxQuote(quote));
  } catch (error) {
    add("quote_parsed", false, error instanceof Error ? error.message : String(error));
    return fail();
  }
  add("quote_parsed", true);
  const debugMode = (tdAttributes[0] & 1) !== 0;
  add(
    "debug_mode_disabled",
    !debugMode,
    debugMode ? "TD is running in DEBUG mode \u2014 its measurements mean nothing" : void 0
  );
  if (nonce !== void 0) {
    if (typeof nonce !== "string" || nonce.length === 0) {
      add(
        "report_data_binds_keyset_and_nonce",
        false,
        "verification nonce must be a non-empty string"
      );
    } else {
      const expectedReportData = aciReportData(workloadId, keysetDigest, nonce);
      nonceBound = constantTimeEqual2(reportData.slice(0, 32), expectedReportData);
      add(
        "report_data_binds_keyset_and_nonce",
        nonceBound,
        nonceBound ? void 0 : `quote REPORTDATA starts ${toHex(reportData.slice(0, 32))}, statement hashes to ${toHex(expectedReportData)}`
      );
    }
  } else {
    add(
      "report_data_binds_keyset_and_nonce",
      false,
      "the nonce used for this relayed report was not published, so its keyset cannot be bound to REPORTDATA"
    );
  }
  const tailClear = reportData.slice(32, 64).every((byte) => byte === 0);
  add(
    "report_data_tail_unused",
    tailClear,
    tailClear ? void 0 : `expected 32 zero bytes, got ${toHex(reportData.slice(32, 64))}`
  );
  const servedReportData = attestation?.report_data;
  if (typeof servedReportData === "string") {
    const matches = servedReportData.toLowerCase().replace(/^0x/, "") === toHex(reportData.slice(0, 32));
    add(
      "served_report_data_matches_quote",
      matches,
      matches ? void 0 : `report says ${servedReportData}, quote says ${toHex(reportData.slice(0, 32))}`
    );
  }
  const endorsement = attestation?.keyset_endorsement;
  if (endorsement) {
    if (endorsement.algo !== "ecdsa-secp256k1") {
      add("keyset_endorsement", false, `unsupported endorsement algo "${endorsement.algo}"`);
    } else {
      try {
        const payloadHash = sha256(aciKeysetEndorsementPayload(keysetDigest));
        const ok = verify(
          fromHex(endorsement.value),
          payloadHash,
          fromHex(keyset.workload_identity.public_key.public_key),
          { lowS: false, prehash: false }
        );
        add("keyset_endorsement", ok, ok ? void 0 : "identity key did not endorse this keyset digest");
      } catch (error) {
        add(
          "keyset_endorsement",
          false,
          `endorsement check failed: ${error instanceof Error ? error.message : String(error)}`
        );
      }
    }
  }
  if (rawStaleAfter !== void 0 && rawStaleAfter !== null) {
    if (staleAfter === null) {
      add("report_fresh", false, "report freshness stale_after is not a finite number");
    } else {
      const fresh = now() <= staleAfter + clockSkewSeconds;
      let staleLabel;
      const staleDate = new Date(staleAfter * 1e3);
      staleLabel = Number.isNaN(staleDate.getTime()) ? `unix ${staleAfter}` : staleDate.toISOString();
      add(
        "report_fresh",
        fresh,
        fresh ? void 0 : `report went stale at ${staleLabel}`
      );
    }
  }
  if (dcapVerifier) {
    try {
      dcap = await dcapVerifier(quoteBytes);
      const accepted = /* @__PURE__ */ new Set([
        "UpToDate",
        "SWHardeningNeeded",
        "ConfigurationNeeded",
        "ConfigurationAndSWHardeningNeeded"
      ]);
      const ok = accepted.has(dcap.status);
      add("dcap_verified", ok, ok ? void 0 : `unacceptable TCB status ${dcap.status || "Unknown"}`);
    } catch (error) {
      add("dcap_verified", false, error instanceof Error ? error.message : String(error));
    }
  } else if (requireDcap) {
    add(
      "dcap_verified",
      false,
      "no dcapVerifier supplied \u2014 the anchor would rest on an unverified quote"
    );
  }
  if (expectedMeasurements && measurements) {
    const entries = Object.entries(expectedMeasurements);
    if (entries.length === 0) {
      add("measurements_allowed", false, "expected measurement policy is empty");
    } else {
      const normalize = (value) => value.toLowerCase().replace(/^0x/, "");
      const mismatched = entries.filter(([name, allowed]) => {
        const rawValues = Array.isArray(allowed) ? allowed : [allowed];
        const values = rawValues.filter((v) => typeof v === "string" && v.trim().length > 0).map(normalize);
        const actualValue = Object.hasOwn(measurements, name) ? measurements[name] : void 0;
        return !actualValue || values.length === 0 || !values.includes(normalize(actualValue));
      }).map(([name]) => name);
      add(
        "measurements_allowed",
        mismatched.length === 0,
        mismatched.length === 0 ? void 0 : `mismatched: ${mismatched.join(", ")}`
      );
    }
  }
  const verified = checks.every((check) => check.ok);
  return {
    verified,
    nonceBound,
    anchor: verified && nonceBound ? { workloadId, workloadKeysetDigest: keysetDigest } : null,
    checks,
    measurements,
    dcap,
    staleAfter,
    sourceCommit
  };
}
async function establishAciTrustAnchor(baseUrl, options = {}) {
  const { fetchImpl, ...verifyOptions } = options;
  const nonce = generateAciNonce();
  const report = await fetchAciAttestation(baseUrl, nonce, fetchImpl ?? fetch);
  return verifyAciAttestation(report, nonce, verifyOptions);
}

// src/session.ts
var ACI_SESSIONS_PATH = "/v1/aci/sessions";
function computeAttestedSessionId(session) {
  const material = {
    upstream_name: session.upstream_name,
    endpoint: session.endpoint ?? null,
    verifier_id: session.verifier_id,
    identity: session.identity ?? null,
    channel_binding: session.channel_binding,
    claims: session.claims,
    evidence_digest: session.evidence?.digest ?? null
  };
  return `as_${toHex(sha256(new TextEncoder().encode(jcsStringify(material))))}`;
}
async function fetchAttestedSession(baseUrl, sessionId, fetchImpl = fetch) {
  const url = `${stripTrailingSlashes(baseUrl)}${ACI_SESSIONS_PATH}/${encodeURIComponent(sessionId)}`;
  const res = await fetchImpl(url);
  if (!res.ok) {
    throw new Error(
      res.status === 404 ? `attested session ${sessionId} is not in the store (expired, or never existed)` : `attested session fetch failed (${res.status}) from ${baseUrl}`
    );
  }
  return await res.json();
}
function decodeSessionEvidence(session) {
  const data = session.evidence?.data;
  if (typeof data !== "string") return null;
  const comma = data.indexOf(",");
  if (!data.startsWith("data:") || comma < 0) {
    throw new TypeError("session evidence is not a valid data URI");
  }
  const metadata = data.slice("data:".length, comma).toLowerCase().split(";");
  if (!metadata.includes("base64")) {
    throw new TypeError("session evidence data URI must use base64 encoding");
  }
  const payload = data.slice(comma + 1);
  const normalized = payload.replace(/-/g, "+").replace(/_/g, "/");
  if (!/^[a-z0-9+/]*={0,2}$/i.test(normalized) || normalized.length % 4 === 1) {
    throw new TypeError("session evidence contains invalid base64");
  }
  const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "=");
  let binary;
  try {
    binary = atob(padded);
  } catch {
    throw new TypeError("session evidence contains invalid base64");
  }
  const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  let report;
  try {
    report = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new TypeError("session evidence is not valid UTF-8 JSON");
  }
  if (!report || typeof report !== "object" || Array.isArray(report)) {
    throw new TypeError("session evidence JSON must contain an object");
  }
  return { bytes, report };
}
function canonicalOrigin(value) {
  if (!value) return null;
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    return parsed.origin.toLowerCase();
  } catch {
    return null;
  }
}
function originHostname(value) {
  if (!value) return null;
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    return parsed.hostname.toLowerCase();
  } catch {
    return null;
  }
}
async function verifyAttestedSession(session, options) {
  const checks = [];
  const add = (name, ok, detail) => {
    checks.push(detail === void 0 ? { name, ok } : { name, ok, detail });
  };
  const unknownClaims = Object.entries(session?.claims ?? {}).filter(([, claim]) => claim?.status === "unknown").map(([name]) => name);
  const done = (upstream2) => ({
    verified: checks.every((check) => check.ok),
    checks,
    upstream: upstream2,
    upstreamNonceBound: upstream2?.nonceBound ?? false,
    unknownClaims
  });
  if (!options || typeof options !== "object" || !options.expectedSessionId) {
    add("verification_context_present", false, "expectedSessionId is required");
    return done(null);
  }
  if (!session || typeof session.session_id !== "string" || !Array.isArray(session.channel_binding)) {
    add("session_well_formed", false, "session record is missing session_id or channel_binding");
    return done(null);
  }
  add("session_well_formed", true);
  add(
    "api_version_supported",
    session.api_version === void 0 || session.api_version === "aci/1",
    session.api_version === void 0 || session.api_version === "aci/1" ? void 0 : `unsupported api_version "${session.api_version}"`
  );
  const refutedClaims = Object.entries(session?.claims ?? {}).filter(([, claim]) => claim?.status === "refuted").map(([name]) => name);
  if (refutedClaims.length > 0) {
    add("claims_not_refuted", false, `refuted claims: ${refutedClaims.join(", ")}`);
  }
  let recomputed;
  try {
    recomputed = computeAttestedSessionId(session);
  } catch (error) {
    add(
      "session_id_recomputes",
      false,
      `could not canonicalize session: ${error instanceof Error ? error.message : String(error)}`
    );
    return done(null);
  }
  add(
    "session_id_recomputes",
    recomputed === session.session_id,
    recomputed === session.session_id ? void 0 : `computed ${recomputed}, record says ${session.session_id}`
  );
  add(
    "session_id_matches_receipt",
    session.session_id === options.expectedSessionId,
    session.session_id === options.expectedSessionId ? void 0 : `record is ${session.session_id}, receipt named ${options.expectedSessionId}`
  );
  if (options.expectedOrigin) {
    const actualOrigin = canonicalOrigin(session.endpoint);
    const expectedOrigin = canonicalOrigin(options.expectedOrigin);
    const matches = actualOrigin !== null && expectedOrigin !== null && actualOrigin === expectedOrigin;
    add(
      "endpoint_matches_receipt_origin",
      matches,
      matches ? void 0 : `session endpoint ${session.endpoint ?? "missing"}, receipt named ${options.expectedOrigin}`
    );
  }
  const now = options.now ?? (() => Math.floor(Date.now() / 1e3));
  if (session.expires_at !== void 0) {
    const validExpiry = typeof session.expires_at === "number" && Number.isFinite(session.expires_at);
    const live = validExpiry && now() <= session.expires_at + (options.clockSkewSeconds ?? 60);
    add(
      "session_within_retention",
      live,
      live ? void 0 : validExpiry ? "session record is past its retention deadline" : "session expires_at is not a finite number"
    );
  }
  if (options.skipEvidence) return done(null);
  if (typeof session.evidence?.data !== "string") {
    add(
      "evidence_present",
      false,
      "session carries no inline evidence \u2014 fetch it by id rather than from the list"
    );
    return done(null);
  }
  add("evidence_present", true);
  let evidence;
  try {
    evidence = decodeSessionEvidence(session);
    add("evidence_decodes", true);
  } catch (error) {
    add(
      "evidence_decodes",
      false,
      error instanceof Error ? error.message : String(error)
    );
    return done(null);
  }
  const digest = `sha256:${toHex(sha256(evidence.bytes))}`;
  const digestOk = digest === session.evidence?.digest;
  add(
    "evidence_digest_matches",
    digestOk,
    digestOk ? void 0 : `computed ${digest}, session says ${session.evidence?.digest ?? "missing"}`
  );
  if (!options.dcapVerifier) {
    add("upstream_report_verified", false, "no dcapVerifier supplied \u2014 the upstream quote was not checked");
    return done(null);
  }
  const upstream = await verifyRelayedAciAttestation(evidence.report, {
    dcapVerifier: options.dcapVerifier,
    clockSkewSeconds: options.clockSkewSeconds,
    now: options.now
  });
  for (const check of upstream.checks) {
    checks.push({ ...check, name: `upstream.${check.name}` });
  }
  const keysetQuoteBound = upstream.checks.some(
    (check) => check.name === "report_data_binds_keyset_and_nonce" && check.ok
  );
  if (!keysetQuoteBound) {
    add(
      "channel_binding_in_attested_keyset",
      false,
      "upstream keyset is not quote-bound because the report nonce was not published"
    );
    return done(upstream);
  }
  const tlsKeys = evidence.report.attestation?.workload_keyset?.tls_public_keys;
  const bindings = session.channel_binding.filter((b) => b.type === "tls_spki_sha256");
  if (bindings.length === 0) {
    add("channel_binding_present", false, "session records no TLS channel binding");
  } else if (!Array.isArray(tlsKeys)) {
    add("channel_binding_in_attested_keyset", false, "upstream keyset publishes no TLS keys");
  } else {
    const unmatched = bindings.filter((binding) => {
      if (typeof binding.spki_sha256 !== "string" || binding.spki_sha256.length === 0) {
        return true;
      }
      const bindingHost = binding.origin !== void 0 ? originHostname(binding.origin) : null;
      if (binding.origin !== void 0 && bindingHost === null) {
        return true;
      }
      const targetSpki = binding.spki_sha256.toLowerCase();
      return !tlsKeys.some(
        (key) => typeof key.spki_sha256 === "string" && key.spki_sha256.toLowerCase() === targetSpki && (bindingHost === null || typeof key.domain === "string" && key.domain.toLowerCase() === bindingHost)
      );
    });
    add(
      "channel_binding_in_attested_keyset",
      unmatched.length === 0,
      unmatched.length === 0 ? void 0 : `no attested TLS key for ${unmatched.map((b) => `${b.origin ?? "?"}/${b.spki_sha256 ?? "?"}`).join(", ")}`
    );
  }
  return done(upstream);
}

// src/index.ts
var DEFAULT_BASE_URL = "https://api.venice.ai";
var DEFAULT_SESSION_TTL = 30 * 60 * 1e3;
function createVeniceE2EE(options) {
  const {
    apiKey,
    baseUrl = DEFAULT_BASE_URL,
    sessionTTL = DEFAULT_SESSION_TTL,
    verifyAttestation: shouldVerify = true,
    dcapVerifier,
    requireDcap = false,
    gpuVerifier,
    requireGpu = false,
    expectedMeasurements,
    allowPlaintextResponses = false
  } = options;
  if (!shouldVerify && (requireDcap || requireGpu || expectedMeasurements)) {
    throw new Error("Attestation policy cannot be required when verifyAttestation is false");
  }
  const normalizedBaseUrl = stripTrailingSlashes(baseUrl);
  let _session = null;
  let _pendingSession = null;
  let _pendingModelId = null;
  let _sessionGeneration = 0;
  function assertActivePrivateKey(privateKey) {
    if (privateKey.length !== 32 || privateKey.every((byte) => byte === 0)) {
      throw new Error("E2EE session has been cleared \u2014 create a new session and retry.");
    }
  }
  async function fetchAttestation(modelId) {
    const nonceBytes = crypto.getRandomValues(new Uint8Array(32));
    const nonce = toHex(nonceBytes);
    const url = `${normalizedBaseUrl}/api/v1/tee/attestation?model=${encodeURIComponent(modelId)}&nonce=${nonce}`;
    const res = await fetch(url, {
      headers: { Authorization: `Bearer ${apiKey}` }
    });
    if (!res.ok) throw new Error(`TEE attestation failed (${res.status})`);
    const response = await res.json();
    return { response, nonceBytes };
  }
  async function createSession(modelId) {
    if (_session && _session.modelId === modelId && Date.now() - _session.created < sessionTTL) {
      return _session;
    }
    if (_pendingSession && _pendingModelId === modelId) return _pendingSession;
    const generation = ++_sessionGeneration;
    const pending = _createSessionInner(modelId, generation);
    _pendingSession = pending;
    _pendingModelId = modelId;
    try {
      return await pending;
    } finally {
      if (_pendingSession === pending) {
        _pendingSession = null;
        _pendingModelId = null;
      }
    }
  }
  async function _createSessionInner(modelId, generation) {
    const keypair = generateKeypair();
    try {
      const { response, nonceBytes } = await fetchAttestation(modelId);
      const modelPubKeyHex = response.signing_key || response.signing_public_key;
      if (!modelPubKeyHex) {
        throw new Error("No signing key in attestation response");
      }
      let attestation;
      if (shouldVerify) {
        attestation = await verifyAttestation(response, nonceBytes, {
          dcapVerifier,
          requireDcap,
          gpuVerifier,
          requireGpu,
          expectedMeasurements,
          expectedModelId: modelId
        });
        if (attestation.errors.length > 0) {
          throw new Error(
            `TEE attestation verification failed:
  - ${attestation.errors.join("\n  - ")}`
          );
        }
      }
      const aesKey = await deriveAESKey(keypair.privateKey, modelPubKeyHex);
      const session = {
        ...keypair,
        modelPubKeyHex,
        aesKey,
        modelId,
        created: Date.now(),
        attestation
      };
      if (generation === _sessionGeneration) {
        if (_session) _session.privateKey.fill(0);
        _session = session;
      }
      return session;
    } catch (error) {
      keypair.privateKey.fill(0);
      throw error;
    }
  }
  async function encrypt(messages, session) {
    const encryptedMessages = await Promise.all(
      messages.map(async ({ role, content, tool_call_id }) => {
        const encrypted = {
          role,
          content: await encryptMessage(
            session.aesKey,
            session.publicKey,
            flattenMessageContent(content)
          )
        };
        if (role === "tool" && tool_call_id !== void 0) {
          encrypted.tool_call_id = tool_call_id;
        }
        return encrypted;
      })
    );
    return {
      encryptedMessages,
      headers: {
        "X-Venice-TEE-Client-Pub-Key": session.pubKeyHex,
        "X-Venice-TEE-Model-Pub-Key": session.modelPubKeyHex,
        "X-Venice-TEE-Signing-Algo": "ecdsa"
      },
      veniceParameters: { enable_e2ee: true }
    };
  }
  async function decrypt(hexChunk, session) {
    assertActivePrivateKey(session.privateKey);
    return decryptChunk(session.privateKey, hexChunk, allowPlaintextResponses);
  }
  async function* decryptStream(body, session) {
    assertActivePrivateKey(session.privateKey);
    yield* decryptSSEStream(body, session.privateKey, allowPlaintextResponses);
  }
  async function fetchResponseSignature(modelId, requestId) {
    const url = `${normalizedBaseUrl}/api/v1/tee/signature?model=${encodeURIComponent(modelId)}&request_id=${encodeURIComponent(requestId)}`;
    const res = await fetch(url, { headers: { Authorization: `Bearer ${apiKey}` } });
    if (!res.ok) {
      const detail = await res.text().catch(() => "");
      throw new Error(`TEE signature fetch failed (${res.status}): ${detail.slice(0, 200)}`);
    }
    return res.json();
  }
  async function attest(modelId) {
    const { response } = await fetchAttestation(modelId);
    return response;
  }
  function clearSession() {
    _sessionGeneration++;
    _pendingSession = null;
    _pendingModelId = null;
    if (_session) {
      _session.privateKey.fill(0);
      _session = null;
    }
  }
  return {
    createSession,
    attest,
    encrypt,
    decryptChunk: decrypt,
    decryptStream,
    fetchResponseSignature,
    clearSession
  };
}
function isE2EEModel(modelId) {
  return modelId.startsWith("e2ee-");
}
export {
  ACI_ATTESTATION_PATH,
  ACI_KEYSET_ENDORSEMENT_PURPOSE,
  ACI_REPORT_DATA_PURPOSE,
  ACI_SESSIONS_PATH,
  BODY_BINDING_CHECKS,
  TOOL_CALL_CLOSE,
  TOOL_CALL_OPEN,
  TOOL_RESPONSE_CLOSE,
  TOOL_RESPONSE_OPEN,
  ToolCallStreamParser,
  VeniceStreamError,
  aciKeysetEndorsementPayload,
  aciReportData,
  aciReportDataStatement,
  buildToolSystemPrompt,
  computeAttestedSessionId,
  computeWorkloadId,
  computeWorkloadKeysetDigest,
  createVeniceE2EE,
  decodeSessionEvidence,
  decryptChunk,
  decryptSSEStream,
  deriveAESKey,
  deriveEthAddress,
  encryptMessage,
  establishAciTrustAnchor,
  fetchAciAttestation,
  fetchAttestedSession,
  flattenMessageContent,
  fromHex,
  generateAciNonce,
  generateKeypair,
  generateToolCallId,
  hashReceiptBody,
  isE2EEModel,
  jcsStringify,
  parseToolCalls,
  receiptSigningBytes,
  recoverReceiptSigner,
  renderToolMessages,
  sha256Prefixed,
  toHex,
  verifyAciAttestation,
  verifyAttestation,
  verifyAttestedSession,
  verifyReceipt,
  verifyRelayedAciAttestation
};
/*! Bundled license information:

@noble/secp256k1/index.js:
  (*! noble-secp256k1 - MIT License (c) 2019 Paul Miller (paulmillr.com) *)
*/
