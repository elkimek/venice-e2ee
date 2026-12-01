/**
 * Signature verification for NVIDIA attestation tokens (NRAS EATs).
 *
 * NRAS answers with ES384-signed JWTs. `createNvidiaVerifier()` on its own
 * authenticates them by TLS to nras.attestation.nvidia.com — sound for a call
 * you make yourself, and worth nothing for a token that reached you any other
 * way. This module checks the signature instead, against keys fetched from
 * NVIDIA's JWKS, which makes a token stand on its own: it can be relayed,
 * cached, logged, or handed on, and still be checkable.
 *
 * Usage:
 *   import { createNvidiaVerifier } from 'venice-e2ee/nvidia';
 *   import { createNrasTokenVerifier } from 'venice-e2ee/nvidia';
 *
 *   const gpuVerifier = createNvidiaVerifier({
 *     tokenVerifier: createNrasTokenVerifier(),
 *   });
 *
 * What this does and does not do:
 *
 *  - It verifies ES384 over the JWS signing input using the key whose `kid`
 *    the token names, refusing any other algorithm so a token cannot talk the
 *    verifier into a weaker one. `iss` and a finite `exp` are required, and an
 *    optional `nbf` is validated when present.
 *  - It authenticates the *key set* by TLS to NVIDIA, the same anchor the
 *    direct call uses. It does not perform RFC 5280 path validation over the
 *    `x5c` chain — that is a hand-rolled X.509 validator's worth of
 *    security-critical code, and getting it subtly wrong is the normal outcome.
 *    Instead the leaf certificate is required to carry the same public key as
 *    the JWK. `pinnedLeafCertSha256` can replace the TLS trust anchor with exact
 *    leaf-certificate fingerprints obtained out of band; intermediate and root
 *    pins are deliberately unsupported without path validation.
 */

/** NVIDIA's published key set for attestation tokens. */
export const NRAS_JWKS_URL = 'https://nras.attestation.nvidia.com/.well-known/jwks.json';

/** The only issuer these tokens may claim. */
export const NRAS_ISSUER = 'https://nras.attestation.nvidia.com';

/**
 * How long a fetched key set may be reused.
 *
 * The cache has two security jobs:
 *
 *  - Rotation is handled by refetching when a token names an unknown `kid`,
 *    which needs no TTL at all.
 *  - A key being *withdrawn* is invisible to that check. TTL refresh is what
 *    notices removal, while the signing leaf's validity window provides an
 *    additional upper bound whenever NVIDIA publishes an `x5c` chain.
 *
 * NVIDIA publishes no Cache-Control, ETag or Expires on the key set, so there
 * is nothing to honour and the value is ours to choose. Twelve hours keeps the
 * set from going indefinitely stale without turning verification into a poll.
 */
const DEFAULT_CACHE_TTL_MS = 12 * 60 * 60 * 1000;

/** Smallest gap between refetches provoked by an unknown kid, so a bad token cannot spam NVIDIA. */
const MIN_REFETCH_INTERVAL_MS = 30 * 1000;

const DEFAULT_CLOCK_SKEW_SEC = 60;

export interface NrasTokenVerifierOptions {
  /** Override the JWKS location (a mirror, or a test double). */
  jwksUrl?: string;
  /** How long a fetched key set may be reused. Default 12 hours. */
  cacheTtlMs?: number;
  /** Tolerance for exp/nbf against local clock drift. Default 60s. */
  clockSkewSec?: number;
  /**
   * SHA-256 hex digests of exact DER leaf certificates accepted for the JWK.
   *
   * Obtain the short-lived NVIDIA leaf fingerprints out of band. Only the
   * first `x5c` entry is eligible: accepting a root or intermediate merely
   * because it appears later in an unvalidated array would not authenticate
   * the leaf or its public key. Empty means the JWKS remains authenticated by
   * TLS to `jwksUrl`.
   */
  pinnedLeafCertSha256?: string[];
  /** Override the fetch implementation. Defaults to global fetch. */
  fetchImpl?: typeof fetch;
  /** Override the clock, in ms since epoch. For tests. */
  now?: () => number;
}

/** Claims carried by a verified NRAS token. */
export interface VerifiedNrasToken {
  claims: Record<string, unknown>;
  kid: string;
  /** SHA-256 hex of each DER certificate in the token's x5c chain, leaf first. */
  chainSha256: string[];
}

export type NrasTokenVerifier = (token: string) => Promise<VerifiedNrasToken>;

interface JwksKey {
  kty?: string;
  crv?: string;
  kid?: string;
  x?: string;
  y?: string;
  x5c?: string[];
}

// ── Encoding helpers ──────────────────────────────────────────────────

/** Decode base64url to bytes. Browser-safe: no Buffer. */
export function base64UrlToBytes(input: string): Uint8Array {
  const padded = input
    .replace(/-/g, '+')
    .replace(/_/g, '/')
    .padEnd(input.length + ((4 - (input.length % 4)) % 4), '=');
  const binary = atob(padded);
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Copy into a plain ArrayBuffer — Web Crypto will not take a SharedArrayBuffer view. */
function toBuffer(bytes: Uint8Array): ArrayBuffer {
  const buf = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buf).set(bytes);
  return buf;
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  return bytesToHex(new Uint8Array(await crypto.subtle.digest('SHA-256', toBuffer(bytes))));
}

// ── Minimal DER reader, for certificate validity only ─────────────────
//
// Deliberately not a certificate parser. It walks to the Validity field and
// stops, because that one field is what bounds how long a withdrawn signing key
// stays usable. Everything else about the chain is left to NVIDIA.

interface Tlv {
  tag: number;
  valueStart: number;
  valueEnd: number;
  next: number;
}

function readTlv(der: Uint8Array, offset: number, limit = der.length): Tlv {
  if (offset + 2 > limit) throw new Error('Certificate is truncated');
  const tag = der[offset];
  let p = offset + 1;
  let len = der[p++];
  if (len & 0x80) {
    const count = len & 0x7f;
    if (count === 0 || count > 4) throw new Error('Unsupported certificate length encoding');
    len = 0;
    for (let i = 0; i < count; i++) {
      if (p >= limit) throw new Error('Certificate is truncated');
      len = len * 256 + der[p++];
    }
  }
  const valueEnd = p + len;
  if (valueEnd > limit) throw new Error('Certificate is truncated');
  return { tag, valueStart: p, valueEnd, next: valueEnd };
}

const TAG_INTEGER = 0x02;
const TAG_BIT_STRING = 0x03;
const TAG_SEQUENCE = 0x30;
const TAG_UTC_TIME = 0x17;
const TAG_GENERALIZED_TIME = 0x18;
const TAG_CONTEXT_0 = 0xa0;

const UTC_TIME_PATTERN = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/;
const GENERALIZED_TIME_PATTERN = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/;

function parseAsn1Time(der: Uint8Array, tlv: Tlv): number {
  const text = new TextDecoder().decode(der.subarray(tlv.valueStart, tlv.valueEnd));
  let year: number;
  let match: RegExpExecArray | null;
  if (tlv.tag === TAG_UTC_TIME) {
    // YYMMDDHHMMSSZ, with the RFC 5280 pivot at 50.
    match = UTC_TIME_PATTERN.exec(text);
    if (!match) throw new Error('Certificate validity is not a valid UTCTime');
    const yy = Number(match[1]);
    year = yy >= 50 ? 1900 + yy : 2000 + yy;
  } else if (tlv.tag === TAG_GENERALIZED_TIME) {
    match = GENERALIZED_TIME_PATTERN.exec(text);
    if (!match) throw new Error('Certificate validity is not a valid GeneralizedTime');
    year = Number(match[1]);
  } else {
    throw new Error('Certificate validity is not an ASN.1 time');
  }
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  if (
    month < 1 || month > 12 ||
    day < 1 || day > 31 ||
    hour > 23 || minute > 59 || second > 59
  ) {
    throw new Error('Certificate validity has out-of-range time fields');
  }
  const value = Date.UTC(year, month - 1, day, hour, minute, second);
  const check = new Date(value);
  if (
    Number.isNaN(value) ||
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() !== month - 1 ||
    check.getUTCDate() !== day
  ) {
    throw new Error('Certificate validity is not a parsable time');
  }
  return value;
}

/**
 * Walk Certificate -> TBSCertificate -> {version?, serialNumber, signature,
 * issuer, validity, subject?, subjectPublicKeyInfo?} in RFC 5280 order.
 */
function parseTbsFields(der: Uint8Array): {
  tbs: Tlv;
  validity: Tlv;
} {
  const cert = readTlv(der, 0, der.length);
  if (cert.tag !== TAG_SEQUENCE) throw new Error('Certificate is not a DER SEQUENCE');
  if (cert.next !== der.length) throw new Error('Certificate has unexpected trailing bytes');

  const tbs = readTlv(der, cert.valueStart, cert.valueEnd);
  if (tbs.tag !== TAG_SEQUENCE) throw new Error('Certificate has no TBSCertificate');

  let field = readTlv(der, tbs.valueStart, tbs.valueEnd);
  if (field.tag === TAG_CONTEXT_0) field = readTlv(der, field.next, tbs.valueEnd); // optional version
  if (field.tag !== TAG_INTEGER) throw new Error('Certificate has no serial number');
  field = readTlv(der, field.next, tbs.valueEnd);
  if (field.tag !== TAG_SEQUENCE) throw new Error('Certificate has no signature algorithm');
  field = readTlv(der, field.next, tbs.valueEnd);
  if (field.tag !== TAG_SEQUENCE) throw new Error('Certificate has no issuer');

  const validity = readTlv(der, field.next, tbs.valueEnd);
  if (validity.tag !== TAG_SEQUENCE) throw new Error('Certificate has no validity period');

  return { tbs, validity };
}

/**
 * Read notBefore/notAfter from a DER certificate, in ms since epoch.
 *
 * Walks Certificate -> TBSCertificate -> {version?, serialNumber, signature,
 * issuer, validity}, which is fixed ordering in RFC 5280.
 */
export function certificateValidity(der: Uint8Array): { notBefore: number; notAfter: number } {
  const { validity } = parseTbsFields(der);
  const notBefore = readTlv(der, validity.valueStart, validity.valueEnd);
  const notAfter = readTlv(der, notBefore.next, validity.valueEnd);
  if (notAfter.next !== validity.valueEnd) {
    throw new Error('Certificate validity contains unexpected trailing fields');
  }
  return {
    notBefore: parseAsn1Time(der, notBefore),
    notAfter: parseAsn1Time(der, notAfter),
  };
}

/** Extract the raw subjectPublicKey BIT STRING bytes (without the unused-bits octet). */
function extractSpkiPublicKeyBytes(der: Uint8Array): Uint8Array {
  const { tbs, validity } = parseTbsFields(der);
  const subject = readTlv(der, validity.next, tbs.valueEnd);
  if (subject.tag !== TAG_SEQUENCE) throw new Error('Certificate has no subject');
  const spki = readTlv(der, subject.next, tbs.valueEnd);
  if (spki.tag !== TAG_SEQUENCE) throw new Error('Certificate has no SubjectPublicKeyInfo');
  const algId = readTlv(der, spki.valueStart, spki.valueEnd);
  if (algId.tag !== TAG_SEQUENCE) throw new Error('Certificate SPKI has no AlgorithmIdentifier');
  const bitString = readTlv(der, algId.next, spki.valueEnd);
  if (bitString.tag !== TAG_BIT_STRING || bitString.next !== spki.valueEnd) {
    throw new Error('Certificate SPKI has no subjectPublicKey BIT STRING');
  }
  const raw = der.subarray(bitString.valueStart, bitString.valueEnd);
  if (raw.length < 2 || raw[0] !== 0x00) {
    throw new Error('Certificate SPKI BIT STRING has invalid unused-bits prefix');
  }
  return raw.subarray(1);
}

/** Split a JWT into its three parts, rejecting anything that is not one. */
export function splitJwt(token: string): { header: string; payload: string; signature: string } {
  const parts = token.split('.');
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) {
    throw new Error('Not a well-formed JWT');
  }
  return { header: parts[0], payload: parts[1], signature: parts[2] };
}

/** Parse a base64url JSON segment into an object. */
export function decodeJsonSegment(segment: string, what: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(base64UrlToBytes(segment)));
  } catch {
    throw new Error(`NRAS token ${what} is not valid base64url JSON`);
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error(`NRAS token ${what} is not a JSON object`);
  }
  return parsed as Record<string, unknown>;
}

// ── Verifier ──────────────────────────────────────────────────────────

/**
 * Create a verifier for NRAS attestation tokens.
 *
 * The returned function throws on any failure and resolves with the verified
 * claims otherwise — there is no "verified: false" return, so a caller cannot
 * accidentally treat a failure as a pass.
 */
export function createNrasTokenVerifier(options: NrasTokenVerifierOptions = {}): NrasTokenVerifier {
  const {
    jwksUrl = NRAS_JWKS_URL,
    cacheTtlMs = DEFAULT_CACHE_TTL_MS,
    clockSkewSec = DEFAULT_CLOCK_SKEW_SEC,
    pinnedLeafCertSha256 = [],
    fetchImpl,
    now = () => Date.now(),
  } = options;

  const pinnedLeaves = new Set(
    pinnedLeafCertSha256.map((digest) => {
      if (!/^[0-9a-f]{64}$/i.test(digest)) {
        throw new Error('NRAS pinned leaf certificate digest must be 64 hexadecimal characters');
      }
      return digest.toLowerCase();
    })
  );

  let cache: Map<string, JwksKey> | null = null;
  let cachedAt = 0;
  let lastFetchAt = 0;
  let lastFailedFetchAt = 0;
  let inFlight: Promise<Map<string, JwksKey>> | null = null;

  async function fetchJwks(): Promise<Map<string, JwksKey>> {
    const doFetch = fetchImpl ?? globalThis.fetch;
    if (!doFetch) throw new Error('No fetch implementation available for JWKS retrieval');

    // Stamped before the request, not after a success: a failing NVIDIA would
    // otherwise leave every session free to retry immediately, turning an
    // outage into a stampede against the thing that is already struggling.
    lastFetchAt = now();

    try {
      const response = await doFetch(jwksUrl, { headers: { Accept: 'application/json' } });
      if (!response.ok) {
        throw new Error(`Could not fetch NVIDIA JWKS (${response.status})`);
      }
      const body = (await response.json()) as { keys?: unknown };
      if (!body || !Array.isArray(body.keys)) {
        throw new Error('NVIDIA JWKS has no keys array');
      }

      const keys = new Map<string, JwksKey>();
      for (const entry of body.keys as JwksKey[]) {
        if (entry && typeof entry.kid === 'string') keys.set(entry.kid, entry);
      }
      if (keys.size === 0) throw new Error('NVIDIA JWKS contains no usable keys');

      cache = keys;
      cachedAt = now();
      lastFailedFetchAt = 0;
      return keys;
    } catch (error) {
      lastFailedFetchAt = now();
      throw error;
    }
  }

  /** Fetch at most once concurrently; parallel sessions share one round trip. */
  function loadJwks(): Promise<Map<string, JwksKey>> {
    if (!inFlight) {
      inFlight = fetchJwks().finally(() => {
        inFlight = null;
      });
    }
    return inFlight;
  }

  /**
   * Resolve a kid to its key, refetching when needed.
   *
   * Two mechanisms, doing two different jobs — neither replaces the other:
   *
   *  - An **unknown kid** refetches, which is how rotation is picked up. This
   *    handles keys being *added*, and only that.
   *  - The **TTL** expires a cache that still answers every kid asked of it,
   *    which is the only way a key being *removed* is ever noticed. NVIDIA
   *    withdrawing a compromised key is invisible to the kid check, and token
   *    `exp` does not help: whoever holds the leaked private key mints tokens
   *    with whatever expiry they like. So the TTL is the revocation window.
   *
   * NVIDIA serves this key set with no Cache-Control, ETag, or Expires header,
   * so there is nothing to honour and the interval is ours to choose. At ~100 KB
   * per fetch the bandwidth is irrelevant; the TTL is set for how long a
   * withdrawn key stays trusted, not to save a request.
   */
  async function keyFor(kid: string): Promise<JwksKey> {
    const current = now();
    const expired = cache !== null && current - cachedAt >= cacheTtlMs;
    const fresh = cache !== null && !expired;
    if (fresh && cache!.has(kid)) return cache!.get(kid)!;

    // A fetch already running is not a recent failure — join it.
    // On TTL expiry, refetch unless a recent fetch failed (so short TTLs
    // refresh normally without getting trapped by the unknown-kid throttle).
    // On an unknown kid while the cache is still fresh (or cold start after a
    // failure), enforce MIN_REFETCH_INTERVAL_MS to prevent request floods.
    const canRefetch =
      inFlight !== null ||
      (expired
        ? lastFailedFetchAt === 0 || current - lastFailedFetchAt > MIN_REFETCH_INTERVAL_MS
        : current - lastFetchAt > MIN_REFETCH_INTERVAL_MS);

    if (canRefetch) {
      const keys = await loadJwks();
      const key = keys.get(kid);
      if (key) return key;
      throw new Error(`NVIDIA JWKS has no key for kid ${kid}`);
    }

    if (cache === null || expired) {
      throw new Error(
        'NVIDIA JWKS could not be refreshed after a recent failure. ' +
        `Waiting ${Math.ceil(MIN_REFETCH_INTERVAL_MS / 1000)}s before asking NVIDIA again.`
      );
    }
    throw new Error(`NVIDIA JWKS has no key for kid ${kid}`);
  }

  async function importVerifyKey(key: JwksKey): Promise<CryptoKey> {
    if (key.kty !== 'EC' || key.crv !== 'P-384') {
      throw new Error(`Unsupported NRAS signing key type (${key.kty}/${key.crv})`);
    }
    if (!key.x || !key.y) {
      throw new Error('NRAS signing key is missing its EC coordinates');
    }
    return crypto.subtle.importKey(
      'jwk',
      { kty: 'EC', crv: 'P-384', x: key.x, y: key.y, ext: true },
      { name: 'ECDSA', namedCurve: 'P-384' },
      false,
      ['verify']
    );
  }

  /**
   * Require the leaf certificate's SubjectPublicKeyInfo to carry the exact
   * uncompressed P-384 public key from the JWK.
   */
  function leafCarriesKey(leafDer: Uint8Array, key: JwksKey): boolean {
    const x = base64UrlToBytes(key.x!);
    const y = base64UrlToBytes(key.y!);
    if (x.length !== 48 || y.length !== 48) return false;

    const point = new Uint8Array(1 + x.length + y.length);
    point[0] = 0x04;
    point.set(x, 1);
    point.set(y, 1 + x.length);

    let spkiKey: Uint8Array;
    try {
      spkiKey = extractSpkiPublicKeyBytes(leafDer);
    } catch {
      return false;
    }

    if (spkiKey.length !== point.length) return false;
    let diff = 0;
    for (let i = 0; i < point.length; i++) {
      diff |= spkiKey[i] ^ point[i];
    }
    return diff === 0;
  }

  return async function verifyNrasToken(token: string): Promise<VerifiedNrasToken> {
    const { header, payload, signature } = splitJwt(token);
    const headerClaims = decodeJsonSegment(header, 'header');

    // Pin the algorithm rather than following the token's lead — the whole
    // family of JWT algorithm-confusion attacks starts with trusting this field.
    if (headerClaims.alg !== 'ES384') {
      throw new Error(`NRAS token uses unexpected algorithm ${String(headerClaims.alg)}, expected ES384`);
    }
    const kid = headerClaims.kid;
    if (typeof kid !== 'string' || kid.length === 0) {
      throw new Error('NRAS token names no signing key (kid)');
    }

    const key = await keyFor(kid);
    const cryptoKey = await importVerifyKey(key);

    // JWS ECDSA signatures are raw r||s, which is what Web Crypto expects.
    const signatureBytes = base64UrlToBytes(signature);
    const signingInput = new TextEncoder().encode(`${header}.${payload}`);
    const valid = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-384' },
      cryptoKey,
      toBuffer(signatureBytes),
      toBuffer(signingInput)
    );
    if (!valid) {
      throw new Error(`NRAS token signature does not verify under key ${kid}`);
    }

    if (key.x5c !== undefined && !Array.isArray(key.x5c)) {
      throw new Error('NRAS signing key x5c field is not an array');
    }
    const chainDer = (key.x5c ?? []).map((c) => {
      if (typeof c !== 'string') {
        throw new Error('NRAS signing key x5c entry is not a string');
      }
      return base64UrlToBytes(c.replace(/\s+/g, ''));
    });
    if (chainDer.length > 0) {
      if (!leafCarriesKey(chainDer[0], key)) {
        throw new Error('NRAS certificate chain does not carry the JWK public key');
      }

      // NVIDIA currently issues these leaves for about 48 hours. Enforcing the
      // window prevents an otherwise valid cached key from outliving its leaf;
      // the JWKS cache TTL independently notices keys removed before then.
      const { notBefore, notAfter } = certificateValidity(chainDer[0]);
      const skewMs = clockSkewSec * 1000;
      if (now() > notAfter + skewMs) {
        throw new Error(
          `NRAS signing certificate for kid ${kid} expired at ${new Date(notAfter).toISOString()}`
        );
      }
      if (now() + skewMs < notBefore) {
        throw new Error(
          `NRAS signing certificate for kid ${kid} is not valid until ${new Date(notBefore).toISOString()}`
        );
      }
    }
    const chainSha256 = await Promise.all(chainDer.map(sha256Hex));

    if (pinnedLeaves.size > 0) {
      const leafDigest = chainSha256[0];
      if (leafDigest === undefined || !pinnedLeaves.has(leafDigest)) {
        throw new Error('NRAS signing leaf certificate does not match a pinned fingerprint');
      }
    }

    const claims = decodeJsonSegment(payload, 'payload');

    if (claims.iss !== NRAS_ISSUER) {
      throw new Error(`NRAS token issuer is ${String(claims.iss)}, expected ${NRAS_ISSUER}`);
    }

    if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp)) {
      throw new Error('NRAS token has no valid expiration (exp)');
    }
    if (
      claims.nbf !== undefined &&
      (typeof claims.nbf !== 'number' || !Number.isFinite(claims.nbf))
    ) {
      throw new Error('NRAS token has an invalid not-before time (nbf)');
    }

    const nowSec = Math.floor(now() / 1000);
    if (nowSec > claims.exp + clockSkewSec) {
      throw new Error('NRAS token has expired');
    }
    if (typeof claims.nbf === 'number' && nowSec + clockSkewSec < claims.nbf) {
      throw new Error('NRAS token is not valid yet');
    }

    return { claims, kid, chainSha256 };
  };
}
