import { falcon512 } from '@noble/post-quantum/falcon.js';

/**
 * Falcon-512 primitives used by the S2morrow layer (NIST key formats). `nobleEngine` is the only
 * implementation: this interface keeps the rest of `starknet/falcon` independent from the place the
 * Falcon code comes from.
 */
export interface FalconEngine {
  /**
   * New key pair.
   * @param {Uint8Array} [seed] 48 random bytes; by default, drawn by noble
   * @returns {{ secretKey: Uint8Array; publicKey: Uint8Array }} the NIST secret key (1281 bytes)
   * and the NIST public key (897 bytes)
   * @example
   * ```typescript
   * const result = nobleEngine.keygen(new Uint8Array(48).fill(1));
   * // result = { secretKey: Uint8Array(1281) [89, 0, 31, 1, 255, 255, …],
   * //   publicKey: Uint8Array(897) [9, 100, 145, 86, 69, 182, …] }
   * ```
   */
  keygen(seed?: Uint8Array): { secretKey: Uint8Array; publicKey: Uint8Array };
  /**
   * Public key of a NIST secret key. Not used by the signer, which computes h = g / f itself: kept
   * to cross-check that code in the tests.
   * @param {Uint8Array} secretKey the NIST secret key (1281 bytes)
   * @returns {Uint8Array} the NIST public key (897 bytes)
   * @example
   * ```typescript
   * const { secretKey } = nobleEngine.keygen(new Uint8Array(48).fill(1));
   * const result = nobleEngine.getPublicKey(secretKey);
   * // result = Uint8Array(897) [9, 100, 145, 86, 69, 182, …]
   * ```
   */
  getPublicKey(secretKey: Uint8Array): Uint8Array;
  /**
   * Signs a hash point. The same hash point and key always give the same s2: noble derives the
   * sampler seed from both. Two signatures of one message still differ, because the signer draws a
   * new random salt for each one, and the salt changes the hash point.
   * @param {Uint16Array} hashPoint the 512 coefficients of the hash point, in [0, q)
   * @param {Uint8Array} secretKey the NIST secret key (1281 bytes)
   * @returns {Int16Array} s2, the 512 coefficients that the signature carries (the S2morrow
   * account names this polynomial s1)
   * @example
   * ```typescript
   * const hashPoint = hashToPoint([42n], [1n, 2n]);
   * const result = nobleEngine.signHashPoint(hashPoint, secretKey);
   * // result = Int16Array(512) [-248, -33, -9, -221, …] (the same at each call with this key)
   * ```
   */
  signHashPoint(hashPoint: Uint16Array, secretKey: Uint8Array): Int16Array;
  /**
   * Checks s2 against a hash point, with the norm check of noble. Not used by the signer, which
   * checks the equation of the S2morrow account instead: kept for the tests.
   * @param {Int16Array} s2 the 512 coefficients returned by `signHashPoint`
   * @param {Uint16Array} hashPoint the 512 coefficients of the hash point, in [0, q)
   * @param {Uint8Array} publicKey the NIST public key (897 bytes)
   * @returns {boolean} true when s2 is a valid signature of the hash point
   * @example
   * ```typescript
   * const s2 = nobleEngine.signHashPoint(hashPoint, secretKey);
   * const result = nobleEngine.verifyHashPoint(s2, hashPoint, publicKey);
   * // result = true
   * ```
   */
  verifyHashPoint(s2: Int16Array, hashPoint: Uint16Array, publicKey: Uint8Array): boolean;
}

/**
 * The engine of `starknet/falcon`, backed by `@noble/post-quantum`. This file is the only one of
 * `src/falcon/` that imports it.
 *
 * Each account type has its own hash point, computed by starknet.js: Poseidon in
 * `s2morrow/hashToPoint.ts`, SHAKE256 in `oz/hashToPoint.ts`. So the engine uses
 * `falcon512.internal`, which signs and checks a hash point given by the caller. `package.json`
 * pins the exact version of `@noble/post-quantum`: noble warns that `internal` may change or be
 * removed once FN-DSA (FIPS 206) is out.
 */
export const nobleEngine: FalconEngine = Object.freeze({
  keygen: (seed?: Uint8Array) => falcon512.keygen(seed),
  getPublicKey: (secretKey: Uint8Array) => falcon512.getPublicKey(secretKey),
  signHashPoint: (hashPoint: Uint16Array, secretKey: Uint8Array) =>
    falcon512.internal.sign(hashPoint, secretKey),
  verifyHashPoint: (s2: Int16Array, hashPoint: Uint16Array, publicKey: Uint8Array) =>
    falcon512.internal.verify(s2, hashPoint, publicKey),
});

// ML-KEM-768 (FIPS 203), for the `mlkem` key exchange.
export { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
