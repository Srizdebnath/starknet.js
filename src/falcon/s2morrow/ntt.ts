/* eslint-disable no-bitwise */
/* eslint-disable no-plusplus */
import { FFTCore, reverseBits, type FFTCoreLoop } from '@noble/curves/abstract/fft.js';
import { invert } from '@noble/curves/abstract/modular.js';
import { N, Q, QB } from './constants';
import { NTT_ROOTS_ALL } from './nttRoots';

/** log2(512): the number of bits of an index of the NTT. */
const LOG_N = 9;
/** A primitive 1024th root of unity mod q: 49^512 = -1 mod q. */
const PSI = 49;

/**
 * Reduces an integer to [0, q).
 * @param {number} a an integer, possibly negative
 * @returns {number} a mod q, in [0, q)
 * @example
 * ```typescript
 * const result = modQ(-1);
 * // result = 12288
 * const result2 = modQ(12290);
 * // result2 = 1
 * ```
 */
export const modQ = (a: number): number => ((a % Q) + Q) % Q;

/**
 * Inverse mod q, computed by `invert` of @noble/curves; throws for 0. No cache: inputs may be derived
 * from secret keys.
 * @param {number} x an integer that is not a multiple of q
 * @returns {number} the inverse of x mod q, in [1, q)
 * @throws {Error} when x is a multiple of q
 * @example
 * ```typescript
 * const result = invMod(1479);
 * // result = 10810
 * invMod(0);
 * // throws Error("Falcon512: 0 has no inverse mod q")
 * ```
 */
export function invMod(x: number): number {
  const r = modQ(x);
  if (r === 0) throw new Error('Falcon512: 0 has no inverse mod q');
  return Number(invert(BigInt(r), QB));
}

/**
 * Roots used at size n (falcon.py `roots_dict_Zq[n]`).
 * @param {number} n a power of 2, from 2 to 512
 * @returns {number[]} the n roots of x^n + 1 mod q, in (r, -r) pairs
 * @example
 * ```typescript
 * const result = nttRoots(4);
 * // result = [4043, 8246, 5146, 7143]
 * ```
 */
export const nttRoots = (n: number): readonly number[] => NTT_ROOTS_ALL.slice(n - 2, 2 * n - 2);

/**
 * Throws unless n is a power of 2 from 2 to 512 (the sizes of the NTT).
 * @param {number} n the size to check
 * @throws {Error} when n is not a power of 2 in [2, 512]
 * @example
 * ```typescript
 * checkSize(4);
 * // passes
 * checkSize(3);
 * // throws Error("Falcon512: NTT size must be a power of 2 in [2, 512], got 3")
 * ```
 */
function checkSize(n: number): void {
  if (n < 2 || n > N || (n & (n - 1)) !== 0) {
    throw new Error(`Falcon512: NTT size must be a power of 2 in [2, ${N}], got ${n}`);
  }
}

// Arithmetic mod q for FFTCore, on numbers in [0, q). q² is below 2^53, so every product is exact.
const fieldZq = {
  add: (a: number, b: number): number => (a + b) % Q,
  sub: (a: number, b: number): number => (a - b + Q) % Q,
  mul: (a: number, b: number): number => (a * b) % Q,
  inv: invMod,
};

// The powers PSI^0, PSI^1, …, PSI^511 mod q.
const powersOfPsi: number[] = [1];
for (let k = 1; k < N; k++) powersOfPsi.push((powersOfPsi[k - 1] * PSI) % Q);
// The roots PSI^bitrev(i), in the order where FFTCore reads them. The first n of them are the roots of
// the NTT of size n.
const ROOTS_FOR_FFTCORE = Array.from({ length: N }, (_, i) => powersOfPsi[reverseBits(i, LOG_N)]);

/** What the NTT of one size needs. */
type NttTables = {
  /** The forward loop of FFTCore. */
  forward: FFTCoreLoop<number>;
  /** The inverse loop of FFTCore, before the product by 1/n. */
  inverse: FFTCoreLoop<number>;
  /** 1/n mod q. */
  inverseOfSize: number;
  /** falconOrder[i]: the place, in the output of FFTCore, of the value that falcon.py puts at place i. */
  falconOrder: readonly number[];
};

/**
 * Prepares the NTT of size n, with the same settings as `genCrystals` of @noble/post-quantum 0.8.1 in
 * its ML-DSA mode: the forward NTT is the DIF loop, the inverse NTT is the DIT loop, then a product by
 * 1/n. FFTCore and falcon.py put the values in different orders. The NTT of the polynomial x is the
 * list of the roots themselves, so it shows both orders.
 * @param {number} n a power of 2, from 2 to 512
 * @returns {NttTables} the loops, 1/n mod q, and the order of falcon.py
 * @example
 * ```typescript
 * const result = makeNttTables(512).inverseOfSize;
 * // result = 12265   (512 · 12265 = 1 mod q)
 * ```
 */
function makeNttTables(n: number): NttTables {
  const settings = {
    N: n,
    roots: ROOTS_FOR_FFTCORE.slice(0, n),
    invertButterflies: true,
    skipStages: 0,
    brp: false,
  };
  const forward = FFTCore(fieldZq, { dit: false, ...settings });
  const inverse = FFTCore(fieldZq, { dit: true, ...settings });
  const x = new Array<number>(n).fill(0);
  x[1] = 1;
  const rootsInFftCoreOrder = forward(x);
  return {
    forward,
    inverse,
    inverseOfSize: invMod(n),
    falconOrder: nttRoots(n).map((root) => rootsInFftCoreOrder.indexOf(root)),
  };
}

/** The NTT of size 512, the only size outside the tests, prepared once. */
const NTT_TABLES_512 = makeNttTables(N);

/**
 * The tables of size n: prepared once for 512, made again at each call for the other sizes.
 * @param {number} n a power of 2, from 2 to 512
 * @returns {NttTables} the tables of size n
 * @example
 * ```typescript
 * const result = nttTables(512) === nttTables(512);
 * // result = true
 * ```
 */
const nttTables = (n: number): NttTables => (n === N ? NTT_TABLES_512 : makeNttTables(n));

/**
 * NTT in the falcon.py convention (same as falcon-rs and falcon.cairo), computed with FFTCore of
 * @noble/curves. Coefficients may be negative.
 * @param {ArrayLike<number>} f the coefficients, of size a power of 2 from 2 to 512
 * @returns {number[]} the NTT of f, in [0, q)
 * @throws {Error} when the size of f is not a power of 2 in [2, 512]
 * @example
 * ```typescript
 * const result = ntt([1, 2]);
 * // result = [2959, 9332]
 * ntt([1, 2, 3]);
 * // throws Error("Falcon512: NTT size must be a power of 2 in [2, 512], got 3")
 * ```
 */
export function ntt(f: ArrayLike<number>): number[] {
  checkSize(f.length);
  const { forward, falconOrder } = nttTables(f.length);
  const values = forward(Array.from(f, modQ));
  return falconOrder.map((place) => values[place]);
}

/**
 * Inverse NTT; output in [0, q).
 * @param {ArrayLike<number>} fNtt the NTT values, of size a power of 2 from 2 to 512
 * @returns {number[]} the coefficients, in [0, q)
 * @throws {Error} when the size of fNtt is not a power of 2 in [2, 512]
 * @example
 * ```typescript
 * const result = intt([2959, 9332]);
 * // result = [1, 2]
 * ```
 */
export function intt(fNtt: ArrayLike<number>): number[] {
  checkSize(fNtt.length);
  const { inverse, inverseOfSize, falconOrder } = nttTables(fNtt.length);
  const values = new Array<number>(fNtt.length);
  falconOrder.forEach((place, i) => {
    values[place] = modQ(fNtt[i]);
  });
  return inverse(values).map((v) => (v * inverseOfSize) % Q);
}

/**
 * Product in Zq[x]/(x^n + 1).
 * @param {ArrayLike<number>} a the first polynomial
 * @param {ArrayLike<number>} b the second polynomial, of the same size
 * @returns {number[]} a·b mod (x^n + 1, q), in [0, q)
 * @throws {Error} when the sizes differ, or are not a power of 2 in [2, 512]
 * @example
 * ```typescript
 * const result = mulZq([1, 1], [1, 1]);
 * // result = [0, 2]   ((1 + x)² = 2x, since x² = -1)
 * ```
 */
export function mulZq(a: ArrayLike<number>, b: ArrayLike<number>): number[] {
  if (a.length !== b.length) throw new Error('Falcon512: polynomial sizes differ');
  const an = ntt(a);
  const bn = ntt(b);
  return intt(an.map((v, i) => (v * bn[i]) % Q));
}

/**
 * Quotient a / b in Zq[x]/(x^n + 1); throws if b is not invertible.
 * @param {ArrayLike<number>} a the dividend
 * @param {ArrayLike<number>} b the divisor, of the same size
 * @returns {number[]} a / b mod (x^n + 1, q), in [0, q)
 * @throws {Error} when the sizes differ, or b is not invertible mod q
 * @example
 * ```typescript
 * const result = divZq([0, 2], [1, 1]);
 * // result = [1, 1]
 * divZq([1, 2], [0, 0]);
 * // throws Error("Falcon512: polynomial is not invertible mod q")
 * ```
 */
export function divZq(a: ArrayLike<number>, b: ArrayLike<number>): number[] {
  if (a.length !== b.length) throw new Error('Falcon512: polynomial sizes differ');
  const an = ntt(a);
  const bn = ntt(b);
  if (bn.some((v) => v === 0)) throw new Error('Falcon512: polynomial is not invertible mod q');
  return intt(an.map((v, i) => (v * invMod(bn[i])) % Q));
}

/**
 * Exact integer product in Z[x]/(x^n + 1). Only for small coefficients (NTRU equation check,
 * test reference): every partial sum must stay below 2^53.
 * @param {ArrayLike<number>} a the first polynomial
 * @param {ArrayLike<number>} b the second polynomial, of the same size
 * @returns {number[]} the exact product, not reduced mod q
 * @throws {Error} when the sizes differ
 * @example
 * ```typescript
 * const result = mulNegacyclicInt([1, 1, 0, 0], [1, 1, 0, 0]);
 * // result = [1, 2, 1, 0]
 * const result2 = mulNegacyclicInt([1, 0, 0, 1], [1, 0, 0, 1]);
 * // result2 = [1, 0, -1, 2]   (x^3 · x^3 = x^6 = -x^2)
 * ```
 */
export function mulNegacyclicInt(a: ArrayLike<number>, b: ArrayLike<number>): number[] {
  const n = a.length;
  if (b.length !== n) throw new Error('Falcon512: polynomial sizes differ');
  const r: number[] = new Array(n).fill(0);
  for (let i = 0; i < n; i++) {
    const ai = a[i];
    if (ai !== 0) {
      for (let j = 0; j < n; j++) {
        const k = i + j;
        if (k < n) r[k] += ai * b[j];
        else r[k - n] -= ai * b[j];
      }
    }
  }
  return r;
}
