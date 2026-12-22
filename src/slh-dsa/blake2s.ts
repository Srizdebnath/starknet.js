import { blake2s } from '@noble/hashes/blake2.js';
import { hmac } from '@noble/hashes/hmac.js';
import { concatBytes } from '@noble/hashes/utils.js';
import type { ADRS, Context, GetContext } from '@noble/post-quantum/slh-dsa.js';

/**
 * The six hash functions of the account type `'blake2s'`, for `createSlhDsa` of noble.
 *
 * The scheme is SLH-DSA-128s, built as the SHA2 instantiation of FIPS 205 (section 11.2), with
 * BLAKE2s in place of SHA-256 and the full 32-byte ADRS. It does not conform to FIPS 205.
 * - F, H, T and PRF hash PK.seed padded with zeros to 64 bytes (one BLAKE2s block), then the
 *   address, then their inputs. They keep the first n bytes of the result.
 * - PRF_msg is HMAC-BLAKE2s, keyed with SK.prf.
 * - H_msg is MGF1 with BLAKE2s, over R, PK.seed and BLAKE2s(R || PK.seed || PK.root || message).
 *
 * The functions return views into buffers that the next call overwrites, as the `Context` of noble
 * allows.
 * @param {SphincsOpts} opts the parameters of SLH-DSA
 * @returns {Function} a function that takes PK.seed (and SK.seed, to sign) and returns the context
 * @example
 * ```typescript
 * import { createSlhDsa, PARAMS } from '@noble/post-quantum/slh-dsa.js';
 * import { blake2sContext } from './blake2s';
 * const slh = createSlhDsa(PARAMS['128s'], { isCompressed: false, getContext: blake2sContext });
 * const result = slh.keygen();
 * // result = { publicKey: Uint8Array(32) [...], secretKey: Uint8Array(64) [...] }
 * ```
 */
export const blake2sContext: GetContext = (opts) => {
  const { N } = opts;
  return (publicSeed, secretSeed) => {
    // PK.seed, then zeros up to one BLAKE2s block (FIPS 205, section 11.2). Hashed once here, then
    // copied before each call.
    const seeded = blake2s
      .create()
      .update(publicSeed)
      .update(new Uint8Array(blake2s.blockLen - N));
    const state = seeded.clone();
    const thash1Out = new Uint8Array(blake2s.outputLen);
    const thashNOut = new Uint8Array(blake2s.outputLen);
    const prfOut = new Uint8Array(blake2s.outputLen);
    const counter = new Uint8Array(4);
    const counterView = new DataView(counter.buffer);

    const thash = (out: Uint8Array, blocks: number, input: Uint8Array, address: ADRS) => {
      const length = blocks * N;
      // `_cloneInto` is a public method of @noble/hashes: it copies `seeded` into `state`.
      // eslint-disable-next-line no-underscore-dangle
      seeded._cloneInto(state);
      state
        .update(address)
        .update(input.length === length ? input : input.subarray(0, length))
        .digestInto(out);
      return out.subarray(0, N);
    };

    // MGF1 (RFC 8017, appendix B.2.1) with BLAKE2s: BLAKE2s(seed || counter) for counter = 0, 1, …
    const mgf1 = (seed: Uint8Array, length: number): Uint8Array => {
      const blocks = Math.ceil(length / blake2s.outputLen);
      const out = new Uint8Array(blocks * blake2s.outputLen);
      for (let i = 0; i < blocks; i += 1) {
        counterView.setUint32(0, i); // 4 bytes, most significant first
        blake2s
          .create()
          .update(seed)
          .update(counter)
          .digestInto(out.subarray(i * blake2s.outputLen));
      }
      return out.subarray(0, length);
    };

    const context = {
      PRFaddr: (address: ADRS) => {
        if (!secretSeed) throw new Error('SLH-DSA: no secret seed');
        // eslint-disable-next-line no-underscore-dangle
        seeded._cloneInto(state);
        state.update(address).update(secretSeed).digestInto(prfOut);
        return prfOut.subarray(0, N);
      },
      PRFmsg: (secretPrf: Uint8Array, random: Uint8Array, message: Uint8Array) =>
        hmac.create(blake2s, secretPrf).update(random).update(message).digest().subarray(0, N),
      // `publicKey` is PK.seed, then PK.root.
      Hmsg: (
        randomizer: Uint8Array,
        publicKey: Uint8Array,
        message: Uint8Array,
        outLen: number
      ) => {
        const R = randomizer.subarray(0, N);
        const digest = blake2s.create().update(R).update(publicKey).update(message).digest();
        return mgf1(concatBytes(R, publicKey.subarray(0, N), digest), outLen);
      },
      thash1: (input: Uint8Array, address: ADRS) => thash(thash1Out, 1, input, address),
      thashN: (blocks: number, input: Uint8Array, address: ADRS) =>
        thash(thashNOut, blocks, input, address),
      clean: () => {
        seeded.destroy();
        state.destroy();
        thash1Out.fill(0);
        thashNOut.fill(0);
        prfOut.fill(0);
      },
    };
    return context as Context;
  };
};
