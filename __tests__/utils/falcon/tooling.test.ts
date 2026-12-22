import { randomBytes } from '@noble/hashes/utils.js';
import { poseidonHashMany, poseidonSmall } from '@scure/starknet';
import { hash, num } from '../../../src';

describe('tooling: ESM-only packages under Jest', () => {
  test('@scure/starknet Poseidon matches starknet.js', () => {
    expect(hash.computePoseidonHashOnElements([1n, 2n])).toBe(
      num.toHex(poseidonHashMany([1n, 2n]))
    );
    expect(poseidonSmall([1n, 2n, 3n])).toHaveLength(3);
  });

  test('@noble/hashes loads', () => {
    expect(randomBytes(48)).toHaveLength(48);
  });
});
