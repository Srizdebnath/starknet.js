/**
 * Entry point of `starknet/falcon`: a signer for the Falcon-512 accounts, a post-quantum signature.
 * Four accounts: `'poseidon'` (built on the Falcon-512 account component of OpenZeppelin Contracts
 * for Cairo, with a Poseidon hash), the two Falcon-512 accounts of OpenZeppelin (`'oz-hint'`,
 * `'oz-direct'`), and the S2morrow account (`'s2morrow'`, kept for compatibility). Import it from
 * `starknet/falcon`, not from `starknet`, and always pass the `accountType`:
 *
 * ```typescript
 * import { Falcon512Signer, falcon512 } from 'starknet/falcon';
 * const { secretKey, publicKey } = falcon512.generateKeyPair();
 * const mySigner = new Falcon512Signer(secretKey, { accountType: 'poseidon' });
 * const myOzSigner = new Falcon512Signer(secretKey, { accountType: 'oz-hint' });
 * ```
 *
 * `mlkem` is a post-quantum key exchange between two accounts that store their key
 * (`get_public_key`): Falcon-512 accounts (`'poseidon'` and OpenZeppelin) and SLH-DSA accounts,
 * whose signatures `starknet/slh-dsa` checks. It uses ML-KEM-768 (FIPS 203). Alice
 * publishes an ML-KEM key, signed by her account. Bob sends her a capsule, signed by his account.
 * Then both have the same secret. See `mlkem.createKey`.
 *
 * The Falcon and ML-KEM code comes from `@noble/post-quantum` (MIT, Paul Miller). Its low-level
 * API signs and checks a hash point computed by starknet.js, because the `'poseidon'` and S2morrow
 * accounts hash the transaction with Poseidon, not with SHAKE256.
 *
 * Status: Falcon as submitted to Round 3 of the NIST post-quantum standardization, not FN-DSA
 * (FIPS 206); noble has no independent audit (its author audited version 0.6.1); signing is not
 * constant-time. Details in the documentation of `Falcon512Signer`.
 * @module
 */
export { Falcon512Signer } from './Falcon512Signer';
export * as falcon512 from './falcon512';
export * as mlkem from './mlkem';
export type { Falcon512KeyPair } from './s2morrow/keys';
export type { Falcon512AccountType, Falcon512Options } from './accountType';
export type {
  MlKemEncapsulation,
  MlKemKey,
  MlKemSignedCapsule,
  MlKemSignedKey,
} from './mlkem/mlkem.type';
