import { HDKey } from '@scure/bip32';
import { pbkdf2 } from '@noble/hashes/pbkdf2.js';
import { sha512 } from '@noble/hashes/sha2.js';

/**
 * Master key material derived from a mnemonic.
 *
 *   1. mnemonic  ->  64-byte seed        PBKDF2-HMAC-SHA512, 2048 rounds
 *   2. seed      ->  master key + chain  HMAC-SHA512, key "Bitcoin seed"
 *   3. key       ->  compressed pubkey   secp256k1 scalar multiplication
 *   4. pubkey    ->  fingerprint         RIPEMD160(SHA256(pubkey)), first 4 bytes
 *
 * SHA-256 is hand-rolled elsewhere in this repo because it is small enough to
 * check against published vectors line by line. secp256k1 is not: a subtle
 * error in the field arithmetic yields a plausible-looking wrong answer, and a
 * fingerprint that is quietly wrong is worse than none at all — someone would
 * conclude their hardware wallet holds a different seed than it does. So this
 * step leans on @scure/bip32 and @noble/hashes, which are audited and widely
 * deployed, and every value below is checked against the BIP-32 test vectors in
 * test/verify.ts.
 *
 * The BIP-39 passphrase enters at step 1, as part of the PBKDF2 salt. It never
 * touches the mnemonic itself, which is why a SeedQR cannot carry it: the same
 * words with a different passphrase are a different wallet entirely.
 */

export interface MasterKeys {
  /** BIP-32 fingerprint, 8 lower-case hex digits, as descriptors write it. */
  fingerprint: string;
  /** The 32-byte master private key at m, hex. */
  privateKeyHex: string;
  /** Serialised extended private key at m (xprv...). */
  xprv: string;
  /** The 64-byte BIP-39 seed, hex. */
  seedHex: string;
}

const toHex = (bytes: Uint8Array): string =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

/** Seed derivation per BIP-39: PBKDF2-HMAC-SHA512, 2048 rounds, 64 bytes. */
export function mnemonicToSeed(mnemonic: string, passphrase = ''): Uint8Array {
  return pbkdf2(sha512, mnemonic.normalize('NFKD'), `mnemonic${passphrase.normalize('NFKD')}`, {
    c: 2048,
    dkLen: 64,
  });
}

export function deriveMasterKeys(mnemonic: string, passphrase = ''): MasterKeys {
  const seed = mnemonicToSeed(mnemonic, passphrase);
  const key = HDKey.fromMasterSeed(seed);

  const keys: MasterKeys = {
    fingerprint: (key.fingerprint >>> 0).toString(16).padStart(8, '0'),
    privateKeyHex: toHex(key.privateKey as Uint8Array),
    xprv: key.privateExtendedKey,
    seedHex: toHex(seed),
  };

  // Drop the live key material from the HDKey once it has been read out. The
  // strings above are the thing the page is being asked to show; leaving a
  // second copy in a reachable object buys nothing.
  key.wipePrivateData();
  seed.fill(0);

  return keys;
}

/** Convenience for callers that only want the fingerprint. */
export const masterFingerprint = (mnemonic: string, passphrase = ''): string =>
  deriveMasterKeys(mnemonic, passphrase).fingerprint;

/**
 * Single-entry memo. render() re-runs on every keystroke, theme toggle and QR
 * tab switch; the 2048-round KDF should not.
 */
let cache: { key: string; value: MasterKeys } | null = null;

export function cachedMasterKeys(mnemonic: string, passphrase = ''): MasterKeys {
  // Length-prefixed: a bare separator would let passphrase "a b" + mnemonic
  // "x y" key identically to passphrase "a" + mnemonic "b x y".
  const key = `${passphrase.length}:${passphrase}:${mnemonic}`;
  if (cache?.key === key) return cache.value;
  const value = deriveMasterKeys(mnemonic, passphrase);
  cache = { key, value };
  return value;
}
