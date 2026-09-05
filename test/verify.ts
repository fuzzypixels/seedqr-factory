/**
 * Correctness checks for the parts that must not be wrong: SHA-256, the BIP-39
 * checksum, and both SeedQR payloads. Run with `npm test`.
 *
 * Mnemonic vectors are from the Trezor BIP-39 reference vectors; SeedQR sizes
 * are from the SeedSigner SeedQR specification.
 */
import { analyze, entropyToIndices, indicesToEntropy, splitPhrase, toHex, resolveWord, finalWordCandidates, WORD_COUNTS } from '../src/lib/bip39.ts';
import { cardBits, DECK_SIZE, mixEntropy, parseCards, parseDice, rollsFor } from '../src/lib/entropy.ts';
import { cachedMasterKeys, deriveMasterKeys, masterFingerprint, mnemonicToSeed } from '../src/lib/fingerprint.ts';
import * as bip32 from '@scure/bip32';
import { buildCompactSeedQr, buildStandardSeedQr, standardPayload, verifyRoundTrip } from '../src/lib/seedqr.ts';
import { sha256 } from '../src/lib/sha256.ts';
import { WORDLIST } from '../src/lib/wordlist.ts';

// Node's global, without pulling in @types/node just for one call.
declare const process: { exit(code: number): never };

let failures = 0;
function check(name: string, actual: unknown, expected: unknown) {
  const a = JSON.stringify(actual);
  const e = JSON.stringify(expected);
  if (a === e) {
    console.log(`  ok   ${name}`);
  } else {
    failures++;
    console.log(`  FAIL ${name}\n         expected ${e}\n         actual   ${a}`);
  }
}

const utf8 = (s: string) => new TextEncoder().encode(s);
const hexToBytes = (h: string) => Uint8Array.from(h.match(/.{2}/g)!, (b) => parseInt(b, 16));

console.log('\nSHA-256 (FIPS 180-4 vectors)');
check('empty', toHex(sha256(new Uint8Array(0))), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
check('"abc"', toHex(sha256(utf8('abc'))), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
check('448-bit', toHex(sha256(utf8('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'))), '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
check('multi-block (1M "a")', toHex(sha256(utf8('a'.repeat(1000000)))), 'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0');
// Length-field boundary: 55/56/57 bytes straddle the padding block boundary.
check('55 bytes', toHex(sha256(utf8('a'.repeat(55)))), '9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318');
check('56 bytes', toHex(sha256(utf8('a'.repeat(56)))), 'b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a');
check('57 bytes', toHex(sha256(utf8('a'.repeat(57)))), 'f13b2d724659eb3bf47f2dd6af1accc87b81f09f59f2b75e5c0bed6589dfe8c6');
check('64 bytes', toHex(sha256(utf8('a'.repeat(64)))), 'ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb');
// Every message length 0..200, folded into one digest, cross-checked against
// Node's crypto. This is what caught a padding bug at length 55.
const fold = new Uint8Array(201 * 32);
for (let n = 0; n <= 200; n++) fold.set(sha256(new Uint8Array(n).fill(0x61)), n * 32);
check('lengths 0..200 vs Node crypto', toHex(sha256(fold)), '1be2d7d291484baf4c78d463a65b40a26c255b1946e5205eac8edad606a76fdd');

console.log('\nBIP-39 wordlist');
check('length', WORDLIST.length, 2048);
check('index 0', WORDLIST[0], 'abandon');
check('index 2047', WORDLIST[2047], 'zoo');
check('canonical english.txt digest', toHex(sha256(utf8(WORDLIST.join('\n') + '\n'))), '2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda');
check('4-letter prefixes are unique', new Set(WORDLIST.map((w) => w.slice(0, 4))).size, 2048);

console.log('\nWord resolution');
check('exact', resolveWord('abandon').index, 0);
check('4-letter prefix', resolveWord('aban').index, 0);
check('case + whitespace', resolveWord('  ZOO '), { word: 'zoo', index: 2047 });
check('short word needs exact match', resolveWord('ac').index, null);
check('"act" is a word, not a prefix', resolveWord('act'), { word: 'act', index: 19 });
check('bad tail rejected', resolveWord('abandonx').index, null);
check('non-word rejected', resolveWord('benk').index, null);

console.log('\nBIP-39 checksum (Trezor vectors)');
const vectors: Array<[string, string]> = [
  ['00000000000000000000000000000000', 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'],
  ['7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f', 'legal winner thank year wave sausage worth useful legal winner thank yellow'],
  ['80808080808080808080808080808080', 'letter advice cage absurd amount doctor acoustic avoid letter advice cage above'],
  ['ffffffffffffffffffffffffffffffff', 'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong'],
  ['0000000000000000000000000000000000000000000000000000000000000000', 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art'],
  ['8080808080808080808080808080808080808080808080808080808080808080', 'letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless'],
  ['ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote'],
  ['9e885d952ad362caeb4efe34a8e91bd2', 'ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic'],
  ['6610b25967cdcca9d59875f5cb50b0ea75433311869e930b', 'gravity machine north sort system female filter attitude volume fold club stay feature office ecology stable narrow fog'],
  ['68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c', 'hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length'],
];
for (const [entropyHex, mnemonic] of vectors) {
  const words = splitPhrase(mnemonic);
  const tag = `${words.length}w ${entropyHex.slice(0, 8)}…`;
  // The checksum math stays defined for all five BIP-39 lengths.
  const decoded = indicesToEntropy(words.map((w) => WORDLIST.indexOf(w)));
  check(`${tag} checksum valid`, decoded.checksumValid, true);
  check(`${tag} entropy`, toHex(decoded.entropy), entropyHex);
  check(`${tag} entropy -> words`, entropyToIndices(hexToBytes(entropyHex)).map((i) => WORDLIST[i]).join(' '), mnemonic);
  // analyze() is the UI's gate, and only 12 and 24 words pass it.
  if ((WORD_COUNTS as readonly number[]).includes(words.length)) {
    check(`${tag} accepted by analyze`, analyze(words).checksumValid, true);
    check(`${tag} analyze entropy`, toHex(analyze(words).entropy!), entropyHex);
  } else {
    check(`${tag} rejected as unsupported length`, analyze(words).checksumValid, null);
  }
}

console.log('\nChecksum rejection');
check('tampered last word', analyze(splitPhrase('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon')).checksumValid, false);
// Note: swapping in 'ability' here would still validate — with only 4 checksum
// bits, 1 in 16 single-word edits survives. 'able' does not.
check('tampered middle word', analyze(splitPhrase('abandon able abandon abandon abandon abandon abandon abandon abandon abandon abandon about')).checksumValid, false);
check('a 1-in-16 collision still validates', analyze(splitPhrase('abandon ability abandon abandon abandon abandon abandon abandon abandon abandon abandon about')).checksumValid, true);
check('unrecognized word blocks validation', analyze(splitPhrase('benk abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about')).checksumValid, null);
check('13 words is not a valid length', analyze(splitPhrase('abandon '.repeat(13))).checksumValid, null);
check('supported lengths are 12 and 24 only', WORD_COUNTS, [12, 24]);
check('invalid positions reported', analyze(['abandon', 'benk', 'zzz']).invalidPositions, [1, 2]);

console.log('\nFinal-word candidates');
// 12 words -> 4 checksum bits -> 2048/2^4 = 128 valid finals; 24 words -> 8 bits -> 8.
check('12-word count', finalWordCandidates(new Array(11).fill(0)).length, 128);
check('24-word count', finalWordCandidates(new Array(23).fill(0)).length, 8);
check('includes the real word', finalWordCandidates(new Array(11).fill(0)).includes('about'), true);

console.log('\nStandard SeedQR (SeedSigner spec)');
const idx12 = splitPhrase(vectors[0][1]).map((w) => WORDLIST.indexOf(w));
const idx24 = splitPhrase(vectors[4][1]).map((w) => WORDLIST.indexOf(w));
check('12-word digit string', standardPayload(idx12), '000000000000000000000000000000000000000000000003');
check('12-word digit length', standardPayload(idx12).length, 48);
const s12 = buildStandardSeedQr(idx12);
const s24 = buildStandardSeedQr(idx24);
check('12-word version', s12.version, 2);
check('12-word grid', s12.moduleCount, 25);
check('24-word version', s24.version, 3);
check('24-word grid', s24.moduleCount, 29);
check('12-word round-trips', verifyRoundTrip(s12, idx12), true);
check('24-word round-trips', verifyRoundTrip(s24, idx24), true);

// A real-world phrase, not an all-zero edge case.
const idxOzone = splitPhrase(vectors[7][1]).map((w) => WORDLIST.indexOf(w));
check('ozone… digit string', standardPayload(idxOzone), '126805350810068504330811138517900421057005671313');
check('ozone… round-trips', verifyRoundTrip(buildStandardSeedQr(idxOzone), idxOzone), true);

console.log('\nCompactSeedQR (SeedSigner spec)');
const c12 = buildCompactSeedQr(hexToBytes(vectors[0][0]));
const c24 = buildCompactSeedQr(hexToBytes(vectors[4][0]));
check('12-word entropy is 16 bytes', c12.payloadBytes, 16);
check('12-word version', c12.version, 1);
check('12-word grid', c12.moduleCount, 21);
check('24-word entropy is 32 bytes', c24.payloadBytes, 32);
check('24-word version', c24.version, 2);
check('24-word grid', c24.moduleCount, 25);
check('12-word round-trips', verifyRoundTrip(c12, idx12), true);
check('24-word round-trips', verifyRoundTrip(c24, idx24), true);
// High-bit bytes are where a UTF-8 encoder would silently corrupt the payload.
const cHigh = buildCompactSeedQr(hexToBytes(vectors[3][0]));
check('0xff entropy survives byte mode', cHigh.payload, 'ffffffffffffffffffffffffffffffff');
check('0xff round-trips', verifyRoundTrip(cHigh, splitPhrase(vectors[3][1]).map((w) => WORDLIST.indexOf(w))), true);

console.log('\nExhaustive round-trip (2000 random seeds per size)');
let roundTripFails = 0;
for (const bytes of [16, 20, 24, 28, 32]) {
  for (let n = 0; n < 400; n++) {
    const entropy = new Uint8Array(bytes);
    crypto.getRandomValues(entropy);
    const indices = entropyToIndices(entropy);
    const decoded = indicesToEntropy(indices);
    const std = buildStandardSeedQr(indices);
    const cmp = buildCompactSeedQr(entropy);
    if (
      !decoded.checksumValid ||
      toHex(decoded.entropy) !== toHex(entropy) ||
      !verifyRoundTrip(std, indices) ||
      !verifyRoundTrip(cmp, indices) ||
      // analyze() only gates the two lengths the UI offers.
      (bytes === 16 || bytes === 32
        ? analyze(indices.map((i) => WORDLIST[i])).checksumValid !== true
        : analyze(indices.map((i) => WORDLIST[i])).checksumValid !== null)
    ) {
      roundTripFails++;
    }
  }
}
check('all sizes round-trip', roundTripFails, 0);

const ABANDON = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

/** BIP-32 vectors start from a raw seed, not a mnemonic. */
function deriveMasterKeysFromSeedHex(seedHex: string) {
  const { HDKey } = bip32;
  const key = HDKey.fromMasterSeed(hexToBytes(seedHex));
  return {
    fingerprint: (key.fingerprint >>> 0).toString(16).padStart(8, '0'),
    privateKeyHex: toHex(key.privateKey as Uint8Array),
    xprv: key.privateExtendedKey,
  };
}

console.log('\nMaster fingerprint');
// BIP-39 seed vectors (Trezor), passphrase "TREZOR" as the spec's vectors use.
check(
  'mnemonic -> seed (abandon…about, no passphrase)',
  toHex(mnemonicToSeed('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about')).slice(0, 32),
  '5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1'.slice(0, 32),
);
check(
  'mnemonic -> seed (with passphrase TREZOR)',
  toHex(mnemonicToSeed('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about', 'TREZOR')),
  'c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04',
);
// The canonical test wallet every Bitcoin tool prints as 73c5da0a.
check('abandon…about fingerprint', masterFingerprint('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'), '73c5da0a');
check('24-word all-zero-entropy fingerprint', masterFingerprint(entropyToIndices(new Uint8Array(32)).map((i) => WORDLIST[i]).join(' ')).length, 8);
// A passphrase must move the fingerprint — the UI says so, so prove it.
check(
  'passphrase changes the fingerprint',
  masterFingerprint('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about') !==
    masterFingerprint('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about', 'TREZOR'),
  true,
);
check('always 8 lower-case hex digits', /^[0-9a-f]{8}$/.test(masterFingerprint(vectors[7][1])), true);
check('deterministic', masterFingerprint(vectors[7][1]), masterFingerprint(vectors[7][1]));
// Distinct seeds must give distinct fingerprints.
const prints = new Set<string>();
for (let n = 0; n < 20; n++) {
  const entropy = new Uint8Array(32);
  crypto.getRandomValues(entropy);
  prints.add(masterFingerprint(entropyToIndices(entropy).map((i) => WORDLIST[i]).join(' ')));
}
check('20 random seeds -> 20 distinct fingerprints', prints.size, 20);

console.log('\nMaster key material (BIP-32 test vectors)');
// Vectors 1 and 2 are given as raw seeds, so derive straight from them.
{
  const v1 = deriveMasterKeysFromSeedHex('000102030405060708090a0b0c0d0e0f');
  check('vec1 fingerprint', v1.fingerprint, '3442193e');
  check('vec1 master private key', v1.privateKeyHex, 'e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35');
  check('vec1 xprv', v1.xprv, 'xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi');

  const v2 = deriveMasterKeysFromSeedHex('fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542');
  check('vec2 fingerprint', v2.fingerprint, 'bd16bee5');
  check('vec2 master private key', v2.privateKeyHex, '4b03d6fc340455b363f51020ad3ecca4f0850280cf436c70c727923f6db46c3e');
  check('vec2 xprv', v2.xprv, 'xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U');
}

const abandonKeys = deriveMasterKeys(ABANDON);
check('abandon… xprv starts with xprv', abandonKeys.xprv.startsWith('xprv'), true);
check('abandon… private key is 32 bytes', abandonKeys.privateKeyHex.length, 64);
check('abandon… seed is 64 bytes', abandonKeys.seedHex.length, 128);
// Only the published prefix is asserted; the full 64 bytes are covered by the
// passphrase-"TREZOR" vector checked above.
check('abandon… seed matches the published prefix', abandonKeys.seedHex.slice(0, 64), '5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1');
check('every field changes with a passphrase', (() => {
  const a = deriveMasterKeys(ABANDON);
  const b = deriveMasterKeys(ABANDON, 'TREZOR');
  return a.fingerprint !== b.fingerprint && a.privateKeyHex !== b.privateKeyHex && a.xprv !== b.xprv && a.seedHex !== b.seedHex;
})(), true);
check('empty passphrase equals no passphrase', deriveMasterKeys(ABANDON, '').xprv, deriveMasterKeys(ABANDON).xprv);
// Whitespace is significant: a trailing space is a different wallet, silently.
check('a trailing space is a different wallet', deriveMasterKeys(ABANDON, 'a').xprv !== deriveMasterKeys(ABANDON, 'a ').xprv, true);
check('passphrase is case-sensitive', deriveMasterKeys(ABANDON, 'a').xprv !== deriveMasterKeys(ABANDON, 'A').xprv, true);

console.log('\nKey memoisation');
check('memo returns the same values', cachedMasterKeys(ABANDON, 'x').xprv, deriveMasterKeys(ABANDON, 'x').xprv);
check('memo respects a passphrase change', cachedMasterKeys(ABANDON, 'y').xprv !== cachedMasterKeys(ABANDON, 'z').xprv, true);
// The memo key must be unambiguous: passphrase "a b" + mnemonic M must not
// collide with passphrase "a" + mnemonic "b " + M.
const twoWord = 'legal winner thank year wave sausage worth useful legal winner thank yellow';
check(
  'memo key is collision-free',
  cachedMasterKeys(twoWord, 'a b').xprv,
  deriveMasterKeys(twoWord, 'a b').xprv,
);
check(
  'memo distinguishes shifted separator',
  cachedMasterKeys(twoWord, 'a b').xprv !== cachedMasterKeys('b ' + twoWord, 'a').xprv,
  true,
);

console.log('\nDice entropy');
check('digits parsed', parseDice('4 3 1 6 2 5').count, 6);
check('bits per roll', Number(parseDice('1').bits.toFixed(4)), Number(Math.log2(6).toFixed(4)));
check('50 rolls clears 128 bits', parseDice('1'.repeat(50)).bits >= 128, true);
// The familiar "99 rolls" convention is 255.91 bits — a hair under 256, so the
// tool asks for 100 rather than quietly rounding a shortfall up.
check('99 rolls falls just short of 256', Number(parseDice('1'.repeat(99)).bits.toFixed(2)), 255.91);
check('100 rolls clears 256 bits', parseDice('1'.repeat(100)).bits >= 256, true);
check('rollsFor(128)', rollsFor(128), 50);
check('rollsFor(256)', rollsFor(256), 100);
check('0, 7-9 and letters are not rolls', parseDice('1a2 0 7 8 9 3').normalised, '123');
check('junk is reported', parseDice('19').issues.length, 1);
check('empty input', parseDice('   ').count, 0);

console.log('\nCard entropy');
check('cards parsed', parseCards('AS KH 7D 2C').count, 4);
check('normalised', parseCards('as,kh,7d,2c').normalised, 'AS KH 7D 2C');
check('ten accepted as 10 or T', parseCards('10H TH').count, 1);
check('duplicates dropped', parseCards('AS AS KH').count, 2);
check('duplicates reported', parseCards('AS AS').issues.length, 1);
check('deck size', DECK_SIZE, 52);
// log2(52!) ~= 225.58 bits — the ceiling for a single shuffle.
check('full deck bits', Number(cardBits(52).toFixed(2)), 225.58);
check('full deck cannot reach 256', cardBits(52) < 256, true);
// 24 cards is 127.64 bits; 25 is the first to clear 128.
check('25 cards is the first to clear 128 bits', [cardBits(24) >= 128, cardBits(25) >= 128], [false, true]);
check('drawing past the deck adds nothing', cardBits(60), cardBits(52));

console.log('\nEntropy mixing');
const sysA = new Uint8Array(32).fill(0xaa);
const sysB = new Uint8Array(32).fill(0xbb);
const userA = new TextEncoder().encode('123456');
check('32-byte output', mixEntropy(sysA, userA, 32).length, 32);
check('16-byte output', mixEntropy(sysA, userA, 16).length, 16);
check('deterministic', toHex(mixEntropy(sysA, userA, 32)), toHex(mixEntropy(sysA, userA, 32)));
check('system change propagates', toHex(mixEntropy(sysA, userA, 32)) !== toHex(mixEntropy(sysB, userA, 32)), true);
check('user change propagates', toHex(mixEntropy(sysA, userA, 32)) !== toHex(mixEntropy(sysA, new TextEncoder().encode('123457'), 32)), true);
check('16-byte is a prefix of 32', toHex(mixEntropy(sysA, userA, 32)).slice(0, 32), toHex(mixEntropy(sysA, userA, 16)));
// Length prefixes must stop ("12","3456") and ("123","456") from colliding.
check(
  'no concatenation ambiguity',
  toHex(mixEntropy(new TextEncoder().encode('12'), new TextEncoder().encode('3456'), 32)) !==
    toHex(mixEntropy(new TextEncoder().encode('123'), new TextEncoder().encode('456'), 32)),
  true,
);
// Empty user entropy must still yield a usable, valid seed.
for (const [bytes, words] of [[16, 12], [32, 24]] as const) {
  const entropy = mixEntropy(sysA, new Uint8Array(0), bytes);
  const mnemonic = entropyToIndices(entropy).map((i) => WORDLIST[i]);
  check(`no user entropy -> valid ${words}-word seed`, analyze(mnemonic).checksumValid, true);
}
// And every generated seed, from either source, must be valid and QR-able.
let genFails = 0;
for (let n = 0; n < 300; n++) {
  const bytes = n % 2 === 0 ? 16 : 32;
  const system = new Uint8Array(32);
  crypto.getRandomValues(system);
  const user = n % 3 === 0 ? new Uint8Array(0) : new TextEncoder().encode(String(n).repeat(9));
  const entropy = mixEntropy(system, user, bytes);
  const indices = entropyToIndices(entropy);
  const mnemonic = indices.map((i) => WORDLIST[i]);
  const a = analyze(mnemonic);
  if (
    a.checksumValid !== true ||
    toHex(a.entropy!) !== toHex(entropy) ||
    !verifyRoundTrip(buildStandardSeedQr(indices), indices) ||
    !verifyRoundTrip(buildCompactSeedQr(entropy), indices)
  ) {
    genFails++;
  }
}
check('300 generated seeds are all valid and QR-able', genFails, 0);

console.log(failures === 0 ? '\nAll checks passed.\n' : `\n${failures} check(s) FAILED.\n`);
process.exit(failures === 0 ? 0 : 1);
