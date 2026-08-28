import { sha256 } from './sha256.ts';
import { PREFIX_INDEX, WORD_INDEX, WORDLIST } from './wordlist.ts';

/**
 * The lengths this tool offers. BIP-39 also permits 15, 18 and 21 words, but a
 * Bitcoin-only setup has no use for them — every major signer, and both SeedQR
 * formats, are built around 12 or 24. {@link indicesToEntropy} and
 * {@link entropyToIndices} stay general; only the UI is narrowed.
 */
export const WORD_COUNTS = [12, 24] as const;
export type WordCount = (typeof WORD_COUNTS)[number];

/** Entropy size in bytes for each supported length. */
export const ENTROPY_BYTES: Record<WordCount, 16 | 32> = { 12: 16, 24: 32 };

/** Every length the BIP-39 spec itself defines; the checksum math covers all. */
export const BIP39_WORD_COUNTS = [12, 15, 18, 21, 24] as const;

/** Zero-padded, 0-based index as used by SeedQR: "abandon" -> "0000", "zoo" -> "2047". */
export const padIndex = (index: number): string => String(index).padStart(4, '0');

/** One slot of the phrase, resolved as far as it can be. */
export interface Slot {
  /** Exactly what the user typed, trimmed. */
  raw: string;
  /** The BIP-39 word it resolves to, or null if it does not resolve. */
  word: string | null;
  /** 0-based wordlist index, or null. */
  index: number | null;
}

export interface Analysis {
  slots: Slot[];
  /** Slots with text in them. */
  filled: number;
  /** 0-based positions of slots whose text is not a BIP-39 word. */
  invalidPositions: number[];
  /** Every slot filled and resolved. */
  complete: boolean;
  /** Non-null once the phrase is complete: does the BIP-39 checksum hold? */
  checksumValid: boolean | null;
  /** The seed's raw entropy (16-32 bytes) — only when the checksum holds. */
  entropy: Uint8Array | null;
  /**
   * When the phrase is complete but the checksum fails, the words that would
   * make the final slot valid given every preceding word.
   */
  validFinalWords: string[] | null;
}

const LETTERS_ONLY = /[^a-z]/g;

/**
 * Resolve typed text to a wordlist entry.
 *
 * BIP-39 guarantees the first four letters identify a word uniquely, so we
 * accept any unambiguous prefix of four or more letters ("aban" -> "abandon").
 * Shorter input must match a word exactly, since "act" is both a whole word and
 * a prefix of "action".
 */
export function resolveWord(raw: string): { word: string | null; index: number | null } {
  const cleaned = raw.trim().toLowerCase().replace(LETTERS_ONLY, '');
  if (!cleaned) return { word: null, index: null };

  const exact = WORD_INDEX.get(cleaned);
  if (exact !== undefined) return { word: cleaned, index: exact };

  if (cleaned.length >= 4) {
    const byPrefix = PREFIX_INDEX.get(cleaned.slice(0, 4));
    if (byPrefix !== undefined && WORDLIST[byPrefix].startsWith(cleaned)) {
      return { word: WORDLIST[byPrefix], index: byPrefix };
    }
  }
  return { word: null, index: null };
}

/** Words whose first four letters match the given fragment, for autocomplete. */
export function suggest(fragment: string, limit = 6): string[] {
  const cleaned = fragment.trim().toLowerCase().replace(LETTERS_ONLY, '');
  if (!cleaned) return [];
  const hits: string[] = [];
  for (const word of WORDLIST) {
    if (word.startsWith(cleaned)) {
      hits.push(word);
      if (hits.length >= limit) break;
    }
  }
  return hits;
}

/** Split arbitrary pasted text into candidate words. */
export function splitPhrase(text: string): string[] {
  return text
    .toLowerCase()
    .split(/[^a-z]+/)
    .filter(Boolean);
}

// ---------------------------------------------------------------------------
// Entropy <-> indices
// ---------------------------------------------------------------------------

const bitAt = (bytes: Uint8Array, i: number): number => (bytes[i >> 3] >> (7 - (i & 7))) & 1;

/**
 * Turn word indices into the entropy they encode and check the trailing
 * checksum bits against sha256(entropy). Length must be a valid word count.
 */
export function indicesToEntropy(indices: number[]): { entropy: Uint8Array; checksumValid: boolean } {
  const totalBits = indices.length * 11;
  const entropyBits = (totalBits * 32) / 33;
  const checksumBits = totalBits - entropyBits;

  const bits: number[] = [];
  for (const index of indices) {
    for (let b = 10; b >= 0; b--) bits.push((index >> b) & 1);
  }

  const entropy = new Uint8Array(entropyBits / 8);
  for (let i = 0; i < entropyBits; i++) {
    if (bits[i]) entropy[i >> 3] |= 0x80 >> (i & 7);
  }

  const hash = sha256(entropy);
  let checksumValid = true;
  for (let i = 0; i < checksumBits; i++) {
    if (bitAt(hash, i) !== bits[entropyBits + i]) {
      checksumValid = false;
      break;
    }
  }
  return { entropy, checksumValid };
}

/** Inverse of {@link indicesToEntropy}: entropy -> the indices of a valid mnemonic. */
export function entropyToIndices(entropy: Uint8Array): number[] {
  const entropyBits = entropy.length * 8;
  const checksumBits = entropyBits / 32;
  const hash = sha256(entropy);

  const bits: number[] = [];
  for (let i = 0; i < entropyBits; i++) bits.push(bitAt(entropy, i));
  for (let i = 0; i < checksumBits; i++) bits.push(bitAt(hash, i));

  const indices: number[] = [];
  for (let i = 0; i < bits.length; i += 11) {
    let value = 0;
    for (let b = 0; b < 11; b++) value = (value << 1) | bits[i + b];
    indices.push(value);
  }
  return indices;
}

/** Every final word that yields a valid checksum, given all preceding words. */
export function finalWordCandidates(leadingIndices: number[]): string[] {
  const candidates: string[] = [];
  for (let i = 0; i < WORDLIST.length; i++) {
    if (indicesToEntropy([...leadingIndices, i]).checksumValid) candidates.push(WORDLIST[i]);
  }
  return candidates;
}

// ---------------------------------------------------------------------------
// Analysis
// ---------------------------------------------------------------------------

export function analyze(rawSlots: string[]): Analysis {
  const slots: Slot[] = rawSlots.map((raw) => {
    const trimmed = raw.trim();
    const { word, index } = resolveWord(trimmed);
    return { raw: trimmed, word, index };
  });

  const filled = slots.filter((s) => s.raw !== '').length;
  const invalidPositions = slots
    .map((s, i) => (s.raw !== '' && s.index === null ? i : -1))
    .filter((i) => i >= 0);

  const complete = slots.every((s) => s.index !== null);
  const lengthValid = (WORD_COUNTS as readonly number[]).includes(slots.length);

  let checksumValid: boolean | null = null;
  let entropy: Uint8Array | null = null;
  let validFinalWords: string[] | null = null;

  if (complete && lengthValid) {
    const indices = slots.map((s) => s.index as number);
    const decoded = indicesToEntropy(indices);
    checksumValid = decoded.checksumValid;
    entropy = decoded.checksumValid ? decoded.entropy : null;
    if (!decoded.checksumValid) {
      validFinalWords = finalWordCandidates(indices.slice(0, -1));
    }
  }

  return { slots, filled, invalidPositions, complete, checksumValid, entropy, validFinalWords };
}

export const toHex = (bytes: Uint8Array): string =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
