import { sha256 } from './sha256.ts';

/**
 * Seed entropy: system randomness, optionally strengthened with physical
 * randomness the user supplies.
 *
 * The security property that matters: the final entropy is the hash of *both*
 * sources, so it is unpredictable if **either** one is. Dice you rolled badly
 * cannot weaken the CSPRNG, and a backdoored CSPRNG cannot undo good dice. That
 * is the whole reason for hashing rather than, say, using the dice alone.
 */

export type EntropyKind = 'none' | 'dice' | 'cards';

export interface UserEntropy {
  kind: EntropyKind;
  /** Normalised echo of what was accepted. */
  normalised: string;
  /** Bytes handed to the mixer (empty for 'none'). */
  bytes: Uint8Array;
  /** Shannon entropy of the accepted tokens, in bits. */
  bits: number;
  /** Count of accepted tokens (rolls or cards). */
  count: number;
  /** Anything the user should know about their input. */
  issues: string[];
}

const EMPTY: UserEntropy = {
  kind: 'none',
  normalised: '',
  bytes: new Uint8Array(0),
  bits: 0,
  count: 0,
  issues: [],
};

const encoder = new TextEncoder();

// ── Dice ───────────────────────────────────────────────────────────────────

/** log2(6): the entropy of one fair d6 roll. */
export const BITS_PER_ROLL = Math.log2(6);

/** Rolls needed to cover a target, e.g. 50 for 128 bits, 99 for 256. */
export const rollsFor = (bits: number): number => Math.ceil(bits / BITS_PER_ROLL);

export function parseDice(input: string): UserEntropy {
  const digits = input.replace(/[^1-6]/g, '');
  const rejected = input.replace(/\s/g, '').length - digits.length;
  if (!digits) {
    return { ...EMPTY, kind: 'dice', issues: rejected ? ['Only the digits 1–6 count as rolls.'] : [] };
  }
  return {
    kind: 'dice',
    normalised: digits,
    bytes: encoder.encode(digits),
    bits: digits.length * BITS_PER_ROLL,
    count: digits.length,
    issues: rejected ? [`Ignored ${rejected} character${rejected === 1 ? '' : 's'} that is not 1–6.`] : [],
  };
}

// ── Cards ──────────────────────────────────────────────────────────────────

const RANKS = ['A', '2', '3', '4', '5', '6', '7', '8', '9', 'T', 'J', 'Q', 'K'];
const SUITS = ['C', 'D', 'H', 'S'];
export const DECK_SIZE = RANKS.length * SUITS.length;

/**
 * Entropy of drawing `n` distinct cards from a shuffled deck, without
 * replacement: log2(52) + log2(51) + … A full 52-card shuffle is log2(52!),
 * about 225.6 bits — short of 256, which is why the CSPRNG is always mixed in.
 */
export function cardBits(n: number): number {
  let bits = 0;
  for (let i = 0; i < Math.min(n, DECK_SIZE); i++) bits += Math.log2(DECK_SIZE - i);
  return bits;
}

/** Accepts "AS KH 7D", "as,kh,7d", "10C" for the ten, in any case. */
export function parseCards(input: string): UserEntropy {
  const tokens = input.toUpperCase().match(/(?:10|[A2-9TJQK])[CDHS]/g) ?? [];
  const stray = input.replace(/[\s,]/g, '').length - tokens.join('').length;

  const seen = new Set<string>();
  const accepted: string[] = [];
  let duplicates = 0;
  for (const token of tokens) {
    const card = (token.startsWith('10') ? 'T' + token.slice(2) : token) as string;
    if (seen.has(card)) {
      duplicates++;
      continue;
    }
    seen.add(card);
    accepted.push(card);
  }

  const issues: string[] = [];
  if (stray > 0) issues.push('Ignored text that is not a card, e.g. "AS", "10H", "7d".');
  if (duplicates > 0) {
    issues.push(`Dropped ${duplicates} repeated card${duplicates === 1 ? '' : 's'} — a shuffle deals each card once.`);
  }

  if (!accepted.length) return { ...EMPTY, kind: 'cards', issues };
  return {
    kind: 'cards',
    normalised: accepted.join(' '),
    bytes: encoder.encode(accepted.join('')),
    bits: cardBits(accepted.length),
    count: accepted.length,
    issues,
  };
}

export const parseUserEntropy = (kind: EntropyKind, input: string): UserEntropy =>
  kind === 'dice' ? parseDice(input) : kind === 'cards' ? parseCards(input) : EMPTY;

// ── Mixing ─────────────────────────────────────────────────────────────────

/** Domain separator, so this construction can never collide with another. */
const DOMAIN = encoder.encode('SeedQR Factory/entropy/v1');

const u32be = (value: number): Uint8Array => {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, false);
  return out;
};

/**
 * Fold the system CSPRNG and the user's physical randomness into seed entropy.
 *
 * Inputs are length-prefixed so no pair of different inputs can produce the
 * same byte string, then hashed once. Taking the leading 16 bytes for a 12-word
 * seed is a standard truncation of a 256-bit digest.
 */
export function mixEntropy(system: Uint8Array, user: Uint8Array, byteLength: 16 | 32): Uint8Array {
  const parts = [DOMAIN, u32be(system.length), system, u32be(user.length), user];
  const total = parts.reduce((n, p) => n + p.length, 0);
  const buffer = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    buffer.set(part, offset);
    offset += part.length;
  }
  return sha256(buffer).slice(0, byteLength);
}

/** Fresh bytes from the platform CSPRNG. */
export function systemEntropy(byteLength: number): Uint8Array {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return bytes;
}
