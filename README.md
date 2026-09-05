# SeedQR Factory

A browser tool for BIP-39 seeds: generate one from dice or a card shuffle,
convert a phrase to zero-padded wordlist indexes and back, verify the checksum,
and produce SeedQR codes.

Everything runs in the page. There is no backend, no analytics, and no network
request of any kind — the built page ships a Content-Security-Policy of
`default-src 'none'; connect-src 'none'` that makes outbound requests impossible
rather than merely absent.

Seeds are **12 or 24 words**. BIP-39 also defines 15, 18 and 21, but a
Bitcoin-only setup has no use for them, so the tool does not offer them. (A
phrase of those lengths pasted in still lands intact in a 24-slot grid rather
than being silently cut short.)

## What it does

| | |
|---|---|
| **Generate a seed** | Fresh entropy from the platform CSPRNG, optionally strengthened with dice rolls or a card shuffle. See below. |
| **Phrase → indexes** | Each word becomes its 0-based position in the BIP-39 English wordlist, zero-padded to four digits. `abandon` → `0000`, `zoo` → `2047`. |
| **Indexes → phrase** | Paste digits back in — spaced, or as one unbroken run that gets split into groups of four — and read the words out. Verifies a stamped backup without retyping it. |
| **Checksum validation** | Confirms the phrase is a real BIP-39 mnemonic. On failure it lists every word that *would* make the last position valid. |
| **Master fingerprint** | The BIP-32 fingerprint wallets print and descriptors carry, e.g. `[73c5da0a/84h/0h/0h]` — read it off to confirm a signing device holds this seed. |
| **BIP-39 passphrase** | Optional. Changes the seed and therefore every derived value, but never the words or the SeedQR. |
| **Master keys** | The 64-byte BIP-39 seed, the 32-byte master private key, and the master `xprv`. Collapsed until asked for. |
| **Autocomplete** | Four letters uniquely identify any BIP-39 word; type them and press <kbd>Space</kbd>, <kbd>Tab</kbd> or <kbd>Enter</kbd>. |
| **SeedQR** | Standard and Compact, per the SeedSigner specification. |

### Generating a seed

Two sources, combined by hashing:

```
seed entropy = first 16 or 32 bytes of
               SHA-256( domain ‖ len(system) ‖ system ‖ len(user) ‖ user )
```

- **System randomness** — 32 bytes from `crypto.getRandomValues`. Always mixed
  in and not switchable.
- **Your randomness** — optional. Dice (d6) or a card shuffle.

Hashing both is what makes the optional source safe to offer: the result is
unpredictable if **either** input is. Dice you rolled carelessly cannot weaken
the CSPRNG, and a compromised CSPRNG cannot undo good dice. Inputs are
length-prefixed and domain-separated so no two different pairs can produce the
same pre-image.

The panel shows live entropy against the target as you type:

| Source | Per token | To reach 128 bits | To reach 256 bits |
|---|---|---|---|
| Dice (d6) | 2.585 bits | 50 rolls | 100 rolls |
| Card shuffle | ~5.3 bits, falling | 25 cards | not reachable |

A card shuffle draws without replacement, so each card is worth slightly less
than the last; a full 52-card deck tops out at **225.6 bits** (`log2(52!)`). The
panel says so rather than leaving the bar stuck short of the end — the CSPRNG
covers the remainder. Note that the familiar "99 dice rolls" convention is
255.91 bits, marginally under 256, so this tool asks for 100.

### Derived keys

Shown in the validation panel once a phrase checks out. Derived the standard way:

```
mnemonic --PBKDF2-HMAC-SHA512, 2048 rounds--> 64-byte seed
seed     --HMAC-SHA512("Bitcoin seed")------> master key + chain code
key      --secp256k1------------------------> compressed public key
pubkey   --RIPEMD160(SHA256(.))[0..4]-------> fingerprint
```

The panel always states which case it is showing — "no passphrase" or "with your
passphrase applied" — because a passphrase changes every value below. Someone
comparing a fingerprint against a passphrase-protected device would otherwise
see a mismatch and reasonably panic.

Under a **Show master keys** toggle, collapsed by default, sit the 64-byte
BIP-39 seed, the 32-byte master private key, and the master `xprv`. The entropy
hex shown above them already reconstructs the wallet, so this is not a new
category of exposure — but an `xprv` pastes straight into a wallet, which makes
it the most dangerous string on the page. One deliberate click is cheap
insurance against it landing in a screenshot or a screen share.

#### On the passphrase

A BIP-39 passphrase has no wrong answer. Any string produces a valid wallet, so
a typo does not raise an error — it silently opens a *different, empty* wallet.
That is the classic way people lose coins, and the only defence is to check the
fingerprint against a device you have already set up. The field masks to dots by
default with a **Show** button, since you cannot proofread what you cannot see,
and it is cleared by **Clear all** along with everything else.

A passphrase is deliberately **not** recoverable from a SeedQR: the QR encodes
only the words. Backing up the QR does not back up the passphrase.

This is the one place the tool depends on cryptography it does not implement.
SHA-256 is hand-rolled here because it is small enough to check against
published vectors line by line; secp256k1 is not, and a fingerprint that is
quietly wrong is worse than none at all. That step uses `@scure/bip32` and
`@noble/hashes`, and the result is checked against the BIP-32 test vectors.

### SeedQR formats

| | Encodes | Mode | 12 words | 24 words |
|---|---|---|---|---|
| **Standard** | the 4-digit index string | numeric, ECC L | 25×25 (v2) | 29×29 (v3) |
| **Compact** | the raw entropy bytes, checksum dropped | byte, ECC L | 21×21 (v1) | 25×25 (v2) |

Standard is readable by more wallets. Compact is smaller to transcribe by hand
but needs a wallet that supports it. Both are only offered once the checksum
verifies — a SeedQR of an invalid mnemonic is a backup of nothing.

Every generated code is decoded back before it is shown, and the panel says
"Decodes back to your phrase" only after that round-trip succeeds.

## Security notes

The page is built to be safe to *run*; it cannot make the machine you run it on
safe.

- **Use an offline machine for a seed that holds value.** The tool makes no
  network requests, but the OS, browser extensions, swap, and clipboard managers
  on a connected computer can all still see what you type or generate. A
  live-USB session powered down afterwards is the usual answer. A seed generated
  in a browser is only as trustworthy as the machine underneath it.
- **Nothing is persisted.** `localStorage` holds only the theme, the mask
  toggle, and the word count. Seed material exists only in page memory and is
  gone when the tab closes.
- **Inputs are hidden from autofill.** Each word field gets a randomised `name`
  so password managers never see or store a word.
- **"Hide words"** blurs all derived output for shoulder-surfing; hover to
  reveal.
- **Downloaded SeedQRs are plaintext seeds.** Treat a `.png` or `.svg` exactly
  as you would treat the words written down.
- **The fingerprint is shown even while "Hide words" is on.** It identifies the
  wallet without exposing it, which is exactly what you want when checking a
  device in a room with other people. Everything genuinely secret — entropy,
  seed, private key, `xprv` — blurs under that toggle.
- Runtime dependencies, all MIT:
  [`qrcode-generator`](https://github.com/kazuhikoarase/qrcode-generator) (zero
  deps of its own), plus [`@scure/bip32`](https://github.com/paulmillr/scure-bip32)
  and [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) for the
  fingerprint. The wordlist, SHA-256, entropy mixing, SeedQR construction and
  all BIP-39 logic remain in this repo.

## Running it

```bash
npm install
npm run dev
```

```bash
npm run build
```

`dist/` is plain static files with relative asset paths — drop it at any path on
any static host. To serve it locally:

```bash
npx vite preview
```

An ES-module build cannot be opened directly as a `file://` URL (browsers block
module loading from `file:`), so serve it even on an air-gapped machine — for
example `python3 -m http.server -d dist`.

## Verifying it

```bash
npm test
```

No test framework, no dev dependency — Node runs the TypeScript directly. The
suite covers:

- **SHA-256** against FIPS 180-4 vectors, plus every message length 0–200 folded
  into one digest and compared against Node's `crypto`. This is what caught a
  padding bug at length 55.
- **The wordlist**, hashed and compared to the canonical `english.txt` digest
  `2f5eed…3bda`, and checked that all 2048 four-letter prefixes are unique.
- **BIP-39 checksums** against the Trezor reference vectors at every spec length,
  in both directions, plus rejection cases and the 12/24 length gate.
- **SeedQR** payloads, versions, and module counts against the SeedSigner spec,
  including that high entropy bytes survive byte-mode encoding intact.
- **Derived keys** — BIP-32 test vectors 1 and 2 checked field by field
  (fingerprint, master private key, `xprv`), BIP-39 seed derivation with and
  without a passphrase against the Trezor vectors, and `abandon…about` resolving
  to `73c5da0a`, the value every Bitcoin tool prints for that wallet. Plus that
  a passphrase moves every field, that whitespace and case are significant, and
  that the derivation memo cannot be fooled by a shifted separator.
- **Entropy** — dice and card parsing, duplicate and junk handling, the bit
  arithmetic above, and that the mixer is deterministic, propagates a change in
  either input, and cannot be fooled by concatenation ambiguity.
- **2000 random seeds** per entropy size round-tripped through indexes, both QR
  payloads, and back, plus **300 generated seeds** checked end to end.

## Layout

```
src/lib/wordlist.ts   the 2048 words, vendored and hash-verified
src/lib/sha256.ts     dependency-free SHA-256
src/lib/bip39.ts      word resolution, checksum, entropy <-> indexes
src/lib/entropy.ts    dice and card parsing, entropy accounting, mixing
src/lib/fingerprint.ts BIP-39 seed derivation, master keys and fingerprint
src/lib/seedqr.ts     SeedQR construction, round-trip check, rendering
src/ui/generate.ts    the seed generation dialog
src/ui/               word grid with autocomplete, result panels, DOM helpers
src/main.ts           state and wiring
test/verify.ts        the checks above
```

Indexes throughout are **0-based** (`abandon` = `0000`), matching BIP-39 and the
SeedQR specification.
