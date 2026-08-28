import qrcode from 'qrcode-generator';
import { entropyToIndices, indicesToEntropy, padIndex, toHex } from './bip39.ts';

/**
 * SeedQR generation, following the SeedSigner SeedQR specification.
 *
 *   Standard SeedQR — the concatenated 4-digit, 0-based wordlist indices
 *   ("0000" for abandon), encoded in QR *numeric* mode at error-correction
 *   level L. 12 words -> 48 digits -> version 2 (25x25);
 *   24 words -> 96 digits -> version 3 (29x29).
 *
 *   CompactSeedQR — the seed's raw entropy bytes (checksum bits dropped),
 *   encoded in QR *byte* mode at level L. 12 words -> 16 bytes -> version 1
 *   (21x21); 24 words -> 32 bytes -> version 2 (25x25).
 *
 * Level L and the smallest fitting version are both load-bearing: they are what
 * keep the module count low enough to transcribe onto a metal plate by hand.
 */

export type SeedQrKind = 'standard' | 'compact';

export interface SeedQr {
  kind: SeedQrKind;
  /** Row-major module grid; true = dark. */
  modules: boolean[][];
  moduleCount: number;
  /** QR version 1-40. */
  version: number;
  /** Human-readable description of exactly what was encoded. */
  payload: string;
  /** Bytes of payload data (digits for standard, entropy for compact). */
  payloadBytes: number;
}

const toMatrix = (qr: ReturnType<typeof qrcode>): boolean[][] => {
  const count = qr.getModuleCount();
  return Array.from({ length: count }, (_, row) =>
    Array.from({ length: count }, (_, col) => qr.isDark(row, col)),
  );
};

/** The digit string a Standard SeedQR encodes. */
export const standardPayload = (indices: number[]): string => indices.map(padIndex).join('');

export function buildStandardSeedQr(indices: number[]): SeedQr {
  const digits = standardPayload(indices);
  const qr = qrcode(0, 'L');
  qr.addData(digits, 'Numeric');
  qr.make();
  const moduleCount = qr.getModuleCount();
  return {
    kind: 'standard',
    modules: toMatrix(qr),
    moduleCount,
    version: (moduleCount - 17) / 4,
    payload: digits,
    payloadBytes: digits.length,
  };
}

export function buildCompactSeedQr(entropy: Uint8Array): SeedQr {
  // Byte mode routes the payload through qrcode.stringToBytes. Its default is
  // latin-1, but the library also ships a UTF-8 variant that would silently
  // mangle any byte >= 0x80 — which for a 32-byte seed is most of them. Pin our
  // own latin-1 mapping so the entropy reaches the encoder untouched no matter
  // what else on the page has touched that hook.
  qrcode.stringToBytes = (s: string) => Array.from(s, (c) => c.charCodeAt(0) & 0xff);

  const latin1 = Array.from(entropy, (b) => String.fromCharCode(b)).join('');
  const qr = qrcode(0, 'L');
  qr.addData(latin1, 'Byte');
  qr.make();
  const moduleCount = qr.getModuleCount();
  return {
    kind: 'compact',
    modules: toMatrix(qr),
    moduleCount,
    version: (moduleCount - 17) / 4,
    payload: toHex(entropy),
    payloadBytes: entropy.length,
  };
}

/**
 * Re-derive the mnemonic from what each QR actually encodes. Rendering from the
 * decoded payload rather than from the input is the whole point: if these words
 * match what you typed, the QR is provably correct.
 */
export function verifyRoundTrip(qr: SeedQr, expectedIndices: number[]): boolean {
  const decoded =
    qr.kind === 'standard'
      ? (qr.payload.match(/.{4}/g) ?? []).map(Number)
      : entropyToIndices(Uint8Array.from(qr.payload.match(/.{2}/g) ?? [], (h) => parseInt(h, 16)));

  return (
    decoded.length === expectedIndices.length &&
    decoded.every((v, i) => v === expectedIndices[i]) &&
    indicesToEntropy(decoded).checksumValid
  );
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

/** Quiet zone required by the QR spec, in modules. */
export const QUIET_ZONE = 4;

export function drawToCanvas(qr: SeedQr, canvas: HTMLCanvasElement, cssSize: number): void {
  const dpr = window.devicePixelRatio || 1;
  const total = qr.moduleCount + QUIET_ZONE * 2;
  // Snap to a whole number of device pixels per module so no module blurs.
  const scale = Math.max(1, Math.floor((cssSize * dpr) / total));
  const pixels = total * scale;

  canvas.width = pixels;
  canvas.height = pixels;
  canvas.style.width = `${pixels / dpr}px`;
  canvas.style.height = `${pixels / dpr}px`;

  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  ctx.imageSmoothingEnabled = false;
  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, pixels, pixels);
  ctx.fillStyle = '#000000';
  for (let row = 0; row < qr.moduleCount; row++) {
    for (let col = 0; col < qr.moduleCount; col++) {
      if (qr.modules[row][col]) {
        ctx.fillRect((col + QUIET_ZONE) * scale, (row + QUIET_ZONE) * scale, scale, scale);
      }
    }
  }
}

/** Vector output, for printing at any size without resampling artifacts. */
export function toSvg(qr: SeedQr): string {
  const total = qr.moduleCount + QUIET_ZONE * 2;
  let path = '';
  for (let row = 0; row < qr.moduleCount; row++) {
    for (let col = 0; col < qr.moduleCount; col++) {
      if (qr.modules[row][col]) path += `M${col + QUIET_ZONE} ${row + QUIET_ZONE}h1v1h-1z`;
    }
  }
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" shape-rendering="crispEdges">`,
    `<rect width="${total}" height="${total}" fill="#fff"/>`,
    `<path d="${path}" fill="#000"/>`,
    `</svg>`,
  ].join('');
}
