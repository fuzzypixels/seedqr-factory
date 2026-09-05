import { padIndex, toHex } from '../lib/bip39.ts';
import { cachedMasterKeys } from '../lib/fingerprint.ts';
import type { Analysis } from '../lib/bip39.ts';
import type { MasterKeys } from '../lib/fingerprint.ts';
import {
  buildCompactSeedQr,
  buildStandardSeedQr,
  drawToCanvas,
  toSvg,
  verifyRoundTrip,
} from '../lib/seedqr.ts';
import type { SeedQr, SeedQrKind } from '../lib/seedqr.ts';
import { ICON, copyButton, downloadBlob, h, svgIcon } from './dom.ts';

const cardHeader = (title: string, hint?: string, ...trailing: Node[]): HTMLElement =>
  h(
    'div',
    { class: 'flex flex-wrap items-center gap-x-3 gap-y-2 border-b border-line px-4 py-3 sm:px-5' },
    h('h3', { class: 'text-sm font-semibold' }, title),
    hint ? h('span', { class: 'text-xs text-dim' }, hint) : null,
    trailing.length ? h('div', { class: 'no-print ml-auto flex items-center gap-2' }, ...trailing) : null,
  );

const statRow = (label: string, value: string): HTMLElement =>
  h(
    'div',
    { class: 'flex items-baseline justify-between gap-4 py-1' },
    h('span', { class: 'text-xs text-dim' }, label),
    h('span', { class: 'font-mono text-xs text-ink tabular-nums' }, value),
  );

// ── Status ────────────────────────────────────────────────────────────────

/**
 * Whether the master key block is expanded. Held at module scope because
 * renderStatus() replaces the card's children on every keystroke — a <details>
 * would otherwise snap shut as you type.
 */
let keysRevealed = false;

export function renderStatus(root: HTMLElement, analysis: Analysis, passphrase = ''): void {
  const total = analysis.slots.length;
  const bad = analysis.invalidPositions;

  let tone: 'ok' | 'bad' | 'idle' = 'idle';
  let title = 'Waiting for words';
  let detail = `Enter all ${total} words to check the BIP-39 checksum.`;

  if (bad.length > 0) {
    tone = 'bad';
    const first = bad[0];
    title = bad.length === 1 ? `Word ${first + 1} is not a BIP-39 word` : `${bad.length} words are not in the wordlist`;
    detail =
      bad.length === 1
        ? `“${analysis.slots[first].raw}” does not appear in the 2048-word list.`
        : `Positions ${bad.map((i) => i + 1).join(', ')} do not match any word.`;
  } else if (!analysis.complete) {
    title = `${analysis.filled} of ${total} words`;
    detail = `${total - analysis.filled} still to go.`;
  } else if (analysis.checksumValid === true) {
    tone = 'ok';
    title = `Valid ${total}-word mnemonic`;
    detail = `Checksum verified. ${(analysis.entropy?.length ?? 0) * 8} bits of entropy.`;
  } else if (analysis.checksumValid === false) {
    tone = 'bad';
    title = 'Checksum does not match';
    detail = 'Every word is real, but this combination is not a valid BIP-39 mnemonic.';
  }

  const colour = tone === 'ok' ? 'var(--c-ok)' : tone === 'bad' ? 'var(--c-bad)' : 'var(--c-faint)';
  const icon =
    tone === 'ok'
      ? 'M9 12l2 2 4-4M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z'
      : tone === 'bad'
        ? 'M12 8v5M12 16h.01M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z'
        : 'M12 8v4l3 2M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z';

  const glyph = svgIcon(icon, 'size-5 shrink-0');
  glyph.style.color = colour;

  const children: Node[] = [
    h(
      'div',
      { class: 'flex items-start gap-3' },
      glyph,
      h(
        'div',
        { class: 'min-w-0' },
        h('p', { class: 'text-sm font-semibold', style: `color:${colour}` }, title),
        h('p', { class: 'mt-0.5 text-xs leading-relaxed text-dim' }, detail),
      ),
    ),
  ];

  if (analysis.entropy) {
    const mnemonic = analysis.slots.map((s) => s.word).join(' ');
    const keys = cachedMasterKeys(mnemonic, passphrase);
    children.push(
      h(
        'div',
        { class: 'mt-4 border-t border-line pt-3' },
        statRow('Words', String(total)),
        statRow('Entropy', `${analysis.entropy.length * 8} bits`),
        // The master fingerprint is the value you read off a hardware wallet to
        // confirm it holds this seed, so it gets the accent and stays legible
        // while "Hide words" is on — it identifies the wallet without exposing it.
        h(
          'div',
          { class: 'flex items-baseline justify-between gap-4 py-1' },
          h('span', { class: 'text-xs text-dim' }, 'Fingerprint'),
          h(
            'span',
            {
              class: 'font-mono text-xs font-semibold tabular-nums select-all',
              style: 'color:var(--c-accent)',
              title: passphrase
                ? 'BIP-32 master key fingerprint for this mnemonic and passphrase'
                : 'BIP-32 master key fingerprint, derived with no BIP-39 passphrase',
            },
            keys.fingerprint,
          ),
        ),
        h(
          'p',
          { class: 'mt-0.5 mb-1 text-[0.68rem] leading-relaxed text-faint' },
          passphrase
            ? 'Master key, with your passphrase applied.'
            : 'Master key, no passphrase. A BIP-39 passphrase changes this value.',
        ),
        h(
          'div',
          { class: 'mt-2' },
          h('p', { class: 'label mb-1' }, 'Entropy (hex)'),
          h(
            'p',
            {
              class:
                'maskable rounded-lg border border-line bg-raised p-2 font-mono text-[0.7rem] leading-relaxed break-all text-dim select-all',
            },
            toHex(analysis.entropy),
          ),
        ),
        keyMaterialBlock(keys),
      ),
    );
  }

  // A failed checksum is almost always a wrong last word — so say which words work.
  if (analysis.validFinalWords) {
    const list = analysis.validFinalWords;
    children.push(
      h(
        'details',
        { class: 'mt-4 border-t border-line pt-3' },
        h(
          'summary',
          { class: 'cursor-pointer text-xs font-medium text-dim hover:text-ink' },
          `${list.length} words would make word ${total} valid`,
        ),
        h(
          'div',
          { class: 'maskable mt-2 flex flex-wrap gap-1' },
          ...list.map((word) =>
            h('span', { class: 'rounded bg-raised px-1.5 py-0.5 font-mono text-[0.7rem] text-dim' }, word),
          ),
        ),
      ),
    );
  }

  root.replaceChildren(...children);
}

/**
 * Master key material, collapsed by default.
 *
 * The entropy hex above is already enough to reconstruct the wallet, so this is
 * not a new category of exposure — but an xprv is directly pasteable into a
 * wallet, which makes it the single most dangerous string on the page. One
 * deliberate click to open is cheap insurance against it landing in a
 * screenshot or a screen share.
 */
function keyMaterialBlock(keys: MasterKeys): HTMLElement {
  const body = h(
    'div',
    { class: 'mt-2 space-y-2' },
    secretRow('Master private key (hex)', keys.privateKeyHex),
    secretRow('Master extended private key', keys.xprv),
    secretRow('BIP-39 seed (hex)', keys.seedHex),
    h(
      'p',
      { class: 'text-[0.68rem] leading-relaxed', style: 'color:var(--c-bad)' },
      'Anyone holding any one of these controls every address this seed can produce. They are not recoverable if leaked.',
    ),
  );
  body.classList.toggle('hidden', !keysRevealed);

  const toggle = h(
    'button',
    {
      type: 'button',
      class: 'no-print flex w-full items-center gap-1.5 text-left text-xs font-medium text-dim hover:text-ink',
      'aria-expanded': String(keysRevealed),
    },
    h('span', { class: 'font-mono text-[0.65rem]' }, keysRevealed ? '\u25be' : '\u25b8'),
    keysRevealed ? 'Hide master keys' : 'Show master keys',
  );

  toggle.addEventListener('click', () => {
    keysRevealed = !keysRevealed;
    body.classList.toggle('hidden', !keysRevealed);
    toggle.setAttribute('aria-expanded', String(keysRevealed));
    toggle.replaceChildren(
      h('span', { class: 'font-mono text-[0.65rem]' }, keysRevealed ? '\u25be' : '\u25b8'),
      document.createTextNode(keysRevealed ? 'Hide master keys' : 'Show master keys'),
    );
  });

  return h('div', { class: 'mt-3 border-t border-line pt-3' }, toggle, body);
}

function secretRow(label: string, value: string): HTMLElement {
  return h(
    'div',
    {},
    h(
      'div',
      { class: 'mb-1 flex items-center justify-between gap-2' },
      h('span', { class: 'label' }, label),
      h('span', { class: 'no-print' }, copyButton('Copy', () => value, '!px-2 !py-1 !text-xs')),
    ),
    h(
      'p',
      {
        class:
          'maskable rounded-lg border border-line bg-raised p-2 font-mono text-[0.7rem] leading-relaxed break-all text-dim select-all',
      },
      value,
    ),
  );
}

// ── Index output ──────────────────────────────────────────────────────────

export function renderOutput(root: HTMLElement, analysis: Analysis): void {
  const resolved = analysis.slots.filter((s) => s.index !== null);
  const indices = resolved.map((s) => s.index as number);
  const spaced = indices.map(padIndex).join(' ');
  const unbroken = indices.map(padIndex).join('');
  const phrase = resolved.map((s) => s.word).join(' ');
  const ready = resolved.length > 0;

  root.replaceChildren(
    cardHeader(
      'Indexes',
      '0-based · 0000–2047',
      ready ? copyButton('Words + indexes', () =>
        resolved.map((s, i) => `${String(i + 1).padStart(2, '0')}  ${(s.word as string).padEnd(8)} ${padIndex(s.index as number)}`).join('\n'),
      ) : h('span', {}),
    ),
    h(
      'div',
      { class: 'p-4 sm:p-5' },
      ready
        ? h(
            'ol',
            {
              class:
                'maskable scroll-thin grid max-h-72 grid-cols-1 gap-x-6 overflow-y-auto pr-1 sm:grid-cols-2 lg:grid-cols-1 xl:grid-cols-2',
            },
            ...resolved.map((slot, i) =>
              h(
                'li',
                { class: 'flex items-baseline gap-2 border-b border-line/60 py-1 last:border-0' },
                h('span', { class: 'w-5 shrink-0 text-right font-mono text-[0.68rem] text-faint tabular-nums' }, String(i + 1)),
                h('span', { class: 'truncate font-mono text-[0.82rem] text-ink' }, slot.word as string),
                h(
                  'span',
                  { class: 'ml-auto font-mono text-[0.82rem] tabular-nums select-all', style: 'color:var(--c-accent)' },
                  padIndex(slot.index as number),
                ),
              ),
            ),
          )
        : h('p', { class: 'py-6 text-center text-xs text-dim' }, 'Indexes appear here as you type.'),
    ),
    ready
      ? h(
          'div',
          { class: 'space-y-3 border-t border-line px-4 py-4 sm:px-5' },
          payloadBlock('Spaced', spaced),
          payloadBlock('Unbroken digit string', unbroken),
          payloadBlock('Normalised phrase', phrase),
        )
      : h('span', {}),
  );
}

function payloadBlock(label: string, value: string): HTMLElement {
  return h(
    'div',
    {},
    h(
      'div',
      { class: 'mb-1 flex items-center justify-between gap-2' },
      h('span', { class: 'label' }, label),
      h(
        'span',
        { class: 'no-print' },
        copyButton('Copy', () => value, '!px-2 !py-1 !text-xs'),
      ),
    ),
    h(
      'p',
      {
        class:
          'maskable rounded-lg border border-line bg-raised p-2 font-mono text-[0.72rem] leading-relaxed break-all text-dim select-all',
      },
      value,
    ),
  );
}

// ── SeedQR ────────────────────────────────────────────────────────────────

const KIND_LABEL: Record<SeedQrKind, string> = { standard: 'Standard', compact: 'Compact' };

export function renderQr(
  root: HTMLElement,
  analysis: Analysis,
  kind: SeedQrKind,
  onKind: (kind: SeedQrKind) => void,
): void {
  const tabs = h(
    'div',
    { class: 'no-print inline-flex rounded-lg bg-raised p-1', role: 'tablist', 'aria-label': 'SeedQR format' },
    ...(['standard', 'compact'] as SeedQrKind[]).map((k) =>
      h(
        'button',
        {
          class: 'chip !px-2.5 !py-1 !text-xs',
          role: 'tab',
          'aria-selected': String(k === kind),
          onclick: () => onKind(k),
        },
        KIND_LABEL[k],
      ),
    ),
  );

  // Both formats are gated on a verified checksum: a SeedQR of an invalid
  // mnemonic is a backup of nothing, and every hardware signer would reject it.
  if (!analysis.entropy || analysis.checksumValid !== true) {
    root.replaceChildren(
      cardHeader('SeedQR', undefined, tabs),
      h(
        'div',
        { class: 'flex flex-col items-center gap-2 px-5 py-10 text-center' },
        h('div', { class: 'grid size-16 place-items-center rounded-xl border border-dashed border-line-strong' },
          h('span', { class: 'font-mono text-[0.6rem] text-faint' }, 'QR'),
        ),
        h('p', { class: 'max-w-xs text-xs leading-relaxed text-dim' },
          'A SeedQR is generated once the phrase is complete and its checksum verifies.',
        ),
      ),
    );
    return;
  }

  const indices = analysis.slots.map((s) => s.index as number);
  const qr: SeedQr =
    kind === 'standard' ? buildStandardSeedQr(indices) : buildCompactSeedQr(analysis.entropy);
  const verified = verifyRoundTrip(qr, indices);

  const canvas = h('canvas', {
    class: 'maskable rounded-lg',
    role: 'img',
    'aria-label': `${KIND_LABEL[kind]} SeedQR, ${qr.moduleCount} by ${qr.moduleCount} modules`,
  }) as HTMLCanvasElement;

  const badge = h(
    'span',
    {
      class: 'inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[0.68rem] font-medium',
      style: verified
        ? 'color:var(--c-ok);background:color-mix(in oklab,var(--c-ok) 14%,transparent)'
        : 'color:var(--c-bad);background:color-mix(in oklab,var(--c-bad) 14%,transparent)',
    },
    verified ? 'Decodes back to your phrase' : 'Round-trip check FAILED',
  );

  const filenameStem = `seedqr-${kind}-${analysis.slots.length}w`;

  root.replaceChildren(
    cardHeader('SeedQR', undefined, tabs),
    h(
      'div',
      { class: 'flex flex-col items-center gap-3 px-4 py-5 sm:px-5' },
      h('div', { class: 'rounded-xl bg-white p-2 shadow-sm' }, canvas),
      badge,
      h(
        'p',
        { class: 'text-center font-mono text-[0.7rem] text-dim' },
        `${qr.moduleCount} × ${qr.moduleCount} modules · QR version ${qr.version} · ECC level L`,
      ),
      h(
        'p',
        { class: 'max-w-sm text-center text-[0.72rem] leading-relaxed text-dim' },
        kind === 'standard'
          ? `Encodes the ${qr.payloadBytes} index digits in numeric mode — the format SeedSigner calls a Standard SeedQR.`
          : `Encodes the ${qr.payloadBytes} raw entropy bytes in byte mode, dropping the checksum bits. Smaller to transcribe, but only readable by wallets that support CompactSeedQR.`,
      ),
    ),
    h(
      'div',
      { class: 'space-y-3 border-t border-line px-4 py-4 sm:px-5' },
      payloadBlock(kind === 'standard' ? 'Encoded digits' : 'Encoded entropy (hex)', qr.payload),
      h(
        'div',
        { class: 'no-print flex flex-wrap gap-2' },
        h(
          'button',
          {
            type: 'button',
            class: 'btn',
            onclick: () => canvas.toBlob((b) => b && downloadBlob(b, `${filenameStem}.png`), 'image/png'),
          },
          svgIcon(ICON.download, 'size-3.5'),
          'PNG',
        ),
        h(
          'button',
          {
            type: 'button',
            class: 'btn',
            onclick: () =>
              downloadBlob(new Blob([toSvg(qr)], { type: 'image/svg+xml' }), `${filenameStem}.svg`),
          },
          svgIcon(ICON.download, 'size-3.5'),
          'SVG',
        ),
      ),
      h(
        'p',
        { class: 'text-[0.7rem] leading-relaxed text-faint' },
        'A downloaded SeedQR is a plaintext copy of your seed. Save it only to media you would trust with the words themselves.',
      ),
    ),
  );

  // Size the canvas after layout so it fills the card without overflowing it.
  requestAnimationFrame(() => {
    const available = Math.min(root.clientWidth - 64, 320);
    drawToCanvas(qr, canvas, Math.max(180, available));
  });
}
