import { ENTROPY_BYTES, WORD_COUNTS, entropyToIndices } from '../lib/bip39.ts';
import type { WordCount } from '../lib/bip39.ts';
import { WORDLIST } from '../lib/wordlist.ts';
import {
  DECK_SIZE,
  cardBits,
  mixEntropy,
  parseUserEntropy,
  rollsFor,
  systemEntropy,
} from '../lib/entropy.ts';
import type { EntropyKind } from '../lib/entropy.ts';
import { h } from './dom.ts';

/**
 * The "Generate a seed" dialog.
 *
 * Two sources are offered, and the system CSPRNG is not one the user can turn
 * off — it is always mixed in, so adding dice or cards can only ever help. The
 * panel states the construction plainly rather than asking for trust.
 */

const TARGET_BITS: Record<WordCount, number> = { 12: 128, 24: 256 };

interface GeneratorState {
  count: WordCount;
  kind: EntropyKind;
  input: string;
}

export function createGenerator(onGenerate: (words: string[], count: WordCount) => void): {
  open: (count: WordCount) => void;
} {
  const state: GeneratorState = { count: 12, kind: 'none', input: '' };

  const textarea = h('textarea', {
    rows: '3',
    spellcheck: 'false',
    autocomplete: 'off',
    autocorrect: 'off',
    autocapitalize: 'off',
    class:
      'w-full resize-y rounded-lg border border-line bg-raised p-2.5 font-mono text-sm leading-relaxed text-ink outline-none placeholder:text-faint/60 focus:border-accent',
  }) as HTMLTextAreaElement;

  const readout = h('p', { class: 'font-mono text-xs tabular-nums' });
  const bar = h('div', { class: 'h-full rounded-full transition-[width]' });
  const barTrack = h('div', { class: 'mt-2 h-1.5 overflow-hidden rounded-full bg-raised' }, bar);
  const issues = h('p', { class: 'mt-1.5 text-xs' });
  const inputBlock = h('div', { class: 'mt-3' }, textarea, barTrack, readout, issues);
  const formula = h('p', { class: 'text-[0.72rem] leading-relaxed text-dim' });

  const countGroup = h('div', { class: 'inline-flex rounded-lg bg-raised p-1', role: 'group' });
  const kindGroup = h('div', { class: 'mt-2 inline-flex flex-wrap gap-1 rounded-lg bg-raised p-1', role: 'radiogroup' });

  const generateButton = h('button', { type: 'button', class: 'btn btn-accent' }, 'Generate') as HTMLButtonElement;
  const cancelButton = h('button', { type: 'button', class: 'btn' }, 'Cancel') as HTMLButtonElement;

  const dialog = h(
    'dialog',
    {
      class:
        'card m-auto w-[min(34rem,calc(100vw-2rem))] p-0 text-ink backdrop:bg-black/60 backdrop:backdrop-blur-sm',
      'aria-labelledby': 'gen-title',
    },
    h(
      'div',
      { class: 'border-b border-line px-5 py-4' },
      h('h2', { id: 'gen-title', class: 'text-base font-semibold' }, 'Generate a new seed'),
      h(
        'p',
        { class: 'mt-1 text-xs leading-relaxed text-dim' },
        'Creates a fresh BIP-39 mnemonic from your browser’s cryptographic RNG, optionally strengthened with randomness you generate physically.',
      ),
    ),

    h(
      'div',
      { class: 'scroll-thin max-h-[60vh] space-y-5 overflow-y-auto px-5 py-4' },

      h('div', {}, h('p', { class: 'label mb-1.5' }, 'Seed length'), countGroup),

      h(
        'div',
        {},
        h('p', { class: 'label mb-1.5' }, 'Source 1 · System randomness'),
        h(
          'div',
          { class: 'flex items-start gap-2 rounded-lg border border-line bg-raised px-3 py-2.5' },
          h('span', { class: 'mt-0.5 text-sm', style: 'color:var(--c-ok)' }, '✓'),
          h(
            'p',
            { class: 'text-xs leading-relaxed text-dim' },
            h('span', { class: 'font-mono text-ink' }, 'crypto.getRandomValues'),
            ' — 32 bytes from the operating system’s CSPRNG. Always mixed in and not switchable, so anything you add below can only strengthen the result.',
          ),
        ),
      ),

      h(
        'div',
        {},
        h('p', { class: 'label mb-1.5' }, 'Source 2 · Your own randomness (optional)'),
        kindGroup,
        inputBlock,
      ),

      h('div', { class: 'rounded-lg border border-line bg-raised px-3 py-2.5' }, formula),

      h(
        'div',
        {
          class: 'rounded-lg border px-3 py-2.5',
          style:
            'border-color:color-mix(in oklab,var(--c-warn) 40%,var(--c-line));background:color-mix(in oklab,var(--c-warn) 8%,transparent)',
        },
        h(
          'p',
          { class: 'text-[0.72rem] leading-relaxed text-dim' },
          h('strong', { class: 'font-semibold text-ink' }, 'A seed generated in a browser is only as trustworthy as the machine. '),
          'For anything of value, generate it on an air-gapped computer or on dedicated signing hardware, and treat what appears here as live key material the moment it exists.',
        ),
      ),
    ),

    h('div', { class: 'flex items-center justify-end gap-2 border-t border-line px-5 py-3' }, cancelButton, generateButton),
  ) as HTMLDialogElement;

  document.body.append(dialog);

  // ── rendering ────────────────────────────────────────────────────────────

  function renderChoices(): void {
    countGroup.replaceChildren(
      ...WORD_COUNTS.map((count) =>
        h(
          'button',
          {
            type: 'button',
            class: 'chip !px-3 !py-1 !text-xs tabular-nums',
            'aria-pressed': String(count === state.count),
            onclick: () => {
              state.count = count;
              renderChoices();
              renderInput();
            },
          },
          `${count} words`,
        ),
      ),
    );

    const labels: Array<[EntropyKind, string]> = [
      ['none', 'None'],
      ['dice', 'Dice (d6)'],
      ['cards', 'Card shuffle'],
    ];
    kindGroup.replaceChildren(
      ...labels.map(([kind, label]) =>
        h(
          'button',
          {
            type: 'button',
            role: 'radio',
            class: 'chip !px-3 !py-1 !text-xs',
            'aria-checked': String(kind === state.kind),
            'aria-selected': String(kind === state.kind),
            onclick: () => {
              state.kind = kind;
              state.input = '';
              textarea.value = '';
              renderChoices();
              renderInput();
              if (kind !== 'none') textarea.focus();
            },
          },
          label,
        ),
      ),
    );
  }

  function renderInput(): void {
    const target = TARGET_BITS[state.count];
    inputBlock.classList.toggle('hidden', state.kind === 'none');

    if (state.kind === 'none') {
      formula.replaceChildren(
        document.createTextNode('Seed entropy = first '),
        h('span', { class: 'font-mono text-ink' }, `${ENTROPY_BYTES[state.count]} bytes`),
        document.createTextNode(' of SHA-256(system randomness).'),
      );
      generateButton.disabled = false;
      generateButton.textContent = `Generate ${state.count} words`;
      return;
    }

    textarea.placeholder =
      state.kind === 'dice'
        ? `e.g. 4 3 1 6 2 5 … — ${rollsFor(target)} rolls covers ${target} bits`
        : 'e.g. AS KH 7D 2C 10S … — deal a shuffled deck face up';

    const parsed = parseUserEntropy(state.kind, state.input);
    const pct = Math.min(100, (parsed.bits / target) * 100);
    const enough = parsed.bits >= target;

    bar.style.width = `${pct}%`;
    bar.style.background = enough ? 'var(--c-ok)' : 'var(--c-accent)';
    readout.style.color = enough ? 'var(--c-ok)' : 'var(--c-dim)';

    const unit =
      state.kind === 'dice'
        ? `${parsed.count} of ${rollsFor(target)} rolls`
        : `${parsed.count} of ${DECK_SIZE} cards`;
    readout.textContent = `${unit} · ${parsed.bits.toFixed(1)} of ${target} bits`;

    const notes = [...parsed.issues];
    // A full deck is 225.6 bits — it cannot reach 256 on its own, so say so
    // rather than leaving the bar stuck short of the end.
    if (state.kind === 'cards' && !enough && parsed.count >= DECK_SIZE) {
      notes.push(`A full deck tops out at ${cardBits(DECK_SIZE).toFixed(1)} bits; the CSPRNG covers the rest.`);
    }
    issues.textContent = notes.join(' ');
    issues.style.color = 'var(--c-warn)';
    issues.classList.toggle('hidden', notes.length === 0);

    formula.replaceChildren(
      document.createTextNode('Seed entropy = first '),
      h('span', { class: 'font-mono text-ink' }, `${ENTROPY_BYTES[state.count]} bytes`),
      document.createTextNode(' of SHA-256(system randomness ‖ your '),
      document.createTextNode(state.kind === 'dice' ? 'rolls' : 'cards'),
      document.createTextNode('). Unpredictable if either source is.'),
    );

    generateButton.disabled = false;
    generateButton.textContent = `Generate ${state.count} words`;
  }

  // ── behaviour ────────────────────────────────────────────────────────────

  textarea.addEventListener('input', () => {
    state.input = textarea.value;
    renderInput();
  });

  cancelButton.addEventListener('click', () => dialog.close());

  generateButton.addEventListener('click', () => {
    const byteLength = ENTROPY_BYTES[state.count];
    const system = systemEntropy(32);
    const user = parseUserEntropy(state.kind, state.input).bytes;
    const entropy = mixEntropy(system, user, byteLength);
    const words = entropyToIndices(entropy).map((index) => WORDLIST[index]);

    // Best-effort scrub of the intermediates. JS gives no real guarantee, but
    // leaving raw seed bytes in reachable arrays is worse than not trying.
    system.fill(0);
    entropy.fill(0);

    onGenerate(words, state.count);
    dialog.close();
  });

  // Clear whatever the user typed once the dialog is dismissed, either way.
  dialog.addEventListener('close', () => {
    state.input = '';
    textarea.value = '';
    renderInput();
  });

  return {
    open(count: WordCount) {
      state.count = count;
      state.kind = 'none';
      state.input = '';
      textarea.value = '';
      renderChoices();
      renderInput();
      dialog.showModal();
    },
  };
}
