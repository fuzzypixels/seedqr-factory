import './style.css';
import { WORD_COUNTS, analyze } from './lib/bip39.ts';
import type { WordCount } from './lib/bip39.ts';
import { WORDLIST } from './lib/wordlist.ts';
import type { SeedQrKind } from './lib/seedqr.ts';
import { createGenerator } from './ui/generate.ts';
import { byId, h } from './ui/dom.ts';
import { renderOutput, renderQr, renderStatus } from './ui/results.ts';
import { WordGrid } from './ui/wordgrid.ts';

type Mode = 'words' | 'indexes';

interface State {
  mode: Mode;
  count: WordCount;
  /** The canonical input: one raw string per word position. Never persisted. */
  words: string[];
  qrKind: SeedQrKind;
  masked: boolean;
  /** BIP-39 passphrase. Affects derived keys only, never the words or SeedQR. */
  passphrase: string;
}

const PREFS_KEY = 'seedqr-factory:prefs';

const state: State = {
  mode: 'words',
  count: 12,
  words: new Array(12).fill(''),
  qrKind: 'standard',
  masked: false,
  passphrase: '',
};

// ── Preferences (never seed material) ──────────────────────────────────────

function loadPrefs(): void {
  try {
    const raw = localStorage.getItem(PREFS_KEY);
    const prefs = raw ? (JSON.parse(raw) as { theme?: string; masked?: boolean; count?: number }) : {};
    const dark = prefs.theme ? prefs.theme === 'dark' : !window.matchMedia('(prefers-color-scheme: light)').matches;
    document.documentElement.classList.toggle('dark', dark);
    state.masked = prefs.masked ?? false;
    if (prefs.count && (WORD_COUNTS as readonly number[]).includes(prefs.count)) {
      state.count = prefs.count as WordCount;
      state.words = new Array(prefs.count).fill('');
    }
  } catch {
    /* storage unavailable — defaults are fine */
  }
}

function savePrefs(): void {
  try {
    localStorage.setItem(
      PREFS_KEY,
      JSON.stringify({
        theme: document.documentElement.classList.contains('dark') ? 'dark' : 'light',
        masked: state.masked,
        count: state.count,
      }),
    );
  } catch {
    /* ignore */
  }
}

// ── Elements ───────────────────────────────────────────────────────────────

const wordsPane = byId('words-pane');
const indexesPane = byId('indexes-pane');
const digitsInput = byId<HTMLTextAreaElement>('digits-input');
const progress = byId('progress');
const statusCard = byId('status-card');
const outputCard = byId('output-card');
const qrCard = byId('qr-card');
const countGroup = byId('count-group');
const maskToggle = byId<HTMLButtonElement>('mask-toggle');
const maskLabel = byId('mask-label');

const grid = new WordGrid(byId('word-grid'), (words) => {
  state.words = words;
  render();
});

grid.onPasteMany = (words, startPosition) => {
  // A phrase pasted at the start resizes the grid to hold all of it. Lengths
  // this tool does not offer (15/18/21) go into a 24-slot grid rather than
  // being silently cut short.
  if (startPosition === 0 && words.length > 1) {
    setCount(words.length <= 12 ? 12 : 24, words);
    return;
  }
  const next = [...state.words];
  words.forEach((word, i) => {
    if (startPosition + i < next.length) next[startPosition + i] = word;
  });
  state.words = next;
  grid.setWords(next);
  render();
};

// ── Actions ────────────────────────────────────────────────────────────────

function setCount(count: WordCount, words?: string[]): void {
  state.count = count;
  const kept = words ?? state.words;
  state.words = Array.from({ length: count }, (_, i) => kept[i] ?? '');
  grid.build(count, state.words);
  syncDigitsFromWords();
  savePrefs();
  render();
}

function setMode(mode: Mode): void {
  state.mode = mode;
  wordsPane.classList.toggle('hidden', mode !== 'words');
  indexesPane.classList.toggle('hidden', mode !== 'indexes');
  document.querySelectorAll<HTMLButtonElement>('[data-mode]').forEach((tab) => {
    tab.setAttribute('aria-selected', String(tab.dataset.mode === mode));
  });
  if (mode === 'indexes') {
    syncDigitsFromWords();
    digitsInput.focus();
  } else {
    grid.setWords(state.words);
    grid.focusFirstEmpty();
  }
  render();
}

/** Keep the digit box in step when words change elsewhere. */
function syncDigitsFromWords(): void {
  const analysis = analyze(state.words);
  const complete = analysis.slots.every((s) => s.index !== null);
  digitsInput.value = complete
    ? analysis.slots.map((s) => String(s.index).padStart(4, '0')).join(' ')
    : '';
}

/** Digits → words. Separators are ignored; digits are consumed four at a time. */
function applyDigits(text: string): void {
  const digits = text.replace(/\D/g, '');
  const groups = digits.match(/.{1,4}/g) ?? [];

  const implied: WordCount = groups.length > 12 ? 24 : 12;
  if (groups.length > 0 && implied !== state.count) {
    state.count = implied;
    grid.build(state.count);
    savePrefs();
  }

  state.words = Array.from({ length: state.count }, (_, i) => {
    const group = groups[i];
    if (group === undefined) return '';
    const value = Number(group);
    // Out of range or truncated: keep the raw digits so the slot reads as invalid.
    return group.length === 4 && value >= 0 && value < 2048 ? WORDLIST[value] : group;
  });

  grid.setWords(state.words);

  const extra = groups.length > state.count ? groups.length - state.count : 0;
  const outOfRange = groups.filter((g) => g.length === 4 && Number(g) > 2047).length;
  const short = groups.some((g) => g.length !== 4);
  byId('digits-note').textContent = [
    `${groups.length} group${groups.length === 1 ? '' : 's'}`,
    short ? '· last group is not 4 digits' : '',
    outOfRange ? `· ${outOfRange} above 2047` : '',
    extra ? `· ${extra} ignored beyond ${state.count} words` : '',
  ]
    .filter(Boolean)
    .join(' ');

  render();
}

function clearAll(): void {
  state.words = new Array(state.count).fill('');
  state.passphrase = '';
  byId<HTMLInputElement>('passphrase-input').value = '';
  grid.setWords(state.words);
  digitsInput.value = '';
  byId('digits-note').textContent = '';
  render();
  if (state.mode === 'words') grid.focusFirstEmpty();
}

// ── Render ─────────────────────────────────────────────────────────────────

function render(): void {
  const analysis = analyze(state.words);
  grid.update(analysis);
  progress.textContent = `${analysis.filled} / ${state.count} words`;
  countGroup.querySelectorAll('button').forEach((chip) =>
    chip.setAttribute('aria-pressed', String(chip.textContent === String(state.count))),
  );
  document.body.classList.toggle('masked', state.masked);
  renderStatus(statusCard, analysis, state.passphrase);
  renderOutput(outputCard, analysis);
  renderQrCard(analysis);
}

function renderQrCard(analysis = analyze(state.words)): void {
  renderQr(qrCard, analysis, state.qrKind, (kind) => {
    state.qrKind = kind;
    render();
  });
}

// ── Wiring ─────────────────────────────────────────────────────────────────

loadPrefs();

countGroup.replaceChildren(
  ...WORD_COUNTS.map((count) =>
    h(
      'button',
      {
        type: 'button',
        class: 'chip !px-2.5 !py-1 !text-xs tabular-nums',
        'aria-pressed': String(count === state.count),
        onclick: () => setCount(count),
      },
      String(count),
    ),
  ),
);

// Live parse feedback under the digit box.
indexesPane.append(h('p', { id: 'digits-note', class: 'mt-1 font-mono text-xs text-dim' }));

document.querySelectorAll<HTMLButtonElement>('[data-mode]').forEach((tab) => {
  tab.addEventListener('click', () => setMode(tab.dataset.mode as Mode));
});

digitsInput.addEventListener('input', () => applyDigits(digitsInput.value));

byId('btn-clear').addEventListener('click', clearAll);

const passphraseInput = byId<HTMLInputElement>('passphrase-input');
const passphraseReveal = byId<HTMLButtonElement>('passphrase-reveal');

passphraseInput.addEventListener('input', () => {
  state.passphrase = passphraseInput.value;
  render();
});

// A passphrase is unverifiable by design — there is no wrong one, only a
// different wallet — so let people read back exactly what they typed.
passphraseReveal.addEventListener('click', () => {
  const revealed = passphraseInput.dataset.revealed === 'true';
  passphraseInput.dataset.revealed = String(!revealed);
  passphraseReveal.setAttribute('aria-pressed', String(!revealed));
  passphraseReveal.textContent = revealed ? 'Show' : 'Hide';
});

/**
 * Seed generation. The dialog owns entropy collection; this just receives the
 * finished words and drops them into the grid like any other input.
 */
const generator = createGenerator((words, count) => {
  setCount(count, words);
  digitsInput.value = '';
  byId('digits-note').textContent = '';
  syncDigitsFromWords();
  render();
});

byId('btn-generate').addEventListener('click', () => generator.open(state.count));

maskToggle.addEventListener('click', () => {
  state.masked = !state.masked;
  maskToggle.setAttribute('aria-pressed', String(state.masked));
  maskLabel.textContent = state.masked ? 'Show words' : 'Hide words';
  savePrefs();
  render();
});

const MOON = 'M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z';
const SUN =
  'M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM12 1v2M12 21v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1 12h2M21 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4';

/** The button shows the theme you would switch *to*. */
function syncThemeIcon(): void {
  const dark = document.documentElement.classList.contains('dark');
  byId('theme-icon').setAttribute('d', dark ? SUN : MOON);
  byId('theme-toggle').setAttribute('aria-label', dark ? 'Switch to light theme' : 'Switch to dark theme');
}

byId('theme-toggle').addEventListener('click', () => {
  document.documentElement.classList.toggle('dark');
  syncThemeIcon();
  savePrefs();
  render();
});

// Redraw the QR at the new card width, but only once the resize settles.
let resizeTimer = 0;
window.addEventListener('resize', () => {
  window.clearTimeout(resizeTimer);
  resizeTimer = window.setTimeout(() => renderQrCard(), 120);
});

// Boot.
syncThemeIcon();
maskToggle.setAttribute('aria-pressed', String(state.masked));
maskLabel.textContent = state.masked ? 'Show words' : 'Hide words';
grid.build(state.count, state.words);
setMode('words');
