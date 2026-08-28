import { padIndex, resolveWord, splitPhrase, suggest } from '../lib/bip39.ts';
import type { Analysis } from '../lib/bip39.ts';
import { h } from './dom.ts';

/**
 * The numbered word inputs.
 *
 * The grid owns focus and caret position, so it is built once per word count
 * and thereafter only *read* from — `update()` refreshes the derived chrome
 * (index badge, validity colour) without touching input values, except when the
 * caller explicitly pushes new values in via `setWords()`.
 */
export class WordGrid {
  private root: HTMLElement;
  private onChange: (words: string[]) => void;
  private inputs: HTMLInputElement[] = [];
  private indexTags: HTMLElement[] = [];
  private slots: HTMLElement[] = [];

  /** Shared autocomplete popup, re-parented to whichever slot has focus. */
  private popup = h('div', {
    class:
      'absolute top-full left-0 right-0 z-30 mt-1 overflow-hidden rounded-lg border border-line-strong bg-surface shadow-xl hidden',
    role: 'listbox',
  });
  private popupItems: string[] = [];
  private active = -1;

  constructor(root: HTMLElement, onChange: (words: string[]) => void) {
    this.root = root;
    this.onChange = onChange;
    document.addEventListener('click', (e) => {
      if (!this.popup.contains(e.target as Node)) this.hidePopup();
    });
  }

  get values(): string[] {
    return this.inputs.map((i) => i.value);
  }

  /** Rebuild for a new word count, preserving as many existing words as fit. */
  build(count: number, existing: string[] = []): void {
    this.hidePopup();
    this.inputs = [];
    this.indexTags = [];
    this.slots = [];
    this.root.replaceChildren();

    for (let position = 0; position < count; position++) {
      const input = h('input', {
        type: 'text',
        // Randomised name defeats browser form autofill and password managers,
        // which must never see or store seed words.
        name: `w-${position}-${Math.random().toString(36).slice(2, 8)}`,
        autocomplete: 'off',
        autocorrect: 'off',
        autocapitalize: 'off',
        spellcheck: 'false',
        inputmode: 'text',
        enterkeyhint: position === count - 1 ? 'done' : 'next',
        'aria-label': `Word ${position + 1}`,
        placeholder: '—',
        value: existing[position] ?? '',
      }) as HTMLInputElement;

      const number = h(
        'span',
        { class: 'w-5 shrink-0 text-right font-mono text-[0.7rem] tabular-nums text-faint select-none' },
        String(position + 1),
      );
      const indexTag = h('span', {
        class: 'shrink-0 font-mono text-[0.78rem] tabular-nums text-faint select-all',
      });
      const slot = h('div', { class: 'slot', 'data-state': 'empty' }, number, input, indexTag);

      this.wire(input, position);
      this.inputs.push(input);
      this.indexTags.push(indexTag);
      this.slots.push(slot);
      this.root.append(slot);
    }
  }

  /** Replace all values at once (paste, reverse mode, clear, examples). */
  setWords(words: string[]): void {
    this.inputs.forEach((input, i) => {
      input.value = words[i] ?? '';
    });
  }

  focusFirstEmpty(): void {
    (this.inputs.find((i) => i.value.trim() === '') ?? this.inputs[0])?.focus();
  }

  /** Refresh index badges and per-slot validity colours from an analysis. */
  update(analysis: Analysis): void {
    analysis.slots.forEach((slot, i) => {
      const tag = this.indexTags[i];
      const box = this.slots[i];
      if (!tag || !box) return;
      if (slot.index !== null) {
        tag.textContent = padIndex(slot.index);
        tag.style.color = 'var(--c-accent)';
        box.dataset.state = 'ok';
      } else if (slot.raw !== '') {
        tag.textContent = '····';
        tag.style.color = 'var(--c-bad)';
        box.dataset.state = 'bad';
      } else {
        tag.textContent = '····';
        tag.style.color = '';
        box.dataset.state = 'empty';
      }
    });
  }

  // ── input behaviour ─────────────────────────────────────────────────────

  private wire(input: HTMLInputElement, position: number): void {
    input.addEventListener('input', () => {
      // Strip anything that cannot appear in a BIP-39 word as it is typed.
      const cleaned = input.value.toLowerCase().replace(/[^a-z]/g, '');
      if (cleaned !== input.value) input.value = cleaned;
      this.showPopup(input, position);
      this.emit();
    });

    input.addEventListener('focus', () => this.showPopup(input, position));

    input.addEventListener('blur', () => {
      // Expand an accepted 4-letter prefix to the full word on the way out.
      const { word } = resolveWord(input.value);
      if (word && word !== input.value) {
        input.value = word;
        this.emit();
      }
    });

    input.addEventListener('paste', (event) => {
      const text = (event as ClipboardEvent).clipboardData?.getData('text') ?? '';
      const words = splitPhrase(text);
      if (words.length < 2) return; // single word: let the browser paste it
      event.preventDefault();
      this.onPasteMany?.(words, position);
    });

    input.addEventListener('keydown', (event) => {
      const key = event.key;

      if (key === 'ArrowDown' || key === 'ArrowUp') {
        if (this.popupItems.length) {
          event.preventDefault();
          this.moveActive(key === 'ArrowDown' ? 1 : -1);
          return;
        }
      }

      if (key === 'Escape') {
        this.hidePopup();
        return;
      }

      // Enter / Tab / Space all mean "take this word and move on".
      if (key === 'Enter' || key === 'Tab' || key === ' ') {
        const choice = this.popupItems[this.active >= 0 ? this.active : 0];
        const alreadyExact = resolveWord(input.value).word === input.value && input.value !== '';
        if (choice && !alreadyExact) {
          event.preventDefault();
          input.value = choice;
          this.hidePopup();
          this.emit();
          this.focusAt(position + 1);
          return;
        }
        if (key === ' ') {
          event.preventDefault();
          if (input.value) this.focusAt(position + 1);
          return;
        }
        if (key === 'Enter') {
          event.preventDefault();
          this.hidePopup();
          this.focusAt(position + 1);
        }
        return;
      }

      if (key === 'Backspace' && input.value === '') {
        event.preventDefault();
        this.focusAt(position - 1, true);
      }
    });
  }

  /** Set by the host to distribute a multi-word paste across slots. */
  onPasteMany?: (words: string[], startPosition: number) => void;

  private emit(): void {
    this.onChange(this.values);
  }

  private focusAt(position: number, toEnd = false): void {
    const next = this.inputs[position];
    if (!next) return;
    next.focus();
    if (toEnd) next.setSelectionRange(next.value.length, next.value.length);
  }

  private showPopup(input: HTMLInputElement, position: number): void {
    const fragment = input.value.trim();
    const matches = fragment.length === 0 ? [] : suggest(fragment, 6);

    // Nothing to offer once the value is already the only match.
    if (matches.length === 0 || (matches.length === 1 && matches[0] === fragment)) {
      this.hidePopup();
      return;
    }

    this.popupItems = matches;
    this.active = 0;
    this.popup.replaceChildren(
      ...matches.map((word, i) =>
        h(
          'button',
          {
            type: 'button',
            role: 'option',
            class:
              'flex w-full items-baseline justify-between gap-3 px-3 py-1.5 text-left font-mono text-sm text-ink hover:bg-raised',
            'data-i': String(i),
            onmousedown: (e: Event) => {
              e.preventDefault();
              input.value = word;
              this.hidePopup();
              this.emit();
              this.focusAt(position + 1);
            },
          },
          h('span', {}, word),
          h('span', { class: 'text-[0.7rem] text-faint' }, padIndex(resolveWord(word).index ?? 0)),
        ),
      ),
    );
    this.slots[position]?.append(this.popup);
    this.popup.classList.remove('hidden');
    this.paintActive();
  }

  private moveActive(delta: number): void {
    const n = this.popupItems.length;
    if (!n) return;
    this.active = (this.active + delta + n) % n;
    this.paintActive();
  }

  private paintActive(): void {
    Array.from(this.popup.children).forEach((child, i) => {
      (child as HTMLElement).style.background = i === this.active ? 'var(--c-raised)' : '';
    });
  }

  private hidePopup(): void {
    this.popup.classList.add('hidden');
    this.popupItems = [];
    this.active = -1;
  }
}
