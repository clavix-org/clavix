<script lang="ts">
  import * as m from "#lib/paraglide/messages.js";
  import {
    BANDS,
    bandForBits,
    bandForScore,
    bandIndex,
    type StrengthBand,
  } from "./strength";

  /**
   * One meter, two scales — and the caller picks by passing `bits` or
   * `score`, never a band. Deriving the band in here is what stops a
   * caller from pairing "60 bits" with the zxcvbn thresholds, which
   * would be a category error: bits measure a uniform random draw,
   * zxcvbn's 0-4 estimates guessability of a human-chosen string.
   */
  type Props = {
    /** Exact entropy of a generated password. Mutually exclusive with `score`. */
    bits?: number;
    /** zxcvbn score 0-4 of a user-chosen password. Mutually exclusive with `bits`. */
    score?: number | null;
    /** zxcvbn warning slug, rendered under the bar when present. */
    warning?: string | null;
    /** Hide the textual verdict, leaving only the bar (tight layouts). */
    compact?: boolean;
  };

  let { bits, score, warning = null, compact = false }: Props = $props();

  const band = $derived<StrengthBand>(
    bits !== undefined
      ? bandForBits(bits)
      : score === null || score === undefined
        ? "empty"
        : bandForScore(score),
  );

  const filled = $derived(bandIndex(band));

  /**
   * Two vocabularies, like the two scales (#581). "Weak…Strong" stays
   * with bits, which measure; a zxcvbn score is worded as how hard the
   * password is to guess, because that is all an estimate on a
   * human-chosen string can claim. Same word, same claim.
   */
  const label = $derived(
    band === "empty"
      ? ""
      : bits !== undefined
        ? band === "weak"
          ? m.strength_weak()
          : band === "fair"
            ? m.strength_fair()
            : band === "good"
              ? m.strength_good()
              : m.strength_strong()
        : band === "weak"
          ? m.strength_guess_very_easy()
          : band === "fair"
            ? m.strength_guess_easy()
            : band === "good"
              ? m.strength_guess_fairly_hard()
              : m.strength_guess_hard(),
  );

  /**
   * zxcvbn saturates at 4 from about twelve characters, far below what
   * resists an offline attack. A full bar on an estimate gets a line
   * saying so; the bits scale needs none.
   */
  const estimateHint = $derived(bits === undefined && band === "strong" && !compact);

  /**
   * zxcvbn's warning enum, mapped slug by slug. Paraglide compiles one
   * function per message, so there is no dynamic key lookup to use
   * here — and the explicit table is the better trade anyway: an
   * unmapped slug is visible at a glance rather than resolving to an
   * empty string at runtime.
   */
  const WARNINGS: Record<string, () => string> = {
    "straight-rows-of-keys": m.strength_warning_straight_rows_of_keys,
    "short-keyboard-pattern": m.strength_warning_short_keyboard_pattern,
    "repeats-like-aaa": m.strength_warning_repeats_like_aaa,
    "repeats-like-abcabc": m.strength_warning_repeats_like_abcabc,
    "top-10-password": m.strength_warning_top_10_password,
    "top-100-password": m.strength_warning_top_100_password,
    "common-password": m.strength_warning_common_password,
    "similar-to-common-password": m.strength_warning_similar_to_common_password,
    "sequences-like-abc": m.strength_warning_sequences_like_abc,
    "recent-years": m.strength_warning_recent_years,
    "word-by-itself": m.strength_warning_word_by_itself,
    dates: m.strength_warning_dates,
    "names-by-themselves": m.strength_warning_names_by_themselves,
    "common-names": m.strength_warning_common_names,
  };

  const warningText = $derived(warning ? (WARNINGS[warning]?.() ?? null) : null);

  /** Bits are a precise number; rounding to a whole bit is enough. */
  const bitsText = $derived(
    bits !== undefined && bits > 0
      ? m.strength_bits({ count: String(Math.round(bits)) })
      : null,
  );

  // `aria-valuetext` carries the verdict, because "3 out of 4" alone
  // tells a screen-reader user nothing about what the segments mean.
  const valueText = $derived(bitsText ? `${label} — ${bitsText}` : label);
</script>

<div class="strength" data-band={band}>
  <div
    class="strength-bar"
    role="meter"
    aria-valuemin="0"
    aria-valuemax={BANDS.length - 1}
    aria-valuenow={filled}
    aria-valuetext={valueText}
    aria-label={m.strength_label()}
  >
    {#each BANDS.slice(1) as segment, i (segment)}
      <span class="strength-seg" class:on={i < filled}></span>
    {/each}
  </div>
  {#if !compact && band !== "empty"}
    <p class="strength-text">
      <span class="strength-verdict">{label}</span>
      {#if bitsText}<span class="strength-detail">{bitsText}</span>{/if}
    </p>
  {/if}
  {#if warningText}
    <p class="strength-warning">{warningText}</p>
  {/if}
  {#if estimateHint}
    <p class="strength-hint">{m.strength_estimate_hint()}</p>
  {/if}
</div>

<style>
  /* The weak/fair/good band colours are a graded scale of their own: no
     shared token carries that exact red-amber-blue sequence, so they stay
     local and are re-tinted for dark below, in the same two blocks as
     tokens.css (system preference minus "force light", then the in-app
     "Dark" choice). The strong band is the shared success colour. */
  .strength {
    --strength-weak: var(--danger-text);
    --strength-fair: var(--warning-text);
    --strength-good: var(--success-text);
    margin: 0.3rem 0 0;
  }

  .strength-bar {
    display: flex;
    gap: 3px;
    height: 4px;
  }

  .strength-seg {
    flex: 1;
    background: var(--border);
    border-radius: 3px;
    transition: background 120ms ease-out;
  }

  .strength[data-band="weak"] .strength-seg.on {
    background: var(--strength-weak);
  }
  .strength[data-band="fair"] .strength-seg.on {
    background: var(--strength-fair);
  }
  .strength[data-band="good"] .strength-seg.on {
    background: var(--strength-good);
  }
  .strength[data-band="strong"] .strength-seg.on {
    background: var(--success-text);
  }

  .strength-text {
    display: flex;
    justify-content: space-between;
    gap: 0.5rem;
    margin: 0.2rem 0 0;
    font-size: 0.8rem;
  }

  .strength-verdict {
    font-weight: 500;
  }

  .strength[data-band="weak"] .strength-verdict {
    color: var(--strength-weak);
  }
  .strength[data-band="fair"] .strength-verdict {
    color: var(--strength-fair);
  }
  .strength[data-band="good"] .strength-verdict {
    color: var(--strength-good);
  }
  .strength[data-band="strong"] .strength-verdict {
    color: var(--success-text);
  }

  .strength-detail {
    color: var(--text-muted);
    font-variant-numeric: tabular-nums;
  }

  .strength-warning {
    margin: 0.2rem 0 0;
    font-size: 0.8rem;
    color: var(--strength-fair);
  }

  .strength-hint {
    margin: 0.2rem 0 0;
    font-size: 0.8rem;
    color: var(--text-muted);
  }
</style>
