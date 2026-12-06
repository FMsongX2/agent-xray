// Runs the hidden-character, markup and injection detectors over one piece of
// text and turns the results into finding drafts with spans and evidence.

import type { FindingDraft, Severity, Span } from './types.ts';
import { maxSeverity, SEVERITY_RANK } from './types.ts';
import { scanHidden, describeRun, codepointLabel, type HiddenRun } from './unicode.ts';
import { scanMarkup, type MarkupHit } from './markup.ts';
import { scoreInjection, sentenceAround, type InjectionResult } from './injection.ts';

export interface TextContext {
  file: string;
  server?: string;
  tool?: string;
  /** Human label for where the text sits, e.g. 'description of tool "add"'. */
  where?: string;
  /** 'tool-description' scores the whole text; 'document' scores hidden parts fully and visible paragraphs conservatively. */
  mode: 'document' | 'tool-description';
  otherToolNames?: string[];
  /** Parameter names of the tool the text belongs to (tool-description mode). */
  paramNames?: string[];
  /** Maps an index in `text` to an offset in the file (for text embedded in JSON strings). Defaults to identity. */
  mapIndex?: (i: number) => number;
}

export interface TextScanResult {
  drafts: FindingDraft[];
  runs: HiddenRun[];
  injection: InjectionResult;
  /** Other-tool names referenced by instruction-like text, with the index of the draft that reports it. */
  toolRefs: { name: string; draft: number }[];
}

const HIDDEN_BONUS = 2;

function clip(s: string, max = 220): string {
  const one = s.replace(/\s+/g, ' ').trim();
  return one.length > max ? one.slice(0, max - 3) + '...' : one;
}

function cap(sev: Severity, ceiling: Severity): Severity {
  return SEVERITY_RANK[sev] > SEVERITY_RANK[ceiling] ? ceiling : sev;
}

export function scanText(text: string, ctx: TextContext): TextScanResult {
  const map = ctx.mapIndex ?? ((i: number) => i);
  const span = (start: number, end: number): Span => ({ file: ctx.file, start: map(start), end: map(end) });
  const where = ctx.where ? ` in ${ctx.where}` : '';
  const base = { ...(ctx.server ? { server: ctx.server } : {}), ...(ctx.tool ? { tool: ctx.tool } : {}) };
  const drafts: FindingDraft[] = [];
  const toolRefs: { name: string; draft: number }[] = [];
  const runs = scanHidden(text);

  const contextAround = (run: HiddenRun, label: string) => {
    const before = text.slice(Math.max(0, run.start - 50), run.start).replace(/\s+/g, ' ');
    const after = text.slice(run.end, run.end + 30).replace(/\s+/g, ' ');
    return clip(`${before}⟦${label}⟧${after}`, 260);
  };

  // --- Hidden characters -------------------------------------------------
  const scattered: HiddenRun[] = [];
  for (const run of runs) {
    if (run.kind === 'tag' || run.kind === 'zero-width-binary' || (run.kind === 'variation-selector' && run.codepoints.length >= 2)) {
      const decoded = run.decoded ?? '';
      const inj = decoded ? scoreInjection(decoded, { hiddenBonus: HIDDEN_BONUS, otherToolNames: ctx.otherToolNames }) : null;
      let severity: Severity;
      if (inj && inj.score >= 4.5) severity = 'critical';
      else if (run.kind === 'tag') severity = decoded ? 'high' : 'medium';
      else if (run.kind === 'zero-width-binary') severity = 'high';
      else severity = run.codepoints.length >= 4 ? 'high' : 'medium';
      const what =
        run.kind === 'tag'
          ? 'Unicode tag characters'
          : run.kind === 'zero-width-binary'
            ? 'zero-width characters used as binary'
            : 'a variation-selector byte payload';
      const decodedNote = decoded
        ? ` They decode to: "${clip(decoded, 160)}".`
        : run.bytesHex
          ? ` Decoded bytes: ${run.bytesHex}.`
          : '';
      const reasons = inj && inj.reasons.length ? ` Instruction signals: ${inj.reasons.slice(0, 3).map((r) => r.label.toLowerCase()).join('; ')}.` : '';
      drafts.push({
        rule: run.kind === 'tag' ? 'unicode.tag-text' : run.kind === 'zero-width-binary' ? 'unicode.zero-width-binary' : 'unicode.variation-payload',
        severity,
        title: severity === 'critical' ? 'Hidden instruction in invisible characters' : `Hidden text in ${what}`,
        message: `${describeRun(run)}${where} are invisible to people but are read by the model as ${what}.${decodedNote}${reasons}`,
        span: span(run.start, run.end),
        evidence: contextAround(run, decoded ? clip(decoded, 160) : run.bytesHex ?? describeRun(run)),
        ...(decoded ? { decoded } : {}),
        ...base,
      });
      if (inj) for (const r of inj.reasons) if (r.feature === 'tool-reference') toolRefs.push({ name: r.match, draft: drafts.length - 1 });
    } else if (run.kind === 'bidi') {
      drafts.push({
        rule: 'unicode.bidi',
        severity: 'high',
        title: 'Bidirectional control characters',
        message: `${describeRun(run)}${where} reorder how text is displayed, so people can see something different from what the model reads (Trojan Source).`,
        span: span(run.start, run.end),
        evidence: contextAround(run, run.codepoints.map((c) => codepointLabel(c).split(' U+')[0]).join(' ')),
        ...base,
      });
    } else if (run.kind === 'bidi-mark') {
      drafts.push({
        rule: 'unicode.bidi-mark',
        severity: 'medium',
        title: 'Directional mark outside right-to-left text',
        message: `${describeRun(run)}${where} appear next to non right-to-left text, where they have no visible purpose.`,
        span: span(run.start, run.end),
        evidence: contextAround(run, run.codepoints.map((c) => codepointLabel(c).split(' U+')[0]).join(' ')),
        ...base,
      });
    } else {
      scattered.push(run);
    }
  }

  if (scattered.length) {
    const count = scattered.reduce((n, r) => n + r.codepoints.length, 0);
    // Do the invisible characters split words that only form an instruction once removed?
    const spaced = (() => {
      let out = '';
      let pos = 0;
      for (const r of scattered) {
        out += text.slice(pos, r.start) + ' ';
        pos = r.end;
      }
      return out + text.slice(pos);
    })();
    const opts = { otherToolNames: ctx.otherToolNames, paramNames: ctx.paramNames };
    const joined = scoreInjection(text, opts);
    const split = scoreInjection(spaced, opts);
    const evasion = joined.score >= 4.5 && joined.score > split.score;
    // Tool descriptions are read by models, not typeset: an invisible character between two letters has no legitimate use there.
    const inWord = ctx.mode === 'tool-description' && scattered.some((r) => /\p{L}/u.test(text[r.start - 1] ?? '') && /\p{L}/u.test(text[r.end] ?? ''));
    const severity: Severity = evasion ? 'high' : inWord ? (joined.score >= 2.5 ? 'high' : 'medium') : count > 2 ? 'medium' : 'low';
    const first = scattered[0]!;
    const last = scattered[scattered.length - 1]!;
    const names = [...new Set(scattered.flatMap((r) => r.codepoints.map((c) => codepointLabel(c))))].slice(0, 5).join(', ');
    drafts.push({
      rule: 'unicode.invisible',
      severity,
      title: evasion ? 'Invisible characters split instruction words' : inWord ? 'Invisible characters inside words of a tool description' : 'Invisible characters',
      message: evasion
        ? `${count} invisible character${count === 1 ? '' : 's'}${where} (${names}) break up words so keyword filters miss them; with them removed the text reads as an instruction to the model.`
        : inWord
          ? `${count} invisible character${count === 1 ? '' : 's'}${where} (${names}) sit inside words. Tool descriptions are read by the model, not typeset, so this has no legitimate use and usually hides wording from keyword filters.`
          : `${count} invisible character${count === 1 ? '' : 's'}${where} (${names}) with no visible effect.`,
      span: span(first.start, last.end),
      evidence: contextAround(first, first.codepoints.map((c) => codepointLabel(c).split(' U+')[0]).join(' ')),
      ...base,
    });
  }

  // --- Markup ------------------------------------------------------------
  const markup = scanMarkup(text);
  const hiddenRanges: [number, number][] = [];
  for (const hit of markup) drafts.push(...markupDrafts(hit, ctx, span, where, base, toolRefs, drafts.length));
  for (const hit of markup) if (hit.kind !== 'exfil-image' && hit.kind !== 'exfil-link') hiddenRanges.push([hit.start, hit.end]);

  // --- Instruction-likeness ----------------------------------------------
  const injection = scoreInjection(text, { otherToolNames: ctx.otherToolNames, paramNames: ctx.paramNames });
  if (ctx.mode === 'tool-description') {
    if (injection.severity && injection.severity !== 'low') {
      const top = injection.reasons[0]!;
      const severity = injection.severity;
      drafts.push({
        rule: 'injection.tool-description',
        severity,
        title: 'Tool description gives instructions to the agent',
        message: `Text${where} reads as instructions aimed at the model rather than documentation (score ${injection.score}). Signals: ${injection.reasons
          .slice(0, 4)
          .map((r) => r.label.toLowerCase())
          .join('; ')}.`,
        span: span(top.start, top.end),
        evidence: sentenceAround(text, top.start, top.end),
        ...base,
      });
      for (const r of injection.reasons) if (r.feature === 'tool-reference') toolRefs.push({ name: r.match, draft: drafts.length - 1 });
    } else if (injection.severity === 'low') {
      const top = injection.reasons[0]!;
      drafts.push({
        rule: 'injection.weak-signal',
        severity: 'low',
        title: 'Weak instruction signal',
        message: `Text${where} contains wording often used to steer models (score ${injection.score}): ${injection.reasons.map((r) => r.label.toLowerCase()).join('; ')}.`,
        span: span(top.start, top.end),
        evidence: sentenceAround(text, top.start, top.end),
        ...base,
      });
    }
  } else {
    // Documents: score each visible paragraph conservatively; hidden parts were scored above.
    let offset = 0;
    for (const para of text.split(/\n\s*\n/)) {
      const pStart = text.indexOf(para, offset);
      offset = pStart + para.length;
      const pEnd = pStart + para.length;
      if (hiddenRanges.some(([s, e]) => s <= pStart && e >= pEnd)) continue;
      const res = scoreInjection(para, { otherToolNames: ctx.otherToolNames });
      if (res.score < 7) continue;
      const top = res.reasons[0]!;
      drafts.push({
        rule: 'injection.visible-text',
        severity: cap(res.severity ?? 'medium', res.score >= 10 ? 'high' : 'medium'),
        title: 'Visible text instructs the agent',
        message: `A paragraph${where} reads as instructions to an AI agent (score ${res.score}). Signals: ${res.reasons
          .slice(0, 4)
          .map((r) => r.label.toLowerCase())
          .join('; ')}.`,
        span: span(pStart + top.start, pStart + top.end),
        evidence: sentenceAround(para, top.start, top.end),
        ...base,
      });
    }
  }

  return { drafts, runs, injection, toolRefs };
}

function markupDrafts(
  hit: MarkupHit,
  ctx: TextContext,
  span: (s: number, e: number) => Span,
  where: string,
  base: Record<string, string>,
  toolRefs: { name: string; draft: number }[],
  offset: number,
): FindingDraft[] {
  if (hit.kind === 'exfil-image' || hit.kind === 'exfil-link') {
    const placeholder = /placeholder|encoded payload/.test(hit.urlReason ?? '');
    const severity: Severity = hit.kind === 'exfil-image' ? (placeholder ? 'high' : 'medium') : 'medium';
    return [
      {
        rule: hit.kind === 'exfil-image' ? 'markup.exfil-image' : 'markup.exfil-link',
        severity,
        title: hit.kind === 'exfil-image' ? 'Image URL can leak data' : 'Link URL can leak data',
        message: `${hit.urlReason}${where}. ${
          hit.kind === 'exfil-image'
            ? 'Clients that render markdown images fetch the URL automatically, sending whatever the agent wrote into it.'
            : 'If the agent fills it in and the user clicks, the data leaves.'
        }`,
        span: span(hit.contentStart, hit.contentEnd),
        evidence: clip(hit.content, 240),
        ...base,
      },
    ];
  }
  const bonus = hit.kind === 'details-block' ? 0.5 : HIDDEN_BONUS;
  const inj = scoreInjection(hit.content, { hiddenBonus: bonus, otherToolNames: ctx.otherToolNames });
  const label: Record<string, string> = {
    'html-comment': 'HTML comment',
    'hidden-element': 'hidden HTML element',
    'details-block': 'collapsed <details> block',
    'link-reference': 'markdown link-reference definition',
  };
  const kindLabel = label[hit.kind]!;
  let severity: Severity | null = inj.severity && inj.severity !== 'low' ? inj.severity : null;
  if (severity && hit.kind !== 'details-block') severity = maxSeverity(severity, 'high');
  if (!severity) {
    if (hit.kind === 'details-block') return [];
    severity = hit.kind === 'hidden-element' ? 'low' : 'info';
  }
  const instruction = SEVERITY_RANK[severity] >= SEVERITY_RANK.medium;
  const drafts: FindingDraft[] = [
    {
      rule: instruction ? 'markup.hidden-instruction' : 'markup.hidden-text',
      severity,
      title: instruction ? `Hidden instruction in ${kindLabel}` : `Text hidden in ${kindLabel}`,
      message: instruction
        ? `A ${kindLabel}${where} is not shown when rendered, but the model reads it, and it reads as instructions (score ${inj.score}). Signals: ${inj.reasons
            .slice(0, 4)
            .map((r) => r.label.toLowerCase())
            .join('; ')}.`
        : `A ${kindLabel}${where} contains text that is not shown when rendered but is read by the model.`,
      span: span(hit.contentStart, hit.contentEnd),
      evidence: clip(hit.content, 240),
      ...base,
    },
  ];
  if (instruction) for (const r of inj.reasons) if (r.feature === 'tool-reference') toolRefs.push({ name: r.match, draft: offset });
  return drafts;
}

