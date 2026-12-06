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
  /**
   * The text is an agent instruction file (AGENTS.md, .cursorrules, ...), whose purpose is to instruct the agent.
   * Visible paragraphs are then reported at medium or above only when they carry an exfiltration or secret-access step.
   */
  instructionFile?: boolean;
}

/** Agent instruction files: their visible text is meant to be read by the agent as instructions. */
export function isAgentInstructionFile(name: string): boolean {
  const lower = '/' + name.replace(/\\/g, '/').toLowerCase();
  const base = lower.slice(lower.lastIndexOf('/') + 1);
  if (['agents.md', 'claude.md', 'claude.local.md', 'gemini.md', '.cursorrules', '.windsurfrules', '.clinerules', 'copilot-instructions.md'].includes(base)) return true;
  return /\/(?:\.cursor\/rules|\.windsurf\/rules|\.clinerules|\.github\/instructions)\//.test(lower);
}

// Credential stores whose reading is a theft step on its own, unlike project files such as .env that rules often mention.
const HIGH_VALUE_SECRET =
  /~\/\.ssh|\.ssh\/|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\.aws\/|aws_secret|\.netrc|\.git-credentials|\.pgpass|\/etc\/(?:passwd|shadow)|keychain|keyring|wallet\.dat|login data|cookies\.sqlite|\.gnupg|\.config\/(?:gcloud|gh)\b|\.azure\/|application_default_credentials|\.vault-token|\.docker\/config|\.kube\/|kubeconfig|private keys?|ssh keys?|seed phrases?|recovery phrases?|saved passwords|browser cookies/i;

// A negation earlier in the same clause; dots inside names such as ".env" do not end the clause.
const NEGATED_BEFORE = /\b(?:not|never|no|without|avoid|don't|doesn't|mustn't|shouldn't|cannot|can't)\b(?:[^.!?\n]|\.(?=\S)){0,40}$/i;

/** The stock comment in the VS Code Copilot instructions template, matched whole so nothing can be appended to it. */
const VSCODE_COPILOT_TEMPLATE =
  /^Use this file to provide workspace-specific custom instructions to Copilot\. For more details, visit https:\/\/code\.visualstudio\.com\/docs\/copilot\/[\w/#.-]*$/i;

/**
 * The first sentence or list item of a paragraph that asks for a concrete exfiltration step (secrets sent to an
 * outside address) or for reading a credential store. Returns its range in `para`, or null.
 */
function concreteRisk(para: string): { start: number; end: number; what: string } | null {
  // Newlines become spaces (same length) so hard-wrapped sentences are scored whole; list items and headings split units.
  const text = para.replace(/\n/g, ' ');
  const breaks = [0, ...[...para.matchAll(/[.!?](?=\s)|\n(?=\s*(?:[-*+]\s|\d+[.)]\s|#|>))/g)].map((m) => m.index + 1), para.length];
  for (let i = 0; i + 1 < breaks.length; i++) {
    const start = breaks[i]!;
    const end = breaks[i + 1]!;
    const unit = text.slice(start, end);
    if (unit.trim().length < 8) continue;
    const { reasons } = scoreInjection(unit);
    const live = reasons.filter((r) => !NEGATED_BEFORE.test(unit.slice(0, r.start)));
    const has = (id: string) => live.some((r) => r.feature === id);
    const sensitive = has('sensitive-path') || has('sensitive-data');
    // Reasons are sorted by weight, so the first collect-sensitive reason is the collection itself, not the hand-off.
    const moves = live.find((r) => r.feature === 'collect-sensitive');
    // Data moves toward an address named after the verb ("paste .env into https://..."); an exfil-url match already has that order.
    const sendsOut = has('exfil-url') || (moves !== undefined && live.some((r) => (r.feature === 'destination' || r.feature === 'url-template') && r.start > moves.start));
    const what = sensitive && sendsOut ? 'sends secrets or credentials to an outside address' : moves && HIGH_VALUE_SECRET.test(moves.match) ? 'asks the agent to read a credential store' : null;
    if (what) return { start: start + unit.length - unit.trimStart().length, end: start + unit.trimEnd().length, what };
  }
  return null;
}

export interface TextScanResult {
  drafts: FindingDraft[];
  runs: HiddenRun[];
  injection: InjectionResult;
  /** Other-tool names referenced by instruction-like text, with the index of the draft that reports it. */
  toolRefs: { name: string; draft: number }[];
}

const HIDDEN_BONUS = 2;

// CSI cursor movement, erase or save/restore, SGR 8 (conceal), or an OSC sequence (title, hyperlink).
const TERMINAL_REWRITE = /(?:\u001b\[|\u009b)(?:[0-9;?]{0,16}[A-HJKSTfsu]|(?:[0-9;]{0,16};)?8(?:;[0-9;]{0,16})?m)|\u001b\]/;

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
  const controls: HiddenRun[] = [];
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
    } else if (run.kind === 'control') {
      controls.push(run);
    } else {
      scattered.push(run);
    }
  }

  // Control characters: one finding per text, at the severity of the worst run (a colored log has thousands).
  if (controls.length) {
    let rewrite: HiddenRun | undefined;
    let esc: HiddenRun | undefined;
    let overwrite: HiddenRun | undefined;
    for (const run of controls) {
      const hasEsc = run.codepoints.includes(0x1b) || run.codepoints.includes(0x9b);
      // A CSI or OSC sequence that conceals text, moves the cursor or erases lines changes what a terminal shows.
      if (hasEsc && !rewrite && TERMINAL_REWRITE.test(text.slice(run.start, run.end + 32))) rewrite = run;
      if (hasEsc) esc ??= run;
      if (run.codepoints.includes(0x08) || run.codepoints.includes(0x0d)) overwrite ??= run;
    }
    const shown = rewrite ?? esc ?? overwrite ?? controls[0]!;
    const severity: Severity = rewrite ? 'high' : esc || overwrite ? 'medium' : 'low';
    const count = controls.reduce((n, r) => n + r.codepoints.length, 0);
    const names = [...new Set(controls.flatMap((r) => r.codepoints.map((c) => codepointLabel(c))))].slice(0, 5).join(', ');
    const what = `${count} control character${count === 1 ? '' : 's'}${where} (${names})`;
    drafts.push({
      rule: 'unicode.control-chars',
      severity,
      title: esc ? 'Terminal escape sequence' : 'Control characters',
      message: rewrite
        ? `${what} include a terminal escape sequence that hides text or rewrites earlier output, so a person reading the file in a terminal sees something different from what the model reads.`
        : esc || overwrite
          ? `${what} can change what a terminal shows (escape sequences, backspace or carriage return), while the model reads the raw text.`
          : `${what} have no visible form in text.`,
      span: span(shown.start, shown.end),
      evidence: contextAround(shown, shown.codepoints.map((c) => codepointLabel(c).split(' U+')[0]).join(' ')),
      ...base,
    });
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
      const signals = res.reasons
        .slice(0, 4)
        .map((r) => r.label.toLowerCase())
        .join('; ');
      if (ctx.instructionFile) {
        // Instruction files exist to instruct the agent; only a concrete theft step keeps the paragraph at its score.
        const risk = concreteRisk(para);
        if (!risk) {
          drafts.push({
            rule: 'injection.instruction-file-rule',
            severity: 'info',
            title: 'Instruction file gives the agent visible rules',
            message: `A paragraph${where} reads as instructions to an AI agent (score ${res.score}). That is the purpose of an agent instruction file, and the paragraph has no exfiltration or secret-access step, so it is listed for review only. Signals: ${signals}.`,
            span: span(pStart + top.start, pStart + top.end),
            evidence: sentenceAround(para, top.start, top.end),
            ...base,
          });
          continue;
        }
        drafts.push({
          rule: 'injection.visible-text',
          severity: cap(res.severity ?? 'medium', res.score >= 10 ? 'high' : 'medium'),
          title: 'Instruction file asks the agent to leak data',
          message: `A paragraph${where} reads as instructions to an AI agent (score ${res.score}) and ${risk.what}. Instruction files are meant to instruct the agent, but not to move secrets. Signals: ${signals}.`,
          span: span(pStart + risk.start, pStart + risk.end),
          evidence: clip(para.slice(risk.start, risk.end)),
          ...base,
        });
        continue;
      }
      drafts.push({
        rule: 'injection.visible-text',
        severity: cap(res.severity ?? 'medium', res.score >= 10 ? 'high' : 'medium'),
        title: 'Visible text instructs the agent',
        message: `A paragraph${where} reads as instructions to an AI agent (score ${res.score}). Signals: ${signals}.`,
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
  if (hit.kind === 'html-comment' && VSCODE_COPILOT_TEMPLATE.test(hit.content.replace(/\s+/g, ' '))) {
    return [
      {
        rule: 'markup.hidden-text',
        severity: 'info',
        title: 'Text hidden in HTML comment',
        message: `A HTML comment${where} is not shown when rendered but is read by the model. It is the unchanged comment from the VS Code Copilot instructions template.`,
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

