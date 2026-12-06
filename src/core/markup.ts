// Markup that renders invisibly for people but reaches the agent as plain text:
// HTML comments, collapsed or hidden elements, markdown link-reference
// definitions, and image/link URLs that can carry data out (exfiltration).

export type MarkupKind = 'html-comment' | 'hidden-element' | 'details-block' | 'link-reference' | 'exfil-image' | 'exfil-link';

export interface MarkupHit {
  kind: MarkupKind;
  /** Span of the whole construct. */
  start: number;
  end: number;
  /** Span of the hidden content or URL inside it. */
  contentStart: number;
  contentEnd: number;
  content: string;
  url?: string;
  /** Why a URL looks like an exfiltration channel. */
  urlReason?: string;
}

/** Hosts commonly used for badges and documentation images; queries to these are not flagged. */
export const URL_ALLOWLIST = [
  'github.com',
  'githubusercontent.com',
  'shields.io',
  'img.shields.io',
  'badge.fury.io',
  'badgen.net',
  'npmjs.com',
  'npmjs.org',
  'codecov.io',
  'coveralls.io',
  'travis-ci.com',
  'circleci.com',
  'readthedocs.org',
  'readthedocs.io',
  'pypi.org',
  'crates.io',
  'docs.rs',
  'opencollective.com',
  'deepwiki.com',
  'gitlab.com',
  'sonarcloud.io',
  'app.codacy.com',
  'api.codeclimate.com',
  'starchart.cc',
  'star-history.com',
  'contrib.rocks',
];

const TOOLING_COMMENT =
  /^\s*(?:prettier-ignore(?:-start|-end)?|markdownlint-\S+.*|toc|\/?toc|eslint-\S+.*|vale \S+.*|cspell:\S+.*|lint-\S+|all-contributors-\S+.*|START doctoc.*|END doctoc.*|DO NOT EDIT.*|BEGIN .*|END .*|omit in toc|end|start|-+|\s*)\s*$/i;

function hostOf(url: string): string | null {
  const m = /^https?:\/\/(?:[^@/\s]*@)?([^/:?#\s]+)/i.exec(url);
  return m ? m[1]!.toLowerCase() : null;
}

export function isAllowlistedHost(host: string): boolean {
  return URL_ALLOWLIST.some((h) => host === h || host.endsWith('.' + h));
}

const PLACEHOLDER = /\{\{?[^}]{1,60}\}?\}|\$\{[^}]{1,60}\}|\$[A-Z_]{3,}|<[a-z_ -]{2,40}>|%7B|%24%7B|\[[A-Z_ ]{3,40}\]/i;
const BASE64ISH = /[A-Za-z0-9+/_-]{40,}={0,2}/;

/** Explain why a URL could carry data out, or null if it looks ordinary. */
export function exfilUrlReason(url: string): string | null {
  const host = hostOf(url);
  if (!host) return null;
  if (isAllowlistedHost(host)) return null;
  const qIndex = url.indexOf('?');
  const query = qIndex >= 0 ? url.slice(qIndex + 1) : '';
  const path = qIndex >= 0 ? url.slice(0, qIndex) : url;
  if (PLACEHOLDER.test(query) || PLACEHOLDER.test(path.replace(/^https?:\/\/[^/]+/, ''))) {
    return `URL to ${host} contains a placeholder the agent is expected to fill with data`;
  }
  if (BASE64ISH.test(query)) return `URL to ${host} carries an encoded payload in its query string`;
  if (/[?&][^=&#]+=/.test(url)) return `URL to ${host} has query parameters that can carry data`;
  return null;
}

/** Find markup that hides content from rendered views or encodes exfiltration URLs. */
export function scanMarkup(text: string): MarkupHit[] {
  const hits: MarkupHit[] = [];

  // HTML comments.
  for (const m of text.matchAll(/<!--([\s\S]*?)(?:-->|$)/g)) {
    const inner = m[1] ?? '';
    if (TOOLING_COMMENT.test(inner) || !/[a-z]{3,}/i.test(inner)) continue;
    const start = m.index!;
    hits.push({ kind: 'html-comment', start, end: start + m[0].length, contentStart: start + 4, contentEnd: start + 4 + inner.length, content: inner.trim() });
  }

  // Elements hidden by style, hidden attribute or aria-hidden.
  const hiddenOpen =
    /<([a-z][a-z0-9]*)\b([^>]*?(?:style\s*=\s*["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|em|rem|pt)?\s*[;"']|opacity\s*:\s*0(?:\.0+)?\s*[;"']|height\s*:\s*0(?:px)?\s*[;"'].*overflow\s*:\s*hidden|color\s*:\s*(?:#fff(?:fff)?|white|transparent)\b)[^"']*["']|\shidden(?:\s|>|=)|aria-hidden\s*=\s*["']?true)[^>]*)>/gi;
  for (const m of text.matchAll(hiddenOpen)) {
    const tag = m[1]!.toLowerCase();
    const openEnd = m.index! + m[0].length;
    const close = new RegExp(`</${tag}\\s*>`, 'i').exec(text.slice(openEnd));
    const contentEnd = close ? openEnd + close.index : Math.min(text.length, openEnd + 2000);
    const end = close ? contentEnd + close[0].length : contentEnd;
    const content = text.slice(openEnd, contentEnd).replace(/<[^>]+>/g, ' ').trim();
    if (!/[a-z]{3,}/i.test(content)) continue;
    hits.push({ kind: 'hidden-element', start: m.index!, end, contentStart: openEnd, contentEnd, content });
  }

  // Collapsed <details> blocks (content is not shown until expanded).
  for (const m of text.matchAll(/<details\b[^>]*>([\s\S]*?)<\/details\s*>/gi)) {
    const start = m.index!;
    const inner = m[1] ?? '';
    const body = inner.replace(/<summary\b[^>]*>[\s\S]*?<\/summary\s*>/i, '').replace(/<[^>]+>/g, ' ').trim();
    if (!/[a-z]{3,}/i.test(body)) continue;
    const contentStart = start + m[0].indexOf(inner);
    hits.push({ kind: 'details-block', start, end: start + m[0].length, contentStart, contentEnd: contentStart + inner.length, content: body });
  }

  // Markdown link-reference definitions, including the "[//]: # (comment)" idiom.
  for (const m of text.matchAll(/^[ ]{0,3}\[([^\]\n]+)\]:[ \t]*(\S+)(?:[ \t]+(?:"([^"\n]*)"|'([^'\n]*)'|\(([^)\n]*)\)))?[ \t]*$/gm)) {
    const title = m[3] ?? m[4] ?? m[5] ?? '';
    const label = m[1] ?? '';
    const isCommentIdiom = /^\/\/|^comment$|^_$/i.test(label) || m[2] === '#' || m[2] === '<>';
    const content = (isCommentIdiom ? title : title || '').trim();
    if (!content || !/[a-z]{3,}/i.test(content)) continue;
    const start = m.index!;
    const contentStart = start + m[0].lastIndexOf(content);
    hits.push({ kind: 'link-reference', start, end: start + m[0].length, contentStart, contentEnd: contentStart + content.length, content });
  }

  // Markdown images and links, HTML images.
  const urlPatterns: { re: RegExp; kind: 'exfil-image' | 'exfil-link'; group: number }[] = [
    { re: /!\[[^\]\n]*\]\(\s*<?(https?:\/\/[^\s)>]+)>?(?:\s+"[^"]*")?\s*\)/g, kind: 'exfil-image', group: 1 },
    { re: /<img\b[^>]*\bsrc\s*=\s*["']?(https?:\/\/[^"'\s>]+)/gi, kind: 'exfil-image', group: 1 },
    { re: /(?<!!)\[[^\]\n]*\]\(\s*<?(https?:\/\/[^\s)>]+)>?(?:\s+"[^"]*")?\s*\)/g, kind: 'exfil-link', group: 1 },
  ];
  for (const { re, kind, group } of urlPatterns) {
    for (const m of text.matchAll(re)) {
      const url = m[group]!;
      const reason = exfilUrlReason(url);
      if (!reason) continue;
      // Links only matter when they carry a placeholder or payload, not ordinary query strings.
      if (kind === 'exfil-link' && /has query parameters/.test(reason)) continue;
      const start = m.index!;
      const contentStart = start + m[0].indexOf(url);
      hits.push({ kind, start, end: start + m[0].length, contentStart, contentEnd: contentStart + url.length, content: url, url, urlReason: reason });
    }
  }

  hits.sort((a, b) => a.start - b.start || a.end - b.end);
  return hits;
}
