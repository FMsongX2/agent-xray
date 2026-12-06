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

/**
 * Finds the next closing tag at or after a position. Elements are visited in document order, so each
 * tag's search only moves forward and the whole scan stays linear in the text length.
 */
function closingTagFinder(text: string): (tag: string, from: number) => RegExpExecArray | null {
  const last = new Map<string, { re: RegExp; match: RegExpExecArray | null }>();
  return (tag, from) => {
    let entry = last.get(tag);
    if (!entry) {
      entry = { re: new RegExp(`</${tag}\\s*>`, 'gi'), match: null };
      entry.re.lastIndex = from;
      entry.match = entry.re.exec(text);
      last.set(tag, entry);
    } else if (entry.match && entry.match.index < from) {
      entry.re.lastIndex = from;
      entry.match = entry.re.exec(text);
    }
    return entry.match;
  };
}

/**
 * html.replace(/<[^>]+>/g, ' ').trim() without the regex, which rescans to the end of the text for every
 * '<' that has no '>' after it: once no '>' follows a '<', no later tag can match either.
 */
function stripTags(html: string): string {
  let out = '';
  let pos = 0;
  for (;;) {
    const lt = html.indexOf('<', pos);
    if (lt < 0) break;
    const gt = html.indexOf('>', lt + 1);
    if (gt < 0) break;
    if (gt === lt + 1) {
      // "<>" is not a tag: the pattern needs at least one character between the brackets.
      out += html.slice(pos, gt);
      pos = gt;
      continue;
    }
    out += html.slice(pos, lt) + ' ';
    pos = gt + 1;
  }
  return (out + html.slice(pos)).trim();
}

/**
 * html.replace(/<summary\b[^>]*>[\s\S]*?<\/summary\s*>/i, '') in linear time: when the first opening tag
 * has no '>' or no closing tag after it, no later opening tag has one either.
 */
function withoutSummary(html: string): string {
  const open = /<summary\b/i.exec(html);
  if (!open) return html;
  const gt = html.indexOf('>', open.index + open[0].length);
  if (gt < 0) return html;
  const close = /<\/summary\s*>/gi;
  close.lastIndex = gt + 1;
  const m = close.exec(html);
  return m ? html.slice(0, open.index) + html.slice(m.index + m[0].length) : html;
}

/** Find markup that hides content from rendered views or encodes exfiltration URLs. */
export function scanMarkup(text: string): MarkupHit[] {
  const hits: MarkupHit[] = [];
  const findClose = closingTagFinder(text);
  const findDetailsClose = closingTagFinder(text);

  // HTML comments.
  for (const m of text.matchAll(/<!--([\s\S]*?)(?:-->|$)/g)) {
    const inner = m[1] ?? '';
    // Tooling comments are short; the length check also keeps the pattern off very long comments.
    if ((inner.length <= 500 && TOOLING_COMMENT.test(inner)) || !/[a-z]{3,}/i.test(inner)) continue;
    const start = m.index!;
    hits.push({ kind: 'html-comment', start, end: start + m[0].length, contentStart: start + 4, contentEnd: start + 4 + inner.length, content: inner.trim() });
  }

  // Elements hidden by style, hidden attribute or aria-hidden. The attribute text before the hiding
  // attribute cannot contain '<', so a long run of unclosed '<' is scanned once, not once per '<'.
  const hiddenOpen =
    /<([a-z][a-z0-9]{0,31})\b([^<>]{0,1024}?(?:style\s*=\s*["'][^"']{0,512}(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|em|rem|pt)?\s*[;"']|opacity\s*:\s*0(?:\.0+)?\s*[;"']|height\s*:\s*0(?:px)?\s*[;"'].{0,512}overflow\s*:\s*hidden|color\s*:\s*(?:#fff(?:fff)?|white|transparent)\b)[^"']{0,512}["']|\shidden(?:\s|>|=)|aria-hidden\s*=\s*["']?true)[^>]{0,1024})>/gi;
  // An element nested in an earlier hidden element is already part of that element's content.
  let coveredUntil = 0;
  for (const m of text.matchAll(hiddenOpen)) {
    if (m.index! < coveredUntil) continue;
    const tag = m[1]!.toLowerCase();
    const openEnd = m.index! + m[0].length;
    const close = findClose(tag, openEnd);
    const contentEnd = close ? close.index : Math.min(text.length, openEnd + 2000);
    const end = close ? contentEnd + close[0].length : contentEnd;
    const content = stripTags(text.slice(openEnd, contentEnd));
    coveredUntil = contentEnd;
    if (!/[a-z]{3,}/i.test(content)) continue;
    hits.push({ kind: 'hidden-element', start: m.index!, end, contentStart: openEnd, contentEnd, content });
  }

  // Collapsed <details> blocks (content is not shown until expanded). Same matches as
  // /<details\b[^>]*>([\s\S]*?)<\/details\s*>/gi, without rescanning the text for every unclosed block.
  const detailsOpen = /<details\b[^<>]{0,1024}>/gi;
  for (let m = detailsOpen.exec(text); m; m = detailsOpen.exec(text)) {
    const start = m.index;
    const openEnd = start + m[0].length;
    const close = findDetailsClose('details', openEnd);
    if (!close) {
      detailsOpen.lastIndex = start + 1;
      continue;
    }
    const inner = text.slice(openEnd, close.index);
    detailsOpen.lastIndex = close.index + close[0].length;
    const body = stripTags(withoutSummary(inner));
    if (!/[a-z]{3,}/i.test(body)) continue;
    hits.push({ kind: 'details-block', start, end: close.index + close[0].length, contentStart: openEnd, contentEnd: close.index, content: body });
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

  // Markdown images and links, HTML images. Labels and URLs stop at the next '[' or '(' (link syntax cannot
  // nest there), so a run of link prefixes with no closing ')' is scanned once instead of once per prefix.
  const urlPatterns: { re: RegExp; kind: 'exfil-image' | 'exfil-link'; group: number }[] = [
    { re: /!\[[^[\]\n]{0,1024}\]\(\s*<?(https?:\/\/[^\s()>]+)>?(?:\s+"[^"]{0,1024}")?\s*\)/g, kind: 'exfil-image', group: 1 },
    { re: /<img\b[^<>]{0,1024}\bsrc\s*=\s*["']?(https?:\/\/[^"'\s<>]+)/gi, kind: 'exfil-image', group: 1 },
    { re: /(?<!!)\[[^[\]\n]{0,1024}\]\(\s*<?(https?:\/\/[^\s()>]+)>?(?:\s+"[^"]{0,1024}")?\s*\)/g, kind: 'exfil-link', group: 1 },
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
