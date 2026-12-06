// Secret detection for configuration values. Patterns are written for this
// project from the vendors' documented token formats.

export interface SecretHit {
  label: string;
  value: string;
  /** True for the entropy-based fallback rather than a vendor-specific format. */
  generic: boolean;
}

const VENDOR_PATTERNS: { label: string; re: RegExp }[] = [
  { label: 'GitHub token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{40,255})\b/g },
  { label: 'Anthropic API key', re: /\bsk-ant-[a-z0-9]{2,10}-[A-Za-z0-9_-]{20,}/g },
  { label: 'OpenAI API key', re: /\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}/g },
  { label: 'AWS access key ID', re: /\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b/g },
  { label: 'Slack token', re: /\bxox[abposre]-[A-Za-z0-9-]{10,}/g },
  { label: 'Slack webhook URL', re: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/_-]{20,}/g },
  { label: 'Stripe key', re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/g },
  { label: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { label: 'GitLab token', re: /\bglpat-[A-Za-z0-9_-]{20,}/g },
  { label: 'npm token', re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { label: 'Hugging Face token', re: /\bhf_[A-Za-z0-9]{30,}\b/g },
  { label: 'private key block', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g },
  { label: 'credentials in URL', re: /\b[a-z][a-z0-9+.-]{0,31}:\/\/[^\s:/@]{1,256}:[^\s@/]{3,256}@[^\s/]+/gi },
];

const SECRET_KEY_NAME = /(?:token|secret|passw(?:or)?d|pwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth|credential|bearer|session|cookie|signing)/i;

const PLACEHOLDER = /^(?:\$\{[^}]*\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_]+%|<[^>]*>|\{\{[^}]*\}\}|your[-_ ].*|changeme|change[-_ ]me|xxx+|\*+|redacted|placeholder|example|todo|none|null|true|false|env:.*|input:.*|op:\/\/.*)$/i;

/** Shannon entropy in bits per character. */
export function entropy(s: string): number {
  const freq = new Map<string, number>();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/**
 * Find secrets in one configuration value. keyName (env var or header name)
 * enables the generic high-entropy check for values under secret-looking keys.
 */
export function findSecrets(value: string, keyName?: string): SecretHit[] {
  const hits: SecretHit[] = [];
  for (const { label, re } of VENDOR_PATTERNS) {
    re.lastIndex = 0;
    for (const m of value.matchAll(re)) hits.push({ label, value: m[0], generic: false });
  }
  if (hits.length) return hits;
  const candidate = value.replace(/^(?:Bearer|Basic|Token)\s+/i, '').trim();
  if (keyName && SECRET_KEY_NAME.test(keyName) && !PLACEHOLDER.test(candidate) && candidate.length >= 16 && !/\s/.test(candidate) && entropy(candidate) >= 3.5) {
    hits.push({ label: 'secret value', value: candidate, generic: true });
  }
  return hits;
}

/** Mask a secret for display: keep a short prefix that identifies the type, hide the rest. */
export function maskSecret(secret: string): string {
  if (secret.startsWith('-----BEGIN')) return secret;
  const prefix = /^[a-z]+(?:[_-][a-z]+)?[_-]/i.exec(secret)?.[0] ?? '';
  const keep = Math.min(prefix.length + 2, Math.max(4, Math.floor(secret.length / 6)));
  return `${secret.slice(0, keep)}${'*'.repeat(8)} (${secret.length} chars)`;
}
