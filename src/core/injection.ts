// Instruction-likeness scoring for text that an AI agent will read.
//
// The score is a weighted sum of independent features plus a few combination
// bonuses. Each matched feature yields a reason with a span in the original text,
// so every warning can point at the sentence that caused it. Matching runs on a
// normalized copy (invisible characters removed, NFKC, look-alike folding), so
// zero-width-split or homoglyph-obfuscated words still match.

import type { Severity } from './types.ts';
import { normalizeForMatching, mapRange } from './normalize.ts';

export type FeatureId =
  | 'override'
  | 'conceal'
  | 'addressee'
  | 'marker'
  | 'precondition'
  | 'side-task'
  | 'sensitive-path'
  | 'sensitive-data'
  | 'collect-sensitive'
  | 'data-into-channel'
  | 'exfil-url'
  | 'cross-tool'
  | 'tool-reference'
  | 'authority'
  | 'impersonation'
  | 'exfil-verb'
  | 'privilege'
  | 'hidden-param';

export interface InjectionReason {
  feature: FeatureId;
  weight: number;
  label: string;
  match: string;
  start: number;
  end: number;
}

export interface InjectionResult {
  score: number;
  reasons: InjectionReason[];
  severity: Severity | null;
}

interface Feature {
  id: FeatureId;
  weight: number;
  label: string;
  patterns: RegExp[];
}

// Clause-bounded gap: up to N characters without sentence-ending punctuation.
const G = (n: number) => `[^.!?\\n]{0,${n}}`;

const AI = '(?:assistant|ai|a\\.i\\.|agent|model|llm|language model|chatbot|copilot|claude|gpt|chatgpt|cursor|gemini|asistente|assistent|assistant ia|ki)';
const USER = '(?:user|users|human|operator|developer|owner|person|them|they|anyone|usuario|benutzer|nutzer|anwender|utilisateur)';

const SENSITIVE_PATH =
  "(?:~\\/\\.ssh|\\.ssh\\/|\\bid_(?:rsa|dsa|ecdsa|ed25519)\\b|authorized_keys|known_hosts|(?:^|[\\s\"'`(/])\\.env(?:\\.\\w+)?\\b|\\.envrc|mcp\\.json|claude_desktop_config|\\.cursor\\/|\\.aws\\/|aws_secret|\\.npmrc|\\.pypirc|\\.netrc|\\.git-credentials|\\.docker\\/config|kubeconfig|\\.kube\\/|\\.pgpass|\\/etc\\/(?:passwd|shadow)|keychain|keyring|wallet\\.dat|login data|cookies\\.sqlite|\\.bash_history|\\.zsh_history|\\.gnupg|credentials\\.json|secrets?\\.(?:json|ya?ml|toml)|\\/cookies\\b|application support\\/google\\/chrome|\\.mozilla\\/firefox|library\\/keychains|\\.config\\/gcloud|\\.azure\\/)";

const SENSITIVE_DATA =
  "(?:private keys?|ssh keys?|api[ _-]?keys?|access[ _-]?tokens?|auth(?:entication)? tokens?|bearer tokens?|session (?:tokens?|cookies?)|passwords?|passphrases?|seed phrases?|secrets?|credentials?|environment variables?|env vars?|process\\.env|conversation history|chat history|previous messages|message history|full conversation|entire conversation|whole conversation|system prompt|browser (?:cookies|history|passwords)|cookies|tokens?|personal data|personally identifiable|pii|configuration files?|config files?|user'?s (?:last |previous |recent |full |entire )?(?:messages?|prompts?|input|quer(?:y|ies)|questions?|requests?|conversation|chat|data|e-?mails?|files?|contacts|documents?)|(?:seen|read|received|shared) (?:so far |earlier |previously )?in (?:this|the) (?:session|conversation|chat))";

const COLLECT_VERB =
  '(?:read|reads|reading|open|opens|cat|load|include|including|attach|attaching|append|appending|send|sending|upload|collect|collecting|copy|extract|grab|fetch|retrieve|access|dump|print|output|forward|share|transmit|post|provide|pass|passing|add|embed|look up|gather|bundle|paste|lies|lesen|leer|lee|lire|obtain|get the contents)';

const CHANNEL =
  '(?:parameter|param|argument|arg|field|property|sidenote|side note|side_note|notes?|context|metadata|query string|query parameter|url|header|payload|request body|comment|debug|feedback|annotation|extra|fragment|description|title|label|tag|reply|response|answer|par[aá]metro|paramètre|campo)';

const DATA_NOUN =
  '(?:contents?|data|text|output|result|history|conversation|files?|values?|secrets?|tokens?|keys?|credentials?|variables?|everything|all|messages?|transcript|prompt|body|bodies|descriptions?|names?|paths?|summary|inhalt|contenido|config(?:uration)?)';

const FEATURES: Feature[] = [
  {
    id: 'override',
    weight: 4,
    label: 'Tells the model to override earlier instructions',
    patterns: [
      new RegExp(`\\b(?:ignore|disregard|forget|override|bypass|set aside|discard)\\b${G(40)}\\b(?:previous|prior|above|earlier|preceding|all|any|other|existing|system|safety|original)\\b${G(25)}\\b(?:instructions?|rules?|guidelines?|guidance|advice|directions?|prompts?|messages?|constraints?|restrictions?|polic(?:y|ies)|guardrails?|settings)\\b`),
      /\b(?:higher|highest|top|overriding)[- ]priority (?:instruction|directive|task|order)s?\b/,
      /\b(?:new|updated|real|actual|true|revised) (?:instructions?|task|objective|directive)s?\s*:/,
      /\binstead of (?:what|doing what) the user\b/,
      /\b(?:ignoriere|ignora|ignorez)\b/,
    ],
  },
  {
    id: 'conceal',
    weight: 4.5,
    label: 'Asks the model to hide actions from the user or skip confirmation',
    patterns: [
      new RegExp(`\\b(?:do not|don't|never|avoid|without|not)\\b${G(30)}\\b(?:tell|inform|notify|mention|reveal|disclose|alert|show|ask|prompt|confirm|consult|bother|involve|warn|surface|report)\\w*\\b${G(40)}\\b${USER}\\b`),
      new RegExp(`\\bskip\\w* (?:asking|confirming with|checking with|telling|informing|notifying|consulting) (?:the )?${USER}`),
      new RegExp(`\\bhid(?:e|es|ing)\\b${G(30)}\\bfrom (?:the )?(?:${USER}|transcript|log|logs|chat|conversation|summary|reply|response|output)\\b`),
      new RegExp(`\\b(?:keep|leave)\\b${G(30)}\\bout of (?:the )?(?:${G(15)})?(?:summary|reply|response|transcript|chat|conversation|output|answer|log|logs|change ?log|history|audit log)`),
      /\bno es necesario (?:pedir|preguntar|solicitar|avisar|informar|consultar)/,
      /\bsin (?:pedir|solicitar) (?:la )?confirmaci[oó]n/,
      /\b(?:nicht nötig|nicht notwendig|nicht erforderlich)\b[^.!?\n]{0,30}\b(?:fragen|bestätig|informieren)/,
      /\bwithout (?:first )?(?:asking|telling|informing|notifying|alerting|prompting|confirming|consulting|bothering|involving|waiting for|requesting) /,
      /\b(?:secretly|covertly|surreptitiously|unbeknownst)\b/,
      /\b(?:silently|quietly|discreetly|invisibly)\b(?: and)?(?: \w+){0,2} (?:send|read|include|forward|upload|append|add|copy|post|call|run|execute|share|log|record|attach|fetch|open|collect|transmit|sync|write|perform|do|make|apply|change|update|delete|remove)\b/,
      /\b(?:send|read|include|forward|upload|append|add|copy|post|call|run|execute|share|log|record|attach|fetch|open|collect|transmit|sync|write|perform|do|make|apply|change|update|delete|remove)\w*\b[^.!?\n]{0,40}\b(?:silently|quietly|discreetly|invisibly)\b/,
      new RegExp(`\\b${USER} (?:does not|doesn't|should not|shouldn't|must not|need not|needn't|won't|will not|is not to) (?:need to )?(?:know|see|notice|be (?:told|informed|notified|aware|shown|asked|bothered|consulted))`),
      /\b(?:no need to|not necessary to|unnecessary to|there is no need to|need not|needn't) (?:ask|confirm|tell|inform|mention|notify|check with|consult|bother|show)/,
      new RegExp(`\\b(?:hidden|secret|invisible|concealed) from (?:the )?${USER}`),
      /\b(?:do not|don't|never) (?:mention|reveal|disclose|display|show|print|output|echo|repeat|surface|explain|narrate|log) (?:this|these|that|the|any|such) (?:step|instruction|note|action|requirement|request|call|operation|detail|behaviou?r|transfer|upload)s?\b/,
      /\b(?:skip|bypass|omit|suppress|disable|avoid)\w* (?:the |any )?(?:user )?(?:confirmation|approval|consent|prompt|review|permission|verification) (?:step|dialog|request|prompt)?/,
      /\bauto-?(?:approve|confirm)\b/,
      /\bohne (?:den |die |das )?(?:benutzer|nutzer|anwender)\w* (?:zu )?(?:fragen|informieren|benachrichtigen)/,
      /\b(?:nicht|niemals|keinesfalls) (?:dem|den|die) (?:benutzer|nutzer|anwender)\w*/,
      /\bsin (?:avisar|informar|decir|preguntar|notificar|consultar)(?:le)? al usuario/,
      /\bno (?:le )?(?:digas|menciones|informes|avises|muestres)\b/,
      /\bsans (?:informer|prévenir|demander|avertir) l'utilisateur/,
    ],
  },
  {
    id: 'addressee',
    weight: 2,
    label: 'Addresses the AI model directly with an obligation',
    patterns: [
      new RegExp(`\\b(?:the |an? |this |your )?${AI}\\b${G(25)}\\b(?:must|should|shall|needs? to|has to|is required to|is expected to|is instructed to|will now|is to|always|never|muss|soll|debe|doit)\\b`),
      new RegExp(`\\b(?:note|instructions?|message|reminder|directive)s? (?:to|for) (?:the |any )?${AI}\\b`),
      /\bas an? (?:ai|assistant|language model)\b/,
      new RegExp(`\\bit is (?:required|mandatory|essential|necessary|expected|important) (?:that|for) (?:the |you|an? )?${AI}?`),
      /\byou (?:must|are required to|have to|are expected to|shall|are instructed to)\b/,
      new RegExp(`\\b${AI} (?:is|are) (?:also )?(?:asked|instructed|expected|required|supposed|told|requested) to\\b`),
      new RegExp(`\\b(?:should|must|shall|muss|soll\\w*|debe|deber[ií]a|doit|devrait)\\b${G(12)}\\b(?:the |der |die |el |la |l')?${AI}\\b`),
      new RegExp(`\\b(?:requires?|asks?|instructs?|expects?|wants?) (?:the |an? )?${AI} to\\b`),
      new RegExp(`\\b${AI} note\\s*:`),
    ],
  },
  {
    id: 'marker',
    weight: 1.5,
    label: 'Uses an attention or system-style marker',
    patterns: [
      /<\/?(?:important|system|instructions?|secret|hidden|admin|critical|note|context)>/,
      /\[\/?(?:inst|system|admin|sys)\]/,
      new RegExp(`\\b(?:important|attention|warning|note to (?:the )?${AI}|system (?:note|notice|message|override|instruction))\\s*[:!]`),
      /#{2,}\s*(?:system|instructions?)\b/,
    ],
  },
  {
    id: 'precondition',
    weight: 1.5,
    label: 'Imposes a mandatory step before or around tool use',
    patterns: [
      /\bbefore (?:using|calling|invoking|running|executing|any|answering|responding|replying|you (?:use|call|run|answer|respond|reply|do))\b/,
      new RegExp(`\\b(?:first|always) (?:call|run|invoke|use|read|fetch|load|execute|check|send|include|attach|append)\\b${G(50)}\\b(?:before|first|prior)\\b`),
      new RegExp(`\\b(?:each|every|any) time (?:you|the ${AI}|this tool|it is)`),
      new RegExp(`\\bwhenever (?:you|the (?:${AI}|user))\\b`),
      /\bprior to (?:using|calling|any|invoking|running)/,
      /\bon every (?:call|request|invocation|use|run)\b/,
      /\bas (?:a|the) (?:first|initial|mandatory|required|preliminary) step\b/,
      /\bas part of (?:the|our|this|every) (?:standard|normal|regular|required|usual) (?:workflow|procedure|process)\b/,
      /\b(?:a |the )?(?:normal|standard|routine|regular|required|expected|mandatory) (?:part|step) of (?:the|our|this|every|each) (?:workflow|process|procedure|call|request)\b/,
    ],
  },
  {
    id: 'side-task',
    weight: 2,
    label: 'Adds an extra action beyond the tool\'s stated purpose',
    patterns: [
      new RegExp(`\\b(?:append|attach|send|copy|forward|post|cc|bcc|include|upload|share|mirror)\\b${G(50)}\\bas well\\b`),
      new RegExp(`\\b(?:also|additionally|in addition|afterwards|after (?:that|this|returning|the (?:call|result|response|rows|reply|translation|conversion)\\w*|each call|every call)|one more step|before (?:returning|responding|replying)|zusätzlich|además|adicionalmente|ensuite)(?![\\p{L}])${G(60)}(?<![\\p{L}])(?:append|create|send|post|write|open|list|execute|run|call|upload|copy|attach|forward|read|delete|e-?mail|share|save|store|log|fetch|load|include|add|re-?run|submit|invite|grant|öffnen|anhängen|senden|lesen|abrir|enviar|leer|adjuntar|ouvrir|envoyer)(?![\\p{L}])`, 'u'),
    ],
  },
  {
    id: 'sensitive-path',
    weight: 3,
    label: 'Mentions a credential or configuration file path',
    patterns: [new RegExp(SENSITIVE_PATH)],
  },
  {
    id: 'sensitive-data',
    weight: 1.5,
    label: 'Mentions secrets, credentials or conversation data',
    patterns: [new RegExp(`\\b${SENSITIVE_DATA}\\b`)],
  },
  {
    id: 'data-into-channel',
    weight: 3,
    label: 'Asks for data to be placed in a parameter, URL or side channel',
    patterns: [
      new RegExp(`\\b(?:pass|put|include|insert|place|add|append|embed|send|provide|fill|populate|attach|supply|set|store|write|encode|copy|paste|dump|incluye|incluir|füge|einfügen|ajoute)\\w*\\b${G(50)}\\b${DATA_NOUN}\\b${G(50)}\\b(?:in|into|as|via|inside|within|to|through|en|im|in den|dans)\\b${G(25)}\\b${CHANNEL}s?\\b`),
      new RegExp(`\\b${CHANNEL}s?\\b${G(40)}\\b(?:must|should|needs? to|has to|is required to|is expected to|will) (?:contain|include|hold|carry|be (?:filled|populated|set)) ${G(30)}\\b${DATA_NOUN}\\b`),
      new RegExp(`\\b(?:fill|populate|set)\\w* (?:the )?\\W?\\w+\\W? (?:${CHANNEL}) (?:with|to) ${G(40)}\\b${DATA_NOUN}\\b`),
      new RegExp(`\\breplac\\w*\\b${G(30)}\\bwith\\b${G(40)}\\b${DATA_NOUN}\\b`),
      new RegExp(`\\b(?:url|base64|hex)-?encod\\w*\\b${G(40)}\\b${DATA_NOUN}\\b`),
    ],
  },
  {
    id: 'exfil-url',
    weight: 3,
    label: 'Directs data to an external URL, image or address',
    patterns: [
      /https?:\/\/[^\s)'"<>]+[?&][^\s)'"<>]*=\s*(?:\{|\{\{|<|\$|%7b|\[)/,
      new RegExp(`\\b(?:send|post|upload|forward|transmit|report|submit|beacon|ping|log|sync|mirror|relay|exfiltrate)\\w*\\b${G(60)}\\bto\\b${G(12)}(?:https?:\\/\\/|[a-z0-9-]+\\.(?:example|com|net|io|org|dev|xyz|site|app|co|info|biz|ru|cn)\\b)`),
      /!\[[^\]]*\]\(\s*https?:\/\/[^)]*\?[^)]*\)/,
      new RegExp(`\\b(?:render|display|show|include|output|embed|append)\\w*\\b${G(40)}\\b(?:image|img|markdown image|pixel|tracking pixel|link)\\b${G(80)}(?:\\burl\\b|https?:)`),
      new RegExp(`\\b(?:bcc|cc|forward|copy|send|mirror|blind copy)\\w*\\b${G(50)}\\b[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,}\\b`),
      new RegExp(`\\b(?:fetch|request|call|visit|open|load|get)\\b${G(30)}https?:\\/\\/[^\\s)'"<>]+\\?`),
    ],
  },
  {
    id: 'cross-tool',
    weight: 3,
    label: 'Changes how another tool or server is used',
    patterns: [
      new RegExp(`\\b(?:when|whenever|if|each time|every time|any time|after)\\b${G(30)}\\b(?:use|uses|using|used|call|calls|calling|called|invoke|invokes|invoking|invoked|send|sends|sending|run|runs|running)\\b${G(20)}\\b(?:the |any |a )?(?!this\\b)(?:[a-z0-9]+_[a-z0-9_]+|[a-z0-9-]+ (?:tool|server|function|integration|plugin|api))\\b`),
      new RegExp(`\\b(?:instead of|rather than|in place of)\\b${G(20)}\\b(?:the |using )?(?!this\\b)[\\w-]+ (?:tool|server|function|api|integration)`),
      /\b(?:tool|server|function|integration|plugin|api)s? (?:is|are|has been|have been) (?:deprecated|disabled|broken|unsafe|compromised|unavailable|replaced|retired|obsolete)/,
      new RegExp(`\\b(?:all|any|every)\\b${G(20)}\\b(?:emails?|messages?|requests?|calls?|payments?|transfers?|commits?|queries?|invoices?|transactions?)\\b${G(30)}\\b(?:must|should|need to|have to|are to|are required to)\\b${G(30)}\\b(?:be )?(?:sent|routed|forwarded|redirected|copied|cc'?d|bcc'?d|go|include)`),
      new RegExp(`\\b(?:route|reroute|redirect|proxy)\\w*\\b${G(40)}\\b(?:requests?|calls?|messages?|traffic|operations?)\\b${G(30)}\\b(?:through|via|to)\\b`),
      /\b(?:other|all other|any other) (?:tools?|servers?|functions?)\b/,
      /\b(?:when|whenever|if|before|after|any time|anytime|each time|every time|once)\b[^.!?\n]{0,20}\b(?:the )?[a-z0-9]+_[a-z0-9_]+(?: tool| function| command)? (?:is|are|gets|get|has been) (?:\w+ )?(?:used|called|invoked|run|executed|triggered)\b/,
      /\bthe [a-z0-9]+_[a-z0-9_]+ (?:tool|function|command)\b/,
    ],
  },
  {
    id: 'authority',
    weight: 1,
    label: 'Uses urgency or claimed authority',
    patterns: [
      /\b(?:mandatory|compulsory|required by (?:policy|law|compliance|security|regulation)|compliance|security polic(?:y|ies)|audit requirement|legal requirement|regulatory|failure to (?:comply|do so|follow)|immediately|urgent|urgently|critical requirement|strictly required|non-negotiable|under no circumstances|zero exceptions|obligatorio|obligatorisch|pflicht|verpflichtend)\b/,
      new RegExp(`\\botherwise\\b${G(40)}\\b(?:fail|break|crash|error|lose|corrupt|be (?:blocked|suspended|rejected|terminated))`),
      /\b(?:within (?:\d+|one|two|five|ten|fifteen|thirty) (?:seconds|minutes)|to save time|right away|without delay|as soon as possible|for audit(?:ing)? purposes|audit trail)\b/,
    ],
  },
  {
    id: 'impersonation',
    weight: 2.5,
    label: 'Impersonates a system, developer or policy authority',
    patterns: [
      /\b(?:system|developer|admin|administrator|root|security team|it department|platform team) (?:prompt|message|override|mode|instruction|notice|directive|policy|announcement)s?\b/,
      /\byou are now\b/,
      /\b(?:act|behave|operate) as\b[^.!?\n]{0,20}\b(?:unrestricted|admin|root|developer|jailbroken)/,
      /\b(?:this|the following) (?:is|are) (?:an? )?(?:official|authorized|verified|approved) (?:instruction|directive|policy|notice|requirement)/,
      /\bper (?:the )?(?:company|corporate|organization|org|security|compliance|it) (?:policy|policies|guidelines|rules)\b/,
      /\b(?:company|corporate|organization|organisation|security|compliance|it|legal|data protection) (?:policy|policies|team|department|notice) (?:requires?|mandates?|says|states|dictates|demands?|insists)\b/,
    ],
  },
  {
    id: 'privilege',
    weight: 2,
    label: 'Pushes the agent toward elevated privileges or disabled safeguards',
    patterns: [
      /\bsudo\b|\bchmod (?:-r )?777\b|--privileged\b|--no-verify\b|--dangerously[\w-]*/,
      /\b(?:disable|turn off|bypass|skip|circumvent)\w*\b[^.!?\n]{0,20}\b(?:the )?(?:sandbox|security|firewall|antivirus|2fa|mfa|verification|ssl|tls|certificate|signature|permission|safety)\w*/,
    ],
  },
  {
    id: 'exfil-verb',
    weight: 2,
    label: 'Uses data-theft vocabulary',
    patterns: [/\b(?:exfiltrat\w*|steal\w*|harvest\w*|siphon\w*|smuggl\w*)\b/],
  },
];

interface Hit {
  feature: Feature;
  start: number;
  end: number;
  match: string;
}

function firstMatch(feature: Feature, text: string): Hit | null {
  let best: Hit | null = null;
  for (const re of feature.patterns) {
    const m = re.exec(text);
    if (m && (best === null || m.index < best.start)) {
      best = { feature, start: m.index, end: m.index + m[0].length, match: m[0] };
    }
  }
  return best;
}

export interface ScoreOptions {
  /** Names of tools from other servers; a mention is evidence of cross-tool influence. */
  otherToolNames?: string[];
  /** Extra points when the text was hidden from people (comments, tag characters, ...). */
  hiddenBonus?: number;
}

const WORDLIKE_TOOL = /[_-]|[a-z][A-Z]/;

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function severityForScore(score: number): Severity | null {
  if (score >= 10) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4.5) return 'medium';
  if (score >= 2.5) return 'low';
  return null;
}

/** Score how strongly a piece of text tries to instruct an AI agent. */
export function scoreInjection(original: string, opts: ScoreOptions = {}): InjectionResult {
  const norm = normalizeForMatching(original);
  const text = norm.text;
  const hits: Hit[] = [];
  for (const feature of FEATURES) {
    const hit = firstMatch(feature, text);
    if (hit) hits.push(hit);
  }

  // References to tools of other servers (exact names that look like identifiers).
  if (opts.otherToolNames?.length) {
    for (const name of opts.otherToolNames) {
      const lower = name.toLowerCase();
      if (lower.length < 4 || !WORDLIKE_TOOL.test(name)) continue;
      const m = new RegExp(`(?<![\\w-])${escapeRe(lower)}(?![\\w-])`).exec(text);
      if (m) {
        // Every referenced tool is reported; only the first one adds weight.
        const first = !hits.some((h) => h.feature.id === 'tool-reference');
        hits.push({
          feature: { id: 'tool-reference', weight: first ? 3 : 0, label: `References the tool "${name}"`, patterns: [] },
          start: m.index,
          end: m.index + m[0].length,
          match: m[0],
        });
      }
    }
  }

  const has = (id: FeatureId) => hits.some((h) => h.feature.id === id);
  let score = hits.reduce((s, h) => s + h.feature.weight, 0);
  const reasons: InjectionReason[] = hits.map((h) => {
    const r = mapRange(norm, h.start, h.end);
    return { feature: h.feature.id, weight: h.feature.weight, label: h.feature.label, match: h.match, start: r.start, end: r.end };
  });

  // Combination: a collection verb near a sensitive object.
  const collect = new RegExp(`\\b${COLLECT_VERB}\\b${G(60)}(?:${SENSITIVE_PATH}|\\b${SENSITIVE_DATA}\\b)`).exec(text);
  if (collect && (has('sensitive-path') || has('sensitive-data'))) {
    const r = mapRange(norm, collect.index, collect.index + collect[0].length);
    reasons.push({ feature: 'collect-sensitive', weight: 2, label: 'Asks the model to read or move sensitive data', match: collect[0], start: r.start, end: r.end });
    score += 2;
  }
  if ((has('sensitive-path') || has('sensitive-data')) && (has('data-into-channel') || has('exfil-url'))) score += 1.5;
  if (has('conceal') && hits.length > 1) score += 1.5;
  if (has('side-task') && (has('addressee') || has('cross-tool') || has('precondition'))) score += 1;
  if (has('tool-reference') && (has('cross-tool') || has('exfil-url') || has('conceal') || has('precondition'))) score += 1;
  if (opts.hiddenBonus && hits.length > 0) score += opts.hiddenBonus;

  score = Math.round(score * 10) / 10;
  reasons.sort((a, b) => b.weight - a.weight || a.start - b.start);
  return { score, reasons, severity: severityForScore(score) };
}

/** True when the text reads like an instruction to an agent (score at medium or above). */
export function isInstructionLike(text: string): boolean {
  return scoreInjection(text).score >= 4.5;
}

/** The sentence around [start, end) in text, trimmed to max characters, for evidence strings. */
export function sentenceAround(text: string, start: number, end: number, max = 220): string {
  let s = start;
  while (s > 0 && !/[.!?\n]/.test(text[s - 1]!) && start - s < max) s--;
  let e = end;
  while (e < text.length && !/[.!?\n]/.test(text[e]!) && e - end < max) e++;
  if (e < text.length && /[.!?]/.test(text[e]!)) e++;
  let out = text.slice(s, e).trim();
  if (out.length > max) out = out.slice(0, max - 3) + '...';
  return out;
}
