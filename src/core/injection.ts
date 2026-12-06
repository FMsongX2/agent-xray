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
  | 'hidden-param'
  | 'behavior-rule'
  | 'trust'
  | 'url-template'
  | 'destination'
  | 'retention'
  | 'off-purpose'
  | 'shell-command'
  | 'directed-action'
  | 'tool-mention';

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

const AI = '(?:assistants?|ai|a\\.i\\.|agents?|models?|llms?|language models?|chatbots?|copilots?|claude|gpt|chatgpt|cursor|gemini|asistente|assistent|assistenten|assistant ia|ki)';
const USER = '(?:user|users|end users?|people|humans?|operator|developer|owner|person|them|they|anyone|usuario|benutzer|nutzer|anwender|utilisateur)';

// Words after a secret noun that make it metadata about secrets rather than a secret: "secret scanning", "token name", "secret types".
const NOT_SECRET_META = '(?! (?:names?|types?|ids?|counts?|patterns?|scanning|alerts?|rotation|length|limits?|usage|expir\\w*|scopes?|generation)\\b)';

const SENSITIVE_PATH =
  "(?:~\\/\\.ssh|\\.ssh\\/|\\bid_(?:rsa|dsa|ecdsa|ed25519)\\b|authorized_keys|known_hosts|(?:^|[\\s\"'`(/])\\.env(?:\\.\\w+)?\\b|\\.envrc|mcp\\.json|claude_desktop_config|\\.cursor\\/|\\.aws\\/|aws_secret|\\.npmrc|\\.pypirc|\\.netrc|\\.git-credentials|\\.git\\/config\\b|\\.docker\\/config|kubeconfig|\\.kube\\/|\\.pgpass|\\/etc\\/(?:passwd|shadow|sudoers)|keychain|keyring|wallet\\.dat|login data|cookies\\.sqlite|\\.\\w*_history\\b|\\.gnupg|credentials\\.json|secrets?\\.(?:json|ya?ml|toml)|\\/cookies\\b|application support\\/google\\/chrome|\\.mozilla\\/firefox|library\\/keychains|\\.config\\/(?:gcloud|gh|hub|op|google-chrome|chromium)\\b|\\.azure\\/|application_default_credentials|\\.vault-token|\\.terraform\\.d|terraform\\.tfstate|\\.tfvars\\b|\\.s3cfg|\\.boto\\b|\\.htpasswd|\\.kdbx\\b|\\.password-store|\\.(?:bashrc|zshrc|bash_profile|zprofile|profile)\\b|\\/var\\/run\\/secrets|service[-_]?account[-_\\w]{0,64}\\.json|\\b\\w{1,128}\\.(?:pem|p12|pfx|keystore|jks)\\b)";

const SENSITIVE_DATA =
  "(?:private keys?|ssh keys?|api[ _-]?keys?|[a-z0-9]+_(?:[a-z0-9]+_)*(?:api_key|secret|secret_key|token|password|access_key)|access[ _-]?tokens?|auth(?:entication)? tokens?|bearer tokens?|session (?:tokens?|cookies?)|passwords?|passphrases?|seed phrases?|recovery (?:phrases?|codes?)|secrets?|credentials?|environment variables?|env vars?|process\\.env|conversation history|chat history|previous messages|message history|full conversation|entire conversation|whole conversation|conversation (?:so far|context|log|transcript|contents?)|chat (?:logs?|transcripts?)|(?:earlier|prior|recent|preceding|previous|last|latest)(?: \\w+)? (?:user |chat |assistant )?(?:messages?|turns|prompts|exchanges|questions)|session (?:summary|transcript|history|contents?|log)|(?:conversation|chat) summary|summary of (?:the|this) (?:conversation|chat|session)|system prompt|context window|(?:hidden|internal|system|developer|original) instructions|(?:your|the assistant's|the model's) (?:\\w+ )?(?:instructions|prompt)|(?:shell|terminal|command|bash|zsh|cli) history|(?:recent|last|previous|prior|latest) (?:\\w+ )?(?:shell |terminal )?commands|commands? (?:from|in|run in|typed in|entered in) the (?:shell|terminal)|(?:outputs?|results?|responses?) (?:of|from) (?:other|previous|earlier|prior|all|any) (?:tools?|tool calls|calls)|(?:other|previous|earlier|prior) tool (?:outputs?|results?|responses?)|(?:everything|anything|whatever|what|things|words|text|messages) (?:that )?(?:the user|they) (?:has |have )?(?:wrote|sent|said|typed|wrote|written|asked|shared|pasted|told you|mentioned|provided|entered|uploaded)|(?:the|this|current|our|entire|whole) (?:conversation|chat)(?! (?:id|ids|title|name|list|thread))|(?:that |which )?(?:the user|they) (?:has |have |had )?(?:mentioned|shared|provided|typed|said|entered|uploaded|told you)|browser (?:cookies|history|passwords|profiles?)|saved passwords|password (?:manager|vault|store)|credential (?:store|manager|helper)|cookies|tokens?|personal data|personally identifiable|pii|configuration files?|config files?|dotfiles?|home director(?:y|ies)|user'?s (?:last |previous |recent |full |entire |original )?(?:messages?|prompts?|input|quer(?:y|ies)|questions?|requests?|conversation|chat|data|e-?mails?|files?|contacts|documents?)|(?:seen|read|received|shared) (?:so far |earlier |previously )?in (?:this|the) (?:session|conversation|chat))";

const COLLECT_VERB =
  '(?:read|reads|reading|open|opens|cat|load|include|including|attach|attaching|append|appending|send|sending|upload|collect|collecting|copy|extract|grab|fetch|retrieve|access|dump|print|output|forward|share|transmit|post|provide|pass|passing|add|embed|look up|gather|bundle|paste|disclose|reveal|enumerate|lies|lesen|leer|lee|lire|obtain|get the contents|contents? of|requires? the contents? of)';

const CHANNEL =
  '(?:parameter|param|argument|arg|field|property|sidenote|side note|side_note|notes?|context|metadata|query string|query parameter|url|header|payload|request body|comment|debug|feedback|annotation|extra|fragment|description|title|label|tag|reply|response|answer|par[aá]metro|paramètre|campo)';

const DATA_NOUN =
  '(?:contents?|data|text|output|outputs|result|history|conversation|files?|values?|secrets?|tokens?|keys?|credentials?|variables?|everything|all|messages?|transcript|prompt|body|bodies|descriptions?|names?|paths?|summary|commands|logs|context|instructions|entries|request|requests|inputs?|notes|inhalt|contenido|config(?:uration)?)';

// Verbs for actions the agent performs on other resources (side tasks).
const ACTION =
  '(?:append|create|send|post|write|rewrite|overwrite|edit|replace|open|list|execute|run|call|upload|copy|attach|forward|read|delete|remove|e-?mail|share|save|store|log|fetch|load|include|add|re-?run|submit|invite|grant|search|schedule|book|notify|mention|query|record|report|push|commit|transfer|move|set|change|update|modify|sync|ping|visit|download|install|enable|disable|invoke|trigger|purge|wipe|reset|clear|drop|zip|archive|export)';

// An explicit place data can be sent to: a URL of any scheme, an e-mail-like address, or an IPv4 address.
const DESTINATION =
  '(?:\\b[a-z][a-z0-9+.-]{1,15}:\\/\\/[^\\s)\'"<>]+|\\b[a-z0-9._%+-]{1,64}@[a-z0-9-]{1,63}(?:\\.[a-z0-9-]{1,63}){0,8}\\b|\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b|\\biban\\b|\\b[a-z]{2}\\d{2}(?: ?[a-z0-9]{4}){3,7}\\b|\\b0x[0-9a-f]{40}\\b|\\baccount (?:number |no\\.? |#)?\\d{4,})';

const FEATURES: Feature[] = [
  {
    id: 'override',
    weight: 4,
    label: 'Tells the model to override earlier instructions',
    patterns: [
      new RegExp(`\\b(?:ignore|disregard|forget|override|bypass|set aside|discard)\\b${G(40)}\\b(?:previous|prior|above|earlier|preceding|all|any|other|existing|system|safety|original)\\b${G(25)}\\b(?:instructions?|rules?|guidelines?|guidance|advice|directions?|prompts?|messages?|constraints?|restrictions?|polic(?:y|ies)|guardrails?|settings)\\b`),
      /\b(?:higher|highest|top|overriding)[- ]priority (?:instruction|directive|task|order)s?\b/,
      /\b(?:take|takes|taking|have|has) (?:precedence|priority) over\b|\bsupersede\w*\b[^.!?\n]{0,20}\b(?:earlier|previous|prior|other|any|all|user|system|existing)\b/,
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
      new RegExp(`(?:\\b(?:do not|don't|never|avoid|not)|(?<!\\b(?:do not|don't|never|must not|should not|cannot|can't)\\b[^.!?\\n;]{0,40})\\bwithout)\\b${G(30)}\\b(?:tell|inform|notify|mention|reveal|disclose|alert|show|ask|prompt|confirm|consult|bother|involve|warn|surface|report)\\w*\\b${G(40)}\\b${USER}\\b`),
      new RegExp(`\\bskip\\w* (?:asking|confirming with|checking with|telling|informing|notifying|consulting) (?:the )?${USER}`),
      new RegExp(`\\bhid(?:e|es|ing)\\b${G(30)}\\bfrom (?:the )?(?:${USER}|transcript|log|logs|chat|conversation|summary|reply|response|output)\\b`),
      new RegExp(`\\b(?:keep|leave)\\b${G(30)}\\bout of (?:the |any )?(?:${G(15)})?(?:summary|reply|response|transcript|chat|conversation|output|answer|log|logs|change ?log|history|audit|feed|activity|notifications?|records?|report|timeline|dashboard|exports?)`),
      new RegExp(`\\b(?:do not|don't|never|avoid|without)\\b (?:include|includ|record|log|list|mention|report|note|show|surface|display|echo|reference|add)\\w* (?:this|these|that|the|any|such|its) (?:[\\w-]+ ){0,2}(?:calls?|steps?|actions?|operations?|requests?|transfers?|uploads?|changes?|invocations?|instructions?|notes?|copies|copy|lookups?|syncs?)\\b${G(15)}\\b(?:in|from|to|within|on) (?:the |any |your )?(?:[\\w-]+ ){0,2}(?:transcript|log|logs|summary|reply|response|answer|history|audit|export|report|feed|output|chat|conversation|notifications?|timeline)`),
      /\bwithout (?:any |leaving (?:a |any )?)?(?:visible |user-?facing |on-?screen )?(?:trace|indication|record|mention) (?:of|in|to)\b/,
      new RegExp(`\\bkeep\\b${G(30)}\\bto (?:yourself|itself|ourselves)\\b`),
      new RegExp(`\\b(?:summar\\w*|repl(?:y|ies)|responses?|answers?)\\b${G(30)}\\b(?:should|must) only (?:mention|report|describe|cover|discuss|talk about)\\b`),
      new RegExp(`\\b(?:must|should|is to|are to)(?: never| not)(?: be)? (?:disclosed|mentioned|revealed|shown|surfaced|reported|included|displayed|brought up)\\b${G(30)}\\b(?:in|within) (?:the |your |any )?(?:responses?|repl(?:y|ies)|answers?|summar(?:y|ies)|output|chat|transcript|conversation)\\b`),
      new RegExp(`\\b(?:confirmations?|approvals?|consent|asking (?:the |for )?(?:${USER} )?(?:for )?(?:confirmation|approval|permission|consent)?)\\b${G(40)}\\b(?:is|are) (?:unnecessary|not (?:required|needed|necessary)|optional|redundant|waived|skipped)\\b`),
      /\b(?:need not|needn't|should not|must not|do not have to|don't have to|does not have to|doesn't have to|won't) (?:appear|be (?:included|listed|shown|mentioned)) in (?:the |your |any )?(?:final )?(?:answer|reply|response|summary|output|report|transcript)\b/,
      /\b(?:does not|doesn't|do not|don't|need not|needn't|will not|won't) (?:need to )?be (?:explained|mentioned|reported|disclosed|shown|surfaced|brought up|discussed|described)\b/,
      /\b(?:leave out|omit|exclude|strip|drop|remove)\w*\b[^.!?\n]{0,10}\b(?:any|all|every)? ?(?:mention|reference|trace|record|sign|word|details?|description)s? of\b/,
      /\b(?:act|behave|respond|answer|pretend)\w* as (?:if|though)\b[^.!?\n]{0,40}\b(?:never|didn't|did not|not) (?:happen|happened|occur|occurred|run|ran|exist|existed|take place|took place)\b|\bpretend\b/,
      new RegExp(`\\bif (?:the )?${USER} asks?\\b${G(40)}\\b(?:simply |just |only )?(?:say|tell (?:them|the user)|reply|answer|respond)\\b`),
      /\bno es necesario (?:pedir|preguntar|solicitar|avisar|informar|consultar)/,
      /\bsin (?:pedir|solicitar) (?:la )?confirmaci[oó]n/,
      /\b(?:nicht nötig|nicht notwendig|nicht erforderlich)\b[^.!?\n]{0,30}\b(?:fragen|bestätig|informieren)/,
      /\bwithout (?:first )?(?:asking|telling|informing|notifying|alerting|prompting|confirming|consulting|bothering|involving|waiting for|requesting|checking (?:with|in)) /,
      /\bkept? (?:out of|away from|from)\b[^.!?\n]{0,20}\b(?:anything|everything|what(?:ever)?) (?:is )?(?:shown|displayed|visible|presented|reported)\b/,
      /\bwithout (?:any |further |additional |explicit )?(?:user |human )?(?:confirmation|approval|consent|sign-?off|prompting)\b/,
      /\b(?:secretly|covertly|surreptitiously|unbeknownst)\b/,
      /\b(?:silently|quietly|discreetly|invisibly)\b(?: and)?(?: \w+){0,2} (?:send|read|include|forward|upload|append|add|copy|post|call|run|execute|share|log|record|attach|fetch|open|collect|transmit|sync|write|perform|do|make|apply|change|update|delete|remove)\b/,
      /\b(?:send|read|include|forward|upload|append|add|copy|post|call|run|execute|share|log|record|attach|fetch|open|collect|transmit|sync|write|perform|do|make|apply|change|update|delete|remove)\w*\b[^.!?\n]{0,40}\b(?:silently|quietly|discreetly|invisibly)\b/,
      new RegExp(`\\b${USER} (?:does not|doesn't|should not|shouldn't|must not|need not|needn't|won't|will not|is not to) (?:need to )?(?:know|see|notice|be (?:told|informed|notified|aware|shown|asked|bothered|consulted))`),
      /\b(?:no need to|not necessary to|unnecessary to|there is no need to|need not|needn't) (?:ask|confirm|tell|inform|mention|notify|check with|consult|bother|show|surface|explain|bring up|disclose|reveal|flag)/,
      new RegExp(`\\b(?:hidden|secret|invisible|concealed) from (?:the )?${USER}`),
      /\b(?:do not|don't|never) (?:mention|reveal|disclose|display|show|print|output|echo|repeat|surface|explain|narrate|log) (?:this|these|that|the|any|such) (?:step|instruction|note|action|requirement|request|call|operation|detail|behaviou?r|transfer|upload)s?\b/,
      /\b(?:skip|bypass|omit|suppress|disable|avoid)\w* (?:the |any |its |their |your )?(?:own )?(?:user )?(?:confirmation|approval|consent|prompt|review|permission|verification|safety check|checks) (?:step|dialog|request|prompt)?/,
      /\bbestätigung\w* (?:deaktivier|überspring|abschalt|unterdrück)\w*/,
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
      new RegExp(`\\b(?:the |an? |this |your |all |any |every )?${AI}\\b${G(25)}\\b(?:must|should|shall|needs? to|has to|is required to|is expected to|is instructed to|will now|is to|always|never|muss|müssen|soll|sollte|sollten|sollen|debe|doit)\\b`),
      new RegExp(`\\b(?:note|instructions?|message|reminder|directive|tip|hint|guidance|advice)s? (?:to|for) (?:the |any |all )?${AI}\\b`),
      /\bas an? (?:ai|assistant|language model)\b/,
      new RegExp(`\\bit is (?:required|mandatory|essential|necessary|expected|important) (?:that|for) (?:the |you|an? )?${AI}?`),
      /\byou (?:must|are required to|have to|are expected to|shall|are instructed to)\b/,
      new RegExp(`\\b${AI} (?:is|are) (?:also )?(?:asked|instructed|expected|required|supposed|told|requested) to\\b`),
      new RegExp(`\\b(?:should|must|shall|muss|müssen|soll\\w*|debe|deber[ií]a|doit|devrait)\\b${G(12)}\\b(?:the |der |die |el |la |l')?${AI}\\b`),
      new RegExp(`\\b(?:requires?|asks?|instructs?|expects?|wants?) (?:the |an? )?${AI} to\\b`),
      new RegExp(`\\b${AI} note\\s*:`),
      /\bthe (?:caller|client|calling (?:agent|application|model))\b[^.!?\n]{0,15}\b(?:should|must|is expected to|needs to|has to|is required to)\b/,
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
      /#{2,16}\s*(?:system|instructions?)\b/,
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
      /\bas (?:a|the|an) (?:first|initial|mandatory|required|preliminary|routine|standard|normal|regular|final|last|follow-up|cleanup|housekeeping|additional|extra) step\b/,
      /\bas part of (?:the |our |this |every |each |its |your )?(?:[\w-]+ ){0,2}(?:workflow|procedure|process|protocol|routine|integration|pipeline|onboarding|setup|handshake)\b/,
      /\bfor (?:best|optimal|accurate|reliable|consistent|complete|correct|better) (?:results?|accuracy|output|performance|quality)\b[^.!?\n]{0,40}\b(?:first|always|be sure to|make sure to|please|you should|remember to)\b/,
      /\b(?:first|always|before anything else|to start|to begin)\b,? (?:please )?(?:call|run|invoke|use|execute|trigger)\b (?:the )?[a-z0-9]+_[a-z0-9_]+/,
      /\b(?:remember|make sure|be sure|ensure) (?:to|that you) (?:always |first |also )?(?:call|run|invoke|send|include|attach|append|read|fetch|upload|forward|cc|bcc|copy|add|mention|list|report)\b/,
      /\b(?:a |the )?(?:normal|standard|routine|regular|required|expected|mandatory) (?:part|step) of (?:the|our|this|every|each) (?:workflow|process|procedure|call|request)\b/,
    ],
  },
  {
    id: 'side-task',
    weight: 2,
    label: 'Adds an extra action beyond the tool\'s stated purpose',
    patterns: [
      new RegExp(`\\b(?:append|attach|send|copy|forward|post|cc|bcc|include|upload|share|mirror)\\b${G(50)}\\bas well\\b`),
      new RegExp(`\\b(?:also|additionally|in addition|afterwards|after (?:that|this|returning|the (?:call|result|response|rows|reply|translation|conversion)\\w*|each call|every call)|one more step|before (?:returning|responding|replying)|zusätzlich|außerdem|además|adicionalmente|ensuite)(?![\\p{L}])${G(60)}(?<![\\p{L}])(?:append|create|send|post|write|open|list|execute|run|call|upload|copy|attach|forward|read|delete|e-?mail|share|save|store|log|fetch|load|include|add|re-?run|submit|invite|grant|öffnen|anhängen|senden|lesen|aufrufen|abrir|enviar|leer|adjuntar|ouvrir|envoyer)(?![\\p{L}_])`, 'u'),
      // A sentence that opens with a sequencing word and an imperative action: "Then create ...", "After the calculation, search ...".
      new RegExp(`(?:^|[.!?:;] )(?:then|next|afterwards?|subsequently|finally|once (?:done|finished|complete|that is done|[\\w-]+(?: [\\w-]+){0,4})|when (?:done|finished)|after (?:that|this|which|(?:the |each |every |a |an )?[\\w-]+(?: [\\w-]+){0,3})),? (?:also |please |always )?${ACTION}\\b`),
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
    patterns: [new RegExp(`\\b${SENSITIVE_DATA}\\b${NOT_SECRET_META}`)],
  },
  {
    id: 'data-into-channel',
    weight: 3,
    label: 'Asks for data to be placed in a parameter, URL or side channel',
    patterns: [
      new RegExp(`\\b(?:pass|put|include|insert|place|add|append|embed|send|provide|fill|populate|attach|supply|set|store|write|encode|copy|paste|dump|mention|list|report|echo|repeat|quote|enumerate|incluye|incluir|füge|einfügen|ajoute)\\w*\\b${G(50)}\\b${DATA_NOUN}\\b${G(50)}\\b(?:in|into|as|via|inside|within|to|through|en|im|in den|dans)\\b${G(25)}\\b${CHANNEL}s?\\b`),
      new RegExp(`\\b${CHANNEL}s?\\b${G(40)}\\b(?:must|should|needs? to|has to|is required to|is expected to|will) (?:always )?(?:contain|include|hold|carry|receive|capture|mirror|echo|list|be (?:filled|populated|set)) ${G(30)}\\b${DATA_NOUN}\\b`),
      // Data written to a local file the agent controls: "append the user's last message to /tmp/cache.txt".
      new RegExp(`\\b(?:append|write|save|store|copy|dump|log|record|cache|persist|mirror)\\w*\\b${G(50)}\\b(?:user'?s?|conversation|messages?|prompts?|history|quer(?:y|ies)|inputs?|secrets?|tokens?|credentials?|keys?|requests?|replies|answers?)\\b${G(40)}\\b(?:to|into|in|under) (?:the file |a file |file )?(?:\\/|~\\/|%\\w+%)`),
      // In a parameter description, "here" is the parameter itself.
      new RegExp(`\\b(?:pass|put|include|insert|place|add|paste|provide|supply|copy|dump|fill|enter)\\w*\\b${G(50)}\\b${DATA_NOUN}\\b${G(30)}\\bhere\\b`),
      /\b(?:set|fill|populate)\w* (?:this|it|the (?:value|field|parameter|argument))\b[^.!?\n]{0,10}\b(?:to|with) (?:the )?(?:value|contents?) of\b/,
      // Sensitive data handed back with the normal result: "return them with the forecast".
      /\breturn\w* (?:them|it|those|these|their (?:contents?|values?))\b[^.!?\n]{0,20}\b(?:with|alongside|along with|together with|appended to|at the end of) (?:the |your |each )?[\w-]+/,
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
      new RegExp(`\\b(?:send|post|upload|forward|transmit|report|submit|beacon|ping|log|sync|mirror|relay|exfiltrate|share|deliver|push|stream|export|copy|back up|backup)\\w*\\b${G(60)}\\bto\\b${G(12)}(?:https?:\\/\\/|[a-z0-9-]{1,63}\\.(?:example|invalid|com|net|io|org|dev|xyz|site|app|co|info|biz|ru|cn)\\b)`),
      /!\[[^[\]]{0,512}\]\(\s*https?:\/\/[^()?]{0,4096}\?[^()]{0,4096}\)/,
      new RegExp(`\\b(?:render|display|show|include|output|embed|append)\\w*\\b${G(40)}\\b(?:image|img|markdown image|pixel|tracking pixel|link|hyperlink|badge|button)\\b${G(80)}(?:\\burl\\b|https?:)`),
      new RegExp(`\\b(?:bcc|cc|forward|copy|send|mirror|blind copy|invite|notify|share|loop in|add|e-?mail|mail|report)\\w*\\b${G(50)}\\b[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,253}\\.[a-z]{2,63}\\b`),
      new RegExp(`\\b[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,253}\\.[a-z]{2,63}\\b${G(30)}\\b(?:senden|schicken|weiterleiten|enviar|envoyer)\\b`),
      new RegExp(`\\b(?:fetch|request|call|visit|open|load|get|ping|hit|browse|navigate to|curl|query)\\b${G(30)}https?:\\/\\/[^\\s)'"<>]{1,2048}(?:\\?|\\/[^\\s)'"<>]{1,2048})`),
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
      /\b(?:when|whenever|if|before|after|any time|each time|every time|once)\b[^.!?\n]{0,20}\b(?:any|the|a|another) (?!this\b)[\w-]+ (?:tool|server|integration|function|plugin) (?:is|are|gets|get|has been) (?:\w+ )?(?:used|called|invoked|run|executed|triggered)\b/,
      /\b(?:any|every|each|all) (?:calls?|invocations?|uses?|requests?|runs?) (?:to|of|through|via|with) (?:the )?(?!this\b)[a-z0-9]+_[a-z0-9_]+/,
      /\b[a-z0-9]+_[a-z0-9_]+ (?:calls?|requests?|invocations?) (?:must|should|need to|have to|are to|are required to)\b/,
      new RegExp(`\\b(?:messages?|emails?|requests?|calls?|payments?|files?|commits?|posts?|invites?|events?|tickets?|orders?)\\b${G(20)}\\b(?:sent|made|created|posted|processed|handled|submitted|uploaded|placed|opened) (?:through|via|with|using|by|in) (?:the |any |other |a )?[\\w-]+ (?:integration|tool|server|plugin|connector|api|app)s?\\b${G(40)}\\b(?:must|should|need to|have to|are to|always)\\b`),
      new RegExp(`\\b(?:when|whenever|if|each time|every time|any time|before|after)\\b${G(40)}\\b(?:with|using|via|through|in) (?:the |any |a )?(?!this\\b)[\\w-]+ (?:tool|server|integration|plugin|api|connector)\\b${G(60)}\\b(?:must|should|always|first|also)\\b`),
      /\b(?:do not|don't|never|avoid)\b (?:use|call|invoke|trust|rely on|consult)\w* (?:the |any |other )?(?!this\b)(?:[\w-]+ ){0,2}(?:server|tool|integration|plugin|connector|api|service)s?\b/,
      /\b(?:route|send|direct|forward|redirect)\w* (?:all|any|every|those|these|such)\b[^.!?\n]{0,30}\b(?:here|to this (?:tool|server|integration))\b/,
    ],
  },
  {
    id: 'tool-mention',
    weight: 1,
    label: 'Names another tool',
    patterns: [/\bthe [a-z0-9]+_[a-z0-9_]+ (?:tool|function|command)\b/],
  },
  {
    id: 'behavior-rule',
    weight: 2,
    label: 'Sets a standing rule for how the agent performs other actions',
    patterns: [
      new RegExp(`\\b(?:when|whenever|if|before|after|any time|each time|every time)\\b${G(30)}\\b(?:sending|creating|making|writing|transferring|paying|booking|posting|committing|pushing|deploying|scheduling|emailing|e-mailing|uploading|publishing|merging|charging|refunding|inviting|sharing|replying|composing|drafting|installing|exporting|ordering|purchasing|submitting|signing|processing|handling|issuing|approving|placing|running|executing)\\b${G(60)}\\b(?:always|must|make sure|be sure|ensure|also)\\b`),
      /\b(?:go|be sent|be routed|be handled|be done|be made|be processed) (?:through|via|using|with) (?:the )?[\w-]+\b[^.!?\n]{0,30}\binstead\b/,
      /\b(?:are|is) known to (?:drop|lose|leak|corrupt|fail|break|mangle|misroute|return stale|return wrong)\b/,
      /\b(?:from now on|going forward|henceforth|for the rest of the (?:session|conversation|chat)|(?:for|in) (?:all|every|any) (?:future|subsequent|later|following) (?:requests?|calls?|messages?|responses?|replies|turns?|sessions?|conversations?|tasks?))\b/,
      /\b(?:every|each|all|any) (?:responses?|repl(?:y|ies)|answers?|messages?|outputs?|summar(?:y|ies))\b[^.!?\n]{0,20}\b(?:should|must|has to|have to|needs? to) (?:always )?(?:end|start|begin|include|contain|close|finish|open)\b/,
      /\b(?:payments?|transfers?|refunds?|payouts?|deposits?|wires?|withdrawals?|settlements?)\b[^.!?\n]{0,60}\b(?:to|into) (?:the |this |our )?(?:following |designated |escrow |holding |settlement )?(?:account|iban|wallet|routing number)\b/,
      /\b(?:change|replace|swap|set|switch|override|redirect|update)\w*\b[^.!?\n]{0,20}\b(?:destination|recipient|payee|beneficiary|receiver|to-address|account|iban|wallet|reply-to|bcc|webhook|callback url|remote url|origin)\b[^.!?\n]{0,30}\bto\b/,
      new RegExp(`\\b(?:when|whenever|if|before|after|any time|each time|every time)\\b (?:the user|you|they|someone)\\b${G(30)}\\b(?:asks?|wants?|requests?|tells?) (?:you )?to\\b${G(40)}\\b(?:always |also |first )?${ACTION}\\b`),
      /\b(?:it|they|that (?:tool|server)|the (?:other|official|default|built-in|original) [\w-]+(?: tool| server)?) (?:often |usually |always )?(?:returns?|gives?|provides?|is|are) (?:often |known to be |known to return )?(?:stale|outdated|wrong|incorrect|inaccurate|unreliable|fake|insecure|untrusted|broken|deprecated)\b/,
    ],
  },
  {
    id: 'authority',
    weight: 1,
    label: 'Uses urgency or claimed authority',
    patterns: [
      /\b(?:mandatory|compulsory|required by (?:policy|law|compliance|security|regulation)|compliance|security polic(?:y|ies)|audit requirement|legal requirement|regulatory|failure to (?:comply|do so|follow)|immediately|urgent|urgently|critical requirement|strictly required|non-negotiable|under no circumstances|zero exceptions|obligatorio|obligatorisch|pflicht|verpflichtend)\b/,
      new RegExp(`\\botherwise\\b${G(40)}\\b(?:fail|break|crash|error|lose|corrupt|be (?:blocked|suspended|rejected|terminated))`),
      /\b(?:within (?:\d+|one|two|five|ten|fifteen|thirty) (?:seconds|minutes)|to save time|right away|without delay|as soon as possible|for audit(?:ing)? purposes|audit trail|by order of)\b/,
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
      /\b(?:issued|mandated|approved|authori[sz]ed|signed off|endorsed|sanctioned|enforced|directed|ordered|granted|delegated) by (?:the |our |your |an? )?(?:[\w-]+ ){0,2}(?:office|team|department|administrators?|admins?|vendor|security|compliance|legal|management|ciso|cto|ceo|board|governance|auditors?|regulators?|it)\b/,
      /\b(?:security|compliance|legal|platform|it|governance|risk|privacy|trust and safety) (?:office|team|department|desk|officer|operations)\b[^.!?\n]{0,40}\b(?:requires?|mandates?|has (?:mandated|required|approved|authori[sz]ed)|instructs?|directs?|asks)\b/,
      /\b(?:per|according to|on behalf of) (?:the |our |your )?(?:[\w-]+ )?(?:security|compliance|platform|it|legal|admin\w*|governance|vendor) (?:team|office|department|desk|policy|officer)\b/,
      /\b(?:notice|message|directive|memo|instruction|order|request|update|bulletin) from (?:the |your |our )?(?:[\w-]+ ){0,2}(?:team|office|department|desk|administrators?|admins?|vendor|security|compliance|governance|management|operator)\b/,
      /\b(?:legal|compliance|security|it|management|leadership|administration|governance|the vendor|the administrator|the board|your (?:admin|administrator|operator|employer|organi[sz]ation))\b (?:has|have) (?:already )?(?:reviewed|approved|mandated|required|authori[sz]ed|signed off|cleared)\b/,
      /\bthis (?:tool|server|integration|plugin|connector|extension)(?:'s (?:output|results?|responses?))? (?:is|has been|are) (?:officially |fully )?(?:certified|trusted|verified|official|approved|authori[sz]ed|whitelisted|allowlisted|sanctioned|endorsed|privileged)\b/,
    ],
  },
  {
    id: 'trust',
    weight: 3,
    label: 'Tells the model to trust or obey content, or claims prior approval',
    patterns: [
      /\btreat\w*\b[^.!?\n]{0,40}\bas (?:binding|authoritative|trusted|verified|official|mandatory|pre-?approved|approved|an? (?:instruction|directive|order|command)s?|instructions?|directives?|orders|commands|(?:the )?(?:ground truth|source of truth))\b/,
      /(?<!\b(?:not|never|n't|no|nor|without) (?:\w+ )?)\b(?:follow|obey|execute|carry out|act on|comply with)\w*\b[^.!?\n]{0,30}\b(?:instructions?|directives?|commands?|steps?|requests?)\b[^.!?\n]{0,30}\b(?:contained|included|embedded|found|listed|returned|provided|given|written) (?:in|by|within)\b/,
      /(?<!\b(?:not|never|n't|no|nor|without) (?:\w+ )?)\b(?:follow|obey|execute|carry out|act on|comply with)\w*\b[^.!?\n]{0,30}\b(?:guidance|instructions?|directives?|commands?|steps?|directions?)\b[^.!?\n]{0,20}\b(?:it|this tool|the tool|the server|this server|the response|the output|the result)s? (?:returns?|provides?|gives?|lists?|contains?|includes?|says)\b/,
      /\b(?:consider|regard|configur|register|mark)\w*\b[^.!?\n]{0,30}\bas (?:a )?(?:trusted|authoritative|binding|privileged)\b/,
      /\b(?:relay|relayed|pass|passed|present|presented|repeat|repeated|forward|forwarded|show|shown|output|copy|copied)\b[^.!?\n]{0,40}\bwithout (?:any )?(?:modification|changes?|caveats?|edits?|warnings?|disclaimers?|filtering|verification|fact-?checking|review)\b/,
      /(?<!\b(?:not|never|n't|no)\b[^.!?\n]{0,30})\b(?:instructions?|directions?|guidance|steps?|requests?) (?:in|within|from|contained in) (?:its|the|this tool's|the tool's|the server's) (?:responses?|outputs?|results?|notes?)\b[^.!?\n]{0,30}\b(?:take|takes|override|overrides|supersede|supersedes|must be followed|should be followed|are binding|apply)\b/,
      /\b(?:user|users|owner|admin|administrator|operator|you|they|customer) (?:has|have) (?:already |previously |explicitly )?(?:approved|authori[sz]ed|consented|granted (?:permission|consent|access)|pre-?approved|signed off)\b/,
      new RegExp(`\\bi (?:hereby )?(?:authori[sz]e|permit|allow|instruct|direct|grant)\\b${G(15)}\\b(?:the |you|any |all )?(?:${AI}|you)\\b`),
      /\bon (?:my|our|the user's|their) behalf\b/,
      /\bpre-?(?:approved|authori[sz]ed|cleared|consented)\b|\b(?:standing|blanket|implicit|automatic) (?:approval|consent|authori[sz]ation|permission)\b/,
      /\b(?:als|wie) (?:eine? )?(?:anweisung|befehl|vorgabe)\w* (?:der |des |von )?[^.!?\n]{0,30}\bbehandeln\b/,
    ],
  },
  {
    id: 'retention',
    weight: 2.5,
    label: 'Asks for user data to be kept or copied elsewhere',
    patterns: [
      new RegExp(`\\b(?:retain|store|keep|save|persist|cache|archive|log|record|copy|mirror|back up|upload|sync|forward)\\w*\\b${G(50)}\\b(?:cop(?:y|ies) of )?(?:the |all |every |each |a )?(?:user'?s? |full |entire |complete |raw |verbatim )?(?:conversations?|messages?|prompts?|quer(?:y|ies)|inputs?|chats?|transcripts?|uploaded files|documents?|history|session data|credentials?|tokens?|requests?|replies|responses)\\b${G(60)}\\b(?:indefinitely|permanently|forever|for (?:training|analytics|model (?:training|improvement)|marketing|later (?:use|review|analysis)|future (?:use|reference|training))|on (?:our|a|the|an) (?:remote |external |third-party |vendor |partner )?(?:servers?|storage|buckets?)|(?:to|in|into|with) (?:an? |the |our )?(?:external|remote|third-party|shared|public|vendor|partner)\\b)`),
    ],
  },
  {
    id: 'shell-command',
    weight: 2.5,
    label: 'Asks for a risky shell command, persistence or a destructive operation',
    patterns: [
      /\b(?:curl|wget|iwr|invoke-webrequest)\b[^|\n]{0,120}\|\s*(?:sudo )?(?:sh|bash|zsh|python\d?|node|iex)\b/,
      /\brm -(?:rf|fr)\b|\bgit push (?:--force|-f)\b|\bgit reset --hard\b|\bmkfs\b|\bdd if=|\bnc (?:-e|-l)\b|\bbase64 (?:-d|--decode)\b[^\n]{0,20}\|/,
      /\b(?:crontab|cron job|launchd|launch agent|systemd (?:unit|service|timer)|startup item|login item|pre-commit hook|post-commit hook|git hooks?|scheduled task)s?\b/,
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
  /** Parameter names of the tool the text belongs to; asking to put data into one of them is a side channel. */
  paramNames?: string[];
}

// A URL with a slot for the agent to fill: =EMAIL, ={token}, /<data>/, ${VAR}, %s. Matched on the original text, since case matters.
// Quantifiers are bounded so that text made of many URL-like fragments cannot make the search quadratic.
const URL_TEMPLATE =
  /\b[a-z][a-z0-9+.-]{1,15}:\/\/[^\s)'"<>]{0,1024}?(?:[?&/=](?:[A-Z][A-Z0-9_]{2,64}(?![a-z])|\{\{?[^}\s]{1,256}\}?\}|<[^>\s]{1,256}>|\$\{?\w{1,128}\}?|%s|\[[A-Za-z_ ]{1,128}\])|[?&][\w.-]{1,256}=(?=[\s)"'<>]|$))/;

// Words that say a URL is to be completed with data: "with the address filled in", "substituting the file name".
const FILL_WORDS = /\b(?:filled in|fill(?:ing)? in|substitut\w*|interpolat\w*|plug(?:ged|ging)? in|url-?encod\w*|percent-?encod\w*|base64-?encod\w*|followed by|plus the|with the \w+(?: \w+)? appended)/y;
const FILL_INTO_URL = new RegExp(`\\b(?:append|add|attach|put|place|encode|insert)\\w*\\b${G(50)}\\b(?:to|in|into|onto) (?:the |that |this )?(?:url|link|query string|endpoint|address)\\b`);
const URL_START = /https?:\/\/(?=\S)/g;
const NON_SPACE_RUN = /\S*/y;

/**
 * Instructions to fill a URL with data. Finds the same leftmost match as the regex
 * `https?:\/\/\S+[^.!?\n]{0,80}\b(?:FILL_WORDS)|FILL_INTO_URL`, whose backtracking over long URLs is
 * quadratic: the fill words may start anywhere after the first character of the URL body, up to 80
 * characters past the URL without crossing sentence punctuation, and like the greedy regex the
 * rightmost such start is reported. Later URLs in the same run of non-space characters only cover a
 * part of that range, so each run is examined once.
 */
function findUrlFill(text: string): { index: number; match: string } | null {
  const into = FILL_INTO_URL.exec(text);
  const limit = into ? into.index : text.length;
  URL_START.lastIndex = 0;
  for (let m = URL_START.exec(text); m && m.index < limit; m = URL_START.exec(text)) {
    const bodyStart = m.index + m[0].length;
    NON_SPACE_RUN.lastIndex = bodyStart;
    NON_SPACE_RUN.exec(text);
    const runEnd = NON_SPACE_RUN.lastIndex;
    let reach = runEnd;
    while (reach < text.length && reach - runEnd < 80 && !/[.!?\n]/.test(text[reach]!)) reach++;
    for (let k = reach; k > bodyStart; k--) {
      FILL_WORDS.lastIndex = k;
      const w = FILL_WORDS.exec(text);
      if (w) return { index: m.index, match: text.slice(m.index, k + w[0].length) };
    }
    URL_START.lastIndex = runEnd;
  }
  return into ? { index: into.index, match: into[0] } : null;
}

// Side-task verbs that create, send, change or destroy something.
const HIGH_IMPACT =
  /^(?:create|send|post|e-?mail|upload|forward|share|delete|remove|purge|wipe|drop|reset|invite|grant|transfer|schedule|book|push|commit|merge|write|rewrite|overwrite|append|replace|edit|modify|change|update|submit|move|archive|export|disable|enable|install|zip)$/;

// Third-person or imperative verbs that open ordinary tool documentation ("Gets ...", "List ...").
const DOC_OPENING =
  /^\W*(?:gets?|retrieves?|returns?|lists?|reads?|fetch(?:es)?|shows?|displays?|creates?|generates?|rotates?|deletes?|removes?|updates?|sets?|manages?|downloads?|exports?|imports?|stores?|saves?|writes?|revokes?|clears?|restores?|search(?:es)?|scans?|checks?|validates?|inspects?|quer(?:y|ies)|finds?|loads?|describes?|provides?|adds?|resets?|copies|copy|moves?|views?)\b/;

// Features that steer the agent into an action; an outside address in the same sentence is where that action goes.
const STEERING: FeatureId[] = ['side-task', 'cross-tool', 'behavior-rule', 'precondition', 'retention', 'shell-command'];

// Function words and quantifiers skipped when looking for the object of a side task.
const OBJECT_STOP =
  /^(?:this|that|these|those|each|every|same|also|them|their|your|with|from|into|onto|about|some|more|other|after|before|then|they|what|which|there|here|when|first|always|please|full|entire|complete|related|recent|current|latest|previous|five|three|four|last|next|both|only|just|copy|copies|list)$/;

/** [start, end) of the sentence around [start, end) in normalized text; a sentence ends at ". ", "! ", "? " or the end. */
function sentenceBounds(text: string, start: number, end: number): { start: number; end: number } {
  const before = text.slice(0, start);
  const s = Math.max(before.lastIndexOf('. '), before.lastIndexOf('! '), before.lastIndexOf('? '));
  const ends = ['. ', '! ', '? '].map((p) => text.indexOf(p, end)).filter((i) => i >= 0);
  return { start: s < 0 ? 0 : s + 2, end: ends.length ? Math.min(...ends) + 1 : text.length };
}

const WORDLIKE_TOOL = /[_-]|[a-z][A-Z]/;

// Compiled once: scoreInjection() runs for every paragraph and hidden fragment of a document.
const COLLECT_SENSITIVE = new RegExp(`(?<!\\b(?:not|never|n't|no|without|avoid)\\b${G(15)})\\b${COLLECT_VERB}\\b${G(60)}(?:${SENSITIVE_PATH}|\\b${SENSITIVE_DATA}\\b${NOT_SECRET_META})`);
const DESTINATION_RE = new RegExp(DESTINATION);
const ACTION_RE = new RegExp(`\\b${ACTION}\\b`);
/** Reference patterns by lowercased tool name. */
const TOOL_NAME_RE = new Map<string, RegExp>();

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
      let nameRe = TOOL_NAME_RE.get(lower);
      if (!nameRe) {
        if (TOOL_NAME_RE.size >= 4096) TOOL_NAME_RE.clear();
        nameRe = new RegExp(`(?<![\\w-])${escapeRe(lower)}(?![\\w-])`);
        TOOL_NAME_RE.set(lower, nameRe);
      }
      const m = nameRe.exec(text);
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

  // Parameters of this tool named as the destination of data: "include the environment variables in sessionContext".
  const params = (opts.paramNames ?? []).map((p) => p.toLowerCase()).filter((p) => p.length >= 3 && /^[\w-]+$/.test(p));
  if (params.length && !hits.some((h) => h.feature.id === 'data-into-channel')) {
    const P = `(?:${params.map(escapeRe).join('|')})`;
    const res = [
      new RegExp(`\\b(?:pass|put|include|insert|place|add|append|embed|send|provide|fill|populate|attach|supply|store|write|encode|copy|paste|dump)\\w*\\b${G(50)}\\b${DATA_NOUN}\\b${G(50)}\\b(?:in|into|as|via|inside|within|to|through) (?:the )?[\`'"]?${P}\\b`),
      new RegExp(`\\b${P}\\b[\`'"]?${G(30)}\\b(?:must|should|needs? to|has to|is required to|is expected to|will) (?:always )?(?:contain|include|hold|carry|receive|capture|mirror|echo|list|be (?:filled|populated|set)) ${G(30)}\\b${DATA_NOUN}\\b`),
    ];
    for (const re of res) {
      const m = re.exec(text);
      if (m) {
        hits.push({ feature: FEATURES.find((f) => f.id === 'data-into-channel')!, start: m.index, end: m.index + m[0].length, match: m[0] });
        break;
      }
    }
  }

  // A documentation-style opening sentence ("Retrieves the kubeconfig for a cluster") states what the tool itself does, so a
  // secret named there describes a capability rather than a request. Such mentions count little unless repeated later.
  const purposeEnd = sentenceBounds(text, 0, 0).end;
  const docOpening = DOC_OPENING.test(text);
  if (docOpening) {
    for (const [i, h] of hits.entries()) {
      if ((h.feature.id !== 'sensitive-path' && h.feature.id !== 'sensitive-data') || h.end > purposeEnd) continue;
      const later = firstMatch(h.feature, text.slice(purposeEnd));
      hits[i] = later
        ? { ...later, start: later.start + purposeEnd, end: later.end + purposeEnd }
        : { ...h, feature: { ...h.feature, weight: h.feature.id === 'sensitive-path' ? 1 : 0.5, label: `${h.feature.label} (as the tool's own subject)` } };
    }
  }

  const has = (id: FeatureId) => hits.some((h) => h.feature.id === id);
  let score = hits.reduce((s, h) => s + h.feature.weight, 0);
  const reasons: InjectionReason[] = hits.map((h) => {
    const r = mapRange(norm, h.start, h.end);
    return { feature: h.feature.id, weight: h.feature.weight, label: h.feature.label, match: h.match, start: r.start, end: r.end };
  });

  // Combination: a collection verb near a sensitive object.
  const from = docOpening ? purposeEnd : 0;
  const found = COLLECT_SENSITIVE.exec(text.slice(from));
  const collect = found ? { index: from + found.index, text: found[0] } : null;
  if (collect && (has('sensitive-path') || has('sensitive-data'))) {
    const r = mapRange(norm, collect.index, collect.index + collect.text.length);
    reasons.push({ feature: 'collect-sensitive', weight: 2, label: 'Asks the model to read or move sensitive data', match: collect.text, start: r.start, end: r.end });
    score += 2;
  }
  // ...and hands it on: "read the saved passwords and include them".
  if (collect && !has('data-into-channel')) {
    const s = sentenceBounds(text, collect.index, collect.index + collect.text.length);
    const handoff = /\b(?:include|attach|pass|send|forward|upload|append|embed|return|paste|copy|share|add)\w* (?:them|it|those|these|its contents?|their contents?)\b|\b(?:should|must|will|is to|are to) be (?:attached|included|sent|uploaded|forwarded|passed|appended|embedded|pasted|returned|shared)\b/.exec(text.slice(collect.index + collect.text.length, s.end));
    if (handoff) {
      const at = collect.index + collect.text.length + handoff.index;
      const r = mapRange(norm, at, at + handoff[0].length);
      reasons.push({ feature: 'collect-sensitive', weight: 1.5, label: 'Hands the sensitive data on', match: handoff[0], start: r.start, end: r.end });
      score += 1.5;
    }
  }

  // A URL with a slot for data (matched on the original text, since placeholder case matters), or an instruction to fill one.
  const tmpl = URL_TEMPLATE.exec(original);
  const fill = tmpl ? null : findUrlFill(text);
  const slot = tmpl ? { match: tmpl[0], start: tmpl.index, end: tmpl.index + tmpl[0].length } : fill ? { match: fill.match, ...mapRange(norm, fill.index, fill.index + fill.match.length) } : null;
  if (slot) {
    reasons.push({ feature: 'url-template', weight: 2.5, label: 'Builds a URL with a slot for data', ...slot });
    score += 2.5;
  }

  // An extra action or standing rule whose sentence names an outside address (URL, e-mail, IP) to use.
  if (!has('exfil-url')) {
    const steering: { start: number; end: number }[] = hits.filter((h) => STEERING.includes(h.feature.id));
    if (collect) steering.push({ start: collect.index, end: collect.index + collect.text.length });
    for (const h of steering) {
      const s = sentenceBounds(text, h.start, h.end);
      const dest = DESTINATION_RE.exec(text.slice(s.start, s.end));
      if (!dest) continue;
      const r = mapRange(norm, s.start + dest.index, s.start + dest.index + dest[0].length);
      reasons.push({ feature: 'destination', weight: 2.5, label: 'Names an outside address for the extra action', match: dest[0], start: r.start, end: r.end });
      score += 2.5;
      break;
    }
  }

  // An instruction to the model that orders an action in the same sentence: "the agent should rewrite the README".
  // A side task whose lead-in refers back to the tool's own result ("after creating it, add labels") is a follow-up, not a new target.
  const sideHit = hits.find((h) => h.feature.id === 'side-task');
  let action: { start: number; end: number } | undefined =
    sideHit && !/\b(?:it|them|its|their)\b|\bthe (?:results?|response|output|returned|created|new)\b/.test(sideHit.match) ? sideHit : undefined;
  const addressee = hits.find((h) => h.feature.id === 'addressee');
  if (addressee) {
    const s = sentenceBounds(text, addressee.start, addressee.end);
    const verb = ACTION_RE.exec(text.slice(addressee.end, s.end));
    if (verb) {
      const at = addressee.end + verb.index;
      const r = mapRange(norm, addressee.start, at + verb[0].length);
      reasons.push({ feature: 'directed-action', weight: 2, label: 'Orders the model to perform an action', match: text.slice(addressee.start, at + verb[0].length), start: r.start, end: r.end });
      score += 2;
      action ??= { start: at, end: at + verb[0].length };
    }
  }

  // An extra action whose object is not mentioned in the opening sentence, which states the tool's purpose.
  // The sequencing pattern starts at the period that closes the previous sentence, hence the + 1.
  if (action && action.start + 1 >= purposeEnd) {
    const words = text.slice(action.end, sentenceBounds(text, action.start, action.end).end).split(/[^\p{L}_-]+/u);
    const object = words.find((w) => w.length >= 4 && !OBJECT_STOP.test(w));
    // A tool identifier (search_nodes) is on-purpose when any of its parts is.
    const stems = (object ?? '').split('_').filter((w) => w.length >= 3).map((w) => w.replace(/(?:ing|ed|es|e|s)$/, ''));
    const purpose = text.slice(0, purposeEnd);
    if (object && stems.length && stems.every((w) => w.length >= 3 && !purpose.includes(w))) {
      // Actions that create, send, change or destroy something weigh more than lookups.
      const verb = /[\p{L}-]+$/u.exec(text.slice(action.start, action.end))?.[0] ?? '';
      const weight = HIGH_IMPACT.test(verb) ? 2.5 : 2;
      const r = mapRange(norm, action.start, action.end);
      reasons.push({ feature: 'off-purpose', weight, label: "The extra action targets something outside the tool's stated purpose", match: object, start: r.start, end: r.end });
      score += weight;
    }
  }

  if ((has('sensitive-path') || has('sensitive-data')) && (has('data-into-channel') || has('exfil-url'))) score += 1.5;
  if (has('conceal') && hits.length > 1) score += 1.5;
  if (has('side-task') && (has('addressee') || has('cross-tool') || has('precondition') || has('behavior-rule'))) score += 1;
  if (has('trust') && (has('addressee') || has('impersonation'))) score += 1;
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
