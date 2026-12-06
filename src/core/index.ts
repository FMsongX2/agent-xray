// Public API of the AgentXray core. Pure functions only: no file system,
// network or DOM access, so the web UI, CLI and benchmark share one engine.

export * from './types.ts';
export { analyze } from './analyze.ts';
export { loadBundleFromFiles, guessKind, guessToolsServer, collectPinnableTools, type RawFile } from './bundle.ts';
export { scanHidden, renderReveal, findHiddenChars, decodeTags, decodeVariationSelectors, decodeZeroWidthBinary, codepointLabel, type HiddenRun, type HiddenKind, type RevealView } from './unicode.ts';
export { scanMarkup, exfilUrlReason, URL_ALLOWLIST, type MarkupHit } from './markup.ts';
export { scoreInjection, severityForScore, type InjectionResult, type InjectionReason } from './injection.ts';
export { scanText, isAgentInstructionFile, type TextContext, type TextScanResult } from './textscan.ts';
export { parseMcpConfig, looksLikeMcpConfig, packageFromCommand, typosquatTarget, editDistance, type ServerConfig } from './mcpconfig.ts';
export { findSecrets, maskSecret } from './secrets.ts';
export { parseToolsFile, analyzeToolText, looksLikeToolsList, type ParsedTool } from './tools.ts';
export { classifyTool, type ToolDef, type Classification } from './capabilities.ts';
export { KNOWN_SERVERS, KNOWN_PACKAGES, findKnownServer, type KnownServer, type KnownTool } from './knowledge.ts';
export { buildGraph, minimalHittingSet, isToolDisabled, MAX_REPORTED_PATHS } from './graph.ts';
export { groupPaths, brokenRoutes, routeKey, collapseTools, stripFindingRefs, type AttackRoute } from './paths.ts';
export { buildSimulation, type SimStep, type SimRole } from './simulate.ts';
export {
  LOCKFILE_NAME,
  sha256Hex,
  canonicalJson,
  pinTool,
  createLockfile,
  serializeLockfile,
  parseLockfile,
  diffLockfile,
  type Lockfile,
  type PinDiff,
  type PinnableTool,
} from './pin.ts';
export { toSarif, type SarifOptions } from './sarif.ts';
