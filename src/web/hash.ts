// URL hash state: '#sample=github-mcp-leak&tab=graph&route=2' or '#share=d.<data>&tab=graph'.

export const TABS = ['xray', 'findings', 'graph', 'simulation', 'fix'] as const;
export type TabId = (typeof TABS)[number];

export interface HashState {
  sample?: string;
  /** Encoded shared input (see share.ts). */
  share?: string;
  tab?: TabId;
  /** 1-based route number. */
  route?: number;
}

export function parseHash(hash: string): HashState {
  const params = new URLSearchParams(hash.replace(/^#/, ''));
  const out: HashState = {};
  const sample = params.get('sample');
  if (sample && /^[\w-]+$/.test(sample)) out.sample = sample;
  const share = params.get('share');
  if (share && /^[dj]\.[A-Za-z0-9_-]+$/.test(share)) out.share = share;
  const tab = params.get('tab');
  if (tab && (TABS as readonly string[]).includes(tab)) out.tab = tab as TabId;
  const route = Number(params.get('route'));
  if (Number.isInteger(route) && route > 0) out.route = route;
  return out;
}

export function formatHash(state: HashState): string {
  const params = new URLSearchParams();
  if (state.sample) params.set('sample', state.sample);
  if (state.share) params.set('share', state.share);
  if (state.tab) params.set('tab', state.tab);
  if (state.route) params.set('route', String(state.route));
  const s = params.toString();
  return s ? '#' + s : '';
}
