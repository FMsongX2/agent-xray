import { useEffect, useRef, useState } from 'preact/hooks';
import type { RawFile } from '../../core/index.ts';
import { formatHash, type TabId } from '../hash.ts';
import { encodeShare, ShareError } from '../share.ts';

type Status = { kind: 'idle' } | { kind: 'busy' } | { kind: 'copied'; size: string } | { kind: 'manual'; size: string; url: string } | { kind: 'error'; message: string };

function sizeLabel(chars: number): string {
  return chars < 1000 ? `${chars} characters` : `${(chars / 1000).toFixed(1)} KB`;
}

/** 'Share' button: encodes the input into the URL hash and copies the link. */
export function ShareControl({ files, disabled, tab, onShared }: { files: RawFile[]; disabled: string[]; tab: TabId; onShared: (token: string) => void }) {
  const [status, setStatus] = useState<Status>({ kind: 'idle' });
  const manualRef = useRef<HTMLInputElement>(null);

  // A changed input makes an earlier result stale.
  useEffect(() => setStatus({ kind: 'idle' }), [files, disabled]);
  useEffect(() => {
    if (status.kind === 'manual') manualRef.current?.select();
  }, [status]);

  async function share() {
    setStatus({ kind: 'busy' });
    let token: string;
    try {
      token = await encodeShare({ files, disabled, tab });
    } catch (e) {
      setStatus({ kind: 'error', message: e instanceof ShareError ? e.message : 'The link could not be created.' });
      return;
    }
    const hash = formatHash({ share: token, tab });
    const url = location.origin + location.pathname + location.search + hash;
    onShared(token);
    const size = sizeLabel(hash.length);
    try {
      await navigator.clipboard.writeText(url);
      setStatus({ kind: 'copied', size });
    } catch {
      setStatus({ kind: 'manual', size, url });
    }
  }

  return (
    <div class="share">
      <span id="share-status" class="share-status" role="status" aria-live="polite">
        {status.kind === 'copied' && <span class="ok-text">Link copied ({status.size})</span>}
        {status.kind === 'manual' && (
          <>
            <span class="muted">Copy the link ({status.size}):</span>
            <input ref={manualRef} class="input share-url mono" readOnly value={status.url} aria-label="Share link" onFocus={(e) => (e.currentTarget as HTMLInputElement).select()} />
          </>
        )}
        {status.kind === 'error' && <span class="error-text">{status.message}</span>}
      </span>
      <button type="button" class="btn btn-small" onClick={share} disabled={status.kind === 'busy' || !files.length} aria-describedby="share-status share-note">
        {status.kind === 'busy' ? 'Creating link...' : 'Share'}
      </button>
      <span id="share-note" class="share-note">
        The link contains your file contents.
      </span>
    </div>
  );
}
