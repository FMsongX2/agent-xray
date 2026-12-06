import { useState } from 'preact/hooks';
import type { Sample } from '../../samples.ts';

export function Wordmark() {
  return (
    <span class="wordmark" aria-label="AgentXray">
      Agent<span class="wordmark-x">X</span>ray
    </span>
  );
}

export function Header({ samples, activeSample, onSample, onScanRepo, githubBusy }: { samples: Sample[]; activeSample: string | null; onSample: (id: string) => void; onScanRepo: (url: string) => void; githubBusy: boolean }) {
  const [url, setUrl] = useState('');
  return (
    <header class="header">
      <div class="header-row">
        <h1 class="brand">
          <Wordmark />
        </h1>
        <p class="pitch">Your AI agent reads things you can't see. AgentXray shows you what it sees.</p>
        <p class="privacy">Runs in your browser. Nothing is uploaded. No MCP server is started.</p>
      </div>
      <div class="header-row header-actions">
        <div class="sample-buttons" role="group" aria-label="Built-in samples">
          <span class="muted label">Samples</span>
          {samples.map((s) => (
            <button key={s.id} type="button" class={`btn btn-sample ${activeSample === s.id ? 'active' : ''}`} aria-pressed={activeSample === s.id} title={s.summary} onClick={() => onSample(s.id)}>
              {s.title}
            </button>
          ))}
        </div>
        <form
          class="repo-form"
          role="search"
          aria-label="Scan a public GitHub repo"
          onSubmit={(e) => {
            e.preventDefault();
            onScanRepo(url);
          }}
        >
          <label class="muted label" for="repo-url">
            Scan a public GitHub repo
          </label>
          <input id="repo-url" class="input" type="text" inputMode="url" placeholder="github.com/owner/repo" value={url} spellcheck={false} autoComplete="off" onInput={(e) => setUrl((e.currentTarget as HTMLInputElement).value)} />
          <button type="submit" class="btn btn-primary" disabled={githubBusy || !url.trim()}>
            {githubBusy ? 'Scanning...' : 'Scan'}
          </button>
        </form>
      </div>
    </header>
  );
}
