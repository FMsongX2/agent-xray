import { useState } from 'preact/hooks';
import { guessKind, LOCKFILE_NAME, type InputFile, type RawFile } from '../../core/index.ts';
import type { Sample } from '../../samples.ts';
import type { GitHubState } from '../App.tsx';
import type { Analysis } from '../model.ts';
import { lineCol } from '../util.ts';

type FileBadge = InputFile['kind'] | 'lock';

const KIND_LABEL: Record<FileBadge, string> = {
  text: 'text',
  'mcp-config': 'MCP config',
  tools: 'tools',
  lock: 'lock',
};

/** Badge kind for a file: the analyzer's kind, or 'lock' for the tool-pin lockfile. */
function fileBadge(f: RawFile): FileBadge {
  return f.path.replace(/\\/g, '/').split('/').pop() === LOCKFILE_NAME ? 'lock' : guessKind(f.path, f.content);
}

/** Base name, or the last two path segments when another file shares the base name. */
function displayName(path: string, all: RawFile[]): string {
  const parts = path.replace(/\\/g, '/').split('/');
  const base = parts[parts.length - 1] ?? path;
  const clash = all.some((o) => o.path !== path && o.path.replace(/\\/g, '/').split('/').pop() === base);
  return clash && parts.length > 1 ? parts.slice(-2).join('/') : base;
}

const MAX_FILE_BYTES = 1_000_000;
const XRAY_LIMIT = 200_000;

async function readDropped(list: FileList): Promise<{ files: RawFile[]; rejected: string[] }> {
  const files: RawFile[] = [];
  const rejected: string[] = [];
  for (const f of Array.from(list)) {
    if (f.size > MAX_FILE_BYTES * 4) {
      rejected.push(`${f.name} (larger than 4 MB)`);
      continue;
    }
    const content = await f.text();
    if (content.includes('\u0000')) {
      rejected.push(`${f.name} (binary)`);
      continue;
    }
    files.push({ path: f.webkitRelativePath || f.name, content });
  }
  return { files, rejected };
}

export function InputPanel(props: {
  open: boolean;
  onToggleOpen: () => void;
  files: RawFile[];
  selected: string | null;
  onSelect: (path: string) => void;
  onChange: (path: string, content: string) => void;
  onAdd: (files: RawFile[]) => void;
  onRemove: (path: string) => void;
  onClear: () => void;
  onAnalyze: () => void;
  pending: boolean;
  analysis: Analysis | null;
  sample: Sample | undefined;
  github: GitHubState;
}) {
  const { files, selected, analysis, github } = props;
  const [adding, setAdding] = useState(false);
  const [newName, setNewName] = useState('AGENTS.md');
  const [newContent, setNewContent] = useState('');
  const [dragging, setDragging] = useState(false);
  const [dropNote, setDropNote] = useState('');
  const current = files.find((f) => f.path === selected);

  const parseErrors = analysis?.current.findings.filter((f) => /\.parse-error$|invalid-lockfile/.test(f.rule) && f.span?.file === selected) ?? [];
  const hiddenCount = (path: string) => analysis?.baseline.reveal.find((r) => r.file === path)?.hidden.length ?? 0;

  if (!props.open) {
    return (
      <aside class="input-panel input-panel-closed" aria-label="Input files">
        <button type="button" class="btn btn-icon" onClick={props.onToggleOpen} aria-label="Show input panel" aria-expanded="false" title="Show input">
          ›
        </button>
      </aside>
    );
  }

  return (
    <aside
      class={`input-panel ${dragging ? 'dragging' : ''}`}
      aria-label="Input files"
      onDragOver={(e) => {
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={(e) => {
        if (e.currentTarget === e.target) setDragging(false);
      }}
      onDrop={async (e) => {
        e.preventDefault();
        setDragging(false);
        if (!e.dataTransfer?.files.length) return;
        const { files: dropped, rejected } = await readDropped(e.dataTransfer.files);
        if (dropped.length) props.onAdd(dropped);
        setDropNote(rejected.length ? `Skipped ${rejected.join(', ')}.` : '');
      }}
    >
      <div class="panel-head">
        <h2 class="panel-title">Input</h2>
        <div class="panel-head-actions">
          {files.length > 0 && (
            <button type="button" class="btn btn-small btn-ghost" onClick={props.onClear}>
              Clear
            </button>
          )}
          <button type="button" class="btn btn-icon" onClick={props.onToggleOpen} aria-label="Hide input panel" aria-expanded="true" title="Hide input">
            ‹
          </button>
        </div>
      </div>

      {props.sample && (
        <p class="sample-note">
          {props.sample.summary.replace(/\.$/, '')}.{' '}
          {props.sample.source && (
            <a href={props.sample.source} target="_blank" rel="noreferrer">
              Incident write-up
            </a>
          )}
        </p>
      )}

      {github.status !== 'idle' && (
        <div class={`github-status github-${github.status}`} role="status" aria-live="polite">
          <p class="github-title">{github.status === 'loading' ? `Reading ${github.repo ?? 'repository'} from GitHub...` : github.repo}</p>
          {github.items.length > 0 && (
            <ul class="github-items">
              {github.items.map((i) => (
                <li key={i.path} class={`gh-${i.status}`}>
                  <span class="gh-dot" aria-hidden="true" />
                  <span class="mono">{i.path}</span>
                  <span class="muted">{i.status === 'done' ? 'fetched' : i.status === 'fetching' ? 'fetching' : i.status === 'pending' ? 'waiting' : i.note ?? i.status}</span>
                </li>
              ))}
            </ul>
          )}
          {github.message && <p class={github.status === 'error' ? 'error-text' : 'muted'}>{github.message}</p>}
        </div>
      )}

      <ul class="file-list" aria-label="Files">
        {files.map((f) => {
          const kind = fileBadge(f);
          const hidden = hiddenCount(f.path);
          return (
            <li key={f.path} class={`file-item ${f.path === selected ? 'selected' : ''}`}>
              <button type="button" class="file-select" aria-current={f.path === selected ? 'true' : undefined} onClick={() => props.onSelect(f.path)} title={f.path}>
                <span class={`kind kind-${kind}`}>{KIND_LABEL[kind]}</span>
                <span class="file-name">{displayName(f.path, files)}</span>
                {hidden > 0 && (
                  <span class="hidden-badge" title={`${hidden} hidden run${hidden === 1 ? '' : 's'}`}>
                    {hidden} hidden
                  </span>
                )}
              </button>
              <button type="button" class="btn btn-icon btn-remove" aria-label={`Remove ${f.path}`} onClick={() => props.onRemove(f.path)}>
                ×
              </button>
            </li>
          );
        })}
      </ul>

      {adding ? (
        <form
          class="add-form"
          onSubmit={(e) => {
            e.preventDefault();
            if (!newName.trim() || !newContent) return;
            props.onAdd([{ path: newName.trim(), content: newContent }]);
            setNewContent('');
            setAdding(false);
          }}
        >
          <label class="label" for="new-file-name">
            File name
          </label>
          <input id="new-file-name" class="input" value={newName} spellcheck={false} onInput={(e) => setNewName((e.currentTarget as HTMLInputElement).value)} />
          <label class="label" for="new-file-content">
            Content
          </label>
          <textarea id="new-file-content" class="input mono add-text" placeholder="Paste text, an MCP config, or a tools/list result" value={newContent} spellcheck={false} onInput={(e) => setNewContent((e.currentTarget as HTMLTextAreaElement).value)} />
          <div class="row">
            <button type="submit" class="btn btn-primary btn-small" disabled={!newName.trim() || !newContent}>
              Add
            </button>
            <button type="button" class="btn btn-small btn-ghost" onClick={() => setAdding(false)}>
              Cancel
            </button>
          </div>
        </form>
      ) : (
        <div class="row add-row">
          <button type="button" class="btn btn-small" onClick={() => setAdding(true)}>
            Add file
          </button>
          <span class="muted small">or drop files here</span>
          <button type="button" class="btn btn-small btn-ghost push-right" onClick={props.onAnalyze} disabled={!files.length}>
            {props.pending ? 'Analyzing...' : 'Analyze'}
          </button>
        </div>
      )}
      {dropNote && <p class="muted small">{dropNote}</p>}

      {current && (
        <div class="editor">
          <label class="label editor-label" for="file-editor">
            <span class="mono">{current.path}</span>
            <span class="muted small">edits re-analyze automatically</span>
          </label>
          {current.content.length > XRAY_LIMIT && (
            <p class="muted small">Large file ({Math.round(current.content.length / 1000)} kB): it is analyzed in full; the X-ray view shows the first 200,000 characters.</p>
          )}
          {parseErrors.map((f) => {
            const { line, col } = lineCol(current.content, f.span?.start ?? 0);
            return (
              <p key={f.id} class="error-text" role="alert">
                Invalid {f.rule.startsWith('pin.') ? 'lockfile' : /\.toml$/i.test(current.path) ? 'TOML' : 'JSON'} at line {line}, column {col}: {f.message.replace(/^Parse error at line \d+:\s*/, '')}
              </p>
            );
          })}
          <textarea id="file-editor" class="input mono editor-text" value={current.content} spellcheck={false} onInput={(e) => props.onChange(current.path, (e.currentTarget as HTMLTextAreaElement).value)} />
        </div>
      )}
      {!files.length && github.status === 'idle' && <div class="drop-hint">Drop files here, add one, or pick a sample above.</div>}
    </aside>
  );
}
