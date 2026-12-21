import { useEffect, useRef, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { RefreshCw } from 'lucide-react';
import { copyToClipboard } from '../utils/clipboard';
import type { ReportRequest } from '../hooks/useScanRecords';

type FileRow = { path: string; size?: number; status?: string; coverage_status?: string; audited_at?: string };
type Preview = { files: FileRow[]; total: number | null; hasScan: boolean };
type Props = {
  active: boolean;
  scanId?: number;
  request: ReportRequest;
  open?: (issue?: any, directFilePath?: string) => void;
};

// The owner keys this component by run. An empty preview remains loaded until explicitly refreshed.
export function ScanFilePreview({active, scanId, request, open}: Props) {
  const [filter, setFilter] = useState('');
  const [copied, setCopied] = useState('');
  const [preview, setPreview] = useState<Preview | null>(null);
  const [failed, setFailed] = useState(false);
  const requestRef = useRef(request);
  requestRef.current = request;
  const pending = active && !failed && preview === null;
  useEffect(() => {
    if (!pending) return;
    const controller = new AbortController();
    const deadline = window.setTimeout(() => {
      controller.abort();
      setFailed(true);
    }, 30000);
    const timer = window.setTimeout(async () => {
      try {
        const res = await requestRef.current({
          path: '/scan/latest?files_only=1' + (scanId ? '&scan_id=' + scanId : ''),
          signal: controller.signal,
        });
        if (typeof res?.has_scan !== 'boolean' || !Array.isArray(res.files) || res.files.length > 100 ||
            (scanId && (!res.has_scan || res.scan_id !== scanId)) || (!res.has_scan && res.files.length) ||
            res.files.some((row: FileRow) => !row || typeof row.path !== 'string' || !row.path) ||
            (res.total_files !== null && (!Number.isSafeInteger(res.total_files) ||
              res.files.length !== Math.min(res.total_files, 100)))) throw Error('Incomplete preview');
        if (!controller.signal.aborted) setPreview({files: res.files, total: res.total_files, hasScan: res.has_scan});
      } catch {
        if (!controller.signal.aborted) setFailed(true);
      } finally {
        window.clearTimeout(deadline);
      }
    }, 0);
    return () => {
      window.clearTimeout(timer);
      window.clearTimeout(deadline);
      controller.abort();
    };
  }, [pending, scanId]);

  if (!active) return null;
  const term = filter.trim().toLowerCase();
  const rows = preview?.files.filter(item => item.path.toLowerCase().includes(term)) ?? [];
  return <section className="webcare-scan-preview">
    <h3>{scanId ? __('File sample', 'webcare-pro-security') + ' #' + scanId : __('Latest scan file sample', 'webcare-pro-security')}</h3>
    {preview && <p role="status">
      {!preview.hasScan ? __('No scan recorded.', 'webcare-pro-security') : preview.total === null ?
        /* translators: %d: number of files in the loaded sample. */
        sprintf(__('Showing %d files. Total unknown.', 'webcare-pro-security'), preview.files.length) :
        /* translators: 1: file sample size, 2: total number of files. */
        sprintf(__('Showing %1$d of %2$s files.', 'webcare-pro-security'), preview.files.length, preview.total.toLocaleString())}
      {' '}{__('Search covers this sample only.', 'webcare-pro-security')}
      {term && <> {__('Matches', 'webcare-pro-security')} {rows.length}</>}
    </p>}
    <div className="webcare-report-actions">
      <input type="search" className="webcare-input" value={filter} disabled={!preview?.files.length}
        placeholder={__('Filter preview paths', 'webcare-pro-security')} aria-label={__('Search paths in this sample', 'webcare-pro-security')}
        onChange={e => setFilter(e.target.value)}/>
      <button type="button" className="webcare-btn webcare-btn-secondary" disabled={pending}
        onClick={() => { setFailed(false); setPreview(null); setCopied(''); }}>
        <RefreshCw size={14} aria-hidden="true"/> {__('Refresh sample', 'webcare-pro-security')}
      </button>
      <span role="status">{copied}</span>
    </div>
    {failed ? <p role="alert">{__('File sample unavailable. Use Refresh sample to try again.', 'webcare-pro-security')}</p> :
      pending ? <p role="status">{__('Reading the file sample…', 'webcare-pro-security')}</p> :
      !rows.length ? <p>{term ? __('No matching files in this sample', 'webcare-pro-security') : __('No files available to preview', 'webcare-pro-security')}</p> :
      <div className="webcare-sample-table" tabIndex={0} role="region" aria-label={__('Sampled files', 'webcare-pro-security')}>
        <table className="webcare-table"><thead><tr>
          <th scope="col">{__('Path', 'webcare-pro-security')}</th>
          <th scope="col">{__('Size', 'webcare-pro-security')}</th>
          <th scope="col">{__('Status', 'webcare-pro-security')}</th>
          <th scope="col">{__('Checked', 'webcare-pro-security')}</th>
          <th scope="col">{__('Actions', 'webcare-pro-security')}</th>
        </tr></thead>
        <tbody>{rows.map((file, index) => {
          const clean = file.status === 'clean' && (file.coverage_status === 'complete' || file.coverage_status === 'clean');
          const flagged = file.status === 'threat';
          return <tr key={file.path + index}>
            <th scope="row"><code>{file.path}</code></th>
            <td>{typeof file.size === 'number' && file.size >= 0 ? (file.size / 1024).toFixed(1) + ' KB' : '—'}</td>
            <td><span className={`webcare-badge-pill ${flagged ? 'webcare-badge-danger' : clean ? 'webcare-badge-clean' : 'webcare-badge-warning'}`}>
              {flagged ? __('Flagged', 'webcare-pro-security') : clean ? __('No finding', 'webcare-pro-security') :
                file.coverage_status === 'partial' ? __('Partial', 'webcare-pro-security') : __('Not verified', 'webcare-pro-security')}
            </span></td>
            <td>{file.audited_at ?? '—'}</td>
            <td><div className="webcare-report-actions">
              <button type="button" className="webcare-btn-micro" onClick={async () => {
                setCopied(await copyToClipboard(file.path) ? __('Path copied.', 'webcare-pro-security') : __('Copy unavailable. Select the path manually.', 'webcare-pro-security'));
              }}>{__('Copy path', 'webcare-pro-security')}</button>
              {open && <button type="button" className="webcare-btn-micro" onClick={() => open(undefined, file.path)}>
                {__('View', 'webcare-pro-security')}
              </button>}
            </div></td>
          </tr>;
        })}</tbody></table>
      </div>}
  </section>;
}
