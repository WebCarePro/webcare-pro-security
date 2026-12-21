import { __ } from '@wordpress/i18n';
import { ChevronLeft, ChevronRight } from 'lucide-react';
import type { NormalizedScanDetail } from '../utils/scanDetailHelpers';

interface Props {
  detail: NormalizedScanDetail;
  page: number;
  limit: number;
  onPage: (next: number) => void;
  refreshing?: boolean;
}

const number = (value: number) => value.toLocaleString();
const secondary = 'webcare-btn webcare-btn-secondary';

export function ReportPager({ detail, page, limit, onPage, refreshing = false }: Props) {
  const total = detail.matching_issues ?? 0;
  const pages = Math.max(1, Math.ceil(total / limit));
  function setPage(next: number) {
    if (!refreshing && next !== page && next > 0 && next <= pages) onPage(next);
  }
  return (
    <div className="webcare-report-actions webcare-report-pages">
      <strong role="status">{total > 0 ? `${number(detail.offset + 1)} – ${number(detail.offset + detail.issues.length)} / ${number(total)}`
        : __('No matches. Adjust the filters.', 'webcare-pro-security')}</strong>
      <button type="button" className={secondary} disabled={page === 1 || refreshing} onClick={() => setPage(page - 1)}><ChevronLeft size={15}/>{__('Previous', 'webcare-pro-security')}</button>
      <label>{__('Page', 'webcare-pro-security')} <input className="webcare-input webcare-page-number" key={page} type="number"
        min={1} max={pages} defaultValue={page} disabled={refreshing}
        onBlur={event => {
          const n = event.currentTarget.valueAsNumber;
          if (Number.isInteger(n) && n >= 1 && n <= pages) setPage(n);
          else event.currentTarget.value = String(page);
        }}
        onKeyDown={event => { if (event.key === 'Enter') { event.currentTarget.blur(); event.preventDefault(); } }} />
        {' '}{__('of', 'webcare-pro-security')} {number(pages)}
      </label>
      <button type="button" className={secondary} disabled={page >= pages || refreshing} onClick={() => setPage(page + 1)}>{__('Next', 'webcare-pro-security')}<ChevronRight size={15}/></button>
    </div>
  );
}
