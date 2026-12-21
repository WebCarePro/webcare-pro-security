import React from 'react';
import { __ } from '@wordpress/i18n';
import { BookOpen, ArrowUpRight } from 'lucide-react';
import { getDocsEntry, getDocsUrl } from '../../utils/docsCatalog';

export interface TabDocsBannerProps {
  /** Direct documentation slug (overrides page/tab lookup if provided) */
  slug?: string;
  /** WordPress admin page slug (e.g. 'webcare-pro-firewall') */
  page?: string;
  /** Active tab key (e.g. 'cloudflare', 'app-passwords') */
  tab?: string;
  /** Short, plain-English title for non-tech admins */
  title?: string;
  /** Concise 1-2 sentence plain-English explanation of what this tab does */
  description: string;
  /** CTA button text */
  buttonText?: string;
  /** Optional extra bottom margin */
  marginBottom?: string;
}

export const TabDocsBanner: React.FC<TabDocsBannerProps> = ({
  slug,
  page = '',
  tab,
  title = __('New to this feature? Read the guide', 'webcare-pro-security'),
  description,
  buttonText = __('Read Guide', 'webcare-pro-security'),
  marginBottom = '18px',
}) => {
  const entry = slug ? { slug, label: buttonText } : getDocsEntry(page, tab);
  const href = getDocsUrl(entry.slug);
  const ctaLabel = buttonText || entry.label || 'Read Guide';

  return (
    <div
      className="webcare-tab-docs-banner"
      style={{ marginBottom }}
    >
      <div style={{ display: 'flex', alignItems: 'flex-start', gap: '12px', flex: '1 1 360px', minWidth: 0 }}>
        <div className="webcare-tab-docs-icon" aria-hidden="true">
          <BookOpen size={18} />
        </div>
        <div style={{ minWidth: 0 }}>
          <div className="webcare-tab-docs-title">
            {title}
          </div>
          <p className="webcare-tab-docs-desc">
            {description}
          </p>
        </div>
      </div>

      <a
        href={href}
        target="_blank"
        rel="noopener noreferrer"
        className="webcare-tab-docs-cta"
        title={href}
      >
        <BookOpen size={15} aria-hidden="true" />
        <span className="webcare-tab-docs-tag">{__('DOCS', 'webcare-pro-security')}</span>
        <span className="webcare-tab-docs-label">{ctaLabel}</span>
        <span className="webcare-sr-only">{__('(opens in a new tab)', 'webcare-pro-security')}</span>
        <ArrowUpRight size={15} aria-hidden="true" />
      </a>
    </div>
  );
};
