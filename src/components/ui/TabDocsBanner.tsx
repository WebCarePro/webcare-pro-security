import React from 'react';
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
  title = 'New to this feature? Read the Plain-English Guide',
  description,
  buttonText = 'Read Plain-English Guide',
  marginBottom = '18px',
}) => {
  const entry = slug ? { slug, label: buttonText } : getDocsEntry(page, tab);
  const href = getDocsUrl(entry.slug);

  return (
    <div
      className="webcare-tab-docs-banner"
      style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: '14px',
        padding: '14px 18px',
        marginBottom,
        borderRadius: '12px',
        background: 'var(--webcare-bg-panel, #ffffff)',
        border: '1px solid var(--webcare-border, #e2e8f0)',
        borderLeft: '4px solid var(--webcare-primary, #4f46e5)',
        boxShadow: '0 2px 8px rgba(15, 23, 42, 0.04)',
      }}
    >
      <div style={{ display: 'flex', alignItems: 'flex-start', gap: '12px', flex: '1 1 360px', minWidth: 0 }}>
        <div
          style={{
            width: '36px',
            height: '36px',
            borderRadius: '10px',
            background: 'rgba(79, 70, 229, 0.1)',
            color: 'var(--webcare-primary, #4f46e5)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            flexShrink: 0,
            marginTop: '2px',
          }}
        >
          <BookOpen size={18} />
        </div>
        <div style={{ minWidth: 0 }}>
          <div
            style={{
              fontSize: '13.5px',
              fontWeight: 700,
              color: 'var(--webcare-text-title, #0f172a)',
              marginBottom: '3px',
              lineHeight: 1.35,
            }}
          >
            {title}
          </div>
          <p
            style={{
              margin: 0,
              fontSize: '12.5px',
              color: 'var(--webcare-text-secondary, #475569)',
              lineHeight: 1.5,
            }}
          >
            {description}
          </p>
        </div>
      </div>

      <a
        href={href}
        target="_blank"
        rel="noopener noreferrer"
        className="webcare-tab-docs-cta"
        style={{
          display: 'inline-flex',
          alignItems: 'center',
          gap: '7px',
          padding: '10px 18px',
          borderRadius: '10px',
          background: 'linear-gradient(135deg, #4f46e5 0%, #4338ca 100%)',
          color: '#ffffff',
          fontSize: '13px',
          fontWeight: 700,
          textDecoration: 'none',
          whiteSpace: 'nowrap',
          boxShadow: '0 4px 12px rgba(79, 70, 229, 0.28)',
          flexShrink: 0,
        }}
      >
        <span>{buttonText}</span>
        <ArrowUpRight size={15} />
      </a>
    </div>
  );
};

export default TabDocsBanner;
