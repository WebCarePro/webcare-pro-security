import React from 'react';
import { BookOpen, ExternalLink } from 'lucide-react';
import { getDocsUrl } from '../../utils/docsCatalog';

interface DocHelpLinkProps {
  slug?: string;
  label?: string;
  variant?: 'pill' | 'inline';
  className?: string;
}

export const DocHelpLink: React.FC<DocHelpLinkProps> = ({
  slug,
  label = 'Learn more',
  variant = 'pill',
  className = '',
}) => {
  const href = getDocsUrl(slug);

  if (variant === 'inline') {
    return (
      <a
        href={href}
        target="_blank"
        rel="noopener noreferrer"
        className={`webcare-doc-inline-link ${className}`}
        style={{
          display: 'inline-flex',
          alignItems: 'center',
          gap: '5px',
          fontSize: '12px',
          fontWeight: 600,
          color: 'var(--webcare-accent-indigo, #4f46e5)',
          textDecoration: 'none',
        }}
      >
        <BookOpen size={13} />
        <span>{label}</span>
        <ExternalLink size={11} />
      </a>
    );
  }

  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className={`webcare-btn-micro ${className}`}
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: '6px',
        fontSize: '11.5px',
        fontWeight: 600,
        padding: '4px 10px',
        borderRadius: '9999px',
        textDecoration: 'none',
        whiteSpace: 'nowrap',
      }}
      title={href}
    >
      <BookOpen size={12} />
      <span>{label}</span>
      <ExternalLink size={11} />
    </a>
  );
};
