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
        className={`webcare-doc-inline-link ${className}`.trim()}
        aria-label={`${label} (opens documentation in a new tab)`}
        title={href}
      >
        <BookOpen size={13} aria-hidden="true" />
        <span>{label}</span>
        <ExternalLink size={11} aria-hidden="true" />
      </a>
    );
  }

  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className={`webcare-doc-pill-btn ${className}`.trim()}
      aria-label={`${label} (opens documentation in a new tab)`}
      title={href}
    >
      <BookOpen size={13} aria-hidden="true" />
      <span className="webcare-doc-pill-tag">DOCS</span>
      <span>{label}</span>
      <ExternalLink size={11} aria-hidden="true" />
    </a>
  );
};
