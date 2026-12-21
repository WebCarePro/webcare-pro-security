import React, { useId } from 'react';
import { __ } from '@wordpress/i18n';
import { useDialogFocus } from '../hooks/useDialogFocus';
import { AlertTriangle, AlertCircle, Info, X } from 'lucide-react';

export interface ConfirmDialogProps {
  isOpen: boolean;
  title: string;
  message: string | React.ReactNode;
  targetItem?: string;
  confirmLabel?: string;
  showConfirm?: boolean;
  cancelLabel?: string;
  variant?: 'danger' | 'warning' | 'info';
  isLoading?: boolean;
  onConfirm: () => void | Promise<void>;
  onClose: () => void;
  alternative?: { label: string; action: () => void };
}

export const ConfirmDialog: React.FC<ConfirmDialogProps> = ({
  isOpen,
  title,
  message,
  targetItem,
  confirmLabel = __('Confirm action', 'webcare-pro-security'),
  cancelLabel = __('Cancel', 'webcare-pro-security'),
  variant = 'info',
  isLoading = false,
  onConfirm,
  showConfirm = true,
  onClose,
  alternative,
}) => {
  const panel = useDialogFocus(isOpen, onClose, isLoading);
  const id = useId();
  if (!isOpen) return null;
  const Icon = variant === 'danger' ? AlertTriangle : variant === 'warning' ? AlertCircle : Info;

  return (
    <div className="webcare-confirm-modal-overlay" onClick={event => {
      if (!isLoading && event.target === event.currentTarget) onClose();
    }}>
      <div ref={panel} className={`webcare-confirm-dialog-card is-${variant}`}
        role="dialog" aria-modal="true" aria-labelledby={id} aria-describedby={`${id}-detail`}
        aria-busy={isLoading} tabIndex={-1}>
        <header>
          <Icon size={20} aria-hidden="true" />
          <h2 id={id}>{title}</h2>
          <button type="button" disabled={isLoading} onClick={onClose} aria-label={__('Close dialog', 'webcare-pro-security')}>
            <X size={18} aria-hidden="true" />
          </button>
        </header>
        <div id={`${id}-detail`}>
          {message}
          {targetItem && <p><code>{targetItem}</code></p>}
        </div>
        <footer>
          <button type="button" data-initial-focus className="webcare-btn webcare-btn-secondary"
            onClick={onClose} disabled={isLoading}>{cancelLabel}</button>
          {alternative && <button type="button" className="webcare-btn webcare-btn-secondary"
            onClick={alternative.action} disabled={isLoading}>{alternative.label}</button>}
          {showConfirm && <button type="button" className="webcare-btn webcare-btn-primary" onClick={onConfirm}
            disabled={isLoading}>{isLoading ? __('Working…', 'webcare-pro-security') : confirmLabel}</button>}
        </footer>
      </div>
    </div>
  );
};

export default ConfirmDialog;
