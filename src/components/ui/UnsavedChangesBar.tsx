import type * as React from 'react';
import { __ } from '@wordpress/i18n';
import { Save, RotateCcw, Loader2 } from 'lucide-react';

export interface UnsavedChangesBarProps {
  isDirty: boolean;
  isSaving?: boolean;
  onSave: () => void | Promise<void>;
  onDiscard: () => void;
  message?: string;
  saveLabel?: string;
  discardLabel?: string;
}

export const UnsavedChangesBar: React.FC<UnsavedChangesBarProps> = ({
  isDirty,
  isSaving = false,
  onSave,
  onDiscard,
  message = __('You have unsaved changes', 'webcare-pro-security'),
  saveLabel = __('Save Changes', 'webcare-pro-security'),
  discardLabel = __('Discard', 'webcare-pro-security'),
}) => {
  if (!isDirty) return null;
  return <div role="region" className="webcare-draft-bar" aria-label={__('Unsaved changes', 'webcare-pro-security')}>
    <span role="status">{message}</span>
    <button type="button" onClick={onDiscard} disabled={isSaving} className="webcare-owner-button">
      <RotateCcw size={14} aria-hidden="true"/>{discardLabel}
    </button>
    <button type="button" onClick={onSave} disabled={isSaving} className="webcare-btn webcare-btn-primary">
      {isSaving ? <Loader2 size={14} aria-hidden="true" className="webcare-spin-icon"/> : <Save size={14} aria-hidden="true"/>}
      {isSaving ? __('Saving…', 'webcare-pro-security') : saveLabel}
    </button>
  </div>;
};
