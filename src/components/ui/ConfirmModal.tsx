import { useState, useEffect } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { ConfirmDialog } from '../ConfirmDialog';

export type ModalVariant = 'danger' | 'warning' | 'primary';

export interface ConfirmModalOptions {
  title?: string;
  message: string;
  confirmLabel?: string;
  cancelLabel?: string;
  variant?: ModalVariant;
  // Prompt mode support
  isPrompt?: boolean;
  promptPlaceholder?: string;
  promptDefaultValue?: string;
}

interface Choice extends ConfirmModalOptions {
  resolve: (value: string | boolean | null) => void;
}

// No host, an unmount, or a second prompt must never silently approve an action.
let host: ((next: Choice | null) => void) | null = null;
let pending: Choice | null = null;

function request(options: ConfirmModalOptions) {
  return new Promise<boolean | string | null>(resolve => {
    if (!host || pending) {
      resolve(options.isPrompt ? null : false);
      return;
    }
    pending = { ...options, resolve };
    host(pending);
  });
}

function finish(value: boolean | string | null) {
  const active = pending;
  pending = null;
  host?.(null);
  active?.resolve(value);
}

export async function confirmAction(options: ConfirmModalOptions | string): Promise<boolean> {
  const choice = typeof options === 'string' ? { message: options } : options;
  return (await request({ ...choice, isPrompt: false })) === true;
}

export async function promptAction(
  message: string, defaultValue = '',
  options?: Omit<ConfirmModalOptions, 'message' | 'isPrompt' | 'promptDefaultValue'>,
): Promise<string | null> {
  const value = await request({ ...options, message, isPrompt: true, promptDefaultValue: defaultValue });
  return typeof value === 'string' ? value : null;
}

export function ConfirmModalHost() {
  const [modal, setModal] = useState<Choice | null>(null);
  const [response, setResponse] = useState('');
  useEffect(() => {
    const receive = (next: Choice | null) => {
      setResponse(next?.promptDefaultValue ?? '');
      setModal(next);
    };
    host = receive;
    return () => {
      if (host === receive) {
        host = null;
        finish(pending?.isPrompt ? null : false);
      }
    };
  }, []);
  if (!modal) return null;

  const confirm = () => finish(modal.isPrompt ? response : true);
  return (
    <ConfirmDialog isOpen
      title={modal.title || (modal.isPrompt ? __('Enter a value', 'webcare-pro-security') : __('Review this action', 'webcare-pro-security'))}
      cancelLabel={modal.cancelLabel}
      confirmLabel={modal.confirmLabel || (modal.isPrompt ? __('Submit', 'webcare-pro-security') : __('Confirm', 'webcare-pro-security'))}
      variant={modal.variant === 'primary' ? 'info' : modal.variant}
      onClose={() => finish(modal.isPrompt ? null : false)}
      onConfirm={confirm}
      message={modal.isPrompt ? (
        <label>{modal.message}
          <input type="text" className="webcare-input" value={response}
            placeholder={modal.promptPlaceholder} onChange={event => setResponse(event.target.value)}
            onKeyDown={event => {
              if (event.key === 'Enter' && !event.nativeEvent.isComposing) {
                event.preventDefault();
                confirm();
              }
            }} />
        </label>
      ) : modal.message}
    />
  );
}

export default ConfirmModalHost;
