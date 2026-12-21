import { useEffect, useRef } from '@wordpress/element';

const stack: HTMLElement[] = [];
const concealed = new Set<HTMLElement>();

// Recalculate for the top dialog. Preserve any inert regions owned by WordPress or other plugins.
function updateBackground() {
  for (const element of concealed) element.inert = false;
  concealed.clear();
  let child = stack.at(-1);
  while (child?.parentElement && child !== document.body) {
    const parent: HTMLElement = child.parentElement;
    for (const node of Array.from(parent.children)) {
      if (!(node instanceof HTMLElement) || child === node || node.inert ||
        node.matches('script, style, link, [aria-live], [role="status"], [role="alert"]')) continue;
      node.inert = true;
      concealed.add(node);
    }
    child = parent;
  }
}

/** Scope keyboard navigation and restore the trigger when this dialog closes. */
export function useDialogFocus(open: boolean, close: () => void, busy = false) {
  const panel = useRef<HTMLDivElement>(null);
  const latest = useRef({ close, busy });
  latest.current = { close, busy };
  useEffect(() => {
    if (!open || !panel.current) return;
    const root = panel.current;
    const returnTo = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    stack.push(root);
    updateBackground();
    const focusable = () => Array.from(root.querySelectorAll<HTMLElement>(
      'button:not(:disabled), a[href], input:not(:disabled), textarea:not(:disabled), select:not(:disabled), [tabindex="0"]'
    )).filter(node => node.tabIndex >= 0 && node.getClientRects().length > 0 && !node.closest('[hidden],[inert]'));
    (root.querySelector<HTMLElement>('[data-initial-focus]') || focusable()[0] || root).focus({ preventScroll: true });
    const keydown = (event: KeyboardEvent) => {
      if (stack.at(-1) !== root || event.isComposing) return;
      if (event.key === 'Escape') {
        event.preventDefault();
        event.stopPropagation();
        if (!latest.current.busy) latest.current.close();
        return;
      }
      if (event.key !== 'Tab') return;
      const items = focusable();
      const first = items[0] || root;
      const last = items[items.length - 1] || root;
      if (!root.contains(document.activeElement) || document.activeElement === root ||
        document.activeElement === (event.shiftKey ? first : last) || items.length === 0) {
        event.preventDefault();
        (event.shiftKey ? last : first).focus();
      }
    };
    document.addEventListener('keydown', keydown, true);
    return () => {
      document.removeEventListener('keydown', keydown, true);
      const wasTop = stack.at(-1) === root;
      const index = stack.lastIndexOf(root);
      if (index >= 0) stack.splice(index, 1);
      updateBackground();
      if (wasTop && returnTo?.isConnected && !returnTo.closest('[inert]')) returnTo.focus({ preventScroll: true });
    };
  }, [open]);
  return panel;
}
