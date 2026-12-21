/** Ask the active editor before leaving. Use the same request for links, shortcuts and browser history. */
export function requestNavigation(proceed: () => void) {
  const event = new CustomEvent('webcare:before-navigate', { cancelable: true, detail: { proceed } });
  if (window.dispatchEvent(event)) proceed();
}

export function guardDraft(onLeave: (proceed: () => void) => void) {
  let leaving = false;
  const confirm = (event: Event) => {
    if (leaving) return;
    event.preventDefault();
    const { proceed } = (event as CustomEvent).detail;
    onLeave(() => {
      leaving = true;
      proceed();
    });
  };
  const link = (event: MouseEvent) => {
    if (leaving || event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const anchor = event.target instanceof Element ? event.target.closest<HTMLAnchorElement>('a[href]') : null;
    if (!anchor || anchor.hasAttribute('download') || (anchor.target && anchor.target !== '_self')) return;
    const url = new URL(anchor.href, location.href);
    if (!['https:', 'http:'].includes(url.protocol) || (url.hash && url.pathname === location.pathname && url.search === location.search)) return;
    event.preventDefault();
    event.stopPropagation();
    requestNavigation(() => anchor.click());
  };
  const unload = (event: BeforeUnloadEvent) => {
    if (leaving) return;
    event.preventDefault();
    event.returnValue = true;
  };
  window.addEventListener('webcare:before-navigate', confirm);
  document.addEventListener('click', link, true);
  window.addEventListener('beforeunload', unload);
  return () => {
    window.removeEventListener('webcare:before-navigate', confirm);
    document.removeEventListener('click', link, true);
    window.removeEventListener('beforeunload', unload);
  };
}
