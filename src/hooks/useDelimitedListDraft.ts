import { useEffect, useRef, useState } from 'react';

interface DelimitedListOptions {
  separator: '\n' | ',';
  joinWith?: string;
  normalizeItem?: (item: string) => string;
}

/**
 * Keeps controlled textarea / comma-input editing smooth by holding a raw text draft
 * while focused (preserving trailing newlines/commas), while keeping the parent array synced.
 */
export function useDelimitedListDraft(
  items: string[] | undefined,
  onCommit: (nextItems: string[]) => void,
  options: DelimitedListOptions
) {
  const { separator, joinWith = separator === ',' ? ', ' : '\n', normalizeItem } = options;

  const parseList = (raw: string): string[] =>
    raw
      .split(separator)
      .map((part) => {
        const trimmed = part.trim();
        return normalizeItem ? normalizeItem(trimmed) : trimmed;
      })
      .filter(Boolean);

  const normalizedExternal = (items || []).join(joinWith);
  const [draft, setDraft] = useState<string>(normalizedExternal);
  const isFocusedRef = useRef<boolean>(false);

  useEffect(() => {
    if (!isFocusedRef.current) {
      setDraft(normalizedExternal);
    }
  }, [normalizedExternal]);

  const onChange = (nextRaw: string) => {
    setDraft(nextRaw);
    onCommit(parseList(nextRaw));
  };

  const onFocus = () => {
    isFocusedRef.current = true;
  };

  const onBlur = () => {
    isFocusedRef.current = false;
    const cleaned = parseList(draft);
    onCommit(cleaned);
    setDraft(cleaned.join(joinWith));
  };

  return {
    value: draft,
    onChange,
    onFocus,
    onBlur,
  };
}
