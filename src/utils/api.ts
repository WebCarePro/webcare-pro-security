import apiFetch from '@wordpress/api-fetch';

export interface RescuePause {
  paused: boolean;
  seconds_remaining: number;
}

export interface RescueDecision {
  occurred_at: string;
  task: 'login' | 'checkout' | 'editor' | 'forms' | 'other';
  route_family: 'ajax' | 'rest' | 'login' | 'web';
  action_taken: 'blocked' | 'challenged' | 'rate_limited';
  request_method: string;
  rule_id: string;
}

export interface RescueStatus {
  pause_status: RescuePause;
  recent_blocks: RescueDecision[];
  trusted_count: number;
}
export interface ApiResult {
  success: boolean;
  message?: string;
  error?: string;
}

export const apiRequest = async <T = unknown, Parse extends boolean = true>(options: { path: string; method?: string; data?: any; body?: FormData; parse?: Parse; signal?: AbortSignal }) => {
  const root = (window as any).webcareScannerSettings?.root;
  const nonce = (window as any).webcareScannerSettings?.nonce;

  if (root) {
    const cleanRoot = root.replace(/\/$/, '');
    const rawSubPath = (options.path || '').replace(/^\/?webcare-pro-security\/v1/, '');
    const normalizedSubPath = rawSubPath.startsWith('/') ? rawSubPath : `/${rawSubPath}`;
    
    // Correctly split path from query string so plain permalinks use & instead of duplicate ?
    const [pathPart, queryPart] = normalizedSubPath.split('?');
    
    let url: string;
    if (cleanRoot.includes('?')) {
      url = `${cleanRoot}${pathPart}`;
      if (queryPart) {
        url += (url.includes('?') ? '&' : '?') + queryPart;
      }
    } else {
      url = `${cleanRoot}${pathPart}`;
      if (queryPart) {
        url += `?${queryPart}`;
      }
    }

    return apiFetch<ApiResult & T, Parse>({
      url,
      signal: options.signal,
      method: options.method || 'GET',
      data: options.data,
      body: options.body,
      parse: options.parse,
      headers: nonce ? { 'X-WP-Nonce': nonce } : undefined,
    });
  }

  const rawPath = options.path || '';
  const cleanSubPath = rawPath.replace(/^\/?webcare-pro-security\/v1/, '');
  const namespacedPath = rawPath.startsWith('/webcare-pro-security/v1')
    ? rawPath
    : `/webcare-pro-security/v1${cleanSubPath.startsWith('/') ? cleanSubPath : `/${cleanSubPath}`}`;
  return apiFetch<ApiResult & T, Parse>({
    ...options,
    path: namespacedPath,
    headers: nonce ? { 'X-WP-Nonce': nonce, ...(options as any).headers } : (options as any).headers,
  });
};
