import React, { useEffect, useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Edit2,
  FlaskConical,
  Globe,
  HelpCircle,
  Loader2,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import { formatRelativeTime } from '../timeUtils';
import { toast } from '../utils/dialog';
import { ConfirmDialog } from './ConfirmDialog';

export interface CustomCrawlerEntry {
  id: string;
  name: string;
  enabled: boolean;
  policy: 'allow' | 'block';
  ua_tokens: string[];
  cidrs: string[];
  fcrdns_suffixes: string[];
  feed_url: string;
  feed_cidrs: string[];
  feed_synced_at: number;
  paths: string[];
  notes: string;
  created_at: number;
  updated_at: number;
  source?: 'ui' | 'policy';
}

export interface BuiltInCrawlerItem {
  key: string;
  name: string;
  category: string;
  tokens: string[];
  verification: string;
  feed_url: string;
  cidr_count: number;
  read_only: boolean;
}

export type CrawlerSection = 'custom' | 'directory' | 'tester';

interface SearchEngineRegistryCardProps {
  apiRequest: (options: { path: string; method?: string; data?: any }) => Promise<any>;
  initialSection?: CrawlerSection;
  onSectionChange?: (section: CrawlerSection) => void;
}

interface CrawlerFormState {
  id?: string;
  name: string;
  enabled: boolean;
  policy: 'allow' | 'block';
  ua_tokens_text: string;
  cidrs_text: string;
  fcrdns_text: string;
  feed_url: string;
  paths_text: string;
  notes: string;
  sync_now: boolean;
}

const EMPTY_FORM: CrawlerFormState = {
  name: '',
  enabled: true,
  policy: 'allow',
  ua_tokens_text: '',
  cidrs_text: '',
  fcrdns_text: '',
  feed_url: '',
  paths_text: '',
  notes: '',
  sync_now: true,
};

export const SearchEngineRegistryCard: React.FC<SearchEngineRegistryCardProps> = ({
  apiRequest,
  initialSection,
  onSectionChange,
}) => {
  const resolveInitialSection = (): CrawlerSection => {
    if (initialSection && ['custom', 'directory', 'tester'].includes(initialSection)) {
      return initialSection;
    }
    try {
      const sec = new URLSearchParams(window.location.search).get('section');
      if (sec === 'directory' || sec === 'tester' || sec === 'custom') {
        return sec;
      }
    } catch {}
    return 'custom';
  };

  const [section, setSection] = useState<CrawlerSection>(resolveInitialSection);
  const [loading, setLoading] = useState<boolean>(true);
  const [customCrawlers, setCustomCrawlers] = useState<CustomCrawlerEntry[]>([]);
  const [builtInCrawlers, setBuiltInCrawlers] = useState<BuiltInCrawlerItem[]>([]);
  const [lastSyncAt, setLastSyncAt] = useState<number>(0);

  const [searchTerm, setSearchTerm] = useState<string>('');
  const [categoryFilter, setCategoryFilter] = useState<string>('All');
  const [syncingKey, setSyncingKey] = useState<string | null>(null);
  const [saving, setSaving] = useState<boolean>(false);
  const [formError, setFormError] = useState<string>('');
  const [isModalOpen, setIsModalOpen] = useState<boolean>(false);
  const [form, setForm] = useState<CrawlerFormState>(EMPTY_FORM);

  // Confirm delete dialog state
  const [deleteTarget, setDeleteTarget] = useState<CustomCrawlerEntry | null>(null);

  // Live Verification Tester state
  const [testIp, setTestIp] = useState<string>('66.249.66.1');
  const [testUa, setTestUa] = useState<string>('Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)');
  const [testUri, setTestUri] = useState<string>('/');
  const [testMethod, setTestMethod] = useState<string>('GET');
  const [testing, setTesting] = useState<boolean>(false);
  const [testResult, setTestResult] = useState<any>(null);

  const switchSection = (next: CrawlerSection) => {
    setSection(next);
    if (onSectionChange) {
      onSectionChange(next);
    } else {
      try {
        const url = new URL(window.location.href);
        url.searchParams.set('section', next);
        window.history.pushState({ tab: 'crawlers', section: next }, '', url.toString());
      } catch {}
    }
  };

  const fetchCrawlers = async () => {
    setLoading(true);
    try {
      const res = await apiRequest({ path: '/crawlers/list', method: 'GET' });
      if (res?.success) {
        setBuiltInCrawlers(Array.isArray(res.built_in) ? res.built_in : []);
        setCustomCrawlers(Array.isArray(res.custom) ? res.custom : []);
        setLastSyncAt(Number(res.last_sync_at || 0));
      }
    } catch (err: any) {
      toast.error(err?.message || 'Unable to load search engine directory.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchCrawlers();

    // Check if redirected from WAF Logs "Allow as Search Engine" button
    try {
      const rawDraft = sessionStorage.getItem('webcare_custom_crawler_draft');
      if (rawDraft) {
        sessionStorage.removeItem('webcare_custom_crawler_draft');
        const draft = JSON.parse(rawDraft);
        if (draft && typeof draft === 'object') {
          setSection('custom');
          setForm({
            ...EMPTY_FORM,
            name: String(draft.name || ''),
            ua_tokens_text: String(draft.ua_token || ''),
            cidrs_text: String(draft.ip || ''),
            notes: String(draft.notes || ''),
          });
          setFormError('');
          setIsModalOpen(true);
        }
      }
    } catch {}
  }, []);

  useEffect(() => {
    const onPopOrRoute = () => {
      try {
        const sec = new URLSearchParams(window.location.search).get('section');
        if (sec === 'directory' || sec === 'tester' || sec === 'custom') {
          setSection(sec);
        }
      } catch {}
    };
    window.addEventListener('popstate', onPopOrRoute);
    window.addEventListener('webcare:route-change', onPopOrRoute);
    return () => {
      window.removeEventListener('popstate', onPopOrRoute);
      window.removeEventListener('webcare:route-change', onPopOrRoute);
    };
  }, []);

  const openCreateModal = () => {
    setForm(EMPTY_FORM);
    setFormError('');
    setIsModalOpen(true);
  };

  const openEditModal = (entry: CustomCrawlerEntry) => {
    setForm({
      id: entry.id,
      name: entry.name,
      enabled: entry.enabled,
      policy: entry.policy,
      ua_tokens_text: (entry.ua_tokens || []).join('\n'),
      cidrs_text: (entry.cidrs || []).join('\n'),
      fcrdns_text: (entry.fcrdns_suffixes || []).join('\n'),
      feed_url: entry.feed_url || '',
      paths_text: (entry.paths || []).join('\n'),
      notes: entry.notes || '',
      sync_now: false,
    });
    setFormError('');
    setIsModalOpen(true);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError('');
    setSaving(true);
    try {
      const payload = {
        id: form.id || '',
        name: form.name.trim(),
        enabled: form.enabled,
        policy: form.policy,
        ua_tokens: form.ua_tokens_text,
        cidrs: form.cidrs_text,
        fcrdns_suffixes: form.fcrdns_text,
        feed_url: form.feed_url.trim(),
        paths: form.paths_text,
        notes: form.notes.trim(),
        sync_now: form.sync_now && form.feed_url.trim() !== '',
      };
      const res = await apiRequest({
        path: '/crawlers/save',
        method: 'POST',
        data: payload,
      });
      if (!res?.success) {
        setFormError(res?.message || 'Validation failed.');
        return;
      }
      if (Array.isArray(res.custom)) {
        setCustomCrawlers(res.custom);
      }
      setIsModalOpen(false);
      toast.success(res.message || 'Custom search engine saved.');
    } catch (err: any) {
      setFormError(err?.message || 'Failed to save custom search engine.');
    } finally {
      setSaving(false);
    }
  };

  const handleToggleEnabled = async (entry: CustomCrawlerEntry) => {
    if (entry.source === 'policy') return;
    try {
      const res = await apiRequest({
        path: '/crawlers/save',
        method: 'POST',
        data: {
          ...entry,
          enabled: !entry.enabled,
        },
      });
      if (res?.success && Array.isArray(res.custom)) {
        setCustomCrawlers(res.custom);
        toast.success(`${entry.name} ${!entry.enabled ? 'enabled' : 'paused'}.`);
      } else {
        toast.error(res?.message || 'Unable to update status.');
      }
    } catch (err: any) {
      toast.error(err?.message || 'Failed to toggle crawler status.');
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    const target = deleteTarget;
    setDeleteTarget(null);
    try {
      const res = await apiRequest({
        path: '/crawlers/delete',
        method: 'POST',
        data: { id: target.id },
      });
      if (res?.success) {
        setCustomCrawlers(Array.isArray(res.custom) ? res.custom : customCrawlers.filter(c => c.id !== target.id));
        toast.success(`Removed "${target.name}".`);
      } else {
        toast.error(res?.message || 'Failed to delete search engine.');
      }
    } catch (err: any) {
      toast.error(err?.message || 'Failed to delete search engine.');
    }
  };

  const handleSyncFeeds = async (customId?: string) => {
    const key = customId || 'builtin';
    setSyncingKey(key);
    try {
      const res = await apiRequest({
        path: '/crawlers/sync',
        method: 'POST',
        data: customId ? { id: customId } : { target: 'builtin' },
      });
      if (res?.success) {
        if (Array.isArray(res.built_in)) setBuiltInCrawlers(res.built_in);
        if (Array.isArray(res.custom)) setCustomCrawlers(res.custom);
        if (res.last_sync_at) setLastSyncAt(Number(res.last_sync_at));
        toast.success(res.message || 'Feeds synchronized.');
      } else {
        toast.error(res?.message || 'Feed synchronization failed.');
      }
    } catch (err: any) {
      toast.error(err?.message || 'Error synchronizing crawler feeds.');
    } finally {
      setSyncingKey(null);
    }
  };

  const handleRunTest = async (e: React.FormEvent) => {
    e.preventDefault();
    setTesting(true);
    setTestResult(null);
    try {
      const res = await apiRequest({
        path: '/crawlers/test',
        method: 'POST',
        data: {
          ip: testIp.trim(),
          user_agent: testUa.trim(),
          uri: testUri.trim() || '/',
          method: testMethod,
        },
      });
      setTestResult(res);
    } catch (err: any) {
      toast.error(err?.message || 'Unable to run verification test.');
    } finally {
      setTesting(false);
    }
  };

  const categories = useMemo(() => {
    const set = new Set<string>(['All']);
    builtInCrawlers.forEach(c => set.add(c.category));
    return Array.from(set);
  }, [builtInCrawlers]);

  const filteredBuiltIn = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return builtInCrawlers.filter(item => {
      if (categoryFilter !== 'All' && item.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        item.name.toLowerCase().includes(q)
        || item.tokens.some(t => t.toLowerCase().includes(q))
        || item.verification.toLowerCase().includes(q)
      );
    });
  }, [builtInCrawlers, categoryFilter, searchTerm]);

  const filteredCustom = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    if (!q) return customCrawlers;
    return customCrawlers.filter(item =>
      item.name.toLowerCase().includes(q)
      || (item.ua_tokens || []).some(t => t.toLowerCase().includes(q))
      || (item.cidrs || []).some(c => c.toLowerCase().includes(q))
      || (item.fcrdns_suffixes || []).some(s => s.toLowerCase().includes(q))
    );
  }, [customCrawlers, searchTerm]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
      {/* Header Summary Panel */}
      <div className="webcare-firewall-section-group" style={{ padding: '20px 24px', borderRadius: '12px' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '14px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            <div
              style={{
                width: '42px',
                height: '42px',
                borderRadius: '10px',
                background: 'rgba(79, 70, 229, 0.12)',
                color: 'var(--webcare-primary, #4f46e5)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                flexShrink: 0,
              }}
            >
              <Globe size={22} />
            </div>
            <div>
              <h3 style={{ margin: 0, fontSize: '17px', fontWeight: 700, color: 'var(--webcare-text-heading, #0f172a)' }}>
                Verified Search Engines &amp; Custom Crawlers
              </h3>
              <p style={{ margin: '3px 0 0 0', fontSize: '12.5px', color: 'var(--webcare-text-muted, #64748b)' }}>
                Add regional search engines, partner indexers, or site-specific bots using spoof-proof IP/CIDR or Reverse DNS (FCrDNS) verification.
              </p>
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
            <button
              type="button"
              className="webcare-firewall-rule-save-btn"
              onClick={() => handleSyncFeeds()}
              disabled={syncingKey === 'builtin'}
              style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}
            >
              {syncingKey === 'builtin' ? <Loader2 size={14} className="webcare-spin" /> : <RefreshCw size={14} />}
              <span>Sync Official Feeds</span>
            </button>
            <button
              type="button"
              className="webcare-btn webcare-btn-primary"
              onClick={openCreateModal}
              style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}
            >
              <Plus size={15} />
              <span>Add Search Engine</span>
            </button>
          </div>
        </div>

        {/* Sub-Section Switcher */}
        <div className="webcare-tabs-bar" style={{ marginTop: '16px', marginBottom: 0 }}>
          <button
            type="button"
            className={`webcare-tab-link ${section === 'custom' ? 'is-active' : ''}`}
            onClick={() => switchSection('custom')}
          >
            <Plus size={15} />
            <span>Custom Search Engines ({customCrawlers.length})</span>
          </button>
          <button
            type="button"
            className={`webcare-tab-link ${section === 'directory' ? 'is-active' : ''}`}
            onClick={() => switchSection('directory')}
          >
            <ShieldCheck size={15} />
            <span>Built-In Verified Directory ({builtInCrawlers.length})</span>
          </button>
          <button
            type="button"
            className={`webcare-tab-link ${section === 'tester' ? 'is-active' : ''}`}
            onClick={() => switchSection('tester')}
          >
            <FlaskConical size={15} />
            <span>Live Verification Tester</span>
          </button>
        </div>
      </div>

      {/* SECTION 1: Custom Search Engines */}
      {section === 'custom' && (
        <div className="webcare-waf-table-card" style={{ borderRadius: '12px', overflow: 'hidden' }}>
          <div className="webcare-waf-toolbar-card" style={{ padding: '14px 18px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flex: '1 1 260px', maxWidth: '380px', position: 'relative' }}>
              <Search size={15} style={{ position: 'absolute', left: '10px', color: 'var(--webcare-text-muted, #64748b)' }} />
              <input
                type="text"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Search custom crawlers, tokens, CIDRs..."
                className="webcare-input"
                style={{ width: '100%', paddingLeft: '32px' }}
              />
            </div>
            <div style={{ fontSize: '12px', color: 'var(--webcare-text-muted, #64748b)' }}>
              Verified crawlers bypass JS PoW challenges only on read-only <code>GET</code>/<code>HEAD</code> public pages. Exploit rules still apply.
            </div>
          </div>

          {loading ? (
            <div style={{ padding: '40px', textAlign: 'center', color: 'var(--webcare-text-muted, #64748b)' }}>
              <Loader2 size={22} className="webcare-spin" style={{ marginBottom: '8px' }} />
              <div>Loading search engine registry...</div>
            </div>
          ) : filteredCustom.length === 0 ? (
            <div style={{ padding: '36px 24px', textAlign: 'center' }}>
              <Globe size={30} style={{ color: 'var(--webcare-primary, #4f46e5)', marginBottom: '10px' }} />
              <h4 style={{ margin: '0 0 6px 0', fontSize: '15px', fontWeight: 700, color: 'var(--webcare-text-heading, #0f172a)' }}>
                {searchTerm ? 'No matching custom search engines' : 'No custom search engines added yet'}
              </h4>
              <p style={{ margin: '0 auto 16px auto', maxWidth: '520px', fontSize: '13px', color: 'var(--webcare-text-muted, #64748b)' }}>
                Major engines (Google, Bing, Apple, DuckDuckGo, Meta, Yandex, Baidu, Perplexity, OpenAI, Claude) are already verified in the Built-In Directory. Click below to add a custom search engine or partner crawler.
              </p>
              <button
                type="button"
                className="webcare-btn webcare-btn-primary"
                onClick={openCreateModal}
                style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}
              >
                <Plus size={15} />
                <span>Add Your First Custom Search Engine</span>
              </button>
            </div>
          ) : (
            <div style={{ overflowX: 'auto' }}>
              <table className="webcare-table" style={{ width: '100%', borderCollapse: 'collapse' }}>
                <thead>
                  <tr>
                    <th style={{ textAlign: 'left', padding: '12px 16px' }}>Search Engine</th>
                    <th style={{ textAlign: 'left', padding: '12px 16px' }}>User-Agent Token(s)</th>
                    <th style={{ textAlign: 'left', padding: '12px 16px' }}>Origin Verification</th>
                    <th style={{ textAlign: 'left', padding: '12px 16px' }}>Policy</th>
                    <th style={{ textAlign: 'left', padding: '12px 16px' }}>Status</th>
                    <th style={{ textAlign: 'right', padding: '12px 16px' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredCustom.map((entry) => {
                    const totalCidrs = (entry.cidrs?.length || 0) + (entry.feed_cidrs?.length || 0);
                    return (
                      <tr key={entry.id}>
                        <td style={{ padding: '12px 16px' }}>
                          <div style={{ fontWeight: 700, color: 'var(--webcare-text-heading, #0f172a)' }}>
                            {entry.name}
                          </div>
                          {entry.source === 'policy' && (
                            <span className="webcare-badge-pill webcare-badge-info" style={{ fontSize: '10px', marginTop: '4px', display: 'inline-block' }}>
                              webcare-policy.php
                            </span>
                          )}
                          {entry.notes && (
                            <div style={{ fontSize: '11.5px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                              {entry.notes}
                            </div>
                          )}
                        </td>
                        <td style={{ padding: '12px 16px' }}>
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px' }}>
                            {(entry.ua_tokens || []).map((tok) => (
                              <code key={tok} style={{ fontSize: '11.5px', padding: '2px 6px', borderRadius: '4px' }}>
                                {tok}
                              </code>
                            ))}
                          </div>
                        </td>
                        <td style={{ padding: '12px 16px' }}>
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px', alignItems: 'center' }}>
                            {totalCidrs > 0 && (
                              <span className="webcare-badge-pill webcare-badge-info" style={{ fontSize: '11px' }}>
                                {totalCidrs} CIDR{totalCidrs === 1 ? '' : 's'}
                              </span>
                            )}
                            {(entry.fcrdns_suffixes?.length || 0) > 0 && (
                              <span className="webcare-badge-pill webcare-badge-clean" style={{ fontSize: '11px' }}>
                                FCrDNS: {entry.fcrdns_suffixes.join(', ')}
                              </span>
                            )}
                            {entry.feed_url && (
                              <span className="webcare-badge-pill webcare-badge-neutral" style={{ fontSize: '11px' }}>
                                Feed {entry.feed_synced_at ? `synced ${formatRelativeTime(new Date(entry.feed_synced_at * 1000))}` : 'pending'}
                              </span>
                            )}
                          </div>
                        </td>
                        <td style={{ padding: '12px 16px' }}>
                          <span className={`webcare-badge-pill ${entry.policy === 'block' ? 'webcare-badge-danger' : 'webcare-badge-clean'}`}>
                            {entry.policy === 'block' ? 'Block' : 'Allow (Verified)'}
                          </span>
                        </td>
                        <td style={{ padding: '12px 16px' }}>
                          <label className="webcare-switch" style={{ margin: 0 }}>
                            <input
                              type="checkbox"
                              checked={Boolean(entry.enabled)}
                              disabled={entry.source === 'policy'}
                              onChange={() => handleToggleEnabled(entry)}
                            />
                            <span className="webcare-slider"></span>
                          </label>
                        </td>
                        <td style={{ padding: '12px 16px', textAlign: 'right' }}>
                          <div style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
                            {entry.feed_url && entry.source !== 'policy' && (
                              <button
                                type="button"
                                className="webcare-btn-micro"
                                onClick={() => handleSyncFeeds(entry.id)}
                                disabled={syncingKey === entry.id}
                                title="Sync HTTPS CIDR feed now"
                              >
                                {syncingKey === entry.id ? <Loader2 size={12} className="webcare-spin" /> : <RefreshCw size={12} />}
                              </button>
                            )}
                            <button
                              type="button"
                              className="webcare-btn-micro"
                              onClick={() => {
                                setTestIp(entry.cidrs?.[0]?.replace(/\/\d+$/, '') || '198.51.100.50');
                                setTestUa(entry.ua_tokens?.[0] || '');
                                setTestUri(entry.paths?.[0] || '/');
                                setTestMethod('GET');
                                setTestResult(null);
                                switchSection('tester');
                              }}
                              title="Test in Verification Simulator"
                            >
                              <FlaskConical size={12} />
                            </button>
                            {entry.source !== 'policy' && (
                              <>
                                <button
                                  type="button"
                                  className="webcare-btn-micro"
                                  onClick={() => openEditModal(entry)}
                                  title="Edit custom search engine"
                                >
                                  <Edit2 size={12} />
                                </button>
                                <button
                                  type="button"
                                  className="webcare-btn-micro"
                                  onClick={() => setDeleteTarget(entry)}
                                  title="Delete custom search engine"
                                  style={{ color: '#dc2626' }}
                                >
                                  <Trash2 size={12} />
                                </button>
                              </>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* SECTION 2: Built-In Verified Directory */}
      {section === 'directory' && (
        <div className="webcare-waf-table-card" style={{ borderRadius: '12px', overflow: 'hidden' }}>
          <div className="webcare-waf-toolbar-card" style={{ padding: '14px 18px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap', flex: '1 1 320px' }}>
              <div style={{ position: 'relative', flex: '1 1 220px', maxWidth: '300px' }}>
                <Search size={15} style={{ position: 'absolute', left: '10px', top: '50%', transform: 'translateY(-50%)', color: 'var(--webcare-text-muted, #64748b)' }} />
                <input
                  type="text"
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                  placeholder="Filter built-in crawlers..."
                  className="webcare-input"
                  style={{ width: '100%', paddingLeft: '32px' }}
                />
              </div>
              <select
                value={categoryFilter}
                onChange={(e) => setCategoryFilter(e.target.value)}
                className="webcare-input"
              >
                {categories.map((cat) => (
                  <option key={cat} value={cat}>{cat}</option>
                ))}
              </select>
            </div>
            <div style={{ fontSize: '12px', color: 'var(--webcare-text-muted, #64748b)' }}>
              {lastSyncAt > 0
                ? `Official JSON IP feeds last synced ${formatRelativeTime(new Date(lastSyncAt * 1000))}`
                : 'Using verified built-in CIDR snapshots (daily auto-sync via WP-Cron)'}
            </div>
          </div>

          <div style={{ overflowX: 'auto' }}>
            <table className="webcare-table" style={{ width: '100%', borderCollapse: 'collapse' }}>
              <thead>
                <tr>
                  <th style={{ textAlign: 'left', padding: '12px 16px' }}>Crawler</th>
                  <th style={{ textAlign: 'left', padding: '12px 16px' }}>Category</th>
                  <th style={{ textAlign: 'left', padding: '12px 16px' }}>User-Agent Token(s)</th>
                  <th style={{ textAlign: 'left', padding: '12px 16px' }}>Verification Method</th>
                  <th style={{ textAlign: 'right', padding: '12px 16px' }}>Cached CIDRs</th>
                </tr>
              </thead>
              <tbody>
                {filteredBuiltIn.map((item) => (
                  <tr key={item.key}>
                    <td style={{ padding: '12px 16px', fontWeight: 700, color: 'var(--webcare-text-heading, #0f172a)' }}>
                      {item.name}
                    </td>
                    <td style={{ padding: '12px 16px' }}>
                      <span className="webcare-badge-pill webcare-badge-info" style={{ fontSize: '11px' }}>
                        {item.category}
                      </span>
                    </td>
                    <td style={{ padding: '12px 16px' }}>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px' }}>
                        {item.tokens.map((tok) => (
                          <code key={tok} style={{ fontSize: '11.5px', padding: '2px 6px', borderRadius: '4px' }}>
                            {tok}
                          </code>
                        ))}
                      </div>
                    </td>
                    <td style={{ padding: '12px 16px', fontSize: '12.5px', color: 'var(--webcare-text-secondary, #475569)' }}>
                      {item.verification}
                    </td>
                    <td style={{ padding: '12px 16px', textAlign: 'right' }}>
                      <span className="webcare-badge-pill webcare-badge-neutral">
                        {item.cidr_count > 0 ? `${item.cidr_count} prefixes` : 'FCrDNS'}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* SECTION 3: Live Verification Tester */}
      {section === 'tester' && (
        <div className="webcare-firewall-rule-card" style={{ padding: '20px 24px', borderRadius: '12px' }}>
          <h4 style={{ margin: '0 0 6px 0', fontSize: '15px', fontWeight: 700, color: 'var(--webcare-text-heading, #0f172a)' }}>
            Live Search Engine Verification Simulator
          </h4>
          <p style={{ margin: '0 0 16px 0', fontSize: '12.5px', color: 'var(--webcare-text-muted, #64748b)' }}>
            Test an IP address and User-Agent from your server or WAF logs to verify whether it passes built-in or custom origin checks without running a live crawl.
          </p>

          <form onSubmit={handleRunTest} style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '14px' }}>
            <div>
              <label style={{ display: 'block', fontSize: '12px', fontWeight: 700, marginBottom: '5px' }}>
                Client IP Address
              </label>
              <input
                type="text"
                value={testIp}
                onChange={(e) => setTestIp(e.target.value)}
                placeholder="e.g. 2a03:2880:f80e:69:: or 198.51.100.25"
                className="webcare-firewall-input"
                style={{ width: '100%' }}
                required
              />
            </div>

            <div>
              <label style={{ display: 'block', fontSize: '12px', fontWeight: 700, marginBottom: '5px' }}>
                HTTP Method
              </label>
              <select
                value={testMethod}
                onChange={(e) => setTestMethod(e.target.value)}
                className="webcare-firewall-input"
                style={{ width: '100%' }}
              >
                <option value="GET">GET</option>
                <option value="HEAD">HEAD</option>
                <option value="OPTIONS">OPTIONS</option>
                <option value="POST">POST (Always Restricted)</option>
              </select>
            </div>

            <div>
              <label style={{ display: 'block', fontSize: '12px', fontWeight: 700, marginBottom: '5px' }}>
                Request Path
              </label>
              <input
                type="text"
                value={testUri}
                onChange={(e) => setTestUri(e.target.value)}
                placeholder="/"
                className="webcare-firewall-input"
                style={{ width: '100%' }}
              />
            </div>

            <div style={{ gridColumn: '1 / -1' }}>
              <label style={{ display: 'block', fontSize: '12px', fontWeight: 700, marginBottom: '5px' }}>
                HTTP User-Agent
              </label>
              <input
                type="text"
                value={testUa}
                onChange={(e) => setTestUa(e.target.value)}
                placeholder="Full User-Agent string..."
                className="webcare-firewall-input"
                style={{ width: '100%' }}
                required
              />
            </div>

            <div style={{ gridColumn: '1 / -1', display: 'flex', alignItems: 'center', gap: '12px' }}>
              <button
                type="submit"
                className="webcare-btn webcare-btn-primary"
                disabled={testing}
                style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}
              >
                {testing ? <Loader2 size={15} className="webcare-spin" /> : <FlaskConical size={15} />}
                <span>Verify Crawler Identity</span>
              </button>
            </div>
          </form>

          {testResult && (
            <div
              className="webcare-firewall-section-group"
              style={{
                marginTop: '18px',
                padding: '16px',
                borderRadius: '10px',
                borderLeft: `4px solid ${
                  testResult.verdict === 'verified_custom' || testResult.verdict === 'verified_builtin'
                    ? '#10b981'
                    : testResult.verdict === 'blocked_custom' || testResult.verdict === 'blocked_non_crawl'
                      ? '#dc2626'
                      : '#d97706'
                }`,
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '6px' }}>
                {testResult.verdict === 'verified_custom' || testResult.verdict === 'verified_builtin' ? (
                  <CheckCircle2 size={18} style={{ color: '#10b981' }} />
                ) : (
                  <ShieldAlert size={18} style={{ color: '#d97706' }} />
                )}
                <strong style={{ fontSize: '14px', color: 'var(--webcare-text-heading, #0f172a)' }}>
                  Result: {String(testResult.verdict || '').replace(/_/g, ' ').toUpperCase()}
                </strong>
                {testResult.cf_protected && (
                  <span className="webcare-badge-pill webcare-badge-clean" style={{ fontSize: '11px' }}>
                    Protected from Cloudflare Auto-Ban
                  </span>
                )}
              </div>
              <div style={{ fontSize: '13px', color: 'var(--webcare-text-secondary, #475569)' }}>
                {testResult.summary}
              </div>
            </div>
          )}
        </div>
      )}

      {/* ADD / EDIT MODAL */}
      {isModalOpen && (
        <div
          className="webcare-modal-backdrop"
          style={{
            position: 'fixed',
            inset: 0,
            backgroundColor: 'rgba(15, 23, 42, 0.72)',
            backdropFilter: 'blur(3px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 99999,
            padding: '16px',
          }}
        >
          <div
            className="webcare-firewall-rule-card"
            style={{
              width: '100%',
              maxWidth: '640px',
              maxHeight: '90vh',
              overflowY: 'auto',
              borderRadius: '14px',
              padding: '22px 24px',
              boxShadow: '0 24px 48px rgba(0,0,0,0.35)',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '16px' }}>
              <h3 style={{ margin: 0, fontSize: '17px', fontWeight: 700, color: 'var(--webcare-text-heading, #0f172a)' }}>
                {form.id ? 'Edit Custom Search Engine' : 'Add Custom Search Engine'}
              </h3>
              <button
                type="button"
                className="webcare-btn-micro"
                onClick={() => setIsModalOpen(false)}
                aria-label="Close"
              >
                <X size={16} />
              </button>
            </div>

            {formError && (
              <div className="webcare-badge-danger" style={{ padding: '10px 12px', borderRadius: '8px', marginBottom: '14px', fontSize: '12.5px' }}>
                {formError}
              </div>
            )}

            <form onSubmit={handleSave} style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 160px', gap: '12px' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '12px', fontWeight: 700, marginBottom: '4px' }}>
                    Search Engine / Crawler Name *
                  </label>
                  <input
                    type="text"
                    value={form.name}
                    onChange={(e) => setForm({ ...form, name: e.target.value })}
                    placeholder="e.g. Kagi Search or Partner Feed Indexer"
                    className="webcare-firewall-input"
                    style={{ width: '100%' }}
                    required
                  />
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: '12px', fontWeight: 700, marginBottom: '4px' }}>
                    Policy
                  </label>
                  <select
                    value={form.policy}
                    onChange={(e) => setForm({ ...form, policy: e.target.value as 'allow' | 'block' })}
                    className="webcare-firewall-input"
                    style={{ width: '100%' }}
                  >
                    <option value="allow">Allow (Verified)</option>
                    <option value="block">Block Explicitly</option>
                  </select>
                </div>
              </div>

              <div>
                <label style={{ display: 'block', fontSize: '12px', fontWeight: 700, marginBottom: '4px' }}>
                  User-Agent Token(s) * <span style={{ fontWeight: 400, color: 'var(--webcare-text-muted, #64748b)' }}>(one per line or comma-separated, min 4 chars)</span>
                </label>
                <textarea
                  rows={2}
                  value={form.ua_tokens_text}
                  onChange={(e) => setForm({ ...form, ua_tokens_text: e.target.value })}
                  placeholder="e.g. kagibot&#10;my-custom-crawler"
                  className="webcare-firewall-input"
                  style={{ width: '100%', fontFamily: 'monospace', fontSize: '12px' }}
                  required
                />
              </div>

              <div className="webcare-firewall-section-group" style={{ padding: '12px 14px', borderRadius: '8px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '12px', fontWeight: 700, color: 'var(--webcare-text-heading, #0f172a)' }}>
                  <HelpCircle size={14} style={{ color: 'var(--webcare-primary, #4f46e5)' }} />
                  <span>Origin Verification (at least one required when Policy is Allow)</span>
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, marginBottom: '4px' }}>
                    Official IP / CIDR Ranges <span style={{ fontWeight: 400, color: 'var(--webcare-text-muted, #64748b)' }}>(IPv4 /16+ or IPv6 /32+)</span>
                  </label>
                  <textarea
                    rows={2}
                    value={form.cidrs_text}
                    onChange={(e) => setForm({ ...form, cidrs_text: e.target.value })}
                    placeholder="e.g. 203.0.113.0/24&#10;2001:db8:abcd::/48"
                    className="webcare-firewall-input"
                    style={{ width: '100%', fontFamily: 'monospace', fontSize: '12px' }}
                  />
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, marginBottom: '4px' }}>
                    Reverse DNS (FCrDNS) Host Suffixes
                  </label>
                  <input
                    type="text"
                    value={form.fcrdns_text}
                    onChange={(e) => setForm({ ...form, fcrdns_text: e.target.value })}
                    placeholder="e.g. kagi.com, crawl.example.org"
                    className="webcare-firewall-input"
                    style={{ width: '100%', fontFamily: 'monospace', fontSize: '12px' }}
                  />
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, marginBottom: '4px' }}>
                    Optional HTTPS Prefix Feed URL <span style={{ fontWeight: 400, color: 'var(--webcare-text-muted, #64748b)' }}>(Google/OpenAI JSON prefixes schema)</span>
                  </label>
                  <input
                    type="url"
                    value={form.feed_url}
                    onChange={(e) => setForm({ ...form, feed_url: e.target.value })}
                    placeholder="https://example.com/crawler-ips.json"
                    className="webcare-firewall-input"
                    style={{ width: '100%', fontSize: '12px' }}
                  />
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '12px', fontWeight: 700, marginBottom: '4px' }}>
                    Optional Allowed Path Scope
                  </label>
                  <textarea
                    rows={2}
                    value={form.paths_text}
                    onChange={(e) => setForm({ ...form, paths_text: e.target.value })}
                    placeholder="Leave blank for all public URLs&#10;or e.g. /products/*"
                    className="webcare-firewall-input"
                    style={{ width: '100%', fontFamily: 'monospace', fontSize: '12px' }}
                  />
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: '12px', fontWeight: 700, marginBottom: '4px' }}>
                    Notes
                  </label>
                  <textarea
                    rows={2}
                    value={form.notes}
                    onChange={(e) => setForm({ ...form, notes: e.target.value })}
                    placeholder="Optional admin note..."
                    className="webcare-firewall-input"
                    style={{ width: '100%', fontSize: '12px' }}
                  />
                </div>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', paddingTop: '8px', borderTop: '1px solid var(--webcare-border, #e2e8f0)' }}>
                <label style={{ display: 'inline-flex', alignItems: 'center', gap: '8px', fontSize: '12.5px', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={form.enabled}
                    onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
                  />
                  <span>Enable immediately</span>
                </label>

                <div style={{ display: 'flex', gap: '8px' }}>
                  <button
                    type="button"
                    className="webcare-btn-micro"
                    onClick={() => setIsModalOpen(false)}
                    disabled={saving}
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="webcare-btn webcare-btn-primary"
                    disabled={saving}
                    style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}
                  >
                    {saving ? <Loader2 size={14} className="webcare-spin" /> : <Check size={14} />}
                    <span>Save Search Engine</span>
                  </button>
                </div>
              </div>
            </form>
          </div>
        </div>
      )}

      <ConfirmDialog
        isOpen={deleteTarget !== null}
        title="Remove Custom Search Engine?"
        message={deleteTarget ? `Remove "${deleteTarget.name}" from your custom search engine registry? Requests claiming its User-Agent will revert to standard bot verification.` : ''}
        confirmLabel="Remove"
        variant="danger"
        onConfirm={handleConfirmDelete}
        onClose={() => setDeleteTarget(null)}
      />
    </div>
  );
};
