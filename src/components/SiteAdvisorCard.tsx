import React, { useState, useEffect } from 'react';
import { showConfirm } from '../utils/dialog';
import {
  Sparkles,
  ShieldCheck,
  Sliders,
  CheckCircle2,
  AlertTriangle,
  RotateCcw,
  Loader2,
  Info,
  ChevronRight,
  ExternalLink,
  Layers,
  ShoppingBag,
  FileText,
  Palette,
  Users,
  GraduationCap,
  X,
  Network,
  ChevronDown,
  RefreshCw,
  Search
} from 'lucide-react';

interface SiteAdvisorCardProps {
  apiRequest: (options: { path: string; method?: string; data?: any }) => Promise<any>;
  onSettingsUpdated?: () => void;
}

const extractSurfaceRecKeys = (gRec: any): string[] => {
  const keys: string[] = [];
  if (Array.isArray(gRec?.setting_keys)) {
    gRec.setting_keys.forEach((k: any) => {
      if (typeof k === 'string' && k.trim() !== '') keys.push(k.trim());
    });
  }
  if (typeof gRec?.setting_key === 'string' && gRec.setting_key.trim() !== '') {
    keys.push(gRec.setting_key.trim());
  }
  if (typeof gRec?.target_setting === 'string' && gRec.target_setting.trim() !== '') {
    keys.push(gRec.target_setting.trim());
  }
  return Array.from(new Set(keys));
};

const getSurfaceRecId = (gRec: any, idx: number): string =>
  String(gRec?.id !== undefined && gRec?.id !== null && gRec.id !== '' ? gRec.id : `sg-${idx}`);

const isSurfaceKeyAlreadyActive = (
  settingKey: string,
  recommendations: Record<string, any> | undefined,
  gRec?: any
): boolean => {
  if (gRec?.already_enabled === true || gRec?.enabled === true) {
    return true;
  }
  const rec = recommendations?.[settingKey];
  if (rec) {
    if (rec.state === 'already_protected' || rec.state === 'active_exemption') {
      return true;
    }
    if (rec.current_value === true && (rec.proposed_value === null || rec.proposed_value === undefined)) {
      return true;
    }
    return false;
  }
  return gRec?.current_value === true;
};

export const SiteAdvisorCard: React.FC<SiteAdvisorCardProps> = ({ apiRequest, onSettingsUpdated }) => {
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [applying, setApplying] = useState<boolean>(false);
  const [rollingBack, setRollingBack] = useState<boolean>(false);
  const [modalOpen, setModalOpen] = useState<boolean>(false);
  const [selectedKeys, setSelectedKeys] = useState<{ [key: string]: boolean }>({});
  const [surfaceSelectedIds, setSurfaceSelectedIds] = useState<{ [key: string]: boolean }>({});
  const [notice, setNotice] = useState<{ type: 'success' | 'error' | 'info'; message: string } | null>(null);
  const [surfaceOpen, setSurfaceOpen] = useState<boolean>(false);
  const [surfaceLoading, setSurfaceLoading] = useState<boolean>(false);
  const [surfaceGraph, setSurfaceGraph] = useState<any>(null);
  const [surfaceTab, setSurfaceTab] = useState<'rest' | 'ajax' | 'abilities' | 'mu' | 'cron'>('rest');
  const [surfaceSearch, setSurfaceSearch] = useState<string>('');

  const loadSurfaceGraph = async (forceRefresh = false) => {
    try {
      setSurfaceLoading(true);
      const path = forceRefresh ? '/site-advisor/surface-graph?refresh=1' : '/site-advisor/surface-graph';
      const res = await apiRequest({ path, method: 'GET' });
      if (res && typeof res === 'object' && res.summary) {
        setSurfaceGraph(res);
      }
    } catch (err: any) {
      console.error('Failed to load Site Surface Graph:', err);
    } finally {
      setSurfaceLoading(false);
    }
  };

  const loadAdvisorData = async () => {
    try {
      setLoading(true);
      const res = await apiRequest({ path: '/site-advisor', method: 'GET' });
      if (res && res.profile && res.recommendations) {
        setData(res);

        // Pre-select actionable recommendations by default
        const initialSelections: { [key: string]: boolean } = {};
        Object.entries(res.recommendations).forEach(([key, rec]: [string, any]) => {
          if (
            rec.state === 'recommended_to_enable' ||
            rec.state === 'monitor_first' ||
            rec.state === 'stale_exemption'
          ) {
            initialSelections[key] = true;
          }
        });
        setSelectedKeys(initialSelections);
      }
    } catch (err: any) {
      console.error('Failed to load Site Advisor data:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAdvisorData();
  }, []);

  useEffect(() => {
    const recsMap = data?.recommendations || {};
    const surfaceRecs = Array.isArray(surfaceGraph?.recommendations)
      ? surfaceGraph.recommendations
      : [];
    const nextSelections: { [key: string]: boolean } = {};
    surfaceRecs.forEach((gRec: any, idx: number) => {
      const keys = extractSurfaceRecKeys(gRec);
      const actionable = keys.filter((k) => !isSurfaceKeyAlreadyActive(k, recsMap, gRec));
      if (actionable.length > 0) {
        nextSelections[getSurfaceRecId(gRec, idx)] = true;
      }
    });
    setSurfaceSelectedIds(nextSelections);
  }, [surfaceGraph, data]);

  const applyApprovedPayload = async (
    approvedPayload: { [key: string]: any },
    closeModalOnSuccess = false
  ) => {
    try {
      setApplying(true);
      setNotice(null);

      const res = await apiRequest({
        path: '/site-advisor/apply',
        method: 'POST',
        data: { approved: approvedPayload }
      });

      if (res && res.success) {
        setNotice({ type: 'success', message: res.message });
        if (closeModalOnSuccess) {
          setModalOpen(false);
        }
        loadAdvisorData();
        if (onSettingsUpdated) onSettingsUpdated();
      } else {
        setNotice({ type: 'error', message: res?.message || 'Failed to apply recommendations.' });
        loadAdvisorData();
      }
    } catch (err: any) {
      setNotice({ type: 'error', message: err?.message || 'Network error applying recommendations.' });
    } finally {
      setApplying(false);
    }
  };

  const handleApply = async () => {
    const approvedPayload: { [key: string]: any } = {};
    Object.entries(selectedKeys).forEach(([key, isSelected]) => {
      if (isSelected && data?.recommendations[key]?.proposed_value !== undefined) {
        approvedPayload[key] = data.recommendations[key].proposed_value;
      }
    });
    await applyApprovedPayload(approvedPayload, true);
  };

  const handleApplySurfaceRecommendations = async () => {
    const recsMap = data?.recommendations || {};
    const surfaceRecs = Array.isArray(surfaceGraph?.recommendations)
      ? surfaceGraph.recommendations
      : [];
    const approvedPayload: { [key: string]: any } = {};

    surfaceRecs.forEach((gRec: any, idx: number) => {
      const recId = getSurfaceRecId(gRec, idx);
      if (!surfaceSelectedIds[recId]) {
        return;
      }
      const keys = extractSurfaceRecKeys(gRec);
      keys.forEach((k) => {
        if (isSurfaceKeyAlreadyActive(k, recsMap, gRec)) {
          return;
        }
        const polRec = recsMap[k];
        approvedPayload[k] =
          polRec?.proposed_value !== undefined && polRec?.proposed_value !== null
            ? polRec.proposed_value
            : (gRec?.proposed_value ?? gRec?.target_value ?? true);
      });
    });

    if (Object.keys(approvedPayload).length === 0) {
      return;
    }

    await applyApprovedPayload(approvedPayload, false);
  };

  const handleRollback = async () => {
    const confirmed = await showConfirm({
      title: 'Rollback Site Advisor',
      message: 'Are you sure you want to rollback Site Advisor changes to your previous baseline configuration?',
      confirmLabel: 'Rollback Baseline',
      variant: 'warning',
    });
    if (!confirmed) {
      return;
    }

    try {
      setRollingBack(true);
      setNotice(null);

      const res = await apiRequest({
        path: '/site-advisor/rollback',
        method: 'POST'
      });

      if (res && res.success) {
        setNotice({ type: 'success', message: res.message });
        loadAdvisorData();
        if (onSettingsUpdated) onSettingsUpdated();
      } else {
        setNotice({ type: 'error', message: res?.message || 'Failed to rollback settings.' });
      }
    } catch (err: any) {
      setNotice({ type: 'error', message: err?.message || 'Network error executing rollback.' });
    } finally {
      setRollingBack(false);
    }
  };

  if (loading && !data) {
    return (
      <div className="webcare-firewall-card" style={{ padding: '20px', marginBottom: '20px', textAlign: 'center' }}>
        <Loader2 size={24} className="webcare-spin-icon" style={{ margin: '0 auto 8px auto', color: '#4f46e5' }} />
        <span style={{ fontSize: '13px', color: '#64748b' }}>Analyzing site architecture &amp; firewall policies...</span>
      </div>
    );
  }

  if (!data) return null;

  const { profile, metrics, recommendations, snapshot } = data;
  const capabilities = profile?.capabilities || {};
  const theme = profile?.theme || {};

  const actionableRecs = Object.entries(recommendations).filter(([_, rec]: [string, any]) =>
    rec.state === 'recommended_to_enable' ||
    rec.state === 'monitor_first' ||
    rec.state === 'stale_exemption' ||
    rec.state === 'compatibility_review' ||
    rec.state === 'needs_configuration'
  );

  return (
    <div className="webcare-site-advisor-card">
      {/* Top Banner & Title */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '16px', marginBottom: '16px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          <div
            style={{
              width: '40px',
              height: '40px',
              borderRadius: '10px',
              background: 'linear-gradient(135deg, #4f46e5 0%, #7c3aed 100%)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#ffffff',
              boxShadow: '0 2px 8px rgba(79, 70, 229, 0.25)'
            }}
          >
            <Sparkles size={20} />
          </div>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <h3 className="webcare-site-advisor-title">
                Smart Site Advisor &amp; Stack Archetype Intelligence
              </h3>
              <span className="webcare-site-advisor-pill-local">
                Local Telemetry
              </span>
            </div>
            <p className="webcare-site-advisor-desc">
              Context-aware security recommendations tailored to your detected theme, active plugin stack, and proxy architecture.
            </p>
          </div>
        </div>

        {/* Primary Action Buttons */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          {snapshot && (
            <button
              type="button"
              className="webcare-site-advisor-undo-btn"
              onClick={handleRollback}
              disabled={rollingBack}
              title={`Revert to baseline snapshot saved at ${snapshot.created_at}`}
            >
              {rollingBack ? <Loader2 size={13} className="webcare-spin-icon" /> : <RotateCcw size={13} />}
              {rollingBack ? 'Reverting...' : 'Undo Advisor Baseline'}
            </button>
          )}

          <button
            type="button"
            className="webcare-btn webcare-btn-primary"
            onClick={() => setModalOpen(true)}
            style={{
              fontSize: '12px',
              padding: '7px 16px',
              borderRadius: '6px',
              background: '#4f46e5',
              color: '#ffffff',
              border: 'none',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px',
              fontWeight: 600,
              boxShadow: '0 2px 6px rgba(79, 70, 229, 0.2)'
            }}
          >
            <Sliders size={13} />
            Review Recommendations ({metrics.recommended_count + metrics.stale_count + metrics.monitor_count})
          </button>
        </div>
      </div>

      {notice && (
        <div
          style={{
            padding: '10px 14px',
            borderRadius: '8px',
            marginBottom: '14px',
            fontSize: '12px',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '8px',
            background: notice.type === 'success' ? '#ecfdf5' : '#fef2f2',
            color: notice.type === 'success' ? '#065f46' : '#991b1b',
            border: `1px solid ${notice.type === 'success' ? '#a7f3d0' : '#fecaca'}`
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            {notice.type === 'success' ? <CheckCircle2 size={15} /> : <AlertTriangle size={15} />}
            <span>{notice.message}</span>
          </div>
          <button
            type="button"
            onClick={() => setNotice(null)}
            style={{
              background: 'transparent',
              border: 'none',
              cursor: 'pointer',
              color: 'inherit',
              padding: '2px',
              display: 'flex',
              alignItems: 'center',
              opacity: 0.7
            }}
            title="Dismiss notice"
          >
            <X size={14} />
          </button>
        </div>
      )}

      {/* Stack Archetype & Capability Badges */}
      <div className="webcare-site-advisor-stack-strip">
        <span className="webcare-site-advisor-stack-label">
          Detected Stack:
        </span>

        {/* Theme badge */}
        <span className="webcare-site-advisor-theme-badge">
          <Palette size={13} color="#6366f1" />
          {theme.name || 'Theme'}
          <span style={{ fontSize: '10px', opacity: 0.8, fontWeight: 500 }}>({theme.vendor_label || 'WP Directory'})</span>
        </span>

        {/* Capabilities */}
        {capabilities.commerce?.detected && (
          <span className="webcare-badge-pill webcare-badge-success" style={{ display: 'inline-flex', alignItems: 'center', gap: '5px' }}>
            <ShoppingBag size={13} /> E-Commerce Active
          </span>
        )}

        {capabilities.forms?.detected && (
          <span className="webcare-badge-pill webcare-badge-success" style={{ display: 'inline-flex', alignItems: 'center', gap: '5px' }}>
            <FileText size={13} /> Form System
          </span>
        )}

        {capabilities.builder?.detected && (
          <span className="webcare-badge-pill webcare-badge-info" style={{ display: 'inline-flex', alignItems: 'center', gap: '5px' }}>
            <Layers size={13} /> Visual Builder
          </span>
        )}

        {capabilities.membership?.detected && (
          <span className="webcare-badge-pill webcare-badge-purple" style={{ display: 'inline-flex', alignItems: 'center', gap: '5px' }}>
            <Users size={13} /> Membership
          </span>
        )}

        {capabilities.lms?.detected && (
          <span className="webcare-badge-pill webcare-badge-warning" style={{ display: 'inline-flex', alignItems: 'center', gap: '5px' }}>
            <GraduationCap size={13} /> LMS / Education
          </span>
        )}

        {(() => {
          const raw = data?.archetypes;
          const list: string[] = Array.isArray(raw)
            ? raw.map((a: any) => (typeof a === 'string' ? a : (a?.label || a?.id || ''))).filter(Boolean)
            : [
                ...(raw?.primary ? [String(raw.primary)] : []),
                ...(Array.isArray(raw?.secondary) ? raw.secondary.map(String) : []),
              ];
          return list.map((label) => (
            <span key={label} className="webcare-badge-pill webcare-badge-info" style={{ display: 'inline-flex', alignItems: 'center', gap: '4px', textTransform: 'capitalize' }}>
              <Network size={12} /> {label.replace(/_/g, ' ')}
            </span>
          ));
        })()}
      </div>

      {/* Metric Counters Strip */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(140px, 1fr))', gap: '10px' }}>
        <div className="webcare-site-advisor-metric-card">
          <span className="webcare-site-advisor-metric-label">Active Protections</span>
          <span style={{ fontSize: '16px', fontWeight: 700, color: '#10b981' }}>{metrics.protected_count} Enabled</span>
        </div>

        <div className="webcare-site-advisor-metric-card">
          <span className="webcare-site-advisor-metric-label">Recommended</span>
          <span style={{ fontSize: '16px', fontWeight: 700, color: metrics.recommended_count > 0 ? '#6366f1' : 'var(--webcare-text-muted, #64748b)' }}>
            {metrics.recommended_count} Rules
          </span>
        </div>

        <div className="webcare-site-advisor-metric-card">
          <span className="webcare-site-advisor-metric-label">Monitor Mode</span>
          <span style={{ fontSize: '16px', fontWeight: 700, color: '#0284c7' }}>{metrics.monitor_count} Policies</span>
        </div>

        <div className="webcare-site-advisor-metric-card">
          <span className="webcare-site-advisor-metric-label">Active Exemptions</span>
          <span style={{ fontSize: '16px', fontWeight: 700, color: 'var(--webcare-text-secondary, #475569)' }}>{metrics.exemption_count} Mode</span>
        </div>

        {metrics.stale_count > 0 && (
          <div className="webcare-site-advisor-metric-stale">
            <span style={{ fontSize: '11px', color: '#f59e0b', display: 'block' }}>Stale Exemptions</span>
            <span style={{ fontSize: '16px', fontWeight: 700, color: '#f59e0b' }}>{metrics.stale_count} Removable</span>
          </div>
        )}
      </div>

      {/* Collapsible Site Function & Attack-Surface Graph Cockpit */}
      <div className="webcare-waf-forensic-accordion" style={{ marginTop: '14px', borderRadius: '10px', overflow: 'hidden' }}>
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '12px 16px',
            gap: '12px',
            flexWrap: 'wrap',
          }}
        >
          <button
            type="button"
            onClick={() => {
              const next = !surfaceOpen;
              setSurfaceOpen(next);
              if (next && !surfaceGraph && !surfaceLoading) {
                loadSurfaceGraph(false);
              }
            }}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '8px',
              background: 'transparent',
              border: 'none',
              padding: 0,
              cursor: 'pointer',
              color: 'var(--webcare-text-main)',
              fontWeight: 700,
              fontSize: '13.5px',
            }}
          >
            {surfaceOpen ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
            <Network size={15} color="#6366f1" />
            <span>Site Function &amp; Attack-Surface Graph</span>
            {data?.surface_graph_summary && (
              <span className="webcare-badge-pill webcare-badge-neutral" style={{ fontSize: '11px' }}>
                {data.surface_graph_summary.rest_routes_total ?? data.surface_graph_summary.rest_routes_count ?? 0} REST • {data.surface_graph_summary.ajax_actions_total ?? data.surface_graph_summary.ajax_actions_count ?? 0} AJAX • {data.surface_graph_summary.wp_abilities_count ?? 0} Abilities
              </span>
            )}
          </button>

          {surfaceOpen && (
            <button
              type="button"
              className="webcare-btn-micro"
              onClick={() => loadSurfaceGraph(true)}
              disabled={surfaceLoading}
            >
              {surfaceLoading ? <Loader2 size={13} className="webcare-spin-icon" /> : <RefreshCw size={13} />}
              <span style={{ marginLeft: '5px' }}>{surfaceLoading ? 'Scanning...' : 'Rescan Surface Graph'}</span>
            </button>
          )}
        </div>

        {surfaceOpen && (
          <div className="webcare-firewall-section-group" style={{ padding: '16px', display: 'flex', flexDirection: 'column', gap: '14px' }}>
            {surfaceLoading && !surfaceGraph ? (
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', padding: '16px', color: 'var(--webcare-text-muted)' }}>
                <Loader2 size={16} className="webcare-spin-icon" />
                <span style={{ fontSize: '13px' }}>Building live WordPress attack-surface graph...</span>
              </div>
            ) : surfaceGraph ? (
              <>
                {/* 8-Tile Summary KPI Strip */}
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(145px, 1fr))', gap: '10px' }}>
                  {[
                    { label: 'REST Routes', value: `${surfaceGraph.summary?.rest_routes_total ?? surfaceGraph.summary?.rest_routes_count ?? 0}`, sub: `${surfaceGraph.summary?.public_rest_mutations_count ?? 0} public mutations` },
                    { label: 'AJAX Actions', value: `${surfaceGraph.summary?.ajax_actions_total ?? surfaceGraph.summary?.ajax_actions_count ?? 0}`, sub: `${surfaceGraph.summary?.ajax_nopriv_count ?? 0} nopriv` },
                    { label: 'WP 7.0 Abilities', value: `${surfaceGraph.summary?.wp_abilities_count ?? 0}`, sub: 'Abilities API' },
                    { label: 'Shortcodes', value: `${surfaceGraph.summary?.shortcodes_count ?? 0}`, sub: 'Registered tags' },
                    { label: 'Custom Post Types', value: `${surfaceGraph.summary?.post_types_count ?? 0}`, sub: 'Public & private' },
                    { label: 'Cron Hooks', value: `${surfaceGraph.summary?.cron_hooks_count ?? 0}`, sub: 'Scheduled jobs' },
                    { label: 'MU-Plugins', value: `${surfaceGraph.summary?.mu_plugins_count ?? 0}`, sub: 'Early-boot files' },
                    { label: 'Drop-Ins', value: `${surfaceGraph.summary?.dropins_count ?? 0}`, sub: 'Cache / DB hooks' },
                  ].map((tile) => (
                    <div key={tile.label} className="webcare-firewall-rule-card" style={{ padding: '10px 12px' }}>
                      <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted)', fontWeight: 600 }}>{tile.label}</div>
                      <div style={{ fontSize: '17px', fontWeight: 800, color: 'var(--webcare-text-main)', marginTop: '2px' }}>{tile.value}</div>
                      <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted)' }}>{tile.sub}</div>
                    </div>
                  ))}
                </div>

                {/* Filterable Surface Tabs + Search */}
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
                  <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                    {[
                      { id: 'rest', label: 'Public REST Mutations' },
                      { id: 'ajax', label: 'Unauth AJAX (nopriv)' },
                      { id: 'abilities', label: 'WP 7.0 Abilities' },
                      { id: 'mu', label: 'MU-Plugins & Drop-Ins' },
                      { id: 'cron', label: 'Cron Hooks' },
                    ].map((t) => (
                      <button
                        key={t.id}
                        type="button"
                        className={`webcare-findings-subtab-btn ${surfaceTab === t.id ? 'is-active' : ''}`}
                        onClick={() => setSurfaceTab(t.id as any)}
                      >
                        {t.label}
                      </button>
                    ))}
                  </div>
                  <div style={{ position: 'relative', minWidth: '210px' }}>
                    <Search size={13} style={{ position: 'absolute', left: '10px', top: '50%', transform: 'translateY(-50%)', color: 'var(--webcare-text-muted)' }} />
                    <input
                      type="text"
                      className="webcare-input"
                      placeholder="Filter routes, plugins, hooks..."
                      value={surfaceSearch}
                      onChange={(e) => setSurfaceSearch(e.target.value)}
                      style={{ paddingLeft: '30px', fontSize: '12px', height: '32px' }}
                    />
                  </div>
                </div>

                {/* Surface Inventory Table */}
                <div className="webcare-waf-table-card" style={{ maxHeight: '280px', overflowY: 'auto' }}>
                  <table className="webcare-table">
                    <thead>
                      <tr>
                        <th>Endpoint / Identifier</th>
                        <th>Backing Plugin / File</th>
                        <th>Risk</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(() => {
                        const q = surfaceSearch.trim().toLowerCase();
                        let rows: Array<{ name: string; source: string; risk: string }> = [];
                        if (surfaceTab === 'rest') {
                          rows = (surfaceGraph.rest_routes || [])
                            .filter((r: any) => r.is_public_mutation)
                            .map((r: any) => ({
                              name: `${(r.methods || ['POST']).join(',')} ${r.route}`,
                              source: r.plugin || r.file || 'WordPress Core',
                              risk: 'elevated',
                            }));
                        } else if (surfaceTab === 'ajax') {
                          rows = (surfaceGraph.ajax_actions || [])
                            .filter((a: any) => a.nopriv)
                            .map((a: any) => ({
                              name: `wp_ajax_nopriv_${a.action}`,
                              source: a.plugin || a.file || 'Unknown',
                              risk: 'moderate',
                            }));
                        } else if (surfaceTab === 'abilities') {
                          rows = (surfaceGraph.wp_abilities || []).map((ab: any) => ({
                            name: ab.name || ab.id || 'ability',
                            source: ab.plugin || ab.category || 'WordPress 7.0',
                            risk: ab.readonly ? 'low' : 'moderate',
                          }));
                        } else if (surfaceTab === 'mu') {
                          const muRaw = surfaceGraph.mu_and_dropins;
                          if (Array.isArray(muRaw)) {
                            rows = muRaw.map((m: any) => ({
                              name: `${m.name || m.file} (${m.type || 'mu-plugin'})`,
                              source: m.file || 'wp-content',
                              risk: 'moderate',
                            }));
                          } else if (muRaw && typeof muRaw === 'object') {
                            const muList = Array.isArray(muRaw.mu_plugins)
                              ? muRaw.mu_plugins.map((f: string) => ({
                                  name: `${f} (mu-plugin)`,
                                  source: `wp-content/mu-plugins/${f}`,
                                  risk: 'moderate',
                                }))
                              : [];
                            const dropinList = Array.isArray(muRaw.dropins)
                              ? muRaw.dropins.map((f: string) => ({
                                  name: `${f} (drop-in)`,
                                  source: `wp-content/${f}`,
                                  risk: 'moderate',
                                }))
                              : [];
                            rows = [...muList, ...dropinList];
                          }
                        } else if (surfaceTab === 'cron') {
                          rows = (surfaceGraph.cron_hooks || []).map((c: any) => ({
                            name: `${c.hook} (${c.schedule || 'single'})`,
                            source: c.plugin || 'WordPress',
                            risk: 'low',
                          }));
                        }
                        const filtered = rows.filter((r) => !q || r.name.toLowerCase().includes(q) || r.source.toLowerCase().includes(q));
                        if (filtered.length === 0) {
                          return (
                            <tr>
                              <td colSpan={3} style={{ textAlign: 'center', color: 'var(--webcare-text-muted)', padding: '18px' }}>
                                No matching items in this surface category.
                              </td>
                            </tr>
                          );
                        }
                        return filtered.slice(0, 100).map((r, idx) => (
                          <tr key={`${r.name}-${idx}`}>
                            <td style={{ fontFamily: 'monospace', fontSize: '12px' }}>{r.name}</td>
                            <td style={{ fontSize: '12px', color: 'var(--webcare-text-muted)' }}>{r.source}</td>
                            <td>
                              <span className={`webcare-badge-pill ${r.risk === 'elevated' ? 'webcare-badge-warning' : r.risk === 'moderate' ? 'webcare-badge-info' : 'webcare-badge-success'}`}>
                                {r.risk}
                              </span>
                            </td>
                          </tr>
                        ));
                      })()}
                    </tbody>
                  </table>
                </div>

                {/* Graph Recommendations + Pulse Auto-Rollback Action Bar */}
                {Array.isArray(surfaceGraph.recommendations) && surfaceGraph.recommendations.length > 0 && (() => {
                  const surfaceRecs = surfaceGraph.recommendations as any[];
                  const enrichedRecs = surfaceRecs.map((gRec: any, idx: number) => {
                    const recId = getSurfaceRecId(gRec, idx);
                    const keys = extractSurfaceRecKeys(gRec);
                    const actionableKeys = keys.filter((k) => !isSurfaceKeyAlreadyActive(k, recommendations, gRec));
                    return {
                      gRec,
                      idx,
                      recId,
                      keys,
                      actionableKeys,
                      isActionable: actionableKeys.length > 0,
                      isAlreadyActive: keys.length > 0 && actionableKeys.length === 0,
                      isInformational: keys.length === 0,
                    };
                  });
                  const actionableSurfaceRecs = enrichedRecs.filter((item) => item.isActionable);
                  const selectedSurfaceCount = actionableSurfaceRecs.filter((item) => !!surfaceSelectedIds[item.recId]).length;

                  return (
                    <div className="webcare-firewall-rule-card" style={{ padding: '14px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '10px' }}>
                        <strong style={{ fontSize: '13px', color: 'var(--webcare-text-main)' }}>
                          Surface Graph Hardening Recommendations ({surfaceRecs.length})
                        </strong>
                        <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
                          {actionableSurfaceRecs.length > 0 ? (
                            <button
                              type="button"
                              className="webcare-firewall-rule-save-btn"
                              onClick={handleApplySurfaceRecommendations}
                              disabled={applying || selectedSurfaceCount === 0}
                            >
                              {applying ? 'Applying...' : 'Apply Selected Safely (Pulse Auto-Rollback)'}
                            </button>
                          ) : (
                            <span className="webcare-badge-pill webcare-badge-clean">
                              <CheckCircle2 size={13} />
                              All recommended policies active
                            </span>
                          )}
                          {snapshot && (
                            <button
                              type="button"
                              className="webcare-btn-micro"
                              onClick={handleRollback}
                              disabled={rollingBack}
                            >
                              {rollingBack ? 'Rolling Back...' : 'Undo / Rollback Last Apply'}
                            </button>
                          )}
                        </div>
                      </div>
                      {enrichedRecs.map(({ gRec, idx, recId, isActionable, isAlreadyActive, isInformational }) => {
                        const sev = String(gRec.severity || gRec.priority || 'info').toLowerCase();
                        const sevClass =
                          sev === 'critical'
                            ? 'webcare-badge-critical'
                            : sev === 'high'
                              ? 'webcare-badge-warning'
                              : 'webcare-badge-info';
                        const checkboxId = `sg-rec-${recId}-${idx}`;

                        return (
                          <div key={recId} style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', fontSize: '12.5px' }}>
                            {isActionable && (
                              <input
                                type="checkbox"
                                id={checkboxId}
                                checked={!!surfaceSelectedIds[recId]}
                                onChange={(e) =>
                                  setSurfaceSelectedIds((prev) => ({
                                    ...prev,
                                    [recId]: e.target.checked,
                                  }))
                                }
                                style={{ marginTop: '3px', cursor: 'pointer', accentColor: '#4f46e5' }}
                              />
                            )}
                            <span className={`webcare-badge-pill ${sevClass}`}>
                              {sev}
                            </span>
                            <div style={{ flex: 1 }}>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' }}>
                                {isActionable ? (
                                  <label
                                    htmlFor={checkboxId}
                                    style={{ fontWeight: 700, color: 'var(--webcare-text-main)', cursor: 'pointer' }}
                                  >
                                    {gRec.title}
                                  </label>
                                ) : (
                                  <span style={{ fontWeight: 700, color: 'var(--webcare-text-main)' }}>{gRec.title}</span>
                                )}
                                {isAlreadyActive && (
                                  <span className="webcare-badge-pill webcare-badge-clean">
                                    Active
                                  </span>
                                )}
                                {isInformational && (
                                  <span className="webcare-badge-pill webcare-badge-neutral">
                                    Advisory
                                  </span>
                                )}
                              </div>
                              <div style={{ color: 'var(--webcare-text-muted)', marginTop: '2px' }}>
                                {gRec.description || gRec.reason}
                              </div>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  );
                })()}
              </>
            ) : null}
          </div>
        )}
      </div>

      {/* Review Recommendations Diff Modal */}
      {modalOpen && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(9, 13, 22, 0.75)',
            backdropFilter: 'blur(4px)',
            zIndex: 99999,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            padding: '20px'
          }}
        >
          <div className="webcare-site-advisor-modal">
            {/* Modal Header */}
            <div className="webcare-site-advisor-modal-header">
              <div>
                <h3 className="webcare-site-advisor-title">
                  Site Advisor Security Policy Review
                </h3>
                <span className="webcare-site-advisor-desc">
                  Review and customize recommended adjustments. A reversible configuration snapshot is automatically generated.
                </span>
              </div>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                style={{
                  background: 'none',
                  border: 'none',
                  cursor: 'pointer',
                  color: 'var(--webcare-text-muted, #64748b)',
                  padding: '4px'
                }}
              >
                <X size={18} />
              </button>
            </div>

            {/* Modal Body: Recommendations List */}
            <div style={{ padding: '20px 24px', overflowY: 'auto', flex: 1, display: 'flex', flexDirection: 'column', gap: '14px' }}>
              {actionableRecs.length === 0 ? (
                <div style={{ textAlign: 'center', padding: '40px 20px', color: '#10b981' }}>
                  <ShieldCheck size={48} style={{ margin: '0 auto 12px auto' }} />
                  <h4 style={{ margin: '0 0 6px 0', fontSize: '16px' }}>All Security Protections Aligned!</h4>
                  <p style={{ margin: 0, fontSize: '13px', color: 'var(--webcare-text-muted, #64748b)' }}>
                    Your current firewall configuration perfectly matches your active theme and plugin stack. No adjustments needed.
                  </p>
                </div>
              ) : (
                actionableRecs.map(([key, rec]: [string, any]) => {
                  const isChecked = !!selectedKeys[key];
                  const isStale = rec.state === 'stale_exemption';
                  const isExemption = rec.type === 'compatibility_exemption';

                  return (
                    <div
                      key={key}
                      className="webcare-site-advisor-rec-item"
                      style={{
                        border: isStale ? '1px solid rgba(249, 115, 22, 0.4)' : (isExemption ? '1px solid var(--webcare-border, rgba(255,255,255,0.08))' : '1px solid rgba(99, 102, 241, 0.4)'),
                        background: isStale ? 'rgba(249, 115, 22, 0.08)' : undefined
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={isChecked}
                        onChange={(e) => setSelectedKeys({ ...selectedKeys, [key]: e.target.checked })}
                        style={{ marginTop: '3px', cursor: 'pointer' }}
                        id={`rec-${key}`}
                      />
                      <div style={{ flex: 1 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap', marginBottom: '4px' }}>
                          <label
                            htmlFor={`rec-${key}`}
                            style={{ fontSize: '13px', fontWeight: 700, color: 'var(--webcare-text-primary, #0f172a)', cursor: 'pointer' }}
                          >
                            {rec.title}
                          </label>

                          {/* State pill */}
                          {isStale && (
                            <span className="webcare-badge-pill webcare-badge-warning">
                              Stale Exemption (Recommend Disable)
                            </span>
                          )}
                          {rec.state === 'recommended_to_enable' && (
                            <span className="webcare-badge-pill webcare-badge-success">
                              Recommended to Enable
                            </span>
                          )}
                          {rec.state === 'monitor_first' && (
                            <span className="webcare-badge-pill webcare-badge-info">
                              Monitor Mode First
                            </span>
                          )}
                          {rec.state === 'compatibility_review' && (
                            <span className="webcare-badge-pill webcare-badge-neutral">
                              Compatibility Exemption
                            </span>
                          )}
                        </div>

                        <p style={{ margin: '0 0 6px 0', fontSize: '12px', color: 'var(--webcare-text-secondary, #475569)', lineHeight: 1.4 }}>
                          {rec.description}
                        </p>

                        <div className="webcare-site-advisor-rec-justification">
                          <strong style={{ color: 'var(--webcare-text-primary, #0f172a)' }}>Technical Justification:</strong> {rec.notes || rec.security_benefit}
                        </div>
                      </div>
                    </div>
                  );
                })
              )}
            </div>

            {/* Modal Footer */}
            <div className="webcare-site-advisor-modal-footer">
              <span style={{ fontSize: '12px', color: 'var(--webcare-text-muted, #64748b)' }}>
                All changes create an instant, conflict-aware rollback snapshot.
              </span>
              <div style={{ display: 'flex', gap: '10px' }}>
                <button
                  type="button"
                  className="webcare-site-advisor-undo-btn"
                  onClick={() => setModalOpen(false)}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="webcare-btn webcare-btn-primary"
                  onClick={handleApply}
                  disabled={applying || Object.values(selectedKeys).filter(Boolean).length === 0}
                  style={{
                    fontSize: '12px',
                    padding: '7px 16px',
                    borderRadius: '6px',
                    background: '#4f46e5',
                    color: '#ffffff',
                    border: 'none',
                    fontWeight: 600,
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '6px'
                  }}
                >
                  {applying ? <Loader2 size={13} className="webcare-spin-icon" /> : <CheckCircle2 size={13} />}
                  {applying ? 'Applying Changes...' : `Apply Selected (${Object.values(selectedKeys).filter(Boolean).length})`}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
