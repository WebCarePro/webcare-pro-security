import React, { useState, useEffect } from 'react';
import { __ } from '@wordpress/i18n';
import { settingsPatch } from '../utils/settingsDraft';
import { useDialogFocus } from '../hooks/useDialogFocus';
import { confirmAction } from './ui/ConfirmModal';
import {
  X,
  SlidersHorizontal,
  Sliders,
  Clock,
  ShieldCheck,
  CheckCircle2,
  AlertTriangle,
  Zap,
  Server,
  Filter,
  Database,
  Save,
  Play,
  RotateCcw,
  Info,
  HelpCircle,
  FolderTree,
  Cpu,
  Layers,
  Lock,
  Check,
  Loader2,
  Gauge,
  Sparkles,
  Workflow,
  Terminal,
  ShoppingBag,
  Rocket,
  Globe
} from 'lucide-react';
import { PrivacyControlCard } from './PrivacyControlCard';

export interface ScanOptionsModalProps {
  isOpen: boolean;
  onClose: () => void;
  apiRequest: (options: { path: string; method?: string; data?: any; signal?: AbortSignal }) => Promise<any>;
  onStartScan?: (target?: 'plugins_themes' | 'full' | 'custom', options?: Record<string, boolean>) => Promise<void>;
  showGlobalToast?: (type: 'success' | 'error' | 'info', message: string) => void;
  isScanning?: boolean;
}

interface ScanSettingsState {
  // Performance & Visitor Safety
  scan_batch_size: number;
  scan_memory_safety_envelope: string;
  scan_adaptive_throttling: boolean;
  scan_batch_delay_ms: number;
  memory_limit_override: string;
  max_file_size_kb: number;
  scan_uploads_mode: string;
  scan_nist_cve_audit_enabled: boolean;

  // Scheduled Scans & Automation
  schedule_enabled: boolean;
  schedule_frequency: string;
  schedule_time: string;
  schedule_scan_type: string;
  scan_execution_strategy: string;

  // Exclusions & Traversal
  excluded_paths: string;
  scan_ignore_cache_folder: boolean;
  scan_excluded_tables: string;
  scan_db_batch_size: number;
  scan_symlink_policy: string;
  scan_skip_vcs: boolean;
  scan_skip_vendor: boolean;
  scan_skip_cache: boolean;

  // Developer & Staging
  scan_dry_run_mode: boolean;
  scan_profiling_enabled: boolean;
}

export const CACHE_FOLDER_EXCLUSIONS: string[] = [
  'wp-content/cache/*',
  'wp-content/litespeed/*',
  'wp-content/w3tc-cache/*',
  'wp-content/wfcache/*',
  'wp-content/et-cache/*',
  'wp-content/wpo-cache/*',
  'wp-content/breeze/*',
  'wp-content/wp-rocket/*',
  'wp-content/autoptimize/*',
  'wp-content/sg-cachepress/*',
  'wp-content/siteground-cache/*',
  'wp-content/hummingbird-assets/*',
  'wp-content/fast-velocity-minify/*',
  'wp-content/borlabs-cookie/*',
  'wp-content/wp-fastest-cache/*',
  'wp-content/supercache/*',
  'wp-content/comet-cache/*',
  'wp-content/upgrade/*',
  'wp-content/uploads/webcare-pro-security/*',
  'wp-content/uploads/updraft/*',
  'node_modules/*',
  'vendor/*',
];

const DEFAULT_EXCLUDED_PATHS = [
  '.git/*',
  '.svn/*',
  '.hg/*',
  '.vault/*',
  '.backups/*',
  '.logs/*',
  '*.log',
  '*.tar.gz',
  '*.zip',
].join('\n');

const DEFAULT_SCAN_SETTINGS: ScanSettingsState = {
  scan_batch_size: 50,
  scan_memory_safety_envelope: 'balanced',
  scan_adaptive_throttling: true,
  scan_batch_delay_ms: 0,
  memory_limit_override: '512M',
  max_file_size_kb: 2024,
  scan_uploads_mode: 'deep_raster',
  scan_nist_cve_audit_enabled: true,

  schedule_enabled: false,
  schedule_frequency: 'daily',
  schedule_time: '02:00',
  schedule_scan_type: 'plugins_themes',
  scan_execution_strategy: 'ajax_client',

  excluded_paths: DEFAULT_EXCLUDED_PATHS,
  scan_ignore_cache_folder: false,
  scan_excluded_tables: 'wp_actionscheduler_logs\nwp_redirection_logs\n*_wfhits',
  scan_db_batch_size: 500,
  scan_symlink_policy: 'ignore',
  scan_skip_vcs: true,
  scan_skip_vendor: true,
  scan_skip_cache: false,

  scan_dry_run_mode: false,
  scan_profiling_enabled: false,
};

export const ScanOptionsModal: React.FC<ScanOptionsModalProps> = ({
  isOpen,
  onClose,
  apiRequest,
  onStartScan,
  showGlobalToast,
  isScanning = false,
}) => {
  const [activeTab, setActiveTab] = useState<'performance' | 'schedule' | 'exclusions' | 'outbound' | 'developer'>('performance');
  const [settings, setSettings] = useState<ScanSettingsState>(DEFAULT_SCAN_SETTINGS);
  const [privacySettings, setPrivacySettings] = useState<Record<string, boolean>>({});
  const [baseline, setBaseline] = useState<ScanSettingsState | null>(null);
  const [privacyBaseline, setPrivacyBaseline] = useState<Record<string, boolean>>({});
  const [revision, setRevision] = useState<number | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState<boolean>(true);
  const [saving, setSaving] = useState<boolean>(false);
  const [startingScan, setStartingScan] = useState<boolean>(false);
  const [scheduleTimeInfo, setScheduleTimeInfo] = useState<{ timezone?: string; current_wp_time?: string } | null>(null);
  const [activePreset, setActivePreset] = useState<'recommended' | 'shared_woocommerce' | 'turbo_vps' | 'custom'>('recommended');
  const [serverMemoryLimit, setServerMemoryLimit] = useState<string>(__('Unknown', 'webcare-pro-security'));
  const optionsPatch = baseline ? settingsPatch(baseline, settings) : {};
  const editedPrivacy = Object.keys(privacySettings).length > 0;

  const close = async () => {
    if (saving || startingScan) return;
    if (editedPrivacy || Object.keys(optionsPatch).length) {
      const answer = await confirmAction({
        title: __('Discard changes?', 'webcare-pro-security'),
        message: __('Unsaved scan options and privacy choices will be lost.', 'webcare-pro-security'),
        confirmLabel: __('Discard changes', 'webcare-pro-security'),
        variant: 'warning',
      });
      if (!answer) return;
    }
    onClose();
  };
  const dialog = useDialogFocus(isOpen, close, saving || startingScan);

  // Load settings on open
  useEffect(() => {
    if (!isOpen) return;

    const controller = new AbortController();
    setLoading(true);
    setError('');
    setBaseline(null);
    setRevision(null);
    setPrivacySettings({});
    apiRequest({ path: '/webcare-pro-security/v1/settings', signal: controller.signal })
      .then((res: any) => {
        if (controller.signal.aborted) return;
        if (res?.success === true && Number.isSafeInteger(res.revision) && res.revision >= 0
            && res.settings && typeof res.settings.schedule_enabled === 'boolean') {
          const s = res.settings;
          const loaded: ScanSettingsState = {
            scan_batch_size: parseInt(s.scan_batch_size) || DEFAULT_SCAN_SETTINGS.scan_batch_size,
            scan_memory_safety_envelope: s.scan_memory_safety_envelope || DEFAULT_SCAN_SETTINGS.scan_memory_safety_envelope,
            scan_adaptive_throttling: s.scan_adaptive_throttling !== false,
            scan_batch_delay_ms: s.scan_batch_delay_ms !== undefined ? parseInt(s.scan_batch_delay_ms) : DEFAULT_SCAN_SETTINGS.scan_batch_delay_ms,
            memory_limit_override: s.memory_limit_override || DEFAULT_SCAN_SETTINGS.memory_limit_override,
            max_file_size_kb: parseInt(s.max_file_size_kb) || DEFAULT_SCAN_SETTINGS.max_file_size_kb,
            scan_uploads_mode: s.scan_uploads_mode || DEFAULT_SCAN_SETTINGS.scan_uploads_mode,
            scan_nist_cve_audit_enabled: s.scan_nist_cve_audit_enabled !== undefined ? Boolean(s.scan_nist_cve_audit_enabled) : true,

            schedule_enabled: Boolean(s.schedule_enabled),
            schedule_frequency: s.schedule_frequency || DEFAULT_SCAN_SETTINGS.schedule_frequency,
            schedule_time: s.schedule_time || DEFAULT_SCAN_SETTINGS.schedule_time,
            schedule_scan_type: s.schedule_scan_type || DEFAULT_SCAN_SETTINGS.schedule_scan_type,
            scan_execution_strategy: s.scan_execution_strategy || DEFAULT_SCAN_SETTINGS.scan_execution_strategy,

            excluded_paths: s.excluded_paths !== undefined ? s.excluded_paths : DEFAULT_SCAN_SETTINGS.excluded_paths,
            scan_ignore_cache_folder: s.scan_ignore_cache_folder !== undefined ? Boolean(s.scan_ignore_cache_folder) : false,
            scan_excluded_tables: s.scan_excluded_tables !== undefined ? s.scan_excluded_tables : DEFAULT_SCAN_SETTINGS.scan_excluded_tables,
            scan_db_batch_size: parseInt(s.scan_db_batch_size) || DEFAULT_SCAN_SETTINGS.scan_db_batch_size,
            scan_symlink_policy: s.scan_symlink_policy || DEFAULT_SCAN_SETTINGS.scan_symlink_policy,
            scan_skip_vcs: s.scan_skip_vcs !== false,
            scan_skip_vendor: s.scan_skip_vendor !== false,
            scan_skip_cache: s.scan_skip_cache !== undefined ? Boolean(s.scan_skip_cache) : false,

            scan_dry_run_mode: Boolean(s.scan_dry_run_mode),
            scan_profiling_enabled: Boolean(s.scan_profiling_enabled),
          };

          setSettings(loaded);
          setBaseline(loaded);
          setRevision(res.revision);
          setPrivacyBaseline(Object.fromEntries(Object.entries(s)
            .filter(([key, val]) => key.startsWith('privacy_') && typeof val === 'boolean')) as Record<string, boolean>);
          detectPreset(loaded);
          setScheduleTimeInfo(res.schedule_time ?? null);
          if (res.server_environment?.memory_limit) setServerMemoryLimit(res.server_environment.memory_limit);
        } else {
          throw Error('Incomplete settings');
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) setError(__('Scan options could not be loaded. Retry before saving.', 'webcare-pro-security'));
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [apiRequest, isOpen, attempt]);

  const detectPreset = (s: ScanSettingsState) => {
    if (
      s.scan_batch_size === 50 &&
      s.scan_memory_safety_envelope === 'balanced' &&
      s.scan_adaptive_throttling === true &&
      s.scan_batch_delay_ms === 0
    ) {
      setActivePreset('recommended');
    } else if (
      s.scan_batch_size === 25 &&
      s.scan_memory_safety_envelope === 'strict' &&
      s.scan_batch_delay_ms >= 100
    ) {
      setActivePreset('shared_woocommerce');
    } else if (
      s.scan_batch_size >= 100 &&
      s.scan_memory_safety_envelope === 'performance' &&
      s.scan_batch_delay_ms === 0
    ) {
      setActivePreset('turbo_vps');
    } else {
      setActivePreset('custom');
    }
  };

  const applyPreset = (preset: 'recommended' | 'shared_woocommerce' | 'turbo_vps') => {
    setActivePreset(preset);
    if (preset === 'recommended') {
      setSettings((prev) => ({
        ...prev,
        scan_batch_size: 50,
        scan_memory_safety_envelope: 'balanced',
        scan_adaptive_throttling: true,
        scan_batch_delay_ms: 0,
        memory_limit_override: '512M',
        max_file_size_kb: 2024,
        scan_uploads_mode: 'deep_raster',
        scan_symlink_policy: 'ignore',
        scan_skip_vcs: true,
        scan_skip_vendor: true,
        scan_skip_cache: true,
        scan_db_batch_size: 500,
      }));
    } else if (preset === 'shared_woocommerce') {
      setSettings((prev) => ({
        ...prev,
        scan_batch_size: 25,
        scan_memory_safety_envelope: 'strict',
        scan_adaptive_throttling: true,
        scan_batch_delay_ms: 150,
        memory_limit_override: '256M',
        max_file_size_kb: 512,
        scan_uploads_mode: 'smart_executable',
        scan_symlink_policy: 'ignore',
        scan_skip_vcs: true,
        scan_skip_vendor: true,
        scan_skip_cache: true,
        scan_db_batch_size: 250,
      }));
    } else if (preset === 'turbo_vps') {
      setSettings((prev) => ({
        ...prev,
        scan_batch_size: 100,
        scan_memory_safety_envelope: 'performance',
        scan_adaptive_throttling: false,
        scan_batch_delay_ms: 0,
        memory_limit_override: '1024M',
        max_file_size_kb: 2048,
        scan_uploads_mode: 'deep_raster',
        scan_symlink_policy: 'follow_intree',
        scan_skip_vcs: true,
        scan_skip_vendor: true,
        scan_skip_cache: true,
        scan_db_batch_size: 1000,
      }));
    }
  };

  const handleToggleIgnoreCache = (enabled: boolean) => {
    const rawPaths = settings.excluded_paths || '';
    const currentLines = rawPaths
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean);

    let nextLines: string[];

    if (enabled) {
      // Add all 22 cache/vendor exclusions that aren't already in the list
      const set = new Set(currentLines);
      const toAdd = CACHE_FOLDER_EXCLUSIONS.filter((item) => !set.has(item));
      nextLines = [...currentLines, ...toAdd];
    } else {
      // Remove all 22 cache/vendor exclusions from the list
      const cacheSet = new Set(CACHE_FOLDER_EXCLUSIONS);
      nextLines = currentLines.filter((line) => !cacheSet.has(line));
    }

    setSettings({
      ...settings,
      scan_ignore_cache_folder: enabled,
      scan_skip_cache: enabled,
      excluded_paths: nextLines.join('\n'),
    });
    setActivePreset('custom');
  };

  const handleResetDefaults = async () => {
    const confirmed = await confirmAction({
      title: 'Reset Scan Options',
      message: 'Reset all scan options to factory-recommended defaults?',
      confirmLabel: 'Reset Defaults',
      variant: 'warning',
    });
    if (confirmed) {
      setSettings(DEFAULT_SCAN_SETTINGS);
      setActivePreset('recommended');
    }
  };

  const handleUpdatePrivacySetting = (key: string, value: boolean) => {
    setPrivacySettings(prev => {
      const next = { ...prev, [key]: value };
      if (privacyBaseline[key] === value) delete next[key];
      return next;
    });
  };

  const persist = async (patch: Record<string, unknown>) => {
    if (revision === null) throw Error('No revision');
    const result = await apiRequest({
      path: '/webcare-pro-security/v1/settings',
      method: 'POST',
      data: { ...patch, expected_revision: revision },
    });
    if (result?.success !== true || result.revision !== revision + 1 || !result.settings
      || Object.keys(patch).some(key => !(key in result.settings) || result.settings[key] !== patch[key])) {
      throw Error('Unconfirmed settings');
    }
    setRevision(result.revision);
  };

  const handleSavePrivacyOnly = async () => {
    if (!editedPrivacy || saving || startingScan) return;
    setSaving(true);
    setError('');
    try {
      await persist(privacySettings);
      setPrivacyBaseline(previous => ({ ...previous, ...privacySettings }));
      setPrivacySettings({});
      showGlobalToast?.('success', __('Privacy choices saved.', 'webcare-pro-security'));
    } catch {
      setError(__('Privacy changes were not confirmed. Check for changes in another tab before retrying.', 'webcare-pro-security'));
    } finally {
      setSaving(false);
    }
  };

  const handleSave = async (andStartScan = false) => {
    if (!baseline || saving || startingScan || editedPrivacy) return;
    setStartingScan(andStartScan);
    setSaving(!andStartScan);
    setError('');
    try {
      if (Object.keys(optionsPatch).length) {
        await persist(optionsPatch);
        showGlobalToast?.('success', __('Scan options saved.', 'webcare-pro-security'));
      }
    } catch {
      setError(__('Scan options were not confirmed. Review changes in another tab before retrying. No scan was started.', 'webcare-pro-security'));
      return;
    } finally {
      setSaving(false);
      setStartingScan(false);
    }
    onClose();
    if (andStartScan && onStartScan) {
      try {
        await onStartScan();
      } catch {
        showGlobalToast?.('error', __('Scan start was not confirmed. Check the current scan before retrying.', 'webcare-pro-security'));
      }
    }
  };

  if (!isOpen) return null;

  return (
    <div
      className="webcare-modal-backdrop webcare-scan-options-backdrop"
      style={{
        zIndex: 9999999,
        position: 'fixed',
        inset: 0,
        background: 'rgba(9, 13, 22, 0.85)',
        backdropFilter: 'blur(10px)',
        WebkitBackdropFilter: 'blur(10px)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: '16px',
        overflowY: 'auto',
      }}
      onClick={(e) => {
        if (e.target === e.currentTarget && !saving && !startingScan) {
          void close();
        }
      }}
    >
      <div
        ref={dialog} role="dialog" aria-modal="true" aria-label={__('Scan options', 'webcare-pro-security')} tabIndex={-1}
        className="webcare-modal-window webcare-scan-options-window"
        style={{
          width: '100%',
          maxWidth: '880px',
          maxHeight: '92vh',
          display: 'flex',
          flexDirection: 'column',
          overflow: 'hidden',
          animation: 'webcareFadeIn 0.2s ease-out',
        }}
      >
        {/* Header */}
        <div
          className="webcare-scan-options-header"
          style={{
            padding: '20px 24px',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '16px',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
            <div
              className="webcare-scan-options-iconbox"
              style={{
                width: '42px',
                height: '42px',
                borderRadius: '10px',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
              }}
            >
              <SlidersHorizontal size={22} color="#0284c7" />
            </div>
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                <h2 className="webcare-scan-options-title" style={{ margin: 0, fontSize: '18px', fontWeight: 800, letterSpacing: '-0.3px' }}>
                  Scan Options &amp; Governor Settings
                </h2>
                <span className="webcare-scan-options-pill">
                  {activePreset === 'recommended' ? (
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                      <Sparkles size={11} /> Recommended Profile
                    </span>
                  ) : activePreset === 'shared_woocommerce' ? (
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                      <ShoppingBag size={11} /> Store &amp; Shared Profile
                    </span>
                  ) : activePreset === 'turbo_vps' ? (
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                      <Zap size={11} /> Turbo VPS Profile
                    </span>
                  ) : (
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                      <Sliders size={11} /> Custom Tuning
                    </span>
                  )}
                </span>
                {settings.scan_adaptive_throttling && (
                  <span className="webcare-scan-options-pill-shield">
                    <ShieldCheck size={11} /> Visitor Shield Active
                  </span>
                )}
              </div>
              <p className="webcare-scan-options-subtitle" style={{ margin: '4px 0 0 0', fontSize: '12px' }}>
                Configure memory envelopes, pacing micro-sleeps, background scheduling, and path exclusions without leaving the scanner.
              </p>
            </div>
          </div>

          <button
            type="button"
            aria-label={__('Close scan options', 'webcare-pro-security')} data-initial-focus
            onClick={close}
            disabled={saving || startingScan}
            className="webcare-scan-options-close-btn"
            style={{
              borderRadius: '8px',
              padding: '6px',
              cursor: saving || startingScan ? 'not-allowed' : 'pointer',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              transition: 'all 0.15s ease',
            }}
            title="Close"
          >
            <X size={18} />
          </button>
        </div>

        {/* Quick Presets Strip (Ideal for Non-Tech Owners & Developers) */}
        <div className="webcare-scan-options-preset-bar">
          <div className="webcare-scan-options-preset-label">
            <Sparkles size={13} color="#0284c7" />
            <span>Quick Optimization Profiles:</span>
          </div>
          <div className="webcare-scan-options-preset-grid">
            <button
              type="button"
              className={`webcare-scan-options-preset-chip ${activePreset === 'recommended' ? 'is-active' : ''}`}
              onClick={() => applyPreset('recommended')}
              title="Request up to 50 files per batch with no added delay."
            >
              <Rocket size={13} />
              <span>Recommended (Balanced)</span>
              {activePreset === 'recommended' && <Check size={12} strokeWidth={3} />}
            </button>

            <button
              type="button"
              className={`webcare-scan-options-preset-chip ${activePreset === 'shared_woocommerce' ? 'is-active' : ''}`}
              onClick={() => applyPreset('shared_woocommerce')}
              title="Request up to 25 files per batch with a 150 ms pause."
            >
              <ShoppingBag size={13} />
              <span>Shared Host / WooCommerce</span>
              {activePreset === 'shared_woocommerce' && <Check size={12} strokeWidth={3} />}
            </button>

            <button
              type="button"
              className={`webcare-scan-options-preset-chip ${activePreset === 'turbo_vps' ? 'is-active' : ''}`}
              onClick={() => applyPreset('turbo_vps')}
              title="Request up to 100 files per batch with no added delay. The same memory limit applies."
            >
              <Zap size={13} />
              <span>Turbo VPS / Dedicated</span>
              {activePreset === 'turbo_vps' && <Check size={12} strokeWidth={3} />}
            </button>
          </div>
        </div>

        {/* Tab Navigation */}
        <div className="webcare-scan-options-tabs">
          <button
            type="button"
            className={`webcare-scan-options-tab-btn ${activeTab === 'performance' ? 'is-active' : ''}`}
            onClick={() => setActiveTab('performance')}
          >
            <Gauge size={14} />
            <span>Performance &amp; Visitor Uptime</span>
          </button>

          <button
            type="button"
            className={`webcare-scan-options-tab-btn ${activeTab === 'schedule' ? 'is-active' : ''}`}
            onClick={() => setActiveTab('schedule')}
          >
            <Clock size={14} />
            <span>Scheduled Scans &amp; Automation</span>
          </button>

          <button
            type="button"
            className={`webcare-scan-options-tab-btn ${activeTab === 'exclusions' ? 'is-active' : ''}`}
            onClick={() => setActiveTab('exclusions')}
          >
            <Filter size={14} />
            <span>Exclusions &amp; Paths</span>
          </button>

          <button
            type="button"
            className={`webcare-scan-options-tab-btn ${activeTab === 'outbound' ? 'is-active' : ''}`}
            onClick={() => setActiveTab('outbound')}
          >
            <Globe size={14} />
            <span>Outbound Network Channels</span>
          </button>

          <button
            type="button"
            className={`webcare-scan-options-tab-btn ${activeTab === 'developer' ? 'is-active' : ''}`}
            onClick={() => setActiveTab('developer')}
          >
            <Terminal size={14} />
            <span>Developer Diagnostics</span>
          </button>
        </div>

        {/* Modal Scrollable Body */}
        <div className="webcare-scan-options-body webcare-custom-scan-scroll">
          {error && <p role="alert">{error}</p>}
          {loading ? (
            <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', padding: '60px 20px', gap: '12px' }}>
              <Loader2 size={32} className="webcare-spin-icon" color="#0284c7" />
              <span style={{ fontSize: '14px', color: 'var(--webcare-text-secondary, #64748b)' }}>Loading scan options...</span>
            </div>
          ) : !baseline ? (
            <button type="button" className="button" onClick={() => setAttempt(n => n + 1)}>
              {__('Retry loading options', 'webcare-pro-security')}
            </button>
          ) : (
            <>
              {/* ==============================================================
                  TAB 1: PERFORMANCE & VISITOR UPTIME
                  ============================================================== */}
              {activeTab === 'performance' && (
                <div className="webcare-scan-options-section-grid">
                  {/* Visitor Uptime Notice */}
                  <div className="webcare-scan-options-callout">
                    <ShieldCheck size={18} color="#059669" />
                    <div>
                      Scan speed and site responsiveness
                      <p>
                        The scanner monitors PHP memory. Use smaller batches on a busy site and check that pages and checkout still respond normally.
                      </p>
                    </div>
                  </div>

                  {/* Batch Size & Memory Envelope */}
                  <div className="webcare-scan-options-field-row">
                    <div className="webcare-scan-options-field">
                      <label className="webcare-scan-options-label">
                        <span>Scan Batch Size (Files per request)</span>
                        <span className="webcare-scan-options-hint">Controls chunk size processed per REST step</span>
                      </label>
                      <select
                        className="webcare-scan-options-select"
                        value={settings.scan_batch_size}
                        onChange={(e) => {
                          setSettings({ ...settings, scan_batch_size: parseInt(e.target.value) || 50 });
                          setActivePreset('custom');
                        }}
                      >
                        <option value="25">25 files / batch (Recommended for shared/low-memory hosting)</option>
                        <option value="50">50 files / batch (Standard, Balanced - Default)</option>
                        <option value="100">100 files / batch (High Performance VPS/Dedicated)</option>
                        <option value="200">200 files / batch (Turbo scan - High RAM)</option>
                      </select>
                    </div>

                    <div className="webcare-scan-options-field">
                      <label className="webcare-scan-options-label">
                        <span>Scan pacing</span>
                        <span className="webcare-scan-options-hint">All modes pause early when memory is low.</span>
                      </label>
                      <select
                        className="webcare-scan-options-select"
                        value={settings.scan_memory_safety_envelope || 'balanced'}
                        onChange={(e) => {
                          setSettings({ ...settings, scan_memory_safety_envelope: e.target.value });
                          setActivePreset('custom');
                        }}
                      >
                        <option value="strict">Strict safety (up to 25 files per batch)</option>
                        <option value="balanced">Balanced (up to 50 files per batch)</option>
                        <option value="performance">High throughput (up to 150 files per batch)</option>
                      </select>
                    </div>
                  </div>

                  {/* Adaptive Throttling Toggle */}
                  <div className="webcare-scan-options-toggle-card">
                    <div className="webcare-scan-options-toggle-info">
                      <div className="webcare-scan-options-toggle-title">
                        <span>Real-Time Visitor Traffic Throttling (Micro-Sleeps &amp; Downscaling)</span>
                        <span className="webcare-badge-pill webcare-badge-clean">Uptime Shield</span>
                      </div>
                      <p className="webcare-scan-options-toggle-desc">
                        Automatically scales down batch size and injects micro-sleep pauses when visitor traffic spikes or server RAM is tight, resuming turbo speed once memory frees.
                      </p>
                    </div>
                    <label className="webcare-toggle-switch">
                      <input
                        type="checkbox"
                        checked={settings.scan_adaptive_throttling}
                        onChange={(e) => {
                          setSettings({ ...settings, scan_adaptive_throttling: e.target.checked });
                          setActivePreset('custom');
                        }}
                      />
                      <span className="webcare-toggle-slider" />
                    </label>
                  </div>

                  {/* NIST CVE Audit Toggle */}
                  <div className="webcare-scan-options-toggle-card">
                    <div className="webcare-scan-options-toggle-info">
                      <div className="webcare-scan-options-toggle-title">
                        <span>NIST CVE Audit (Themes, Plugins &amp; Core)</span>
                        {settings.scan_nist_cve_audit_enabled ? (
                          <span className="webcare-badge-pill webcare-badge-clean">Enabled</span>
                        ) : (
                          <span className="webcare-badge-pill">Disabled</span>
                        )}
                      </div>
                      <p className="webcare-scan-options-toggle-desc">
                        Audits installed themes, plugins, and core against NIST NVD 2.0 in rate-limited batches (4 components / 30s) at the end of Quick, Complete, and Custom scans. Disable for faster scan completion without NIST rate-limit waits.
                      </p>
                    </div>
                    <label className="webcare-toggle-switch" title="Enable or disable NIST CVE Audit during security scans">
                      <input
                        type="checkbox"
                        aria-label="Enable or disable NIST CVE Audit"
                        checked={settings.scan_nist_cve_audit_enabled}
                        onChange={(e) => {
                          setSettings({ ...settings, scan_nist_cve_audit_enabled: e.target.checked });
                        }}
                      />
                      <span className="webcare-toggle-slider" />
                    </label>
                  </div>

                  {/* CPU Throttle Delay & Memory Override */}
                  <div className="webcare-scan-options-field-row">
                    <div className="webcare-scan-options-field">
                      <label className="webcare-scan-options-label">
                        <span>Inter-Batch CPU Throttle Delay (Micro-Pause)</span>
                        <span className="webcare-scan-options-hint">Prevents hosting provider CPU limit alerts</span>
                      </label>
                      <select
                        className="webcare-scan-options-select"
                        value={settings.scan_batch_delay_ms ?? 0}
                        onChange={(e) => {
                          setSettings({ ...settings, scan_batch_delay_ms: parseInt(e.target.value) || 0 });
                          setActivePreset('custom');
                        }}
                      >
                        <option value="0">0 ms (Full Turbo Speed - Cloud VPS &amp; Dedicated)</option>
                        <option value="50">50 ms (Mild Breathing Room - Standard Cloud)</option>
                        <option value="150">150 ms (Balanced - Shared Hosting / cPanel CloudLinux)</option>
                        <option value="300">300 ms (Strict CPU Throttling - Low vCPU / Budget Hosts)</option>
                        <option value="500">500 ms (Maximum Resource Preservation)</option>
                      </select>
                    </div>

                    <div className="webcare-scan-options-field">
                      <label className="webcare-scan-options-label">
                        <span>Temporary PHP Memory Limit Override</span>
                        <span className="webcare-scan-options-hint">Active during scan execution only</span>
                      </label>
                      <select
                        className="webcare-scan-options-select"
                        value={settings.memory_limit_override}
                        onChange={(e) => {
                          setSettings({ ...settings, memory_limit_override: e.target.value });
                          setActivePreset('custom');
                        }}
                      >
                        <option value="256M">256 MB (Standard)</option>
                        <option value="512M">512 MB (Recommended)</option>
                        <option value="1024M">1024 MB (1 GB - Heavy Sites / Deep Full-Tree)</option>
                      </select>
                    </div>
                  </div>

                  {/* Uploads Scan Depth & Max File Size */}
                  <div className="webcare-scan-options-field-row">
                    <div className="webcare-scan-options-field">
                      <label className="webcare-scan-options-label">
                        <span>Media Uploads Library Scan Depth</span>
                        <span className="webcare-scan-options-hint">Deep raster mode inspects image headers &amp; EXIF</span>
                      </label>
                      <select
                        className="webcare-scan-options-select"
                        value={settings.scan_uploads_mode || 'deep_raster'}
                        onChange={(e) => {
                          setSettings({ ...settings, scan_uploads_mode: e.target.value });
                          setActivePreset('custom');
                        }}
                      >
                        <option value="deep_raster">Deep Raster &amp; EXIF Polyglot Audit (Thorough, inspects raw image headers &amp; trailing bytes)</option>
                        <option value="smart_executable">Smart Executable &amp; Stager Inspection (Fast mode, skips benign raster images)</option>
                      </select>
                    </div>

                    <div className="webcare-scan-options-field">
                      <label className="webcare-scan-options-label">
                        <span>Max File Size for Heuristic Parsing (KB)</span>
                        <span className="webcare-scan-options-hint">Files larger than this limit skip regex heuristics</span>
                      </label>
                      <input
                        type="number"
                        className="webcare-scan-options-input"
                        value={settings.max_file_size_kb}
                        onChange={(e) => {
                          setSettings({ ...settings, max_file_size_kb: parseInt(e.target.value) || 2024 });
                          setActivePreset('custom');
                        }}
                      />
                    </div>
                  </div>
                </div>
              )}

              {/* ==============================================================
                  TAB 2: SCHEDULED SCANS & AUTOMATION
                  ============================================================== */}
              {activeTab === 'schedule' && (
                <div className="webcare-scan-options-section-grid">
                  {/* Enable Schedule Master Switch */}
                  <div className="webcare-scan-options-toggle-card is-highlighted">
                    <div className="webcare-scan-options-toggle-info">
                      <div className="webcare-scan-options-toggle-title">
                        <span>Automated Background Scheduled Scanning</span>
                        {settings.schedule_enabled ? (
                          <span className="webcare-badge-pill webcare-badge-clean">Active (WP-Cron)</span>
                        ) : (
                          <span className="webcare-badge-pill">Disabled</span>
                        )}
                      </div>
                      <p className="webcare-scan-options-toggle-desc">
                        Runs recurring security audits automatically in the background via WordPress Cron without requiring an open browser tab.
                      </p>
                    </div>
                    <label className="webcare-toggle-switch">
                      <input
                        type="checkbox"
                        checked={settings.schedule_enabled}
                        onChange={(e) => setSettings({ ...settings, schedule_enabled: e.target.checked })}
                      />
                      <span className="webcare-toggle-slider" />
                    </label>
                  </div>

                  {settings.schedule_enabled && (
                    <div className="webcare-scan-options-subcard">
                      <div className="webcare-scan-options-field-row">
                        <div className="webcare-scan-options-field">
                          <label className="webcare-scan-options-label">
                            <span>Scan Frequency</span>
                            <span className="webcare-scan-options-hint">How often background scans run</span>
                          </label>
                          <select
                            className="webcare-scan-options-select"
                            value={settings.schedule_frequency}
                            onChange={(e) => setSettings({ ...settings, schedule_frequency: e.target.value })}
                          >
                            <option value="hourly">Hourly (Intensive Security Watch)</option>
                            <option value="twicedaily">Twice Daily (Every 12 hours)</option>
                            <option value="daily">Daily (Recommended for Most Sites)</option>
                            <option value="weekly">Once Weekly</option>
                          </select>
                        </div>

                        <div className="webcare-scan-options-field">
                          <label className="webcare-scan-options-label">
                            <span>Scheduled Execution Time ({scheduleTimeInfo?.timezone || 'WordPress Time'})</span>
                            <span className="webcare-scan-options-hint">Current Site Time: {scheduleTimeInfo?.current_wp_time?.split(' ')[1] || 'Current Time'}</span>
                          </label>
                          <input
                            type="time"
                            className="webcare-scan-options-input"
                            value={settings.schedule_time}
                            onChange={(e) => setSettings({ ...settings, schedule_time: e.target.value })}
                          />
                        </div>
                      </div>

                      <div className="webcare-scan-options-field-row">
                        <div className="webcare-scan-options-field">
                          <label className="webcare-scan-options-label">
                            <span>Audit Scope (Target Profile)</span>
                            <span className="webcare-scan-options-hint">Targeted directories during scheduled runs</span>
                          </label>
                          <select
                            className="webcare-scan-options-select"
                            value={settings.schedule_scan_type}
                            onChange={(e) => setSettings({ ...settings, schedule_scan_type: e.target.value })}
                          >
                            <option value="plugins_themes">Plugins &amp; Themes (Fast, Recommended - 90% of threats)</option>
                            <option value="full">Full WordPress Installation (Deep Full-Tree Audit)</option>
                            <option value="core_integrity">WordPress Core Integrity &amp; Checksums Only</option>
                            <option value="suspicious_uploads">Uploads Folder Executables Only</option>
                          </select>
                        </div>

                        <div className="webcare-scan-options-field">
                          <label className="webcare-scan-options-label">
                            <span>Background Execution Strategy</span>
                            <span className="webcare-scan-options-hint">Dispatch mechanism for unattended processing</span>
                          </label>
                          <select
                            className="webcare-scan-options-select"
                            value={settings.scan_execution_strategy || 'ajax_client'}
                            onChange={(e) => setSettings({ ...settings, scan_execution_strategy: e.target.value })}
                          >
                            <option value="ajax_client">Interactive Client-Side Polling (Default, resilient against timeouts)</option>
                            <option value="wp_cli_cron">Autonomous WP-Cron Loop (Runs purely in background)</option>
                            <option value="background_worker">Non-Blocking Async Worker (Spawns detached worker loop)</option>
                          </select>
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* ==============================================================
                  TAB 3: EXCLUSIONS & PATHS
                  ============================================================== */}
              {activeTab === 'exclusions' && (
                <div className="webcare-scan-options-section-grid">
                  {/* File & Directory Exclusions */}
                  <div className="webcare-scan-options-field">
                    <label className="webcare-scan-options-label">
                      <span>Excluded Paths &amp; Ignore Patterns (One per line)</span>
                      <span className="webcare-scan-options-hint">Skips specific folders or patterns from all scans</span>
                    </label>
                    <textarea
                      rows={7}
                      className="webcare-scan-options-textarea"
                      value={settings.excluded_paths}
                      onChange={(e) => {
                        setSettings({ ...settings, excluded_paths: e.target.value });
                        setActivePreset('custom');
                      }}
                      placeholder={'wp-content/cache/*\nwp-content/litespeed/*\nnode_modules/*\nvendor/*\n*.log'}
                    />
                    <small className="webcare-scan-options-field-note">
                      Add or remove directory paths and wildcard patterns to customize the scan scope. All cache plugin folders, package managers, and backup archives are managed here rather than hardcoded.
                    </small>
                  </div>

                  {/* Toggle: Ignore Cache Folder */}
                  <div className="webcare-scan-options-toggle-card">
                    <div className="webcare-scan-options-toggle-info">
                      <div className="webcare-scan-options-toggle-title">
                        <span>Ignore Cache Folder</span>
                        {settings.scan_ignore_cache_folder && (
                          <span className="webcare-badge-pill webcare-badge-clean">Active (22 Rules Added)</span>
                        )}
                      </div>
                      <p className="webcare-scan-options-toggle-desc">
                        Automatically add known cache plugin folders (WP Rocket, LiteSpeed, W3TC, Breeze, SG Optimizer), package managers (node_modules, vendor), and backup archives to the exclusion list above.
                      </p>
                    </div>
                    <label className="webcare-toggle-switch">
                      <input
                        type="checkbox"
                        checked={Boolean(settings.scan_ignore_cache_folder)}
                        onChange={(e) => handleToggleIgnoreCache(e.target.checked)}
                      />
                      <span className="webcare-toggle-slider" />
                    </label>
                  </div>

                  {/* Database Table Exclusions */}
                  <div className="webcare-scan-options-field">
                    <label className="webcare-scan-options-label">
                      <span>Database Table Exclusions (One table per line)</span>
                      <span className="webcare-scan-options-hint">Excludes bulky analytics or third-party log tables</span>
                    </label>
                    <textarea
                      rows={3}
                      className="webcare-scan-options-textarea"
                      value={settings.scan_excluded_tables || ''}
                      onChange={(e) => {
                        setSettings({ ...settings, scan_excluded_tables: e.target.value });
                        setActivePreset('custom');
                      }}
                      placeholder={'wp_actionscheduler_logs\nwp_redirection_logs\n*_wfhits'}
                    />
                  </div>

                  {/* Database Batch Size & Symlink Policy */}
                  <div className="webcare-scan-options-field-row">
                    <div className="webcare-scan-options-field">
                      <label className="webcare-scan-options-label">
                        <span>Database Table Scan Batch Size</span>
                        <span className="webcare-scan-options-hint">Rows inspected per chunk without SQL lockups</span>
                      </label>
                      <select
                        className="webcare-scan-options-select"
                        value={settings.scan_db_batch_size || 500}
                        onChange={(e) => {
                          setSettings({ ...settings, scan_db_batch_size: parseInt(e.target.value) || 500 });
                          setActivePreset('custom');
                        }}
                      >
                        <option value="100">100 rows / chunk (Conservative - Low RAM MySQL)</option>
                        <option value="250">250 rows / chunk (Balanced)</option>
                        <option value="500">500 rows / chunk (Default - Fast)</option>
                        <option value="1000">1000 rows / chunk (Turbo - Dedicated MySQL/MariaDB)</option>
                      </select>
                    </div>

                    <div className="webcare-scan-options-field">
                      <label className="webcare-scan-options-label">
                        <span>Filesystem Symlink Traversal Policy</span>
                        <span className="webcare-scan-options-hint">Handles symbolic links &amp; composer trees</span>
                      </label>
                      <select
                        className="webcare-scan-options-select"
                        value={settings.scan_symlink_policy || 'ignore'}
                        onChange={(e) => {
                          setSettings({ ...settings, scan_symlink_policy: e.target.value });
                          setActivePreset('custom');
                        }}
                      >
                        <option value="ignore">Ignore Symlinks (Safest - Prevents recursive loops)</option>
                        <option value="follow_intree">Follow In-Tree Symlinks (Resolving inside WordPress root)</option>
                        <option value="follow_all">Follow All Symlinks (Alerts on out-of-tree escapes)</option>
                      </select>
                    </div>
                  </div>

                  {/* Fast Skip Switches */}
                  <div className="webcare-scan-options-switches-strip">
                    <label className="webcare-scan-options-checkbox-row">
                      <input
                        type="checkbox"
                        checked={settings.scan_skip_vcs !== false}
                        onChange={(e) => {
                          setSettings({ ...settings, scan_skip_vcs: e.target.checked });
                          setActivePreset('custom');
                        }}
                      />
                      <div className="webcare-scan-options-checkbox-text">
                        <strong>Fast-Skip VCS Repositories (<code>.git</code>, <code>.svn</code>, <code>.hg</code>)</strong>
                        <span>Bypasses deep inspection into internal git object trees to conserve scan time.</span>
                      </div>
                    </label>
                  </div>
                </div>
              )}

              {/* ==============================================================
                  TAB 4: OUTBOUND NETWORK CHANNELS (SYNCED WITH PRIVACY SETTINGS)
                  ============================================================== */}
              {activeTab === 'outbound' && (
                <PrivacyControlCard
                  apiRequest={apiRequest}
                  settings={privacySettings}
                  onUpdateSetting={handleUpdatePrivacySetting}
                  onSave={handleSavePrivacyOnly}
                  revision={revision}
                  onDiscard={() => setPrivacySettings({})}
                  saving={saving || startingScan}
                />
              )}

              {/* ==============================================================
                  TAB 5: DEVELOPER DIAGNOSTICS & STAGING
                  ============================================================== */}
              {activeTab === 'developer' && (
                <div className="webcare-scan-options-section-grid">
                  {/* Dry Run Mode Toggle */}
                  <div className="webcare-scan-options-toggle-card">
                    <div className="webcare-scan-options-toggle-info">
                      <div className="webcare-scan-options-toggle-title">
                        <span>Developer Dry-Run Audit Mode (Testing &amp; CI/CD)</span>
                        {settings.scan_dry_run_mode && <span className="webcare-badge-pill webcare-badge-warn">Active Test Mode</span>}
                      </div>
                      <p className="webcare-scan-options-toggle-desc">
                        Runs full security scanners without updating risk scores or altering quarantine records, useful for staging environments and automated validation.
                      </p>
                    </div>
                    <label className="webcare-toggle-switch">
                      <input
                        type="checkbox"
                        checked={settings.scan_dry_run_mode}
                        onChange={(e) => setSettings({ ...settings, scan_dry_run_mode: e.target.checked })}
                      />
                      <span className="webcare-toggle-slider" />
                    </label>
                  </div>

                  {/* Profiling Toggle */}
                  <div className="webcare-scan-options-toggle-card">
                    <div className="webcare-scan-options-toggle-info">
                      <div className="webcare-scan-options-toggle-title">
                        <span>Enable Developer Scan Benchmarking &amp; Engine Profiling</span>
                        {settings.scan_profiling_enabled && <span className="webcare-badge-pill webcare-badge-info">Profiling Active</span>}
                      </div>
                      <p className="webcare-scan-options-toggle-desc">
                        Logs millisecond execution timing breakdowns per file and engine in scan diagnostics to identify performance bottlenecks.
                      </p>
                    </div>
                    <label className="webcare-toggle-switch">
                      <input
                        type="checkbox"
                        checked={settings.scan_profiling_enabled}
                        onChange={(e) => setSettings({ ...settings, scan_profiling_enabled: e.target.checked })}
                      />
                      <span className="webcare-toggle-slider" />
                    </label>
                  </div>

                  {/* Server Environment Telemetry Card */}
                  <div className="webcare-scan-options-telemetry-box">
                    <div className="webcare-scan-options-telemetry-title">
                      <Server size={15} color="#0284c7" />
                      <span>Host Environment Limits</span>
                    </div>
                    <div className="webcare-scan-options-telemetry-grid">
                      <div className="webcare-scan-options-telemetry-item">
                        <span className="webcare-telemetry-k">PHP Memory Limit:</span>
                        <strong className="webcare-telemetry-v">{serverMemoryLimit}</strong>
                      </div>
                      <div className="webcare-scan-options-telemetry-item">
                        <span className="webcare-telemetry-k">Active Override:</span>
                        <strong className="webcare-telemetry-v">{settings.memory_limit_override || 'None'}</strong>
                      </div>
                      <div className="webcare-scan-options-telemetry-item">
                        <span className="webcare-telemetry-k">Configured Safety Envelope:</span>
                        <strong className="webcare-telemetry-v" style={{ textTransform: 'capitalize' }}>
                          {settings.scan_memory_safety_envelope} (adaptive batches)
                        </strong>
                      </div>
                      <div className="webcare-scan-options-telemetry-item">
                        <span className="webcare-telemetry-k">Inter-Batch Delay:</span>
                        <strong className="webcare-telemetry-v">{settings.scan_batch_delay_ms} ms</strong>
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </>
          )}
        </div>

        {/* Modal Footer */}
        <div className="webcare-scan-options-footer">
          <div className="webcare-scan-options-footer-left">
            <button
              type="button"
              className="webcare-scan-options-reset-btn"
              onClick={handleResetDefaults}
              disabled={!baseline || loading || saving || startingScan}
              title="Reset all settings to recommended defaults"
            >
              <RotateCcw size={13} />
              <span>Reset Defaults</span>
            </button>
          </div>

          <div className="webcare-scan-options-footer-right">
            <button
              type="button"
              className="webcare-scan-options-cancel-btn"
              onClick={close}
              disabled={saving || startingScan}
            >
              Cancel
            </button>

            {editedPrivacy && <button type="button" className="button" onClick={() => setActiveTab('outbound')}>
              {__('Save or discard privacy changes first', 'webcare-pro-security')}
            </button>}
            <button
              type="button"
              className="webcare-scan-options-save-btn"
              onClick={() => handleSave(false)}
              disabled={!baseline || editedPrivacy || loading || saving || startingScan}
            >
              {saving ? <Loader2 size={13} className="webcare-spin-icon" /> : <Save size={13} />}
              <span>{saving ? 'Saving...' : 'Save Scan Options'}</span>
            </button>

            {onStartScan && (
              <button
                type="button"
                className="webcare-scan-options-run-btn"
                onClick={() => handleSave(true)}
                disabled={!baseline || editedPrivacy || loading || saving || startingScan || isScanning}
                title="Save current scan options and launch security scan immediately"
              >
                {startingScan ? <Loader2 size={13} className="webcare-spin-icon" /> : <Play size={13} fill="currentColor" />}
                <span>{startingScan ? 'Launching...' : 'Save & Start Scan'}</span>
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
