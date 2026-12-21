import React from 'react';
import { Shield, Sliders, Globe, Lock, Activity, Zap } from 'lucide-react';
import { DeveloperDeepDive } from '../DeveloperDeepDive';

interface Step04Props {
  status: any;
  firewallToggles: {
    block_malicious_uploads: boolean;
    brute_force_protection: boolean;
    virtual_patching: boolean;
    bad_bot_shield: boolean;
  };
  setFirewallToggles: React.Dispatch<React.SetStateAction<{
    block_malicious_uploads: boolean;
    brute_force_protection: boolean;
    virtual_patching: boolean;
    bad_bot_shield: boolean;
  }>>;
  wafAdvanced: {
    waf_enabled: boolean;
    waf_learning_mode: boolean;
    waf_rasp_enabled: boolean;
    waf_max_404_per_minute: number;
    waf_lockout_duration_mins: number;
    waf_404_exempt_patterns: string;
    waf_blocked_countries: string;
    waf_geo_block_mode: string;
  };
  setWafAdvanced: React.Dispatch<React.SetStateAction<any>>;
  onRefreshStatus?: () => Promise<void>;
}

export const Step04CorePreloadWaf: React.FC<Step04Props> = ({
  status,
  firewallToggles,
  setFirewallToggles,
  wafAdvanced,
  setWafAdvanced,
}) => {
  const coreToggles = [
    {
      key: 'virtual_patching',
      title: 'Zero-Day Virtual Patching Engine',
      desc: 'Real-time defense against SQLi, XSS, Path Traversal, SSRF, Object Injection, and known CVEs.',
      badge: 'Core Shield'
    },
    {
      key: 'block_malicious_uploads',
      title: 'Malicious File Upload & Polyglot Inspector',
      desc: 'Inspects file headers, blocks executable PHP in disguise (GIF/PNG shells, double extensions .php.jpg).',
      badge: 'File Armor'
    },
    {
      key: 'brute_force_protection',
      title: 'XML-RPC & Auth Brute-Force Rate Limiter',
      desc: 'Halts password spray attacks on wp-login.php and disables unauthenticated XML-RPC methods.',
      badge: 'Auth Guard'
    },
    {
      key: 'bad_bot_shield',
      title: 'Autonomous AI Scraper & Bad Bot Shield',
      desc: 'Traps headless vulnerability scanners (Nikto, SQLMap, WPScan) and blocks unauthorized AI training bots.',
      badge: 'Bot Shield'
    }
  ];

  return (
    <div className="webcare-wizard-step-container" style={{ display: 'flex', flexDirection: 'column', gap: '24px', width: '100%', minWidth: 0, boxSizing: 'border-box' }}>
      {/* Step Header */}
      <div>
        <div style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', padding: '4px 10px', borderRadius: '20px', background: 'var(--webcare-primary-soft, rgba(79, 70, 229, 0.08))', color: 'var(--webcare-primary, #4f46e5)', fontSize: '12px', fontWeight: 700, marginBottom: '12px' }}>
          <Shield size={14} /> Phase 2: Multi-Layer Perimeter WAF
        </div>
        <h1 style={{ margin: '0 0 10px 0', fontSize: '24px', fontWeight: 800, color: 'var(--webcare-text-title, #0f172a)' }}>
          Preload Micro-WAF &amp; Core WAF Engine
        </h1>
        <p style={{ fontSize: '14px', lineHeight: 1.6, color: 'var(--webcare-text-secondary, #475569)', margin: 0 }}>
          Choose the checks that run when WordPress loads. Your host can also enable earlier filtering.
        </p>
      </div>

      <section className="webcare-firewall-rule-card" style={{ padding: '18px' }}>
        <h2>Early request filtering (optional)</h2>
        <p>{status?.preload_waf?.is_active
          ? 'The host loaded your current signed policy for this request.'
          : 'Early filtering has not been confirmed. You can finish setup and use the WordPress firewall without it.'}</p>
        <p>Your hosting administrator can install a separate launcher to check requests before WordPress starts. Setup leaves your server configuration unchanged.</p>
        <a className="webcare-btn" href="admin.php?page=webcare-pro-firewall&tab=server" target="_blank" rel="noopener noreferrer">
          Manage early filtering in a new tab
        </a>
      </section>

      {/* Core WAF Toggles */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
        <div style={{ fontSize: '13px', fontWeight: 700, color: 'var(--webcare-text-title, #0f172a)' }}>
          Core Perimeter Inspection Modules
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '12px' }}>
          {coreToggles.map((item) => {
            const isChecked = (firewallToggles as any)[item.key];
            return (
              <label
                key={item.key}
                style={{
                  display: 'flex',
                  alignItems: 'flex-start',
                  gap: '12px',
                  padding: '16px',
                  borderRadius: '10px',
                  background: isChecked ? 'var(--webcare-primary-soft, rgba(79, 70, 229, 0.03))' : 'var(--webcare-bg-panel, #ffffff)',
                  border: isChecked ? '1px solid var(--webcare-primary, #4f46e5)' : '1px solid var(--webcare-border, #e2e8f0)',
                  cursor: 'pointer',
                  transition: 'all 0.15s ease'
                }}
              >
                <input
                  type="checkbox"
                  checked={isChecked}
                  onChange={(e) => {
                    const checked = e.target.checked;
                    setFirewallToggles((prev) => ({ ...prev, [item.key]: checked }));
                  }}
                  style={{ marginTop: '3px', accentColor: 'var(--webcare-primary, #4f46e5)' }}
                />
                <div style={{ flex: 1 }}>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                    <div style={{ fontSize: '13px', fontWeight: 700, color: 'var(--webcare-text-title, #0f172a)' }}>
                      {item.title}
                    </div>
                    <span style={{ fontSize: '10px', fontWeight: 700, color: 'var(--webcare-primary, #4f46e5)', background: 'var(--webcare-bg-elevated, #f1f5f9)', padding: '2px 6px', borderRadius: '4px' }}>
                      {item.badge}
                    </span>
                  </div>
                  <div style={{ fontSize: '12px', color: 'var(--webcare-text-secondary, #475569)', lineHeight: 1.4, marginTop: '4px' }}>
                    {item.desc}
                  </div>
                </div>
              </label>
            );
          })}
        </div>

        {/* RASP Rule #44 Module */}
        <label
          style={{
            display: 'flex',
            alignItems: 'flex-start',
            gap: '12px',
            padding: '16px',
            borderRadius: '10px',
            background: wafAdvanced.waf_rasp_enabled ? 'rgba(16, 185, 129, 0.03)' : 'var(--webcare-bg-panel, #ffffff)',
            border: wafAdvanced.waf_rasp_enabled ? '1px solid #10b981' : '1px solid var(--webcare-border, #e2e8f0)',
            cursor: 'pointer',
            marginTop: '4px'
          }}
        >
          <input
            type="checkbox"
            checked={wafAdvanced.waf_rasp_enabled}
            onChange={(e) => setWafAdvanced((prev: any) => ({ ...prev, waf_rasp_enabled: e.target.checked }))}
            style={{ marginTop: '3px', accentColor: '#10b981' }}
          />
          <div style={{ flex: 1 }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <div style={{ fontSize: '13px', fontWeight: 700, color: 'var(--webcare-text-title, #0f172a)' }}>
                Runtime Application Self-Protection (RASP Rule #44)
              </div>
              <span style={{ fontSize: '10px', fontWeight: 700, color: '#059669', background: 'rgba(16, 185, 129, 0.1)', padding: '2px 6px', borderRadius: '4px' }}>
                Zero-Day Shield
              </span>
            </div>
            <div style={{ fontSize: '12px', color: 'var(--webcare-text-secondary, #475569)', lineHeight: 1.4, marginTop: '4px' }}>
              Deep-inspects PHP execution sinks (e.g. <code>system</code>, <code>eval</code>, <code>passthru</code>, <code>unserialize</code>) to neutralize zero-day remote code execution exploits before execution.
            </div>
          </div>
        </label>
      </div>

      {/* Developer Deep Dive: Learning Mode, Sliders & Country Blocking */}
      <DeveloperDeepDive
        title="Developer Controls: Learning Mode, 404 Velocity Sliders & Geo-Blocking"
        badge="SettingsManager::waf_settings"
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
          {/* Learning Mode */}
          <label style={{ display: 'flex', alignItems: 'flex-start', gap: '12px', cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={wafAdvanced.waf_learning_mode}
              disabled={wafAdvanced.waf_enabled === false}
              onChange={(e) => setWafAdvanced((prev: any) => ({ ...prev, waf_learning_mode: e.target.checked }))}
              style={{ marginTop: '2px', accentColor: 'var(--webcare-primary, #4f46e5)' }}
            />
            <div>
              <div style={{ fontSize: '13px', fontWeight: 600, color: 'var(--webcare-text-title, #0f172a)' }}>
                Learning mode for up to 24 hours
              </div>
              <div style={{ fontSize: '12px', color: 'var(--webcare-text-secondary, #475569)', marginTop: '2px' }}>
                {wafAdvanced.waf_enabled === false ? 'The firewall is off. Enable it in Firewall first.' : 'Review local traffic before changing rules. Some protections remain active. Saving again does not restart an active learning period.'}
              </div>
            </div>
          </label>

          {/* 404 Velocity Slider */}
          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '6px' }}>
              <label style={{ fontSize: '12px', fontWeight: 600, color: 'var(--webcare-text-title, #0f172a)' }}>
                404 Probe Lockout Threshold (<code>waf_max_404_per_minute</code>):
              </label>
              <span style={{ fontSize: '12px', fontWeight: 700, color: 'var(--webcare-primary, #4f46e5)' }}>
                {wafAdvanced.waf_max_404_per_minute} errors / min
              </span>
            </div>
            <input
              type="range"
              min={5}
              max={100}
              step={5}
              value={wafAdvanced.waf_max_404_per_minute}
              onChange={(e) => setWafAdvanced((prev: any) => ({ ...prev, waf_max_404_per_minute: parseInt(e.target.value, 10) }))}
              style={{ width: '100%', accentColor: 'var(--webcare-primary, #4f46e5)' }}
            />
          </div>

          {/* Lockout Duration Slider */}
          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '6px' }}>
              <label style={{ fontSize: '12px', fontWeight: 600, color: 'var(--webcare-text-title, #0f172a)' }}>
                IP Lockout Duration (<code>waf_lockout_duration_mins</code>):
              </label>
              <span style={{ fontSize: '12px', fontWeight: 700, color: 'var(--webcare-primary, #4f46e5)' }}>
                {wafAdvanced.waf_lockout_duration_mins} minutes
              </span>
            </div>
            <input
              type="range"
              min={5}
              max={1440}
              step={15}
              value={wafAdvanced.waf_lockout_duration_mins}
              onChange={(e) => setWafAdvanced((prev: any) => ({ ...prev, waf_lockout_duration_mins: parseInt(e.target.value, 10) }))}
              style={{ width: '100%', accentColor: 'var(--webcare-primary, #4f46e5)' }}
            />
          </div>

          {/* Geo Blocking */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '12px' }}>
            <div>
              <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: 'var(--webcare-text-title, #0f172a)', marginBottom: '4px' }}>
                Blocked ISO Country Codes (comma-separated):
              </label>
              <input
                type="text"
                placeholder="e.g. RU, CN, KP"
                value={wafAdvanced.waf_blocked_countries}
                onChange={(e) => setWafAdvanced((prev: any) => ({ ...prev, waf_blocked_countries: e.target.value }))}
                className="webcare-firewall-input"
                style={{ width: '100%', padding: '8px 12px', fontSize: '12px', borderRadius: '6px' }}
              />
            </div>
            <div>
              <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: 'var(--webcare-text-title, #0f172a)', marginBottom: '4px' }}>
                Country Block Scope:
              </label>
              <select
                value={wafAdvanced.waf_geo_block_mode}
                onChange={(e) => setWafAdvanced((prev: any) => ({ ...prev, waf_geo_block_mode: e.target.value }))}
                className="webcare-input"
                style={{ width: '100%', padding: '8px 12px', fontSize: '12px', borderRadius: '6px' }}
              >
                <option value="admin_only">Block wp-login.php &amp; wp-admin only (Recommended)</option>
                <option value="entire_site">Block Entire Website (Public Frontend)</option>
              </select>
            </div>
          </div>
        </div>
      </DeveloperDeepDive>
    </div>
  );
};
