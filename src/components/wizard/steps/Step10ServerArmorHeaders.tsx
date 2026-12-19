import React, { useState } from 'react';
import { copyToClipboard } from '../../../utils/clipboard';
import { NginxBackupGuide } from '../../NginxBackupGuide';
import {
  Server,
  Shield,
  ShieldCheck,
  CheckCircle2,
  AlertCircle,
  Copy,
  Check,
  Loader2,
  Activity,
  Terminal,
  FileCode
} from 'lucide-react';
import { DeveloperDeepDive } from '../DeveloperDeepDive';
import { apiRequest } from '../../../utils/api';

interface Step10Props {
  status?: any;
  serverSettings: {
    htaccess_hardening_enabled: boolean;
    disable_file_editing: boolean;
    security_headers_enabled: boolean;
    hsts_enabled: boolean;
    x_frame_options: string;
    referrer_policy: string;
  };
  setServerSettings: React.Dispatch<React.SetStateAction<any>>;
  onRefreshStatus?: () => Promise<void>;
}

export const Step10ServerArmorHeaders: React.FC<Step10Props> = ({
  status,
  serverSettings,
  setServerSettings,
  onRefreshStatus,
}) => {
  const [deployingArmor, setDeployingArmor] = useState(false);
  const [verifyingPerimeter, setVerifyingPerimeter] = useState(false);
  const [deployResult, setDeployResult] = useState<{ success: boolean; message: string } | null>(null);
  const [verifyResult, setVerifyResult] = useState<any | null>(null);
  const [liveNginxInfo, setLiveNginxInfo] = useState<{
    nginx_path?: string;
    nginx_include_code?: string;
    nginx_http_path?: string;
    nginx_http_include_code?: string;
    nginx_content?: string;
  } | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const serverSecurity = status?.server_security || {};
  const fileInfo = serverSecurity.file_info || {};
  const sseOptions = serverSecurity.options || {};

  const serverSoftwareRaw = String(
    fileInfo.server_software || status?.server_info?.server?.software || status?.preload_waf?.target_info?.server_software || ''
  );
  const serverSoftwareLower = serverSoftwareRaw.toLowerCase();
  const isNginx = Boolean(
    fileInfo.is_nginx ||
    status?.preload_waf?.target_info?.is_nginx ||
    (serverSoftwareLower.includes('nginx') && !serverSoftwareLower.includes('apache') && !serverSoftwareLower.includes('litespeed'))
  );
  const isCaddy = Boolean(status?.preload_waf?.target_info?.is_caddy || serverSoftwareLower.includes('caddy'));

  const buildSyncedServerSecurityOptions = () => ({
    ...sseOptions,
    block_uploads_php: Boolean(serverSettings.htaccess_hardening_enabled),
    protect_webcare_data_dir: true,
    block_sensitive_files: true,
    header_x_frame_options: Boolean(serverSettings.security_headers_enabled),
    header_x_content_type: Boolean(serverSettings.security_headers_enabled),
    header_referrer_policy: Boolean(serverSettings.security_headers_enabled),
    header_permissions: Boolean(serverSettings.security_headers_enabled),
    header_hsts: Boolean(serverSettings.security_headers_enabled && serverSettings.hsts_enabled),
  });

  const handleSaveNginxConfig = async () => {
    setDeployingArmor(true);
    setDeployResult(null);
    try {
      const res = await apiRequest<{
        file_path: string;
        include_code: string;
        nginx_http_path?: string;
        nginx_http_include_code?: string;
        content: string;
      }>({
        path: '/firewall/server-security/save',
        method: 'POST',
        data: {
          server_type: 'nginx',
          options: buildSyncedServerSecurityOptions(),
        },
      });
      if (res && res.success) {
        setLiveNginxInfo({
          nginx_path: res.file_path,
          nginx_include_code: res.include_code,
          nginx_http_path: res.nginx_http_path,
          nginx_http_include_code: res.nginx_http_include_code,
          nginx_content: res.content,
        });
        setDeployResult({
          success: true,
          message: res.message || 'Nginx armor .conf files generated and saved cleanly.',
        });
        if (onRefreshStatus) {
          onRefreshStatus().catch(() => {});
        }
      } else {
        setDeployResult({
          success: false,
          message: res?.message || 'Unable to save Nginx configuration files. Check uploads directory permissions.',
        });
      }
    } catch (e: any) {
      setDeployResult({
        success: false,
        message: e?.message || 'Failed to generate Nginx configuration.',
      });
    } finally {
      setDeployingArmor(false);
    }
  };

  const handleDeployHtaccess = async () => {
    setDeployingArmor(true);
    setDeployResult(null);
    try {
      const res = await apiRequest({
        path: '/firewall/server-security/deploy-htaccess',
        method: 'POST',
        data: { options: buildSyncedServerSecurityOptions() },
      });
      if (res && res.success) {
        setDeployResult({
          success: true,
          message: res.message || 'Server Armor .htaccess directives written and verified successfully!',
        });
      } else {
        setDeployResult({
          success: false,
          message: res?.message || 'Could not deploy .htaccess rules automatically. Check filesystem permissions.',
        });
      }
    } catch (e: any) {
      setDeployResult({
        success: false,
        message: e?.message || 'Failed to trigger Server Armor deployment.',
      });
    } finally {
      setDeployingArmor(false);
    }
  };

  const handleVerifyPerimeter = async () => {
    setVerifyingPerimeter(true);
    setVerifyResult(null);
    try {
      const res = await apiRequest({
        path: '/firewall/server-security/verify',
        method: 'POST',
        data: {},
      });
      setVerifyResult(res || { success: false, message: 'No verification response received.' });
    } catch (e: any) {
      setVerifyResult({
        success: false,
        active_enforcement: false,
        message: e?.message || 'Verification probe request failed.',
      });
    } finally {
      setVerifyingPerimeter(false);
    }
  };

  const nginxServerInclude =
    liveNginxInfo?.nginx_include_code ||
    fileInfo.nginx_include_code ||
    `include ${fileInfo.nginx_path || '/path/to/wp-content/uploads/webcare-pro-security/waf/nginX-WebCare-security.conf'};`;

  const nginxHttpInclude =
    liveNginxInfo?.nginx_http_include_code ||
    fileInfo.nginx_http_include_code ||
    `include ${fileInfo.nginx_http_path || '/path/to/wp-content/uploads/webcare-pro-security/waf/webcare-nginx-http.conf'};`;

  const hasRateZones = Boolean(sseOptions.rate_limit_login || sseOptions.rate_limit_global);

  const fallbackNginxSnippet = `# Valid strictly inside Nginx server { ... } block:
location ^~ /wp-content/uploads/ {
    location ~* \\.(?:php|phtml|pht|phar)$ {
        deny all;
        return 403;
    }
}
location ^~ /wp-content/webcare-waf/ {
    deny all;
    return 403;
}
location ~* /(?:wp-config\\.php|\\.htaccess|\\.user\\.ini|\\.env|\\.git|error_log|debug\\.log) {
    deny all;
    return 403;
}
autoindex off;`;

  const effectiveNginxPreview = liveNginxInfo?.nginx_content || serverSecurity.nginx_content || fallbackNginxSnippet;

  const handleCopy = (text: string, key: string) => {
    void copyToClipboard(text).then((copied) => {
      if (copied) {
        setCopiedKey(key);
        setTimeout(() => setCopiedKey(null), 2000);
      }
    });
  };

  return (
    <div className="webcare-wizard-step-container" style={{ display: 'flex', flexDirection: 'column', gap: '24px', width: '100%', minWidth: 0, boxSizing: 'border-box' }}>
      {/* Step Header */}
      <div>
        <div style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', padding: '4px 10px', borderRadius: '20px', background: 'var(--webcare-primary-soft, rgba(79, 70, 229, 0.08))', color: 'var(--webcare-primary, #4f46e5)', fontSize: '12px', fontWeight: 700, marginBottom: '12px' }}>
          <Server size={14} /> Phase 3: Identity &amp; OS Hardening
        </div>
        <h1 style={{ margin: '0 0 10px 0', fontSize: '24px', fontWeight: 800, color: 'var(--webcare-text-title, #0f172a)' }}>
          Server Armor &amp; HTTP Security Headers
        </h1>
        <p style={{ fontSize: '14px', lineHeight: 1.6, color: 'var(--webcare-text-secondary, #475569)', margin: 0 }}>
          {isNginx
            ? 'Nginx detected: Nginx ignores .htaccess files. WebCare Pro generates split http {} and server {} Nginx .conf rules plus runtime PHP security headers.'
            : isCaddy
            ? 'Caddy server detected: Configure Caddy v2 matcher rules alongside runtime PHP security headers.'
            : 'Harden web server configuration files to disable PHP execution in media uploads directories and enforce modern browser security headers.'}
        </p>
      </div>

      {/* Filesystem Server Armor Card */}
      <div style={{ padding: '20px', borderRadius: '12px', background: 'var(--webcare-bg-panel, #ffffff)', border: '1px solid var(--webcare-border, #e2e8f0)' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '14px', flexWrap: 'wrap', gap: '10px' }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
              <span style={{ fontSize: '14px', fontWeight: 700, color: 'var(--webcare-text-title, #0f172a)' }}>
                {isNginx
                  ? 'Nginx Server Armor Configuration (nginx.conf)'
                  : isCaddy
                  ? 'Caddy v2 Server Armor Configuration'
                  : '1-Click Server Armor (.htaccess / Apache / LiteSpeed)'}
              </span>
              {serverSoftwareRaw && (
                <span className="webcare-badge-pill webcare-badge-info" style={{ fontSize: '10.5px' }}>
                  {isNginx ? 'Nginx Detected · .htaccess Ignored' : serverSoftwareRaw}
                </span>
              )}
            </div>
            <div style={{ fontSize: '12px', color: 'var(--webcare-text-secondary, #475569)', marginTop: '2px' }}>
              {isNginx
                ? 'Saves syntactically isolated Nginx .conf files on disk so you can include them cleanly without breaking nginx -t.'
                : 'Blocks uploaded webshell execution and locks down sensitive server configuration files.'}
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            {isNginx ? (
              <button
                type="button"
                onClick={handleSaveNginxConfig}
                disabled={deployingArmor}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                  padding: '8px 14px',
                  borderRadius: '8px',
                  fontSize: '12px',
                  fontWeight: 700,
                  cursor: deployingArmor ? 'not-allowed' : 'pointer',
                  background: 'var(--webcare-primary, #4f46e5)',
                  color: '#ffffff',
                  border: 'none',
                  opacity: deployingArmor ? 0.7 : 1,
                }}
              >
                {deployingArmor ? <Loader2 size={14} className="webcare-spin" /> : <FileCode size={14} />}
                Generate &amp; Save Nginx .conf
              </button>
            ) : (
              <button
                type="button"
                onClick={handleDeployHtaccess}
                disabled={deployingArmor}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                  padding: '8px 16px',
                  borderRadius: '8px',
                  fontSize: '12px',
                  fontWeight: 700,
                  cursor: deployingArmor ? 'not-allowed' : 'pointer',
                  background: 'var(--webcare-primary, #4f46e5)',
                  color: '#ffffff',
                  border: 'none',
                  opacity: deployingArmor ? 0.7 : 1,
                }}
              >
                {deployingArmor ? <Loader2 size={14} className="webcare-spin" /> : <Shield size={14} />}
                Deploy Server Armor Rules
              </button>
            )}

            <button
              type="button"
              onClick={handleVerifyPerimeter}
              disabled={verifyingPerimeter}
              className="webcare-btn-micro"
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '6px',
                padding: '8px 12px',
                borderRadius: '8px',
                fontSize: '12px',
                fontWeight: 600,
                cursor: verifyingPerimeter ? 'not-allowed' : 'pointer',
              }}
            >
              {verifyingPerimeter ? <Loader2 size={13} className="webcare-spin" /> : <Activity size={13} />}
              Test Live Enforcement
            </button>
          </div>
        </div>

        {deployResult && (
          <div style={{
            marginBottom: '14px',
            padding: '10px 14px',
            borderRadius: '8px',
            background: deployResult.success ? 'var(--webcare-status-clean-soft, rgba(16, 185, 129, 0.1))' : 'var(--webcare-status-critical-soft, rgba(239, 68, 68, 0.1))',
            border: `1px solid ${deployResult.success ? 'var(--webcare-status-clean-border, rgba(16, 185, 129, 0.3))' : 'var(--webcare-status-critical-border, rgba(239, 68, 68, 0.3))'}`,
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
            fontSize: '12px',
            color: deployResult.success ? 'var(--webcare-status-clean, #059669)' : 'var(--webcare-status-critical, #dc2626)',
          }}>
            {deployResult.success ? <CheckCircle2 size={16} /> : <AlertCircle size={16} />}
            <span>{deployResult.message}</span>
          </div>
        )}

        {verifyResult && (
          <div style={{
            marginBottom: '14px',
            padding: '12px 14px',
            borderRadius: '8px',
            background: verifyResult.active_enforcement
              ? 'var(--webcare-status-clean-soft, rgba(16, 185, 129, 0.1))'
              : 'var(--webcare-status-warn-soft, rgba(245, 158, 11, 0.1))',
            border: `1px solid ${verifyResult.active_enforcement
              ? 'var(--webcare-status-clean-border, rgba(16, 185, 129, 0.3))'
              : 'var(--webcare-status-warn-border, rgba(245, 158, 11, 0.3))'}`,
            fontSize: '12px',
            color: 'var(--webcare-text-body, #0f172a)',
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 700, marginBottom: verifyResult.results ? '8px' : 0 }}>
              {verifyResult.active_enforcement ? (
                <ShieldCheck size={16} color="var(--webcare-status-clean, #059669)" />
              ) : (
                <AlertCircle size={16} color="var(--webcare-status-warn, #d97706)" />
              )}
              <span>{verifyResult.message}</span>
            </div>
            {verifyResult.results && (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
                {Object.entries(verifyResult.results).map(([k, item]: [string, any]) => (
                  <span
                    key={k}
                    className={`webcare-badge-pill ${item?.enforced ? 'webcare-badge-clean' : 'webcare-badge-danger'}`}
                    style={{ fontSize: '11px' }}
                  >
                    {item?.enforced ? '✓' : '✗'} {item?.label}: HTTP {item?.status_code || 0}
                  </span>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Prominent Nginx Directives & Include Instructions */}
        {isNginx && (
          <div style={{
            marginBottom: '16px',
            padding: '14px',
            borderRadius: '10px',
            background: 'var(--webcare-bg-elevated, #f8fafc)',
            border: '1px solid var(--webcare-border, #e2e8f0)',
            display: 'flex',
            flexDirection: 'column',
            gap: '10px',
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '12.5px', fontWeight: 700, color: 'var(--webcare-text-title, #0f172a)' }}>
              <Terminal size={15} color="var(--webcare-primary, #4f46e5)" />
              <span>Nginx Integration Instructions (Why .htaccess Is Not Used)</span>
            </div>
            <p style={{ margin: 0, fontSize: '12px', lineHeight: 1.5, color: 'var(--webcare-text-secondary, #475569)' }}>
              WordPress PHP runtime headers and <code>DISALLOW_FILE_EDIT</code> protect every dynamic PHP request immediately. For OS-level static/upload PHP blocking on Nginx, add the split <code>include</code> line(s) below and run <code>nginx -t &amp;&amp; systemctl reload nginx</code>:
            </p>

            {hasRateZones && (
              <div style={{ padding: '10px 12px', borderRadius: '8px', background: 'var(--webcare-bg-panel, #ffffff)', border: '1px solid var(--webcare-border, #cbd5e1)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '4px' }}>
                  <span style={{ fontSize: '11px', fontWeight: 700, color: 'var(--webcare-text-secondary, #475569)' }}>
                    1. Place inside <code>/etc/nginx/nginx.conf</code> <code>http &#123; ... &#125;</code> block:
                  </span>
                  <button
                    type="button"
                    onClick={() => handleCopy(nginxHttpInclude, 'nginx_http_inc')}
                    className="webcare-btn-micro"
                    style={{ display: 'inline-flex', alignItems: 'center', gap: '4px', fontSize: '11px', padding: '3px 8px' }}
                  >
                    {copiedKey === 'nginx_http_inc' ? <Check size={12} color="#059669" /> : <Copy size={12} />}
                    {copiedKey === 'nginx_http_inc' ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <code style={{ fontSize: '11.5px', color: 'var(--webcare-text-code, #0284c7)', wordBreak: 'break-all' }}>{nginxHttpInclude}</code>
              </div>
            )}

            <div style={{ padding: '10px 12px', borderRadius: '8px', background: 'var(--webcare-bg-panel, #ffffff)', border: '1px solid var(--webcare-border, #cbd5e1)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '4px' }}>
                <span style={{ fontSize: '11px', fontWeight: 700, color: 'var(--webcare-text-secondary, #475569)' }}>
                  {hasRateZones ? '2. Place inside your site ' : 'Place inside your site '}<code>server &#123; ... &#125;</code> block:
                </span>
                <button
                  type="button"
                  onClick={() => handleCopy(nginxServerInclude, 'nginx_srv_inc')}
                  className="webcare-btn-micro"
                  style={{ display: 'inline-flex', alignItems: 'center', gap: '4px', fontSize: '11px', padding: '3px 8px' }}
                >
                  {copiedKey === 'nginx_srv_inc' ? <Check size={12} color="#059669" /> : <Copy size={12} />}
                  {copiedKey === 'nginx_srv_inc' ? 'Copied' : 'Copy'}
                </button>
              </div>
              <code style={{ fontSize: '11.5px', color: 'var(--webcare-text-code, #0284c7)', wordBreak: 'break-all' }}>{nginxServerInclude}</code>
            </div>
          </div>
        )}

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '12px' }}>
          <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', padding: '12px', borderRadius: '8px', background: 'var(--webcare-bg-elevated, #f8fafc)', border: '1px solid var(--webcare-border, #e2e8f0)', cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={serverSettings.htaccess_hardening_enabled}
              onChange={(e) => setServerSettings((prev: any) => ({ ...prev, htaccess_hardening_enabled: e.target.checked }))}
              style={{ marginTop: '2px', accentColor: 'var(--webcare-primary, #4f46e5)' }}
            />
            <div>
              <div style={{ fontSize: '13px', fontWeight: 700, color: 'var(--webcare-text-title, #0f172a)' }}>
                Block PHP in Uploads Directory
              </div>
              <div style={{ fontSize: '11px', color: 'var(--webcare-text-secondary, #475569)', marginTop: '2px' }}>
                Prevents backdoor scripts in <code>/wp-content/uploads/</code> from executing{isNginx ? ' via Nginx server rules + Pre-Boot Micro-WAF.' : '.'}
              </div>
            </div>
          </label>

          <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', padding: '12px', borderRadius: '8px', background: 'var(--webcare-bg-elevated, #f8fafc)', border: '1px solid var(--webcare-border, #e2e8f0)', cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={serverSettings.disable_file_editing}
              onChange={(e) => setServerSettings((prev: any) => ({ ...prev, disable_file_editing: e.target.checked }))}
              style={{ marginTop: '2px', accentColor: 'var(--webcare-primary, #4f46e5)' }}
            />
            <div>
              <div style={{ fontSize: '13px', fontWeight: 700, color: 'var(--webcare-text-title, #0f172a)' }}>
                Disable Theme &amp; Plugin File Editor
              </div>
              <div style={{ fontSize: '11px', color: 'var(--webcare-text-secondary, #475569)', marginTop: '2px' }}>
                Defines <code>DISALLOW_FILE_EDIT</code> to stop attackers from modifying code via wp-admin.
              </div>
            </div>
          </label>
        </div>
      </div>

      {/* HTTP Security Headers Suite */}
      <div style={{ padding: '20px', borderRadius: '12px', background: 'var(--webcare-bg-elevated, #f8fafc)', border: '1px solid var(--webcare-border, #e2e8f0)' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '14px' }}>
          <div>
            <div style={{ fontSize: '14px', fontWeight: 700, color: 'var(--webcare-text-title, #0f172a)' }}>
              HTTP Security Headers Suite
            </div>
            <div style={{ fontSize: '12px', color: 'var(--webcare-text-secondary, #475569)', marginTop: '2px' }}>
              Emits strict browser MIME sniffing, framing, and transport policies at both PHP runtime and web server configuration level.
            </div>
          </div>
          <label style={{ display: 'flex', alignItems: 'center', gap: '8px', cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={serverSettings.security_headers_enabled}
              onChange={(e) => setServerSettings((prev: any) => ({ ...prev, security_headers_enabled: e.target.checked }))}
              style={{ accentColor: 'var(--webcare-primary, #4f46e5)' }}
            />
            <span style={{ fontSize: '12px', fontWeight: 700, color: 'var(--webcare-text-title, #0f172a)' }}>
              Enable Security Headers
            </span>
          </label>
        </div>

        {serverSettings.security_headers_enabled && (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '12px' }}>
            <div style={{ padding: '12px', borderRadius: '8px', background: 'var(--webcare-bg-panel, #ffffff)', border: '1px solid var(--webcare-border, #cbd5e1)', fontSize: '12px' }}>
              <div style={{ fontWeight: 700, color: 'var(--webcare-text-title, #0f172a)' }}>X-Content-Type-Options: nosniff</div>
              <div style={{ color: 'var(--webcare-text-secondary, #475569)', fontSize: '11px', marginTop: '2px' }}>
                Prevents browser MIME-type sniffing exploits.
              </div>
            </div>

            <div style={{ padding: '12px', borderRadius: '8px', background: 'var(--webcare-bg-panel, #ffffff)', border: '1px solid var(--webcare-border, #cbd5e1)', fontSize: '12px' }}>
              <div style={{ fontWeight: 700, color: 'var(--webcare-text-title, #0f172a)' }}>X-Frame-Options: SAMEORIGIN</div>
              <div style={{ color: 'var(--webcare-text-secondary, #475569)', fontSize: '11px', marginTop: '2px' }}>
                Guards against iframe clickjacking attacks.
              </div>
            </div>

            <div style={{ padding: '12px', borderRadius: '8px', background: 'var(--webcare-bg-panel, #ffffff)', border: '1px solid var(--webcare-border, #cbd5e1)', fontSize: '12px' }}>
              <div style={{ fontWeight: 700, color: 'var(--webcare-text-title, #0f172a)' }}>Referrer-Policy: strict-origin</div>
              <div style={{ color: 'var(--webcare-text-secondary, #475569)', fontSize: '11px', marginTop: '2px' }}>
                Protects sensitive checkout parameters in referer headers.
              </div>
            </div>

            <label style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', padding: '12px', borderRadius: '8px', background: 'var(--webcare-bg-panel, #ffffff)', border: '1px solid var(--webcare-border, #cbd5e1)', cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={serverSettings.hsts_enabled}
                onChange={(e) => setServerSettings((prev: any) => ({ ...prev, hsts_enabled: e.target.checked }))}
                style={{ marginTop: '2px', accentColor: 'var(--webcare-primary, #4f46e5)' }}
              />
              <div>
                <div style={{ fontSize: '12px', fontWeight: 700, color: 'var(--webcare-text-title, #0f172a)' }}>
                  Strict-Transport-Security (HSTS)
                </div>
                <div style={{ fontSize: '11px', color: 'var(--webcare-text-secondary, #475569)', marginTop: '2px' }}>
                  Ask browsers to use HTTPS for one year. Confirm HTTPS works on all covered hosts first.
                </div>
              </div>
            </label>
          </div>
        )}
      </div>

      {isNginx && <NginxBackupGuide onCopy={handleCopy} copied={copiedKey === 'updraft-deny'} />}

      {/* Developer Deep Dive: Generated Full Nginx Config Preview */}
      <DeveloperDeepDive
        title={isNginx ? 'Generated Nginx Configuration (Full Server Block Rules)' : 'Developer Controls: Nginx Configuration Rules'}
        badge="nginx.conf"
        defaultOpen={isNginx}
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '8px' }}>
            <span style={{ fontSize: '12px', color: 'var(--webcare-text-secondary, #475569)' }}>
              {isNginx
                ? 'Full server {} directive bundle matching your active Server Security & Header matrix:'
                : 'If your host runs pure Nginx without Apache/LiteSpeed .htaccess emulation, paste this into your server block:'}
            </span>
            <button
              type="button"
              onClick={() => handleCopy(effectiveNginxPreview, 'nginx_full')}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '4px',
                fontSize: '11px',
                fontWeight: 600,
                color: copiedKey === 'nginx_full' ? '#059669' : 'var(--webcare-primary, #4f46e5)',
                background: 'none',
                border: 'none',
                cursor: 'pointer',
              }}
            >
              {copiedKey === 'nginx_full' ? <Check size={12} /> : <Copy size={12} />}
              {copiedKey === 'nginx_full' ? 'Copied' : 'Copy Nginx Rules'}
            </button>
          </div>
          <pre
            style={{
              padding: '12px',
              borderRadius: '8px',
              background: 'var(--webcare-bg-deep, #090d16)',
              color: '#38bdf8',
              fontSize: '11px',
              fontFamily: 'monospace',
              overflowX: 'auto',
              margin: 0,
            }}
          >
            {effectiveNginxPreview}
          </pre>
        </div>
      </DeveloperDeepDive>
    </div>
  );
};
