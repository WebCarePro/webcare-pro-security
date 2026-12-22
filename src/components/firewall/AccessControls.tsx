import {
  Shield, ArrowRight, Ban, Loader2, Unlock, Trash2, Cloud, List, RefreshCw, Plus, Search, X, ShieldCheck,
  Copy, Clock, Edit2, RotateCcw, ChevronLeft, ChevronRight, ListFilter, Lock, Activity, Globe, Check, Save,
  AlertCircle, Server,
} from 'lucide-react';
import { TargetedAllowlistManagerCard } from '../TargetedAllowlistManagerCard';
import type { FirewallStatus } from '../../FirewallPage';
import type { FirewallSettings, LockedIpItem, WhitelistedIpItem, FirewallRuleCatalogItem } from './types';

interface AccessControlsProps {
  lockedIpsList: LockedIpItem[];
  bannedIpsList: any[];
  handleUnbanAllIps: () => void;
  isUnbanningAllIps: boolean;
  handleClearExpiredBans: () => Promise<void>;
  clearingExpiredBans: boolean;
  cfStatus: any;
  handleSyncAllBlockedToCloudflare: () => Promise<void>;
  isBatchSyncingCf: boolean;
  fetchBlocklistData: () => Promise<void>;
  setBlocklistModalOpen: React.Dispatch<React.SetStateAction<boolean>>;
  loadingBlocklist: boolean;
  handleAddBlockedIpInline: (e: any) => Promise<void>;
  newBlockIp: string;
  setNewBlockIp: React.Dispatch<React.SetStateAction<string>>;
  newBlockReason: string;
  setNewBlockReason: React.Dispatch<React.SetStateAction<string>>;
  addingBlockIp: boolean;
  blockedStatusFilter: "active" | "all" | "expired";
  blockedTableSearch: string;
  blockedPageSize: number;
  blockedPage: number;
  setBlockedTableSearch: React.Dispatch<React.SetStateAction<string>>;
  setBlockedPage: React.Dispatch<React.SetStateAction<number>>;
  setBlockedStatusFilter: React.Dispatch<React.SetStateAction<"active" | "all" | "expired">>;
  setBlockedPageSize: React.Dispatch<React.SetStateAction<number>>;
  copyIncidentToClipboard: (text: string) => void;
  copiedIncidentId: string | null;
  handlePushIpToCloudflareEdge: (rawIp: string, reason?: string) => Promise<void>;
  cfActionIp: string | null;
  handleUnblockIpFromCloudflareEdge: (rawIp: string) => Promise<void>;
  handleOpenEditBlocklistModal: (item: LockedIpItem) => void;
  handleUnblockIpFromModal: (ip: string) => Promise<void>;
  unblockingIp: string | null;
  handleOpenBannedIpsModal: () => Promise<void>;
  handleSyncBlocklistToCloudflare: () => Promise<void>;
  syncingBlocklistToCf: boolean;
  blocklistSyncResult: { success: boolean; message: string; } | null;
  whitelistedIpsList: WhitelistedIpItem[];
  fetchWhitelistData: () => Promise<void>;
  loadingWhitelist: boolean;
  handleAddWhitelistIp: (e: any) => Promise<void>;
  newWhitelistIp: string;
  setNewWhitelistIp: React.Dispatch<React.SetStateAction<string>>;
  newWhitelistScope: "rule" | "category" | "global";
  setNewWhitelistScope: React.Dispatch<React.SetStateAction<"rule" | "category" | "global">>;
  newWhitelistReason: string;
  setNewWhitelistReason: React.Dispatch<React.SetStateAction<string>>;
  newWhitelistSelectedRule: string;
  setNewWhitelistSelectedRule: React.Dispatch<React.SetStateAction<string>>;
  rulesCatalog: FirewallRuleCatalogItem[];
  newWhitelistSelectedCats: string[];
  setNewWhitelistSelectedCats: React.Dispatch<React.SetStateAction<string[]>>;
  newWhitelistExpiresIn: number;
  setNewWhitelistExpiresIn: React.Dispatch<React.SetStateAction<number>>;
  addingWhitelistIp: boolean;
  whitelistSearch: string;
  setWhitelistSearch: React.Dispatch<React.SetStateAction<string>>;
  handleOpenEditWhitelistModal: (item: WhitelistedIpItem) => void;
  handleRemoveWhitelistIp: (ip: string) => Promise<void>;
  removingWhitelistIp: string | null;
  wafSettings: FirewallSettings;
  setWafSettings: React.Dispatch<React.SetStateAction<FirewallSettings>>;
  handleSaveSingleRule: (key: string, explicitValue?: any) => Promise<void>;
  handleOpenCfWhitelistModal: () => Promise<void>;
  handleSyncWhitelistToCloudflare: () => Promise<void>;
  syncingWhitelistToCf: boolean;
  whitelistSyncResult: { success: boolean; message: string; } | null;
  savedSingleRuleSuccess: { [key: string]: boolean; };
  savingSingleRuleKey: string | null;
  handleSaveRuleGroup: (updates: Record<string, any>, groupKey: string, label: string) => Promise<void>;
  status: FirewallStatus | null;
}

export default function AccessControls({
  lockedIpsList, bannedIpsList, handleUnbanAllIps, isUnbanningAllIps, handleClearExpiredBans,
  clearingExpiredBans, cfStatus, handleSyncAllBlockedToCloudflare, isBatchSyncingCf, fetchBlocklistData,
  setBlocklistModalOpen, loadingBlocklist, handleAddBlockedIpInline, newBlockIp, setNewBlockIp,
  newBlockReason, setNewBlockReason, addingBlockIp, blockedStatusFilter, blockedTableSearch, blockedPageSize,
  blockedPage, setBlockedTableSearch, setBlockedPage, setBlockedStatusFilter, setBlockedPageSize,
  copyIncidentToClipboard, copiedIncidentId, handlePushIpToCloudflareEdge, cfActionIp,
  handleUnblockIpFromCloudflareEdge, handleOpenEditBlocklistModal, handleUnblockIpFromModal, unblockingIp,
  handleOpenBannedIpsModal, handleSyncBlocklistToCloudflare, syncingBlocklistToCf, blocklistSyncResult,
  whitelistedIpsList, fetchWhitelistData, loadingWhitelist, handleAddWhitelistIp, newWhitelistIp,
  setNewWhitelistIp, newWhitelistScope, setNewWhitelistScope, newWhitelistReason, setNewWhitelistReason,
  newWhitelistSelectedRule, setNewWhitelistSelectedRule, rulesCatalog, newWhitelistSelectedCats,
  setNewWhitelistSelectedCats, newWhitelistExpiresIn, setNewWhitelistExpiresIn, addingWhitelistIp,
  whitelistSearch, setWhitelistSearch, handleOpenEditWhitelistModal, handleRemoveWhitelistIp,
  removingWhitelistIp, wafSettings, setWafSettings, handleSaveSingleRule, handleOpenCfWhitelistModal,
  handleSyncWhitelistToCloudflare, syncingWhitelistToCf, whitelistSyncResult, savedSingleRuleSuccess,
  savingSingleRuleKey, handleSaveRuleGroup, status,
}: AccessControlsProps) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px', minWidth: 0 }}>
      {/* Quick Link Banner to Dedicated Bans & Allowlists Full Page View */}
      <div
        className="webcare-firewall-card"
        style={{
          padding: '12px 16px',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: '12px',
          background: 'var(--webcare-bg-surface-elevated, #f8fafc)',
          border: '1px solid var(--webcare-border, #e2e8f0)',
          borderRadius: '8px'
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <Shield size={16} color="#dc2626" />
          <span style={{ fontSize: '13px', color: 'var(--webcare-text-secondary, #475569)' }}>
            Prefer a full-screen dedicated management workspace?
          </span>
        </div>
        <a
          href="admin.php?page=webcare-pro-logs&tab=bans-allow-lists"
          className="webcare-btn webcare-btn-secondary"
          style={{
            fontSize: '12px',
            padding: '5px 12px',
            fontWeight: 600,
            display: 'inline-flex',
            alignItems: 'center',
            gap: '6px',
            color: 'var(--webcare-text-primary, #0f172a)'
          }}
        >
          <span>Open Dedicated Bans &amp; Allowlists Page</span>
          <ArrowRight size={13} />
        </a>
      </div>

      {/* Blocked IP Addresses & Subnets (Central Blocklist Card) */}
      <div id="webcare-blocked-ips-section" className="webcare-firewall-card" style={{ padding: '20px' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '12px', flexWrap: 'wrap', gap: '8px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <h3 className="webcare-firewall-section-title" style={{ fontSize: '16px', display: 'flex', alignItems: 'center', gap: '8px', margin: 0 }}>
              <Ban size={18} color="#dc2626" /> Blocked IP Addresses & Subnets
            </h3>
            {(() => {
              const activeCount = lockedIpsList.filter(item => !item.is_expired).length;
              const expiredCount = lockedIpsList.filter(item => item.is_expired).length;
              return (
                <>
                  <span style={{
                    fontSize: '11px',
                    fontWeight: 700,
                    padding: '2px 8px',
                    borderRadius: '10px',
                    background: activeCount > 0 ? 'rgba(220, 38, 38, 0.1)' : 'var(--webcare-bg-elevated, #f1f5f9)',
                    color: activeCount > 0 ? '#dc2626' : 'var(--webcare-text-muted, #64748b)',
                    border: `1px solid ${activeCount > 0 ? 'rgba(220, 38, 38, 0.25)' : 'var(--webcare-border, #e2e8f0)'}`
                  }}>
                    {activeCount} Active
                  </span>
                  {expiredCount > 0 && (
                    <span style={{
                      fontSize: '11px',
                      fontWeight: 700,
                      padding: '2px 8px',
                      borderRadius: '10px',
                      background: 'rgba(245, 158, 11, 0.12)',
                      color: '#d97706',
                      border: '1px solid rgba(245, 158, 11, 0.3)'
                    }}>
                      {expiredCount} Expired
                    </span>
                  )}
                </>
              );
            })()}
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            {Boolean(lockedIpsList.length > 0 || bannedIpsList.length > 0) && (
              <button
                type="button"
                className="webcare-btn"
                onClick={handleUnbanAllIps}
                disabled={isUnbanningAllIps}
                style={{
                  fontSize: '11px',
                  padding: '5px 12px',
                  background: 'rgba(239, 68, 68, 0.08)',
                  border: '1px solid rgba(239, 68, 68, 0.35)',
                  color: '#dc2626',
                  borderRadius: '5px',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '5px',
                  fontWeight: 700,
                  cursor: isUnbanningAllIps ? 'not-allowed' : 'pointer'
                }}
                title="Unban all IP addresses from local firewall and Cloudflare Edge in 1 click"
              >
                {isUnbanningAllIps ? <Loader2 size={12} className="webcare-spin-icon" /> : <Unlock size={12} />}
                <span>{isUnbanningAllIps ? 'Unbanning All...' : 'Unban All IPs'}</span>
              </button>
            )}
            {Boolean(lockedIpsList.some(item => item.is_expired)) && (
              <button
                type="button"
                className="webcare-btn"
                onClick={handleClearExpiredBans}
                disabled={clearingExpiredBans}
                style={{
                  fontSize: '11px',
                  padding: '5px 12px',
                  background: 'rgba(239, 68, 68, 0.08)',
                  border: '1px solid rgba(239, 68, 68, 0.3)',
                  color: '#dc2626',
                  borderRadius: '5px',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '5px',
                  fontWeight: 600,
                  cursor: clearingExpiredBans ? 'not-allowed' : 'pointer'
                }}
                title="Purge all expired temporary ban records from the database in one click"
              >
                {clearingExpiredBans ? <Loader2 size={12} className="webcare-spin-icon" /> : <Trash2 size={12} />}
                <span>{clearingExpiredBans ? 'Clearing...' : `Clear Expired (${lockedIpsList.filter(item => item.is_expired).length})`}</span>
              </button>
            )}
            {Boolean(cfStatus?.configured && lockedIpsList.length > 0) && (
              <button
                type="button"
                className="webcare-btn"
                onClick={handleSyncAllBlockedToCloudflare}
                disabled={isBatchSyncingCf}
                style={{
                  fontSize: '11px',
                  padding: '5px 12px',
                  background: 'rgba(249, 115, 22, 0.08)',
                  border: '1px solid rgba(249, 115, 22, 0.35)',
                  color: '#ea580c',
                  borderRadius: '5px',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '5px',
                  fontWeight: 700,
                  cursor: isBatchSyncingCf ? 'not-allowed' : 'pointer'
                }}
                title="Push all active local blocked IP addresses and subnets to Cloudflare Edge IP Access Rules"
              >
                {isBatchSyncingCf ? <Loader2 size={12} className="webcare-spin-icon" /> : <Cloud size={12} />}
                <span>{isBatchSyncingCf ? 'Pushing to Edge...' : 'Sync All to Cloudflare Edge'}</span>
              </button>
            )}
            <button
              type="button"
              className="webcare-btn"
              onClick={() => {
                fetchBlocklistData();
                setBlocklistModalOpen(true);
              }}
              style={{
                fontSize: '11px',
                padding: '5px 12px',
                background: 'var(--webcare-bg-surface, #f1f5f9)',
                border: '1px solid var(--webcare-border-strong, #cbd5e1)',
                color: 'var(--webcare-text-primary, #0f172a)',
                borderRadius: '5px',
                display: 'flex',
                alignItems: 'center',
                gap: '5px',
                fontWeight: 600,
                cursor: 'pointer'
              }}
            >
              <List size={12} color="#dc2626" /> Detailed Lockouts Modal
            </button>
            <button
              type="button"
              className="webcare-btn"
              onClick={fetchBlocklistData}
              disabled={loadingBlocklist}
              style={{
                fontSize: '11px',
                padding: '5px 10px',
                background: 'none',
                border: '1px solid var(--webcare-border, #e2e8f0)',
                color: 'var(--webcare-text-muted, #64748b)',
                borderRadius: '5px',
                display: 'flex',
                alignItems: 'center',
                gap: '4px',
                cursor: 'pointer'
              }}
              title="Refresh blocked IPs list"
            >
              <RefreshCw size={11} className={loadingBlocklist ? 'webcare-spin' : ''} />
            </button>
          </div>
        </div>

        <p className="webcare-firewall-section-desc" style={{ marginBottom: '14px', fontSize: '12px', lineHeight: 1.45 }}>
          Connections originating from these IPs are rejected immediately with HTTP 403 Forbidden before reaching WordPress. Add single IPv4/IPv6 addresses or CIDR subnets (e.g. <code>203.0.113.0/24</code>) with an administrative reason.
        </p>

        {/* Add Blocked IP Form Strip */}
        <form onSubmit={handleAddBlockedIpInline} style={{
          background: 'var(--webcare-bg-elevated, #f8fafc)',
          border: '1px solid var(--webcare-border, #e2e8f0)',
          borderRadius: '8px',
          padding: '12px 14px',
          marginBottom: '16px',
          display: 'flex',
          flexDirection: 'column',
          gap: '8px'
        }}>
          <div style={{ fontSize: '11.5px', fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)', display: 'flex', alignItems: 'center', gap: '6px' }}>
            <Plus size={13} color="#dc2626" />
            <span>Add IP or Subnet to Blocklist</span>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'minmax(180px, 1.2fr) minmax(220px, 2fr) auto', gap: '10px', alignItems: 'center' }}>
            <div>
              <input
                type="text"
                placeholder="IP or Subnet (e.g. 198.51.100.26 or 203.0.113.0/24)"
                value={newBlockIp}
                onChange={(e) => setNewBlockIp(e.target.value)}
                className="webcare-firewall-input"
                style={{ width: '100%', fontSize: '12px', padding: '7px 10px', fontFamily: 'monospace' }}
                required
              />
            </div>
            <div>
              <input
                type="text"
                placeholder="Reason (e.g. Malicious scanning detected, brute-force bot)"
                value={newBlockReason}
                onChange={(e) => setNewBlockReason(e.target.value)}
                className="webcare-firewall-input"
                style={{ width: '100%', fontSize: '12px', padding: '7px 10px' }}
              />
            </div>
            <button
              type="submit"
              className="webcare-btn"
              disabled={addingBlockIp || !newBlockIp.trim()}
              style={{
                padding: '7px 16px',
                background: '#dc2626',
                color: '#ffffff',
                border: 'none',
                borderRadius: '5px',
                fontSize: '12px',
                fontWeight: 600,
                cursor: (addingBlockIp || !newBlockIp.trim()) ? 'not-allowed' : 'pointer',
                display: 'flex',
                alignItems: 'center',
                gap: '5px',
                whiteSpace: 'nowrap'
              }}
            >
              {addingBlockIp ? <Loader2 size={12} className="webcare-spin" /> : <Ban size={12} />}
              Block IP
            </button>
          </div>
        </form>

        {/* Blocked IPs Table Header / Filter Bar */}
        {(() => {
          const filteredBlocked = lockedIpsList.filter(item => {
            if (blockedStatusFilter === 'active' && item.is_expired) return false;
            if (blockedStatusFilter === 'expired' && !item.is_expired) return false;
            if (!blockedTableSearch.trim()) return true;
            const q = blockedTableSearch.toLowerCase();
            return item.ip.toLowerCase().includes(q) || item.reason?.toLowerCase().includes(q) || item.incident_id?.toLowerCase().includes(q);
          });
          // Sort descending by latest ban timestamp so the latest banned IP appears first
          const sortedBlocked = [...filteredBlocked].sort((a, b) => {
            const tsA = typeof a.blocked_at_raw === 'number' ? a.blocked_at_raw : 0;
            const tsB = typeof b.blocked_at_raw === 'number' ? b.blocked_at_raw : 0;
            return tsB - tsA;
          });
          const totalBlockedPages = Math.max(1, Math.ceil(sortedBlocked.length / blockedPageSize));
          const currentBlockedPage = Math.min(blockedPage, totalBlockedPages);
          const startIndex = (currentBlockedPage - 1) * blockedPageSize;
          const pagedBlocked = sortedBlocked.slice(startIndex, startIndex + blockedPageSize);

          const activeCount = lockedIpsList.filter(item => !item.is_expired).length;
          const expiredCount = lockedIpsList.filter(item => item.is_expired).length;

          return (
            <>
              <div style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '10px',
                marginBottom: '8px',
                flexWrap: 'wrap'
              }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flex: 1, minWidth: '220px', flexWrap: 'wrap' }}>
                  <div style={{ position: 'relative', maxWidth: '320px', flex: 1, minWidth: '200px' }}>
                    <Search size={13} style={{ position: 'absolute', left: '8px', top: '50%', transform: 'translateY(-50%)', color: 'var(--webcare-text-muted, #94a3b8)' }} />
                    <input
                      type="text"
                      placeholder="Filter blocked IPs, reason, or incident..."
                      value={blockedTableSearch}
                      onChange={(e) => {
                        setBlockedTableSearch(e.target.value);
                        setBlockedPage(1);
                      }}
                      className="webcare-firewall-input"
                      style={{
                        width: '100%',
                        padding: '5px 8px 5px 26px',
                        fontSize: '11px',
                        borderRadius: '4px'
                      }}
                    />
                    {blockedTableSearch && (
                      <button
                        type="button"
                        onClick={() => {
                          setBlockedTableSearch('');
                          setBlockedPage(1);
                        }}
                        style={{
                          position: 'absolute',
                          right: '6px',
                          top: '50%',
                          transform: 'translateY(-50%)',
                          background: 'none',
                          border: 'none',
                          cursor: 'pointer',
                          color: 'var(--webcare-text-muted, #94a3b8)',
                          padding: 0
                        }}
                      >
                        <X size={12} />
                      </button>
                    )}
                  </div>

                  {/* Quick Status Filter Pills */}
                  <div style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                    <button
                      type="button"
                      className="webcare-btn-micro"
                      onClick={() => { setBlockedStatusFilter('all'); setBlockedPage(1); }}
                      style={{
                        fontSize: '10.5px',
                        fontWeight: blockedStatusFilter === 'all' ? 700 : 500,
                        padding: '3px 8px',
                        borderRadius: '12px',
                        background: blockedStatusFilter === 'all' ? 'var(--webcare-primary, #4f46e5)' : 'none',
                        color: blockedStatusFilter === 'all' ? '#ffffff' : 'var(--webcare-text-muted, #64748b)',
                        border: `1px solid ${blockedStatusFilter === 'all' ? 'var(--webcare-primary, #4f46e5)' : 'var(--webcare-border, #e2e8f0)'}`
                      }}
                    >
                      All ({lockedIpsList.length})
                    </button>
                    <button
                      type="button"
                      className="webcare-btn-micro"
                      onClick={() => { setBlockedStatusFilter('active'); setBlockedPage(1); }}
                      style={{
                        fontSize: '10.5px',
                        fontWeight: blockedStatusFilter === 'active' ? 700 : 500,
                        padding: '3px 8px',
                        borderRadius: '12px',
                        background: blockedStatusFilter === 'active' ? '#dc2626' : 'none',
                        color: blockedStatusFilter === 'active' ? '#ffffff' : 'var(--webcare-text-muted, #64748b)',
                        border: `1px solid ${blockedStatusFilter === 'active' ? '#dc2626' : 'var(--webcare-border, #e2e8f0)'}`
                      }}
                    >
                      Active ({activeCount})
                    </button>
                    <button
                      type="button"
                      className="webcare-btn-micro"
                      onClick={() => { setBlockedStatusFilter('expired'); setBlockedPage(1); }}
                      style={{
                        fontSize: '10.5px',
                        fontWeight: blockedStatusFilter === 'expired' ? 700 : 500,
                        padding: '3px 8px',
                        borderRadius: '12px',
                        background: blockedStatusFilter === 'expired' ? '#d97706' : 'none',
                        color: blockedStatusFilter === 'expired' ? '#ffffff' : 'var(--webcare-text-muted, #64748b)',
                        border: `1px solid ${blockedStatusFilter === 'expired' ? '#d97706' : 'var(--webcare-border, #e2e8f0)'}`
                      }}
                    >
                      Expired ({expiredCount})
                    </button>
                  </div>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)' }}>
                    <span>Per page:</span>
                    <select
                      value={blockedPageSize}
                      onChange={(e) => {
                        setBlockedPageSize(Number(e.target.value));
                        setBlockedPage(1);
                      }}
                      className="webcare-firewall-input"
                      style={{ padding: '3px 6px', fontSize: '11px', borderRadius: '4px' }}
                    >
                      <option value={10}>10</option>
                      <option value={25}>25</option>
                      <option value={50}>50</option>
                      <option value={100}>100</option>
                    </select>
                  </div>
                  <span style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)' }}>
                    {filteredBlocked.length} of {lockedIpsList.length} IPs listed
                  </span>
                </div>
              </div>

              {/* Blocked IPs Table */}
              <div style={{
                borderRadius: '6px',
                border: '1px solid var(--webcare-border, #e2e8f0)',
                overflow: 'hidden',
                marginBottom: '10px',
                background: 'var(--webcare-bg-surface, #ffffff)'
              }}>
                <table className="webcare-table" style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px', margin: 0 }}>
                  <thead>
                    <tr style={{ background: 'var(--webcare-bg-elevated, #f8fafc)', borderBottom: '1px solid var(--webcare-border, #e2e8f0)' }}>
                      <th style={{ padding: '8px 12px', textAlign: 'left', fontWeight: 600, color: 'var(--webcare-text-secondary, #475569)', width: '24%' }}>IP Address / Subnet</th>
                      <th style={{ padding: '8px 12px', textAlign: 'left', fontWeight: 600, color: 'var(--webcare-text-secondary, #475569)', width: '32%' }}>Reason & Violation Attribution</th>
                      <th style={{ padding: '8px 12px', textAlign: 'left', fontWeight: 600, color: 'var(--webcare-text-secondary, #475569)', width: '22%' }}>Ban Issued & Timing</th>
                      <th style={{ padding: '8px 12px', textAlign: 'right', fontWeight: 600, color: 'var(--webcare-text-secondary, #475569)', width: '22%' }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {loadingBlocklist ? (
                      <tr>
                        <td colSpan={4} style={{ padding: '24px', textAlign: 'center', color: 'var(--webcare-text-muted, #64748b)' }}>
                          <Loader2 size={16} className="webcare-spin" style={{ margin: '0 auto 6px', color: '#4f46e5' }} />
                          <span style={{ fontSize: '12px' }}>Loading blocked addresses...</span>
                        </td>
                      </tr>
                    ) : filteredBlocked.length === 0 ? (
                      <tr>
                        <td colSpan={4} style={{ padding: '28px 16px', textAlign: 'center', color: 'var(--webcare-text-muted, #64748b)' }}>
                          <ShieldCheck size={28} color="#16a34a" style={{ margin: '0 auto 6px' }} />
                          <div style={{ fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)', fontSize: '13px' }}>
                            {blockedTableSearch ? 'No Matching Blocked IPs' : 'No Blocked IP Addresses'}
                          </div>
                          <p style={{ margin: '2px 0 0', fontSize: '11px' }}>
                            {blockedTableSearch
                              ? 'Try modifying your filter keyword or click clear.'
                              : 'Your firewall blocklist is empty. Add abusive IPs above to deny access immediately.'}
                          </p>
                        </td>
                      </tr>
                    ) : (
                      pagedBlocked.map((item, idx) => {
                        const isManual = item.type === 'manual_admin' || !!item.admin_user;
                        const isPermanent = item.is_permanent || item.duration === 'Permanent';
                        const rawItemIp = (item.ip || '').trim().toLowerCase();
                        const isCfBlocked = bannedIpsList.some(r => (r.ip || '').trim().toLowerCase() === rawItemIp);
                        return (
                          <tr key={item.ip || idx} style={{ borderBottom: '1px solid var(--webcare-border, #e2e8f0)' }}>
                            <td style={{ padding: '10px 12px', verticalAlign: 'middle' }}>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                                <code style={{
                                  fontSize: '12.5px',
                                  fontWeight: 700,
                                  color: '#dc2626',
                                  background: 'rgba(220, 38, 38, 0.08)',
                                  padding: '2px 6px',
                                  borderRadius: '4px',
                                  fontFamily: 'monospace'
                                }}>
                                  {item.ip}
                                </code>
                                <button
                                  type="button"
                                  onClick={() => copyIncidentToClipboard(item.ip)}
                                  title="Copy IP"
                                  style={{
                                    background: 'none',
                                    border: 'none',
                                    cursor: 'pointer',
                                    color: 'var(--webcare-text-muted, #94a3b8)',
                                    padding: '2px'
                                  }}
                                >
                                  <Copy size={11} />
                                </button>
                              </div>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '4px', marginTop: '4px' }}>
                                <span className={`webcare-lockout-badge-pill ${isManual ? 'is-manual' : 'is-danger'}`} style={{ fontSize: '9.5px', padding: '1px 5px', borderRadius: '3px' }}>
                                  {item.badge}
                                </span>
                                {item.incident_id && (
                                  <button
                                    type="button"
                                    onClick={() => copyIncidentToClipboard(item.incident_id!)}
                                    className="webcare-lockout-incident-pill"
                                    style={{ fontSize: '9.5px', padding: '1px 5px', borderRadius: '3px', cursor: 'pointer', border: 'none' }}
                                    title="Copy incident ID"
                                  >
                                    {copiedIncidentId === item.incident_id ? 'Copied!' : item.incident_id}
                                  </button>
                                )}
                              </div>
                            </td>

                            <td style={{ padding: '10px 12px', verticalAlign: 'middle' }}>
                              <div style={{ fontSize: '11.5px', color: 'var(--webcare-text-primary, #0f172a)', lineHeight: 1.4 }}>
                                {isManual && item.admin_user && (
                                  <span style={{ fontWeight: 600, color: '#1d4ed8' }}>By {item.admin_user}: </span>
                                )}
                                {item.reason}
                              </div>
                            </td>

                            <td style={{ padding: '10px 12px', verticalAlign: 'middle', fontSize: '11px' }}>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '5px' }}>
                                <Clock size={11} color="var(--webcare-text-muted, #64748b)" />
                                <span style={{ fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)' }}>
                                  {item.blocked_at}
                                </span>
                              </div>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginTop: '3px' }}>
                                <span style={{ color: 'var(--webcare-text-muted, #64748b)', fontSize: '10px' }}>
                                  {item.ban_ago}
                                </span>
                                <span style={{ fontSize: '9px', color: 'var(--webcare-border, #cbd5e1)' }}>•</span>
                                <span style={{
                                  fontSize: '10px',
                                  fontWeight: 600,
                                  color: isPermanent ? '#475569' : '#dc2626'
                                }}>
                                  {isPermanent ? 'Permanent Ban' : item.time_remaining || item.duration}
                                </span>
                              </div>
                            </td>

                            <td style={{ padding: '10px 12px', textAlign: 'right', verticalAlign: 'middle' }}>
                              <div style={{ display: 'inline-flex', alignItems: 'center', gap: '5px', flexWrap: 'wrap', justifyContent: 'flex-end' }}>
                                {/* Cloudflare Edge Toggle Button: Show Block if not blocked on Edge, or Unblock if currently blocked on Edge */}
                                {!isCfBlocked ? (
                                  <button
                                    type="button"
                                    className="webcare-btn"
                                    onClick={() => handlePushIpToCloudflareEdge(item.ip, item.reason)}
                                    disabled={cfActionIp === `push-${item.ip}`}
                                    style={{
                                      fontSize: '10.5px',
                                      padding: '4px 8px',
                                      borderRadius: '4px',
                                      background: '#ea580c',
                                      color: '#ffffff',
                                      border: 'none',
                                      cursor: cfActionIp === `push-${item.ip}` ? 'not-allowed' : 'pointer',
                                      display: 'inline-flex',
                                      alignItems: 'center',
                                      gap: '4px',
                                      fontWeight: 600
                                    }}
                                    title="Push IP to Cloudflare Edge Blocklist"
                                  >
                                    {cfActionIp === `push-${item.ip}` ? (
                                      <Loader2 size={10} className="webcare-spin" />
                                    ) : (
                                      <Cloud size={10} />
                                    )}
                                    CF Edge Block
                                  </button>
                                ) : (
                                  <button
                                    type="button"
                                    className="webcare-btn"
                                    onClick={() => handleUnblockIpFromCloudflareEdge(item.ip)}
                                    disabled={cfActionIp === `unblock-${item.ip}`}
                                    style={{
                                      fontSize: '10.5px',
                                      padding: '4px 8px',
                                      borderRadius: '4px',
                                      background: 'rgba(234, 88, 12, 0.1)',
                                      color: '#c2410c',
                                      border: '1px solid rgba(234, 88, 12, 0.3)',
                                      cursor: cfActionIp === `unblock-${item.ip}` ? 'not-allowed' : 'pointer',
                                      display: 'inline-flex',
                                      alignItems: 'center',
                                      gap: '4px',
                                      fontWeight: 600
                                    }}
                                    title="Unblock IP from Cloudflare Edge"
                                  >
                                    {cfActionIp === `unblock-${item.ip}` ? (
                                      <Loader2 size={10} className="webcare-spin" />
                                    ) : (
                                      <Unlock size={10} />
                                    )}
                                    CF Edge Unblock
                                  </button>
                                )}

                                {/* Modify / Edit Block Policy Button */}
                                <button
                                  type="button"
                                  className="webcare-btn"
                                  onClick={() => handleOpenEditBlocklistModal(item)}
                                  style={{
                                    fontSize: '10.5px',
                                    padding: '4px 8px',
                                    borderRadius: '4px',
                                    background: 'none',
                                    color: 'var(--webcare-text-secondary, #475569)',
                                    border: '1px solid var(--webcare-border, #cbd5e1)',
                                    cursor: 'pointer',
                                    display: 'inline-flex',
                                    alignItems: 'center',
                                    gap: '4px',
                                    fontWeight: 600
                                  }}
                                  title="Modify duration or reason for this banned IP"
                                >
                                  <Edit2 size={10} />
                                  Edit
                                </button>

                                {/* Local Origin Firewall Action: Unblock for Active, Remove + Re-block for Expired */}
                                {item.is_expired ? (
                                  <>
                                    <button
                                      type="button"
                                      className="webcare-btn"
                                      onClick={() => handleOpenEditBlocklistModal(item)}
                                      style={{
                                        fontSize: '10.5px',
                                        padding: '4px 8px',
                                        borderRadius: '4px',
                                        background: 'rgba(249, 115, 22, 0.1)',
                                        color: '#ea580c',
                                        border: '1px solid rgba(249, 115, 22, 0.3)',
                                        cursor: 'pointer',
                                        display: 'inline-flex',
                                        alignItems: 'center',
                                        gap: '4px',
                                        fontWeight: 600
                                      }}
                                      title="Re-ban this IP with a fresh duration"
                                    >
                                      <RotateCcw size={10} />
                                      Re-block
                                    </button>
                                    <button
                                      type="button"
                                      className="webcare-btn"
                                      onClick={() => handleUnblockIpFromModal(item.ip)}
                                      disabled={unblockingIp === item.ip}
                                      style={{
                                        fontSize: '10.5px',
                                        padding: '4px 8px',
                                        borderRadius: '4px',
                                        background: 'rgba(239, 68, 68, 0.08)',
                                        color: '#dc2626',
                                        border: '1px solid rgba(239, 68, 68, 0.25)',
                                        cursor: unblockingIp === item.ip ? 'not-allowed' : 'pointer',
                                        display: 'inline-flex',
                                        alignItems: 'center',
                                        gap: '4px',
                                        fontWeight: 600
                                      }}
                                      title="Remove this expired record from the blocklist"
                                    >
                                      {unblockingIp === item.ip ? <Loader2 size={10} className="webcare-spin" /> : <Trash2 size={10} />}
                                      Remove
                                    </button>
                                  </>
                                ) : (
                                  <button
                                    type="button"
                                    className="webcare-btn"
                                    onClick={() => handleUnblockIpFromModal(item.ip)}
                                    disabled={unblockingIp === item.ip}
                                    style={{
                                      fontSize: '10.5px',
                                      padding: '4px 8px',
                                      borderRadius: '4px',
                                      background: '#0284c7',
                                      color: '#ffffff',
                                      border: 'none',
                                      cursor: unblockingIp === item.ip ? 'not-allowed' : 'pointer',
                                      display: 'inline-flex',
                                      alignItems: 'center',
                                      gap: '4px',
                                      fontWeight: 600
                                    }}
                                    title="Unblock this IP locally from WordPress"
                                  >
                                    {unblockingIp === item.ip ? <Loader2 size={10} className="webcare-spin" /> : <Unlock size={10} />}
                                    Unblock
                                  </button>
                                )}
                              </div>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>

              {/* Pagination Bar for Blocked IPs */}
              {filteredBlocked.length > 0 && (
                <div className="webcare-waf-pagination-bar" style={{
                  borderRadius: '6px',
                  marginBottom: '14px',
                  border: '1px solid var(--webcare-border, #e2e8f0)',
                  padding: '8px 14px'
                }}>
                  <div style={{ fontSize: '11.5px', color: 'var(--webcare-text-muted, #64748b)' }}>
                    Showing <strong>{filteredBlocked.length > 0 ? (currentBlockedPage - 1) * blockedPageSize + 1 : 0}</strong> &ndash; <strong>{Math.min(filteredBlocked.length, currentBlockedPage * blockedPageSize)}</strong> of <strong>{filteredBlocked.length}</strong> blocked entries
                  </div>

                  {totalBlockedPages > 1 && (
                    <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                      <button
                        type="button"
                        className="webcare-btn-micro"
                        disabled={currentBlockedPage <= 1}
                        onClick={() => setBlockedPage(prev => Math.max(1, prev - 1))}
                        style={{ display: 'inline-flex', alignItems: 'center', gap: '3px', fontSize: '11px', padding: '3px 8px' }}
                      >
                        <ChevronLeft size={12} /> Prev
                      </button>

                      <span style={{ fontSize: '11.5px', color: 'var(--webcare-text-secondary, #475569)', padding: '0 4px' }}>
                        Page <strong>{currentBlockedPage}</strong> of <strong>{totalBlockedPages}</strong>
                      </span>

                      <button
                        type="button"
                        className="webcare-btn-micro"
                        disabled={currentBlockedPage >= totalBlockedPages}
                        onClick={() => setBlockedPage(prev => Math.min(totalBlockedPages, prev + 1))}
                        style={{ display: 'inline-flex', alignItems: 'center', gap: '3px', fontSize: '11px', padding: '3px 8px' }}
                      >
                        Next <ChevronRight size={12} />
                      </button>
                    </div>
                  )}
                </div>
              )}
            </>
          );
        })()}

        <div className="webcare-firewall-callout" style={{ fontSize: '11px', padding: '10px 12px', marginBottom: '12px' }}>
          <strong style={{ display: 'block', marginBottom: '2px', color: 'var(--webcare-text-primary, #0f172a)' }}>Blocklist Policy:</strong>
          Removing an IP ban leaves other firewall rules in place. Check for separate bans at your hosting provider or Cloudflare.
        </div>

        {/* 1-Click Cloudflare Edge Blocklist Sync */}
        <div className="webcare-firewall-rule-card" style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: '10px',
          padding: '12px 14px'
        }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
              <Cloud size={14} color="#dc2626" />
              <strong style={{ fontSize: '12.5px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                Cloudflare Edge Sync for IP Blocklist
              </strong>
            </div>
            <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
              Creates <code>mode: block</code> IP Access Rules at Cloudflare Edge so malicious traffic is rejected before reaching your origin server.
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            <button
              type="button"
              className="webcare-btn"
              onClick={handleOpenBannedIpsModal}
              style={{
                background: 'var(--webcare-bg-surface, #ffffff)',
                color: 'var(--webcare-text-primary, #0f172a)',
                border: '1px solid var(--webcare-border, #cbd5e1)',
                padding: '6px 12px',
                borderRadius: '6px',
                fontWeight: 600,
                fontSize: '12px',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '5px',
                cursor: 'pointer'
              }}
              title="View existing blocklisted IPs active at Cloudflare Edge and manage/unblock them"
            >
              <ListFilter size={13} color="#dc2626" />
              View Cloudflare Blocklisted IPs
            </button>

            <button
              type="button"
              className="webcare-btn"
              onClick={handleSyncBlocklistToCloudflare}
              disabled={syncingBlocklistToCf || lockedIpsList.length === 0}
              style={{
                background: '#dc2626',
                color: '#ffffff',
                border: 'none',
                padding: '6px 14px',
                borderRadius: '6px',
                fontWeight: 600,
                fontSize: '12px',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '5px',
                cursor: (syncingBlocklistToCf || lockedIpsList.length === 0) ? 'not-allowed' : 'pointer'
              }}
            >
              {syncingBlocklistToCf ? <Loader2 size={13} className="webcare-spin" /> : <RefreshCw size={13} />}
              Sync Blocklist to Cloudflare Edge
            </button>
          </div>
        </div>

        {blocklistSyncResult && (
          <div style={{
            padding: '10px 14px',
            borderRadius: '6px',
            fontSize: '12px',
            marginTop: '12px',
            background: blocklistSyncResult.success ? '#ecfdf5' : '#fef2f2',
            border: blocklistSyncResult.success ? '1px solid #a7f3d0' : '1px solid #fecaca',
            color: blocklistSyncResult.success ? '#065f46' : '#991b1b'
          }}>
            {blocklistSyncResult.message}
          </div>
        )}
      </div>

      {/* Whitelisted IP Addresses */}
      <div className="webcare-firewall-card" style={{ padding: '20px' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '12px', flexWrap: 'wrap', gap: '8px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <h3 className="webcare-firewall-section-title" style={{ fontSize: '16px', display: 'flex', alignItems: 'center', gap: '8px', margin: 0 }}>
              <Lock size={18} color="#16a34a" /> Whitelisted IP Addresses
            </h3>
            <span style={{
              fontSize: '11px',
              fontWeight: 700,
              padding: '2px 8px',
              borderRadius: '10px',
              background: whitelistedIpsList.length > 0 ? 'rgba(22, 163, 74, 0.1)' : 'var(--webcare-bg-elevated, #f1f5f9)',
              color: whitelistedIpsList.length > 0 ? '#15803d' : 'var(--webcare-text-muted, #64748b)',
              border: `1px solid ${whitelistedIpsList.length > 0 ? 'rgba(22, 163, 74, 0.25)' : 'var(--webcare-border, #e2e8f0)'}`
            }}>
              {whitelistedIpsList.length} Trusted
            </span>
          </div>
          <button
            type="button"
            className="webcare-btn"
            onClick={fetchWhitelistData}
            disabled={loadingWhitelist}
            style={{
              fontSize: '11px',
              padding: '5px 10px',
              background: 'none',
              border: '1px solid var(--webcare-border, #e2e8f0)',
              color: 'var(--webcare-text-muted, #64748b)',
              borderRadius: '5px',
              display: 'flex',
              alignItems: 'center',
              gap: '4px',
              cursor: 'pointer'
            }}
            title="Refresh whitelisted IPs"
          >
            <RefreshCw size={11} className={loadingWhitelist ? 'webcare-spin' : ''} />
          </button>
        </div>

        <p className="webcare-firewall-section-desc" style={{ marginBottom: '14px', fontSize: '12px', lineHeight: 1.45 }}>
          Requests originating from these IPs are granted high-trust access. Pre-auth traffic bypasses login rate limits and diagnostic tripwires; active admin sessions bypass all inspection. Add single IPs or entire subnets with a documented reason.
        </p>

        {/* Add Whitelisted IP Form Strip */}
        <form onSubmit={handleAddWhitelistIp} style={{
          background: 'var(--webcare-bg-elevated, #f8fafc)',
          border: '1px solid var(--webcare-border, #e2e8f0)',
          borderRadius: '8px',
          padding: '14px 16px',
          marginBottom: '16px',
          display: 'flex',
          flexDirection: 'column',
          gap: '12px'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '8px' }}>
            <div style={{ fontSize: '12px', fontWeight: 700, color: 'var(--webcare-text-primary, #0f172a)', display: 'flex', alignItems: 'center', gap: '6px' }}>
              <Plus size={14} color="#16a34a" />
              <span>Add IP or Subnet to Allowlist</span>
            </div>
            <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)' }}>
              Granular Least-Privilege Exemption Policy
            </div>
          </div>

          {/* Primary Row: IP, Scope Selector, Reason */}
          <div style={{ display: 'grid', gridTemplateColumns: 'minmax(180px, 1.2fr) minmax(180px, 1.1fr) minmax(200px, 1.8fr)', gap: '10px', alignItems: 'center' }}>
            <div>
              <label style={{ display: 'block', fontSize: '11px', fontWeight: 600, color: 'var(--webcare-text-secondary, #475569)', marginBottom: '3px' }}>
                IP Address or CIDR Subnet:
              </label>
              <input
                type="text"
                placeholder="e.g. 192.168.1.100 or 10.0.0.0/24"
                value={newWhitelistIp}
                onChange={(e) => setNewWhitelistIp(e.target.value)}
                className="webcare-firewall-input"
                style={{ width: '100%', fontSize: '12px', padding: '7px 10px', fontFamily: 'monospace' }}
                required
              />
            </div>

            <div>
              <label style={{ display: 'block', fontSize: '11px', fontWeight: 600, color: 'var(--webcare-text-secondary, #475569)', marginBottom: '3px' }}>
                Exemption Scope:
              </label>
              <select
                value={newWhitelistScope}
                onChange={(e) => setNewWhitelistScope(e.target.value as any)}
                className="webcare-firewall-input"
                style={{ width: '100%', fontSize: '12px', padding: '7px 10px' }}
              >
                <option value="global">All Firewall Rules (Global Pass)</option>
                <option value="rule">Single Firewall Rule (Safest)</option>
                <option value="category">Group Category (e.g. Identity Defense)</option>
              </select>
            </div>

            <div>
              <label style={{ display: 'block', fontSize: '11px', fontWeight: 600, color: 'var(--webcare-text-secondary, #475569)', marginBottom: '3px' }}>
                Audit Justification / Description:
              </label>
              <input
                type="text"
                placeholder="e.g. Office static IP, VPN gateway, dev workstation"
                value={newWhitelistReason}
                onChange={(e) => setNewWhitelistReason(e.target.value)}
                className="webcare-firewall-input"
                style={{ width: '100%', fontSize: '12px', padding: '7px 10px' }}
              />
            </div>
          </div>

          {/* Secondary Row: Specific Rule or Category Group Multi-select + TTL Expiration + Action Button */}
          <div style={{ display: 'grid', gridTemplateColumns: newWhitelistScope === 'global' ? 'minmax(200px, 1fr) auto' : 'minmax(240px, 2fr) minmax(180px, 1fr) auto', gap: '10px', alignItems: newWhitelistScope === 'category' ? 'flex-start' : 'flex-end', paddingTop: '6px', borderTop: '1px dashed var(--webcare-border, #e2e8f0)' }}>
            {newWhitelistScope === 'rule' && (
              <div>
                <label style={{ display: 'block', fontSize: '11px', fontWeight: 600, color: 'var(--webcare-text-secondary, #475569)', marginBottom: '3px' }}>
                  Select Specific Rule to Exempt:
                </label>
                <select
                  value={newWhitelistSelectedRule}
                  onChange={(e) => {
                    const rId = e.target.value;
                    setNewWhitelistSelectedRule(rId);
                    if (!newWhitelistReason) {
                      const found = rulesCatalog.find(r => r.id === rId);
                      if (found) {
                        setNewWhitelistReason(`Allowed for rule ${found.name}`);
                      }
                    }
                  }}
                  className="webcare-firewall-input"
                  style={{ width: '100%', fontSize: '12px', padding: '7px 10px' }}
                  required
                >
                  <option value="">-- Choose Firewall Rule ({rulesCatalog.length || 30}+ Available) --</option>
                  {Array.from(new Set(rulesCatalog.map(r => r.category))).map(cat => (
                    <optgroup key={cat} label={`📂 ${cat}`}>
                      {rulesCatalog.filter(r => r.category === cat).map(r => (
                        <option key={r.id} value={r.id}>
                          {r.name} [{r.id}]
                        </option>
                      ))}
                    </optgroup>
                  ))}
                </select>
              </div>
            )}

            {newWhitelistScope === 'category' && (
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '4px' }}>
                  <label style={{ fontSize: '11px', fontWeight: 600, color: 'var(--webcare-text-secondary, #475569)' }}>
                    Select Category Groups to Exempt ({newWhitelistSelectedCats.length} selected):
                  </label>
                  <div style={{ display: 'flex', gap: '6px' }}>
                    <button
                      type="button"
                      onClick={() => {
                        const allCats = Array.from(new Set(rulesCatalog.map(r => r.category)));
                        setNewWhitelistSelectedCats(allCats);
                        if (!newWhitelistReason) {
                          setNewWhitelistReason(`Allowed for all ${allCats.length} category groups`);
                        }
                      }}
                      style={{ background: 'none', border: 'none', padding: 0, fontSize: '10.5px', color: '#4f46e5', cursor: 'pointer', fontWeight: 600, textDecoration: 'underline' }}
                    >
                      Select All
                    </button>
                    <span style={{ fontSize: '10px', color: 'var(--webcare-text-muted, #94a3b8)' }}>|</span>
                    <button
                      type="button"
                      onClick={() => setNewWhitelistSelectedCats([])}
                      style={{ background: 'none', border: 'none', padding: 0, fontSize: '10.5px', color: '#64748b', cursor: 'pointer', fontWeight: 500 }}
                    >
                      Clear
                    </button>
                  </div>
                </div>

                <div style={{
                  maxHeight: '135px',
                  overflowY: 'auto',
                  padding: '6px 8px',
                  background: 'var(--webcare-bg-surface, #f8fafc)',
                  border: '1px solid var(--webcare-border, #cbd5e1)',
                  borderRadius: '6px',
                  display: 'flex',
                  flexWrap: 'wrap',
                  gap: '6px',
                }}>
                  {Array.from(new Set(rulesCatalog.map(r => r.category))).map(cat => {
                    const count = rulesCatalog.filter(r => r.category === cat).length;
                    const isSelected = newWhitelistSelectedCats.includes(cat);
                    return (
                      <button
                        key={cat}
                        type="button"
                        onClick={() => {
                          setNewWhitelistSelectedCats(prev => {
                            const updated = prev.includes(cat) ? prev.filter(c => c !== cat) : [...prev, cat];
                            if (!newWhitelistReason && updated.length > 0) {
                              setNewWhitelistReason(`Allowed for categories: ${updated.join(', ')}`);
                            }
                            return updated;
                          });
                        }}
                        style={{
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '5px',
                          padding: '4px 8px',
                          borderRadius: '4px',
                          fontSize: '11px',
                          fontWeight: isSelected ? 600 : 500,
                          cursor: 'pointer',
                          transition: 'all 0.15s ease',
                          border: isSelected ? '1px solid #4f46e5' : '1px solid var(--webcare-border, #cbd5e1)',
                          background: isSelected ? 'rgba(79, 70, 229, 0.12)' : 'var(--webcare-bg-card, #ffffff)',
                          color: isSelected ? '#4f46e5' : 'var(--webcare-text-primary, #0f172a)',
                        }}
                      >
                        <span style={{ fontSize: '10px' }}>{isSelected ? '✓' : '+'}</span>
                        <span>{cat}</span>
                        <span style={{
                          fontSize: '9.5px',
                          opacity: 0.8,
                          padding: '1px 4px',
                          borderRadius: '3px',
                          background: isSelected ? 'rgba(79, 70, 229, 0.2)' : 'var(--webcare-bg-elevated, #f1f5f9)'
                        }}>
                          {count}
                        </span>
                      </button>
                    );
                  })}
                </div>
                {newWhitelistSelectedCats.length === 0 && (
                  <div style={{ fontSize: '10.5px', color: '#dc2626', marginTop: '3px' }}>
                    * Click one or more category badges above to exempt them.
                  </div>
                )}
              </div>
            )}

            <div>
              <label style={{ display: 'block', fontSize: '11px', fontWeight: 600, color: 'var(--webcare-text-secondary, #475569)', marginBottom: '3px' }}>
                Exemption Expiration Schedule:
              </label>
              <select
                value={newWhitelistExpiresIn}
                onChange={(e) => setNewWhitelistExpiresIn(Number(e.target.value))}
                className="webcare-firewall-input"
                style={{ width: '100%', fontSize: '12px', padding: '7px 10px' }}
              >
                <option value={86400}>24 Hours (Temporary Client Testing)</option>
                <option value={604800}>7 Days (Transient Integration Setup)</option>
                <option value={2592000}>30 Days (Extended Evaluation)</option>
                <option value={0}>Permanent (Active until manually removed)</option>
              </select>
            </div>

            <div>
              <button
                type="submit"
                className="webcare-btn"
                disabled={addingWhitelistIp || !newWhitelistIp.trim()}
                style={{
                  padding: '7px 18px',
                  background: '#16a34a',
                  color: '#ffffff',
                  border: 'none',
                  borderRadius: '5px',
                  fontSize: '12px',
                  fontWeight: 600,
                  cursor: (addingWhitelistIp || !newWhitelistIp.trim()) ? 'not-allowed' : 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px',
                  whiteSpace: 'nowrap',
                  height: '34px'
                }}
              >
                {addingWhitelistIp ? <Loader2 size={13} className="webcare-spin" /> : <Lock size={13} />}
                Whitelist IP
              </button>
            </div>
          </div>
        </form>

        {/* Whitelist Search / Counter Bar */}
        <div style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: '10px',
          marginBottom: '8px'
        }}>
          <div style={{ position: 'relative', maxWidth: '320px', flex: 1 }}>
            <Search size={13} style={{ position: 'absolute', left: '8px', top: '50%', transform: 'translateY(-50%)', color: 'var(--webcare-text-muted, #94a3b8)' }} />
            <input
              type="text"
              placeholder="Filter whitelisted IPs or reason..."
              value={whitelistSearch}
              onChange={(e) => setWhitelistSearch(e.target.value)}
              className="webcare-firewall-input"
              style={{
                width: '100%',
                padding: '5px 8px 5px 26px',
                fontSize: '11px',
                borderRadius: '4px'
              }}
            />
            {whitelistSearch && (
              <button
                type="button"
                onClick={() => setWhitelistSearch('')}
                style={{
                  position: 'absolute',
                  right: '6px',
                  top: '50%',
                  transform: 'translateY(-50%)',
                  background: 'none',
                  border: 'none',
                  cursor: 'pointer',
                  color: 'var(--webcare-text-muted, #94a3b8)',
                  padding: 0
                }}
              >
                <X size={12} />
              </button>
            )}
          </div>
          <span style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)' }}>
            {whitelistedIpsList.filter(item => {
              if (!whitelistSearch.trim()) return true;
              const q = whitelistSearch.toLowerCase();
              return item.ip.toLowerCase().includes(q) || item.reason?.toLowerCase().includes(q) || item.added_by?.toLowerCase().includes(q);
            }).length} of {whitelistedIpsList.length} IPs listed
          </span>
        </div>

        {/* Whitelisted IPs Table */}
        <div style={{
          borderRadius: '6px',
          border: '1px solid var(--webcare-border, #e2e8f0)',
          overflow: 'hidden',
          marginBottom: '14px',
          background: 'var(--webcare-bg-surface, #ffffff)'
        }}>
          <table className="webcare-table" style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px', margin: 0 }}>
            <thead>
              <tr style={{ background: 'var(--webcare-bg-elevated, #f8fafc)', borderBottom: '1px solid var(--webcare-border, #e2e8f0)' }}>
                <th style={{ padding: '8px 12px', textAlign: 'left', fontWeight: 600, color: 'var(--webcare-text-secondary, #475569)', width: '22%' }}>IP Address / Subnet</th>
                <th style={{ padding: '8px 12px', textAlign: 'left', fontWeight: 600, color: 'var(--webcare-text-secondary, #475569)', width: '22%' }}>Scope &amp; Exemption</th>
                <th style={{ padding: '8px 12px', textAlign: 'left', fontWeight: 600, color: 'var(--webcare-text-secondary, #475569)', width: '28%' }}>Reason &amp; Description</th>
                <th style={{ padding: '8px 12px', textAlign: 'left', fontWeight: 600, color: 'var(--webcare-text-secondary, #475569)', width: '16%' }}>Added By &amp; Date</th>
                <th style={{ padding: '8px 12px', textAlign: 'right', fontWeight: 600, color: 'var(--webcare-text-secondary, #475569)', width: '12%' }}>Action</th>
              </tr>
            </thead>
            <tbody>
              {loadingWhitelist ? (
                <tr>
                  <td colSpan={5} style={{ padding: '24px', textAlign: 'center', color: 'var(--webcare-text-muted, #64748b)' }}>
                    <Loader2 size={16} className="webcare-spin" style={{ margin: '0 auto 6px', color: '#16a34a' }} />
                    <span style={{ fontSize: '12px' }}>Loading whitelisted addresses...</span>
                  </td>
                </tr>
              ) : whitelistedIpsList.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ padding: '28px 16px', textAlign: 'center', color: 'var(--webcare-text-muted, #64748b)' }}>
                    <Shield size={28} color="#0284c7" style={{ margin: '0 auto 6px' }} />
                    <div style={{ fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)', fontSize: '13px' }}>No Whitelisted IP Addresses</div>
                    <p style={{ margin: '2px 0 0', fontSize: '11px' }}>Your whitelist is empty. Add trusted static IPs above to bypass rate limits and diagnostic checks.</p>
                  </td>
                </tr>
              ) : (
                whitelistedIpsList
                  .filter(item => {
                    if (!whitelistSearch.trim()) return true;
                    const q = whitelistSearch.toLowerCase();
                    return item.ip.toLowerCase().includes(q) || item.reason?.toLowerCase().includes(q) || item.added_by?.toLowerCase().includes(q);
                  })
                  .map((item, idx) => (
                    <tr key={idx} style={{ borderBottom: '1px solid var(--webcare-border, #e2e8f0)' }}>
                      <td style={{ padding: '10px 12px', verticalAlign: 'middle' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                          <code style={{
                            fontSize: '12.5px',
                            fontWeight: 700,
                            color: '#059669',
                            background: 'rgba(16, 185, 129, 0.08)',
                            padding: '2px 6px',
                            borderRadius: '4px',
                            fontFamily: 'monospace'
                          }}>
                            {item.ip}
                          </code>
                          <button
                            type="button"
                            onClick={() => copyIncidentToClipboard(item.ip)}
                            title="Copy IP"
                            style={{
                              background: 'none',
                              border: 'none',
                              cursor: 'pointer',
                              color: 'var(--webcare-text-muted, #94a3b8)',
                              padding: '2px'
                            }}
                          >
                            <Copy size={11} />
                          </button>
                        </div>
                        <div style={{ marginTop: '3px' }}>
                          {item.is_expired ? (
                            <span className="webcare-badge-pill webcare-badge-warn" style={{ fontSize: '9px', padding: '1px 5px' }}>
                              Expired
                            </span>
                          ) : (
                            <span className="webcare-badge-pill webcare-badge-clean" style={{ fontSize: '9px', padding: '1px 5px' }}>
                              Active Exemption
                            </span>
                          )}
                        </div>
                      </td>

                      <td style={{ padding: '10px 12px', verticalAlign: 'middle' }}>
                        {item.scope === 'rule' ? (
                          <div>
                            <span className="webcare-badge-pill webcare-badge-info" style={{ fontSize: '10px', padding: '2px 6px', fontWeight: 600 }}>
                              Rule: {(item.allowed_rules || []).join(', ') || 'Specific Rule'}
                            </span>
                            {item.allowed_rules && item.allowed_rules.length > 0 && (
                              <div style={{ fontSize: '11px', color: 'var(--webcare-text-primary, #0f172a)', fontWeight: 500, marginTop: '3px' }}>
                                {item.allowed_rules.map(rId => item.allowed_rule_names?.[rId] || rulesCatalog.find(rc => rc.id === rId)?.name || rId).join(', ')}
                              </div>
                            )}
                            {item.endpoint && (
                              <div style={{ fontSize: '10px', color: '#0284c7', fontFamily: 'monospace', marginTop: '3px' }}>
                                Path: {item.endpoint}
                              </div>
                            )}
                          </div>
                        ) : item.scope === 'category' ? (
                          <div>
                            <span className="webcare-badge-pill webcare-badge-info" style={{ fontSize: '10px', padding: '2px 6px', background: 'rgba(124, 58, 237, 0.1)', color: '#7c3aed', border: '1px solid rgba(124, 58, 237, 0.3)', fontWeight: 600 }}>
                              {item.allowed_cats && item.allowed_cats.length > 1 ? `${item.allowed_cats.length} Group Categories` : 'Group Category'}
                            </span>
                            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px', marginTop: '4px' }}>
                              {(item.allowed_cats && item.allowed_cats.length > 0) ? (
                                item.allowed_cats.map((c: string) => (
                                  <span
                                    key={c}
                                    style={{
                                      fontSize: '10.5px',
                                      fontWeight: 600,
                                      padding: '1px 6px',
                                      borderRadius: '3px',
                                      background: 'var(--webcare-bg-surface, #f1f5f9)',
                                      color: 'var(--webcare-text-primary, #0f172a)',
                                      border: '1px solid var(--webcare-border, #cbd5e1)',
                                    }}
                                  >
                                    {c}
                                  </span>
                                ))
                              ) : (
                                <span style={{ fontSize: '11px', color: 'var(--webcare-text-primary, #0f172a)', fontWeight: 600 }}>Category Group</span>
                              )}
                            </div>
                            {item.endpoint && (
                              <div style={{ fontSize: '10px', color: '#0284c7', fontFamily: 'monospace', marginTop: '3px' }}>
                                Path: {item.endpoint}
                              </div>
                            )}
                          </div>
                        ) : (
                          <div>
                            <span
                              className="webcare-badge-pill webcare-badge-clean"
                              style={{ fontSize: '10px', padding: '2px 6px', fontWeight: 600 }}
                              title="Exempts operational throttles and custom blocks; authenticated admins get full pass while pre-auth SQLi/RCE shields remain active."
                            >
                              Operational Bypass (Admin Full Pass)
                            </span>
                            <div style={{ fontSize: '10.5px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                              Operational Rules (Pre-Auth Core Exploit Guard Stays Active)
                            </div>
                          </div>
                        )}
                      </td>

                      <td style={{ padding: '10px 12px', verticalAlign: 'middle' }}>
                        <div style={{ fontSize: '11.5px', color: 'var(--webcare-text-primary, #0f172a)', lineHeight: 1.4 }}>
                          {item.reason}
                        </div>
                      </td>

                      <td style={{ padding: '10px 12px', verticalAlign: 'middle', fontSize: '11px' }}>
                        <div style={{ fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)' }}>
                          {item.added_by ? `Admin (${item.added_by})` : 'Administrator'}
                        </div>
                        <div style={{ color: 'var(--webcare-text-muted, #64748b)', fontSize: '10px', marginTop: '2px' }}>
                          {item.added_at} ({item.added_ago})
                        </div>
                      </td>

                      <td style={{ padding: '10px 12px', textAlign: 'right', verticalAlign: 'middle' }}>
                        <div style={{ display: 'inline-flex', alignItems: 'center', gap: '5px', justifyContent: 'flex-end' }}>
                          <button
                            type="button"
                            className="webcare-btn"
                            onClick={() => handleOpenEditWhitelistModal(item)}
                            style={{
                              fontSize: '11px',
                              padding: '4px 8px',
                              borderRadius: '4px',
                              background: 'none',
                              color: 'var(--webcare-text-secondary, #475569)',
                              border: '1px solid var(--webcare-border, #cbd5e1)',
                              cursor: 'pointer',
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '4px',
                              fontWeight: 600
                            }}
                            title="Modify rule scope, reason, or expiration"
                          >
                            <Edit2 size={10} />
                            Edit
                          </button>
                          <button
                            type="button"
                            className="webcare-btn"
                            onClick={() => handleRemoveWhitelistIp(item.ip)}
                            disabled={removingWhitelistIp === item.ip}
                            style={{
                              fontSize: '11px',
                              padding: '4px 10px',
                              borderRadius: '4px',
                              background: 'none',
                              color: '#dc2626',
                              border: '1px solid rgba(220, 38, 38, 0.3)',
                              cursor: removingWhitelistIp === item.ip ? 'not-allowed' : 'pointer',
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '4px',
                              fontWeight: 600
                            }}
                            title="Remove IP from whitelist"
                          >
                            {removingWhitelistIp === item.ip ? <Loader2 size={10} className="webcare-spin" /> : <Trash2 size={10} />}
                            Remove
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
              )}
            </tbody>
          </table>
        </div>

        {/* Tiered Zero-Trust Whitelist Security Controls */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', marginBottom: '12px' }}>
          <div className="webcare-firewall-rule-card" style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '10px 14px',
            borderRadius: '6px'
          }}>
            <div style={{ flex: 1, paddingRight: '12px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                <Lock size={13} color="#4f46e5" />
                <strong style={{ fontSize: '12px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                  Require Administrator Login for Complete WAF Bypass
                </strong>
                <span className="webcare-badge-pill webcare-badge-clean" style={{ fontSize: '10px', padding: '1px 5px' }}>Zero-Trust</span>
              </div>
              <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px', lineHeight: 1.35 }}>
                When enabled, unauthenticated visitors from whitelisted IPs can only bypass login brute force lockouts and diagnostic probes. Destructive exploits (SQLi, Webshells, RCE) remain strictly blocked until verified as a logged-in Administrator.
              </div>
            </div>
            <label className="webcare-switch" style={{ margin: 0, flexShrink: 0 }}>
              <input
                type="checkbox"
                checked={wafSettings.waf_whitelist_require_admin}
                onChange={(e) => {
                  const updated = e.target.checked;
                  setWafSettings({ ...wafSettings, waf_whitelist_require_admin: updated });
                  handleSaveSingleRule('waf_whitelist_require_admin', updated);
                }}
              />
              <span className="webcare-slider round"></span>
            </label>
          </div>

          <div className="webcare-firewall-rule-card" style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '10px 14px',
            borderRadius: '6px'
          }}>
            <div style={{ flex: 1, paddingRight: '12px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                <Activity size={13} color="#0284c7" />
                <strong style={{ fontSize: '12px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                  Log All Whitelisted IP Telemetry to WAF Incident Logs
                </strong>
              </div>
              <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px', lineHeight: 1.35 }}>
                Whenever an action from a whitelisted IP matches an inspection rule, record an audit entry with status <code>BYPASSED (WHITELIST)</code> instead of silently dropping telemetry.
              </div>
            </div>
            <label className="webcare-switch" style={{ margin: 0, flexShrink: 0 }}>
              <input
                type="checkbox"
                checked={wafSettings.waf_whitelist_log_telemetry}
                onChange={(e) => {
                  const updated = e.target.checked;
                  setWafSettings({ ...wafSettings, waf_whitelist_log_telemetry: updated });
                  handleSaveSingleRule('waf_whitelist_log_telemetry', updated);
                }}
              />
              <span className="webcare-slider round"></span>
            </label>
          </div>
        </div>

        {/* 1-Click Cloudflare Edge Whitelist Sync */}
        <div className="webcare-firewall-rule-card" style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: '10px',
          padding: '12px 14px',
          marginBottom: '12px'
        }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
              <Cloud size={14} color="#ea580c" />
              <strong style={{ fontSize: '12.5px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                Cloudflare Edge Sync for IP Whitelist
              </strong>
            </div>
            <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
              Creates <code>mode: allow</code> IP Access Rules at Cloudflare Edge so edge rules will never challenge or block site admins or developers.
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            <button
              type="button"
              className="webcare-btn"
              onClick={handleOpenCfWhitelistModal}
              style={{
                background: 'var(--webcare-bg-surface, #ffffff)',
                color: 'var(--webcare-text-primary, #0f172a)',
                border: '1px solid var(--webcare-border, #cbd5e1)',
                padding: '6px 12px',
                borderRadius: '6px',
                fontWeight: 600,
                fontSize: '12px',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '5px',
                cursor: 'pointer'
              }}
              title="View existing whitelisted IPs active at Cloudflare Edge and manage/remove them"
            >
              <ListFilter size={13} color="#0284c7" />
              View Cloudflare Whitelisted IPs
            </button>

            <button
              type="button"
              className="webcare-btn"
              onClick={handleSyncWhitelistToCloudflare}
              disabled={syncingWhitelistToCf || !wafSettings.waf_whitelisted_ips.trim()}
              style={{
                background: '#ea580c',
                color: '#ffffff',
                border: 'none',
                padding: '6px 14px',
                borderRadius: '6px',
                fontWeight: 600,
                fontSize: '12px',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '5px',
                cursor: (syncingWhitelistToCf || !wafSettings.waf_whitelisted_ips.trim()) ? 'not-allowed' : 'pointer'
              }}
            >
              {syncingWhitelistToCf ? <Loader2 size={13} className="webcare-spin" /> : <RefreshCw size={13} />}
              Sync Whitelist to Cloudflare Edge
            </button>
          </div>
        </div>

        {whitelistSyncResult && (
          <div style={{
            padding: '10px 14px',
            borderRadius: '6px',
            fontSize: '12px',
            marginBottom: '12px',
            background: whitelistSyncResult.success ? '#ecfdf5' : '#fef2f2',
            border: whitelistSyncResult.success ? '1px solid #a7f3d0' : '1px solid #fecaca',
            color: whitelistSyncResult.success ? '#065f46' : '#991b1b'
          }}>
            {whitelistSyncResult.message}
          </div>
        )}

        <div className="webcare-firewall-callout" style={{ fontSize: '11px', padding: '10px 12px' }}>
          <strong style={{ display: 'block', marginBottom: '2px', color: 'var(--webcare-text-primary, #0f172a)' }}>Pro-Tip:</strong>
          When Cloudflare Proxy Trust Mode is set to <strong>Enabled (Verified Cloudflare IPs)</strong>, WebCare Firewall resolves real visitor IPs from verified <code>CF-Connecting-IP</code> headers instead of logging Cloudflare edge IPs.
        </div>
      </div>

      {/* Allowlisted URLs / Endpoints */}
      <div className="webcare-firewall-card" style={{ padding: '20px' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '12px' }}>
          <h3 className="webcare-firewall-section-title" style={{ fontSize: '16px', display: 'flex', alignItems: 'center', gap: '8px', margin: 0 }}>
            <Globe size={18} color="#0284c7" /> Allowlisted URLs / Endpoints
          </h3>
          <button
            type="button"
            className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_whitelisted_urls'] ? 'is-saved' : ''}`}
            onClick={() => handleSaveSingleRule('waf_whitelisted_urls', wafSettings.waf_whitelisted_urls)}
            disabled={savingSingleRuleKey === 'waf_whitelisted_urls'}
          >
            {savingSingleRuleKey === 'waf_whitelisted_urls' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_whitelisted_urls'] ? <Check size={11} /> : <Save size={11} />)}
            {savedSingleRuleSuccess['waf_whitelisted_urls'] ? 'Saved' : 'Save URLs'}
          </button>
        </div>

        <p className="webcare-firewall-section-desc" style={{ marginBottom: '12px', fontSize: '12px', lineHeight: 1.4 }}>
          Requests targeting these URL paths bypass all inspection rules. Ideal for payment webhooks (Stripe, PayPal) or external APIs. Enter one relative path prefix per line.
        </p>

        <textarea
          rows={7}
          value={wafSettings.waf_whitelisted_urls}
          onChange={(e) => setWafSettings({ ...wafSettings, waf_whitelisted_urls: e.target.value })}
          placeholder="e.g.&#10;/wp-json/my-custom-plugin/v1/webhook&#10;/wc-api/v3/stripe_ipn&#10;/custom-endpoint/"
          className="webcare-firewall-textarea"
          style={{
            width: '100%',
            padding: '10px',
            fontFamily: 'monospace',
            fontSize: '12px',
            marginBottom: '12px'
          }}
        />

        <div className="webcare-firewall-callout" style={{ fontSize: '11px', padding: '10px 12px' }}>
          <strong style={{ display: 'block', marginBottom: '2px', color: 'var(--webcare-text-primary, #0f172a)' }}>Security Note:</strong>
          URLs listed here bypass SQLi, XSS, and Traversal filtering. Only allowlist trusted external callback paths.
        </div>
      </div>

      {/* Progressive Enforcement & Safety Checkpoints */}
      <div className="webcare-firewall-card" style={{ padding: '20px' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '12px', flexWrap: 'wrap', gap: '8px' }}>
          <h3 className="webcare-firewall-section-title" style={{ fontSize: '16px', display: 'flex', alignItems: 'center', gap: '8px', margin: 0 }}>
            <AlertCircle size={18} color="#d97706" /> Progressive Enforcement &amp; Safety Checkpoints
          </h3>
          <button
            type="button"
            className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_enable_progressive_warnings'] || savedSingleRuleSuccess['waf_contact_support_url'] ? 'is-saved' : ''}`}
            onClick={() => handleSaveRuleGroup({
              waf_enable_progressive_warnings: wafSettings.waf_enable_progressive_warnings,
              waf_contact_support_url: wafSettings.waf_contact_support_url,
            }, 'waf_enable_progressive_warnings', 'Progressive Enforcement & Support URL')}
            disabled={savingSingleRuleKey === 'waf_enable_progressive_warnings' || savingSingleRuleKey === 'waf_contact_support_url'}
          >
            {savingSingleRuleKey === 'waf_enable_progressive_warnings' || savingSingleRuleKey === 'waf_contact_support_url' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_enable_progressive_warnings'] ? <Check size={11} /> : <Save size={11} />)}
            {savedSingleRuleSuccess['waf_enable_progressive_warnings'] ? 'Saved' : 'Save Settings'}
          </button>
        </div>

        <p className="webcare-firewall-section-desc" style={{ marginBottom: '16px', fontSize: '12px', lineHeight: 1.5 }}>
          Instead of immediately locking out paying customers or accidental visitors on low-tier violations (such as coupon errors, rate limits, blank user-agent, or 404 scanning), display an amber warning screen informing them that continued unauthorized actions will result in an IP ban, with a 1-click appeal button.
        </p>

        {/* Toggle: Enable Progressive Warnings */}
        <div style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', marginBottom: '16px', padding: '12px 14px', background: 'var(--webcare-bg-surface, #f8fafc)', borderRadius: '8px', border: '1px solid var(--webcare-border-standard, #e2e8f0)' }}>
          <input
            type="checkbox"
            id="waf_enable_progressive_warnings"
            checked={wafSettings.waf_enable_progressive_warnings}
            onChange={(e) => setWafSettings({ ...wafSettings, waf_enable_progressive_warnings: e.target.checked })}
            style={{ accentColor: '#4f46e5', marginTop: '3px', cursor: 'pointer' }}
          />
          <label htmlFor="waf_enable_progressive_warnings" style={{ cursor: 'pointer', flex: 1 }}>
            <strong style={{ fontSize: '13px', display: 'block', color: 'var(--webcare-text-primary, #0f172a)' }}>
              Enable Progressive Warning Screen (Soft Block Mode)
            </strong>
            <span style={{ fontSize: '12px', color: 'var(--webcare-text-muted, #64748b)', lineHeight: 1.4, display: 'block', marginTop: '2px' }}>
              Displays an amber warning screen with the visitor&apos;s unique Support Reference Code and Contact Administrator button. Critical exploits (SQLi, Webshells, RCE, Path Traversal) always remain strictly hard-blocked.
            </span>
          </label>
        </div>

        {/* Input: Dedicated Support / Contact URL */}
        <div style={{ marginTop: '14px' }}>
          <label htmlFor="waf_contact_support_url" style={{ display: 'block', fontSize: '12px', fontWeight: 700, color: 'var(--webcare-text-primary, #0f172a)', marginBottom: '4px' }}>
            Support / Contact Page URL
          </label>
          <input
            id="waf_contact_support_url"
            type="text"
            value={wafSettings.waf_contact_support_url}
            onChange={(e) => setWafSettings({ ...wafSettings, waf_contact_support_url: e.target.value })}
            placeholder="e.g. /contact/ or https://example.com/support/ (Leave blank for admin email)"
            className="webcare-firewall-input"
            style={{ width: '100%', padding: '8px 12px', fontSize: '12px', borderRadius: '6px' }}
          />
          <span style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '4px', display: 'block' }}>
            The URL where visitors are redirected when clicking &ldquo;Contact Site Administrator&rdquo;. This path is automatically exempt from low-level firewall filtering.
          </span>
        </div>
      </div>

      {/* Targeted User-Agent, Endpoint & IP Allowlist Rules */}
      <TargetedAllowlistManagerCard
        rulesJson={wafSettings.waf_targeted_allowlist_rules}
        onChange={(newJson) => setWafSettings({ ...wafSettings, waf_targeted_allowlist_rules: newJson })}
        onSave={(newJson) => handleSaveSingleRule('waf_targeted_allowlist_rules', newJson)}
        isSaving={savingSingleRuleKey === 'waf_targeted_allowlist_rules'}
        isSaved={!!savedSingleRuleSuccess['waf_targeted_allowlist_rules']}
        activePluginSlugs={status?.active_plugin_slugs || []}
      />

      {/* Reverse Proxy & Cloudflare Real-IP Trust */}
      <div className="webcare-firewall-card" style={{ padding: '20px' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '12px', flexWrap: 'wrap', gap: '8px' }}>
          <h3 className="webcare-firewall-section-title" style={{ fontSize: '16px', display: 'flex', alignItems: 'center', gap: '8px', margin: 0 }}>
            <Server size={18} color="#4f46e5" /> Reverse Proxy &amp; Cloudflare Real-IP Trust
          </h3>
          <button
            type="button"
            className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_cloudflare_proxy_trust_mode'] || savedSingleRuleSuccess['trusted_proxy_ips'] ? 'is-saved' : ''}`}
            onClick={() => handleSaveRuleGroup({
              waf_cloudflare_proxy_trust_mode: wafSettings.waf_cloudflare_proxy_trust_mode,
              waf_cloudflare_origin_secret: wafSettings.waf_cloudflare_origin_secret,
              trusted_proxy_ips: wafSettings.trusted_proxy_ips,
              trusted_proxy_header: wafSettings.trusted_proxy_header,
            }, 'waf_cloudflare_proxy_trust_mode', 'Reverse Proxy & Cloudflare IP Trust')}
            disabled={savingSingleRuleKey === 'waf_cloudflare_proxy_trust_mode' || savingSingleRuleKey === 'trusted_proxy_ips'}
          >
            {savingSingleRuleKey === 'waf_cloudflare_proxy_trust_mode' || savingSingleRuleKey === 'trusted_proxy_ips' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_cloudflare_proxy_trust_mode'] ? <Check size={11} /> : <Save size={11} />)}
            {savedSingleRuleSuccess['waf_cloudflare_proxy_trust_mode'] ? 'Saved' : 'Save Settings'}
          </button>
        </div>

        <p className="webcare-firewall-section-desc" style={{ marginBottom: '16px', fontSize: '12px', lineHeight: 1.5 }}>
          <strong>Current connection · </strong>
          {wafSettings.proxy_identity_state === 'trusted_cf' ? 'Cloudflare connection verified.'
            : wafSettings.proxy_identity_state === 'trusted_proxy' ? 'Using the selected header from your configured proxy.'
            : wafSettings.proxy_identity_state === 'direct' ? 'Using the server address. No verified proxy detected.'
            : wafSettings.proxy_identity_state === 'recheck' ? 'Saved. Refresh this page to check the new connection.'
            : 'Visitor address unverified. Keep access to your hosting account while you check the proxy settings.'}
        </p>

        <div style={{ marginBottom: '14px' }}>
          <label htmlFor="waf_cloudflare_proxy_trust_mode" style={{ display: 'block', fontSize: '12px', fontWeight: 700, color: 'var(--webcare-text-primary, #0f172a)', marginBottom: '6px' }}>
            Cloudflare Proxy Trust Mode
          </label>
          <select
            id="waf_cloudflare_proxy_trust_mode"
            value={wafSettings.waf_cloudflare_proxy_trust_mode}
            onChange={(e) => setWafSettings({
              ...wafSettings,
              waf_cloudflare_proxy_trust_mode: e.target.value as 'disabled' | 'auto_detected' | 'enabled'
            })}
            className="webcare-firewall-select"
            style={{ width: '100%', padding: '8px 12px', fontSize: '12.5px', borderRadius: '6px' }}
          >
            <option value="disabled">Off — ignore Cloudflare visitor addresses</option>
            <option value="auto_detected">Automatic — use only verified connections</option>
            <option value="enabled">On — require an origin secret or dedicated certificate</option>
          </select>
          <span style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '4px', display: 'block' }}>
            Only a verified Cloudflare connection can supply a visitor address. Keep this off if your host already restores visitor addresses.
          </span>
        </div>

        <div style={{ marginBottom: '14px' }}>
          <label htmlFor="waf_cloudflare_origin_secret" style={{ display: 'block', fontSize: '12px', fontWeight: 700, color: 'var(--webcare-text-primary, #0f172a)', marginBottom: '6px' }}>
            Cloudflare origin secret
          </label>
          <input
            id="waf_cloudflare_origin_secret"
            type="password"
            autoComplete="new-password"
            value={wafSettings.waf_cloudflare_origin_secret}
            onChange={(e) => setWafSettings({ ...wafSettings, waf_cloudflare_origin_secret: e.target.value })}
            placeholder={wafSettings.has_cloudflare_origin_secret ? 'Configured in SecretVault — leave unchanged or enter new secret' : 'Enter the secret configured at Cloudflare'}
            className="webcare-firewall-input"
            style={{ width: '100%', padding: '8px 12px', fontSize: '12px', borderRadius: '6px' }}
          />
          <span style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '4px', display: 'block' }}>
            Configure your proxy to overwrite <code>X-WebCare-Origin-Secret</code> with a private value. Enter the same value here. A host can instead pin a dedicated client certificate. If a secret is set, it must match.
          </span>
        </div>

        <div>
          <label htmlFor="trusted_proxy_ips" style={{ display: 'block', fontSize: '12px', fontWeight: 700, color: 'var(--webcare-text-primary, #0f172a)', marginBottom: '6px' }}>
            Trusted Reverse Proxy IPs / CIDRs (Nginx, Load Balancers)
          </label>
          <textarea
            id="trusted_proxy_ips"
            rows={3}
            value={wafSettings.trusted_proxy_ips}
            onChange={(e) => setWafSettings({ ...wafSettings, trusted_proxy_ips: e.target.value })}
            placeholder="e.g. 10.0.0.0/8&#10;192.168.10.25"
            className="webcare-firewall-textarea"
            style={{ width: '100%', padding: '8px 12px', fontFamily: 'monospace', fontSize: '12px' }}
          />
          <span style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '4px', display: 'block' }}>
            Add only the addresses of proxies you control. Ask your host which header the proxy sets from the connection it observes.
          </span>
          <label htmlFor="trusted_proxy_header">How does your proxy supply the visitor address?</label>
          <select id="trusted_proxy_header" className="webcare-firewall-input"
            value={wafSettings.trusted_proxy_header}
            onChange={(e) => setWafSettings({ ...wafSettings, trusted_proxy_header: e.target.value as FirewallSettings['trusted_proxy_header'] })}>
            <option value="disabled">Unconfirmed — ignore forwarded addresses</option>
            <option value="x_forwarded_for">My proxy replaces or appends to X-Forwarded-For</option>
            <option value="x_real_ip">My proxy overwrites X-Real-IP</option>
          </select>
        </div>
      </div>
    </div>
  );
}
