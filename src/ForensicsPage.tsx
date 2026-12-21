import { __ } from '@wordpress/i18n';
import { useWebCareRoute } from './hooks/useWebCareRoute';
import { navigateToRoute } from './utils/routeRegistry';
import React from 'react';
import { ScanFilePreview } from './components/ScanFilePreview';
import {
  Sparkles,
  Shield,
  FileCode,
  Zap,
  Filter,
  RotateCcw,
  Search,
  Eye,
  Check,
  Copy,
  Terminal,
  Activity,
  Layers,
  ArrowUpRight,
  Phone,
  LifeBuoy,
  RefreshCw,
  HardDrive,
  Clock,
  ShieldCheck,
  FileText
} from 'lucide-react';
import { PersistenceSentinelCard } from './components/PersistenceSentinelCard';
import { PersistenceWatchdogCard } from './components/PersistenceWatchdogCard';
import { AttackChainCard } from './components/AttackChainCard';
import { WhitelistManagerTab } from './components/WhitelistManagerTab';
import { BehavioralBaselineCard } from './components/BehavioralBaselineCard';
import { RemediationTransactionsCard } from './components/RemediationTransactionsCard';
import { PluginSelfDefenseCard } from './components/PluginSelfDefenseCard';
import { ThreatCorrelationHierarchyCard } from './components/ThreatCorrelationHierarchyCard';

import { type ForensicsSubTab, normalizeForensicsSection, forensicsSectionId, FORENSICS_TABS } from './utils/forensicsTabs';

interface ForensicsPageProps {
  apiRequest: (options: any) => Promise<any>;
  onNavigateToDashboard: () => void;
  onNavigateToSupport?: () => void;
  initialSubTab?: ForensicsSubTab;
  onSubTabChange?: (sub: ForensicsSubTab, nested?: string) => void;
  onOpenFileViewer?: (issue?: any, directFilePath?: string) => void;
  onRefreshScanData?: () => void;
}

export const ForensicsPage: React.FC<ForensicsPageProps> = ({
  apiRequest,
  onNavigateToDashboard,
  onNavigateToSupport,
  initialSubTab = 'persistence',
  onSubTabChange,
  onOpenFileViewer,
  onRefreshScanData,
}) => {
  const route = useWebCareRoute();
  const watchdogTab = route.section === 'snapshots' || route.section === 'preloaders' || route.section === 'reputation'
    ? route.section : 'watchdog';
  const activeTab = normalizeForensicsSection(route.section) || initialSubTab;
  const handleTabChange = (tab: ForensicsSubTab, nestedSubTab?: typeof watchdogTab) => {
    navigateToRoute('webcare-pro-backups', 'diagnostics', nestedSubTab || forensicsSectionId(tab));
    onSubTabChange?.(tab, nestedSubTab);
  };


  return (
    <div className="webcare-page-container" style={{ width: '100%', maxWidth: '100%', boxSizing: 'border-box' }}>
      {/* Executive Forensics Cockpit Hero */}
      <div className="webcare-forensics-hero">
        <div style={{ position: 'relative', zIndex: 1, display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: '20px' }}>
          <div style={{ maxWidth: '800px' }}>
            <div className="webcare-forensics-hero-badge">
              <Terminal size={13} color="#10b981" />
              <span>Recovery</span>
            </div>
            <h1 className="webcare-forensics-title">
              Diagnostics
            </h1>
            <p className="webcare-forensics-desc">
              Check startup scripts, review a sample of scanned files, or trace related changes.
            </p>
          </div>

          {/* Quick Actions */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
            <button
              type="button"
              className="webcare-btn webcare-forensics-btn-refresh"
              onClick={() => { window.location.href = 'admin.php?page=webcare-pro-settings&tab=cron'; }}
              title="Open Centralized WP-Cron & Scheduled Tasks Control Center"
            >
              <Clock size={14} />
              <span>Cron Control Center</span>
              <ArrowUpRight size={13} />
            </button>


            <button
              type="button"
              className="webcare-btn"
              onClick={onNavigateToDashboard}
              style={{
                background: 'linear-gradient(135deg, #10b981 0%, #059669 100%)',
                color: '#ffffff',
                border: '1px solid #10b981',
                padding: '9px 18px',
                borderRadius: '8px',
                fontSize: '12.5px',
                fontWeight: 700,
                display: 'inline-flex',
                alignItems: 'center',
                gap: '7px',
                cursor: 'pointer',
                boxShadow: '0 4px 12px rgba(16, 185, 129, 0.25)',
              }}
            >
              <ShieldCheck size={14} />
              <span>Back to overview</span>
            </button>
          </div>
        </div>

      </div>

      {/* Main Console Container */}
      <div className="webcare-forensics-main-card">
        {/* Navigation Tabs Bar */}
        <div className="webcare-forensics-tabs-bar">
          <div className="webcare-subtabs-nav">
            <button
              type="button"
              className={`webcare-subtab-btn ${activeTab === 'persistence' ? 'is-active' : ''}`}
              onClick={() => handleTabChange('persistence')}
            >
              <Sparkles size={14} color={activeTab === 'persistence' ? '#d97706' : '#64748b'} />
              <span>Startup Scripts</span>
            </button>

            <button
              type="button"
              className={`webcare-subtab-btn ${activeTab === 'watchdog' ? 'is-active' : ''}`}
              onClick={() => handleTabChange('watchdog')}
            >
              <Clock size={14} color={activeTab === 'watchdog' ? '#6366f1' : '#64748b'} />
              <span>72h Watchdog &amp; Snapshots</span>
            </button>

            <button
              type="button"
              className={`webcare-subtab-btn ${activeTab === 'baseline' ? 'is-active' : ''}`}
              onClick={() => handleTabChange('baseline')}
            >
              <Shield size={14} color={activeTab === 'baseline' ? '#06b6d4' : '#64748b'} />
              <span>Behavioral Baseline</span>
            </button>

            <button
              type="button"
              className={`webcare-subtab-btn ${activeTab === 'files' ? 'is-active' : ''}`}
              onClick={() => handleTabChange('files')}
            >
              <FileCode size={14} color={activeTab === 'files' ? '#10b981' : '#64748b'} />
              <span>Audited Files</span>
            </button>

            <button
              type="button"
              className={`webcare-subtab-btn ${activeTab === 'attack_chain' ? 'is-active' : ''}`}
              onClick={() => handleTabChange('attack_chain')}
            >
              <Zap size={14} color={activeTab === 'attack_chain' ? '#6366f1' : '#64748b'} />
              <span>{__('Related findings', 'webcare-pro-security')}</span>
            </button>

            <button
              type="button"
              className={`webcare-subtab-btn ${activeTab === 'correlation' ? 'is-active' : ''}`}
              onClick={() => handleTabChange('correlation')}
            >
              <Layers size={14} color={activeTab === 'correlation' ? '#8b5cf6' : '#64748b'} />
              <span>{__('Compare activity', 'webcare-pro-security')}</span>
            </button>

            <button
              type="button"
              className={`webcare-subtab-btn ${activeTab === 'whitelist' ? 'is-active' : ''}`}
              onClick={() => handleTabChange('whitelist')}
            >
              <Filter size={14} color={activeTab === 'whitelist' ? '#14b8a6' : '#64748b'} />
              <span>Whitelist &amp; Tuning</span>
            </button>

            <button
              type="button"
              className={`webcare-subtab-btn ${activeTab === 'transactions' ? 'is-active' : ''}`}
              onClick={() => handleTabChange('transactions')}
            >
              <RotateCcw size={14} color={activeTab === 'transactions' ? '#f59e0b' : '#64748b'} />
              <span>Remediation Snapshots</span>
            </button>

            <button
              type="button"
              className={`webcare-subtab-btn ${activeTab === 'self_defense' ? 'is-active' : ''}`}
              onClick={() => handleTabChange('self_defense')}
            >
              <ShieldCheck size={14} color={activeTab === 'self_defense' ? '#10b981' : '#64748b'} />
              <span>Plugin Self-Defense</span>
            </button>
          </div>
        </div>

        {/* Tab Content Display */}
        <div style={{ padding: '24px' }}>
          {/* TAB 1: Startup Scripts / Living-off-the-Land Persistence */}
          {activeTab === 'persistence' && (
            <PersistenceSentinelCard
              apiRequest={apiRequest}
              onPersistenceUpdated={() => {
                if (onRefreshScanData) onRefreshScanData();
              }}
            />
          )}

          {/* TAB: 72-Hour Reinfection Watchdog & Time-Machine Snapshots */}
          {activeTab === 'watchdog' && (
            <PersistenceWatchdogCard
              apiRequest={apiRequest}
              initialSubTab={watchdogTab}
              onSubTabChange={(sub) => handleTabChange('watchdog', sub)}
            />
          )}

          {/* TAB 2: Behavioral Baseline */}
          {activeTab === 'baseline' && (
            <BehavioralBaselineCard apiRequest={apiRequest} />
          )}

          <ScanFilePreview active={activeTab === 'files'} request={apiRequest} open={onOpenFileViewer}/>

          {/* TAB 4: Attack Timeline */}
          {activeTab === 'attack_chain' && (
            <AttackChainCard apiRequest={apiRequest}/>
          )}

          {/* Compare available local records */}
          {activeTab === 'correlation' && (
            <ThreatCorrelationHierarchyCard apiRequest={apiRequest}/>
          )}

          {/* TAB 5: Whitelist & False-Positives */}
          {activeTab === 'whitelist' && (
            <WhitelistManagerTab
              apiRequest={apiRequest}
              onRefreshFindings={() => {
                if (onRefreshScanData) onRefreshScanData();
              }}
            />
          )}

          {/* TAB 6: Remediation Snapshots */}
          {activeTab === 'transactions' && (
            <RemediationTransactionsCard
              apiRequest={apiRequest}
              onRollbackComplete={() => {
                if (onRefreshScanData) onRefreshScanData();
              }}
            />
          )}

          {/* TAB 7: Plugin Self-Defense & Anti-Tamper Attestation */}
          {activeTab === 'self_defense' && (
            <PluginSelfDefenseCard
              apiRequest={apiRequest}
            />
          )}
        </div>
      </div>
    </div>
  );
};

export default ForensicsPage;
