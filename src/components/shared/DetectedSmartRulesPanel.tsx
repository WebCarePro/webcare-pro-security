import React from 'react';
import { Sparkles, ShieldCheck, CheckCircle2, Lock, Info } from 'lucide-react';

export interface DetectedSmartRuleItem {
  id: string;
  setting_key: string;
  rule_class: 'protective' | 'scoped_exemption' | 'optional_operational' | 'universal_core' | string;
  title: string;
  badge: string;
  description: string;
  requires_ecosystems?: string[];
  evidence?: string[];
  enabled: boolean;
  auto_enabled?: boolean;
  strict_opt_in?: boolean;
  opted_out?: boolean;
  threshold_keys?: string[];
}

export interface SmartRulesPayload {
  detected_rules?: DetectedSmartRuleItem[];
  ecosystems?: Record<string, { detected?: boolean; evidence?: string[] }>;
  jetpack_verified?: boolean;
  operational_rules?: string[];
  universal_core_count?: number;
  empty_state_message?: string;
}

interface DetectedSmartRulesPanelProps {
  smartRulesPayload?: SmartRulesPayload | null;
  wafSettings: Record<string, any>;
  onToggleRule: (settingKey: string, nextValue: boolean) => void;
  onSaveRule?: (settingKey: string, nextValue: boolean) => void;
  savingRuleKey?: string | null;
  savedRuleSuccess?: Record<string, boolean>;
  compact?: boolean;
  title?: string;
  subtitle?: string;
}

export const DetectedSmartRulesPanel: React.FC<DetectedSmartRulesPanelProps> = ({
  smartRulesPayload,
  wafSettings,
  onToggleRule,
  onSaveRule,
  savingRuleKey,
  savedRuleSuccess = {},
  compact = false,
  title = 'Detected Ecosystem Smart Rules',
  subtitle = 'Only rules matching actively detected plugins or themes are shown. Protective and safe compatibility rules auto-arm by default.',
}) => {
  const detectedRules: DetectedSmartRuleItem[] = Array.isArray(smartRulesPayload?.detected_rules)
    ? smartRulesPayload!.detected_rules!
    : [];
  const coreCount = smartRulesPayload?.universal_core_count ?? 8;
  const emptyMessage =
    smartRulesPayload?.empty_state_message ||
    'No stack-specific rules required — universal core shield active.';

  return (
    <div
      className="webcare-firewall-section-group"
      style={{
        display: 'flex',
        flexDirection: 'column',
        gap: compact ? '10px' : '12px',
        margin: 0,
      }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: '8px',
        }}
      >
        <div>
          <div
            style={{
              fontSize: compact ? '13px' : '14px',
              fontWeight: 700,
              color: 'var(--webcare-text-title, #0f172a)',
              display: 'flex',
              alignItems: 'center',
              gap: '8px',
            }}
          >
            <Sparkles size={15} color="#059669" />
            <span>{title}</span>
          </div>
          {!compact && (
            <div
              style={{
                fontSize: '12px',
                color: 'var(--webcare-text-secondary, #475569)',
                marginTop: '2px',
              }}
            >
              {subtitle}
            </div>
          )}
        </div>

        <span className="webcare-badge-pill webcare-badge-clean">
          {detectedRules.length > 0
            ? `${detectedRules.length} Stack Rule${detectedRules.length === 1 ? '' : 's'} Detected`
            : `${coreCount} Universal Core Shields Active`}
        </span>
      </div>

      {detectedRules.length === 0 ? (
        <div
          className="webcare-firewall-rule-card"
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: '12px',
            padding: '14px 16px',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flex: 1, minWidth: 0 }}>
            <ShieldCheck size={18} color="#059669" style={{ flexShrink: 0 }} />
            <div>
              <div
                style={{
                  fontSize: '13px',
                  fontWeight: 700,
                  color: 'var(--webcare-text-title, #0f172a)',
                }}
              >
                {emptyMessage}
              </div>
              <div
                style={{
                  fontSize: '11.5px',
                  color: 'var(--webcare-text-secondary, #475569)',
                  marginTop: '2px',
                }}
              >
                Zero-waste mode: WooCommerce, Form, Builder, GraphQL, Affiliate, and Remote Worker rules stay unloaded until matching plugins are installed.
              </div>
            </div>
          </div>
          <span className="webcare-badge-pill webcare-badge-clean">Zero-Waste Active</span>
        </div>
      ) : (
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: compact ? '1fr' : 'repeat(auto-fit, minmax(290px, 1fr))',
            gap: '10px',
          }}
        >
          {detectedRules.map((rule) => {
            const isChecked =
              wafSettings && rule.setting_key in wafSettings
                ? Boolean(wafSettings[rule.setting_key])
                : Boolean(rule.enabled);
            const isOptInOnly = Boolean(rule.strict_opt_in);
            const isProtective = rule.rule_class === 'protective';
            const evidenceLabel =
              Array.isArray(rule.evidence) && rule.evidence.length > 0
                ? rule.evidence.slice(0, 2).join(', ') +
                  (rule.evidence.length > 2 ? ` +${rule.evidence.length - 2}` : '')
                : 'Active Ecosystem';

            return (
              <div
                key={rule.setting_key}
                className="webcare-firewall-rule-card"
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '8px',
                  padding: '12px 14px',
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'flex-start',
                    justifyContent: 'space-between',
                    gap: '10px',
                  }}
                >
                  <label
                    style={{
                      display: 'flex',
                      alignItems: 'flex-start',
                      gap: '10px',
                      cursor: 'pointer',
                      flex: 1,
                      margin: 0,
                    }}
                  >
                    <input
                      type="checkbox"
                      checked={isChecked}
                      onChange={(e) => onToggleRule(rule.setting_key, e.target.checked)}
                      style={{
                        marginTop: '3px',
                        accentColor: isOptInOnly ? '#7c3aed' : '#10b981',
                      }}
                    />
                    <div style={{ minWidth: 0 }}>
                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          gap: '6px',
                          flexWrap: 'wrap',
                        }}
                      >
                        <span
                          className={`webcare-badge-pill ${
                            isOptInOnly
                              ? 'webcare-badge-info'
                              : isProtective
                              ? 'webcare-badge-clean'
                              : 'webcare-badge-info'
                          }`}
                          style={{ fontSize: '10px', padding: '1px 6px' }}
                        >
                          {rule.badge}
                        </span>
                        <span className="webcare-smart-shield-pill-detected-emerald">
                          Detected: {evidenceLabel}
                        </span>
                        {isOptInOnly && (
                          <span
                            className="webcare-badge-pill webcare-badge-warn"
                            style={{ fontSize: '10px', padding: '1px 6px' }}
                          >
                            <Lock size={10} style={{ marginRight: '3px', verticalAlign: 'middle' }} />
                            Opt-In Only
                          </span>
                        )}
                      </div>
                      <div
                        style={{
                          fontSize: '12.5px',
                          fontWeight: 700,
                          color: 'var(--webcare-text-title, #0f172a)',
                          marginTop: '4px',
                        }}
                      >
                        {rule.title}
                      </div>
                      <div
                        style={{
                          fontSize: '11.5px',
                          color: 'var(--webcare-text-secondary, #475569)',
                          marginTop: '2px',
                          lineHeight: 1.45,
                        }}
                      >
                        {rule.description}
                      </div>
                    </div>
                  </label>

                  {onSaveRule && (
                    <button
                      type="button"
                      className={`webcare-btn webcare-firewall-rule-save-btn ${
                        savedRuleSuccess[rule.setting_key] ? 'is-saved' : ''
                      }`}
                      onClick={() => onSaveRule(rule.setting_key, isChecked)}
                      disabled={savingRuleKey === rule.setting_key}
                    >
                      {savedRuleSuccess[rule.setting_key] ? (
                        <>
                          <CheckCircle2 size={11} /> Saved
                        </>
                      ) : savingRuleKey === rule.setting_key ? (
                        'Saving...'
                      ) : (
                        'Save'
                      )}
                    </button>
                  )}
                </div>

                {!isOptInOnly && isChecked && (
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '5px',
                      fontSize: '10.5px',
                      color: 'var(--webcare-text-muted, #64748b)',
                      paddingLeft: '24px',
                    }}
                  >
                    <Info size={11} color="#059669" />
                    <span>
                      {isProtective
                        ? 'Protective rule active automatically for your detected stack.'
                        : 'Compatibility shield active to prevent false positives on this stack.'}
                    </span>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
