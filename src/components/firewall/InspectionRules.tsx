import {
  Sliders, Loader2, Check, CheckCircle2, AlertTriangle, Save, Sparkles, ShieldCheck, ShoppingBag, ChevronUp,
  ChevronDown, Archive, Shield, Lock, X, Plus, Activity, ShieldAlert,
} from 'lucide-react';
import { Fragment, useState, useEffect } from '@wordpress/element';
import type { FirewallPageProps, FirewallStatus } from '../../FirewallPage';
import type { FirewallSettings } from './types';

interface InspectionRulesProps {
  handleSaveRules: () => Promise<void>;
  savingRules: boolean;
  saveSuccess: string | null;
  saveError: string | null;
  savedSingleRuleSuccess: { [key: string]: boolean; };
  handleSaveSingleRule: (key: string, explicitValue?: any) => Promise<void>;
  wafSettings: FirewallSettings;
  savingSingleRuleKey: string | null;
  setWafSettings: React.Dispatch<React.SetStateAction<FirewallSettings>>;
  hasAnySmartEcosystemDetected: boolean;
  status: FirewallStatus | null;
  isCommerceOrMembershipDetected: boolean;
  wooRulesExpanded: boolean;
  setWooRulesExpanded: React.Dispatch<React.SetStateAction<boolean>>;
  isCommerceOnlyDetected: boolean;
  isFormsDetected: boolean;
  handleSwitchTab: (tab: NonNullable<FirewallPageProps['initialSubTab']>) => void;
  isAffiliateDetected: boolean;
  isBuilderDetected: boolean;
  isGraphqlDetected: boolean;
  isJetpackDetected: boolean;
  isCentralMgmtDetected: boolean;
  availableRoles: { slug: string; name: string; }[];
  selectedRoleToAdd: string;
  setSelectedRoleToAdd: React.Dispatch<React.SetStateAction<string>>;
  handleSaveRuleGroup: (updates: Record<string, any>, groupKey: string, label: string) => Promise<void>;
}

export default function InspectionRules({
  handleSaveRules, savingRules, saveSuccess, saveError, savedSingleRuleSuccess, handleSaveSingleRule,
  wafSettings, savingSingleRuleKey, setWafSettings, hasAnySmartEcosystemDetected, status,
  isCommerceOrMembershipDetected, wooRulesExpanded, setWooRulesExpanded, isCommerceOnlyDetected,
  isFormsDetected, handleSwitchTab, isAffiliateDetected, isBuilderDetected, isGraphqlDetected,
  isJetpackDetected, isCentralMgmtDetected, availableRoles, selectedRoleToAdd, setSelectedRoleToAdd,
  handleSaveRuleGroup,
}: InspectionRulesProps) {
  return (
    <div className="webcare-firewall-card" style={{ padding: '24px', minWidth: 0 }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '12px', marginBottom: '20px', paddingBottom: '16px', borderBottom: '1px solid var(--webcare-border, #e2e8f0)' }}>
        <div>
          <h3 className="webcare-firewall-section-title" style={{ fontSize: '18px', display: 'flex', alignItems: 'center', gap: '8px', margin: 0 }}>
            <Sliders size={20} color="#0284c7" /> Protection Rules & Security Modes
          </h3>
          <p className="webcare-firewall-section-desc" style={{ marginTop: '4px', fontSize: '12px', margin: 0 }}>
            Granular control over WebCare Web Application Firewall inspection engines, brute force filters, and runtime virtual shielding.
          </p>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <button
            type="button"
            className="webcare-btn webcare-btn-primary"
            style={{ background: '#0284c7', color: '#fff', fontSize: '12px', padding: '8px 16px', borderRadius: '6px' }}
            onClick={handleSaveRules}
            disabled={savingRules}
            title="Save all firewall rules at once"
          >
            {savingRules ? <Loader2 size={14} className="webcare-spin-icon" /> : <Check size={14} />}
            {savingRules ? 'Saving All...' : 'Save All Rules'}
          </button>
        </div>
      </div>

      {saveSuccess && (
        <div style={{ padding: '10px 14px', background: '#ecfdf5', color: '#065f46', border: '1px solid #a7f3d0', borderRadius: '8px', marginBottom: '20px', fontSize: '13px', display: 'flex', alignItems: 'center', gap: '8px' }}>
          <CheckCircle2 size={16} /> {saveSuccess}
        </div>
      )}

      {saveError && (
        <div style={{ padding: '10px 14px', background: '#fef2f2', color: '#991b1b', border: '1px solid #fecaca', borderRadius: '8px', marginBottom: '20px', fontSize: '13px', display: 'flex', alignItems: 'center', gap: '8px' }}>
          <AlertTriangle size={16} /> {saveError}
        </div>
      )}

      <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
        {/* Firewall Mode & Operating Profile */}
        <div className="webcare-firewall-section-group">
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px', flexWrap: 'wrap', marginBottom: '8px' }}>
            <label style={{ fontSize: '14px', fontWeight: 700, color: 'var(--webcare-text-primary, #0f172a)' }}>
              Firewall Operating Mode
            </label>
            <button
              type="button"
              className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_mode'] ? 'is-saved' : ''}`}
              onClick={() => handleSaveSingleRule('waf_mode', wafSettings.waf_mode)}
              disabled={savingSingleRuleKey === 'waf_mode'}
            >
              {savingSingleRuleKey === 'waf_mode' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_mode'] ? <Check size={11} /> : <Save size={11} />)}
              {savedSingleRuleSuccess['waf_mode'] ? 'Saved' : wafSettings.waf_mode === 'learning' ? 'Start or renew 24 hours' : 'Save Mode'}
            </button>
          </div>
          <select
            value={wafSettings.waf_mode}
            onChange={(e: any) => setWafSettings({ ...wafSettings, waf_mode: e.target.value })}
            className="webcare-firewall-select"
            style={{ width: '100%', padding: '9px 12px', fontSize: '13px' }}
          >
            <option value="enabled">Enabled & Actively Blocking (Recommended - Drops malicious payloads with 403)</option>
            <option value="learning">Learning Mode (24 hours)</option>
            <option value="disabled">Disabled (Bypass all inspection)</option>
          </select>
          <div style={{ fontSize: '12px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '6px' }}>
            <LearningModeCountdown deadline={wafSettings.waf_learning_until} />
            Learning Mode records observations for eligible traffic. Confirmed exploit checks remain active.
          </div>

          {/* Coexistence / Complementary Checkbox */}
          <div style={{ marginTop: '14px', paddingTop: '12px', borderTop: '1px solid var(--webcare-border, #e2e8f0)', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
            <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', fontSize: '13px', cursor: 'pointer', flex: 1 }}>
              <input
                type="checkbox"
                checked={wafSettings.waf_complementary_mode}
                onChange={(e) => setWafSettings({ ...wafSettings, waf_complementary_mode: e.target.checked })}
                style={{ accentColor: '#0284c7', marginTop: '3px' }}
              />
              <div>
                <strong style={{ color: 'var(--webcare-text-primary, #0f172a)' }}>Auto-Negotiate with External Firewalls (Wordfence / Cloudflare)</strong>
                <div style={{ fontSize: '12px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                  Automatically switches WebCare into complementary virtual patching mode when Wordfence or Sucuri is active to prevent hook collisions.
                </div>
              </div>
            </label>
            <button
              type="button"
              className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_complementary_mode'] ? 'is-saved' : ''}`}
              onClick={() => handleSaveSingleRule('waf_complementary_mode', wafSettings.waf_complementary_mode)}
              disabled={savingSingleRuleKey === 'waf_complementary_mode'}
            >
              {savingSingleRuleKey === 'waf_complementary_mode' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_complementary_mode'] ? <Check size={11} /> : <Save size={11} />)}
              {savedSingleRuleSuccess['waf_complementary_mode'] ? 'Saved' : 'Save'}
            </button>
          </div>
        </div>

        {/* SECTION: Smart Shields & Verified Integrations (Detected Stack-Specific Rules Only) */}
        <div className="webcare-firewall-section-group">
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '12px', flexWrap: 'wrap', gap: '8px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <strong style={{ fontSize: '13px', textTransform: 'uppercase', letterSpacing: '0.04em', color: '#059669', display: 'flex', alignItems: 'center', gap: '6px' }}>
                <Sparkles size={14} /> Smart Shields &amp; Verified Integrations (Detected Stack Only)
              </strong>
            </div>
            <span className="webcare-badge-pill webcare-badge-clean">
              {hasAnySmartEcosystemDetected
                ? `${status?.smart_rules?.detected_rules?.length ?? 'Active'} Stack Rule${(status?.smart_rules?.detected_rules?.length ?? 0) === 1 ? '' : 's'} Surfaced`
                : 'Universal Core Shield Active'}
            </span>
          </div>

          {!hasAnySmartEcosystemDetected ? (
            <div className="webcare-firewall-rule-card" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '12px', padding: '14px 16px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flex: 1, minWidth: 0 }}>
                <ShieldCheck size={18} color="#059669" style={{ flexShrink: 0 }} />
                <div>
                  <div style={{ fontSize: '13px', fontWeight: 700, color: 'var(--webcare-text-title, #0f172a)' }}>
                    {status?.smart_rules?.empty_state_message || 'No stack-specific rules required — universal core shield active.'}
                  </div>
                  <div style={{ fontSize: '11.5px', color: 'var(--webcare-text-secondary, #475569)', marginTop: '2px' }}>
                    Zero-waste mode: WooCommerce, Forms, Page Builders, GraphQL, Affiliate, Jetpack, and Central Management Smart Rules remain hidden and unloaded unless matching plugins or themes are active.
                  </div>
                </div>
              </div>
              <span className="webcare-badge-pill webcare-badge-clean">Zero-Waste Active</span>
            </div>
          ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            {/* Smart Rule 1: E-Commerce, Membership & Cart Smart Shield (Shown ONLY when Commerce/Membership/LMS detected) */}
            {isCommerceOrMembershipDetected && (
            <div className="webcare-firewall-rule-card" style={{
              display: 'flex',
              flexDirection: 'column',
              gap: '12px',
              padding: '12px 16px',
              background: 'var(--webcare-bg-panel, #ffffff)',
              border: '1px solid var(--webcare-border, #e2e8f0)',
              borderRadius: '8px'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
                <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                  <input
                    type="checkbox"
                    checked={wafSettings.waf_ecommerce_safe_mode}
                    onChange={(e) => setWafSettings({ ...wafSettings, waf_ecommerce_safe_mode: e.target.checked })}
                    style={{ accentColor: '#10b981', marginTop: '3px' }}
                  />
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                      <span style={{
                        fontSize: '10px',
                        fontWeight: 700,
                        color: '#059669',
                        background: 'rgba(5, 150, 105, 0.1)',
                        border: '1px solid rgba(5, 150, 105, 0.25)',
                        padding: '1px 5px',
                        borderRadius: '4px'
                      }}>
                        COMMERCE
                      </span>
                      <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                        E-Commerce, Membership &amp; Payment Webhook Shield
                      </strong>
                      {status?.commerce_telemetry?.has_detected_plugins ? (
                        <span className="webcare-smart-shield-pill-detected-emerald">
                          Detected: {status?.commerce_telemetry?.detected_names?.slice(0, 3).join(', ')}
                          {(status?.commerce_telemetry?.detected_names?.length || 0) > 3 ? ` +${(status?.commerce_telemetry?.detected_names?.length || 0) - 3} more` : ''}
                        </span>
                      ) : wafSettings.waf_ecommerce_safe_mode ? (
                        <span className="webcare-smart-shield-pill-empty" style={{ color: '#0284c7', background: 'rgba(2, 132, 199, 0.08)', borderColor: 'rgba(2, 132, 199, 0.25)' }}>
                          Shield Active (Manual Override)
                        </span>
                      ) : (
                        <span className="webcare-smart-shield-pill-empty">
                          No Store / Membership Detected
                        </span>
                      )}
                    </div>
                    <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '3px', lineHeight: 1.45 }}>
                      Safeguards customer shopping carts, checkout forms, customer address fields, and server-to-server payment gateway webhooks across WooCommerce, EDD, SureCart, MemberPress, PMPro, User Registration suites, and payment processors (Stripe, PayPal, Square, Mollie, Klarna, Razorpay, Authorize.Net) via official CIDRs and cryptographic signature validation (<code style={{ color: '#059669', fontSize: '10px' }}>Stripe-Signature</code>, <code style={{ color: '#059669', fontSize: '10px' }}>PayPal-Transmission-Sig</code>).
                    </div>
                  </div>
                </label>

                <button
                  type="button"
                  className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_ecommerce_safe_mode'] ? 'is-saved' : ''}`}
                  onClick={() => handleSaveSingleRule('waf_ecommerce_safe_mode', wafSettings.waf_ecommerce_safe_mode)}
                  disabled={savingSingleRuleKey === 'waf_ecommerce_safe_mode'}
                  title="Save setting for E-Commerce Smart Shield"
                >
                  {savingSingleRuleKey === 'waf_ecommerce_safe_mode' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_ecommerce_safe_mode'] ? <Check size={11} /> : <Save size={11} />)}
                  {savedSingleRuleSuccess['waf_ecommerce_safe_mode'] ? 'Saved' : 'Save'}
                </button>
              </div>

              {/* Recommendation Notice: Store detected but shield is currently OFF */}
              {Boolean(status?.commerce_telemetry?.has_detected_plugins && !wafSettings.waf_ecommerce_safe_mode) && (
                <div className="webcare-smart-shield-rec-banner-emerald">
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <Sparkles size={13} style={{ color: '#059669', flexShrink: 0 }} />
                    <span>
                      <strong>Recommended:</strong> {status?.commerce_telemetry?.detected_names?.join(', ') || 'Active commerce / membership plugin'} detected. Enable this shield to prevent legitimate customer checkouts and Stripe/PayPal webhooks from being blocked.
                    </span>
                  </div>
                  <button
                    type="button"
                    className="webcare-btn webcare-action-btn-clean"
                    style={{ fontSize: '11px', padding: '3px 8px', whiteSpace: 'nowrap' }}
                    onClick={() => {
                      setWafSettings({ ...wafSettings, waf_ecommerce_safe_mode: true });
                      handleSaveSingleRule('waf_ecommerce_safe_mode', true);
                    }}
                  >
                    Enable Shield
                  </button>
                </div>
              )}

              {/* Nested WooCommerce Security Modules Hub (Revealed when WooCommerce is physically installed & active) */}
              {Boolean(status?.commerce_telemetry?.has_woocommerce) && (
                <div style={{
                  marginTop: '6px',
                  padding: '12px 14px',
                  background: 'var(--webcare-bg-surface, #f8fafc)',
                  border: '1px solid var(--webcare-border, #e2e8f0)',
                  borderRadius: '8px',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '10px'
                }}>
                  {/* Drawer Header */}
                  <div style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    flexWrap: 'wrap',
                    gap: '10px',
                    cursor: 'pointer',
                    paddingBottom: wooRulesExpanded ? '10px' : '0',
                    borderBottom: wooRulesExpanded ? '1px solid var(--webcare-border, #e2e8f0)' : 'none'
                  }}
                  onClick={() => setWooRulesExpanded(!wooRulesExpanded)}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <ShoppingBag size={15} style={{ color: '#059669' }} />
                      <div>
                        <strong style={{ fontSize: '12px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                          WooCommerce Security &amp; Anti-Fraud Smart Rules
                        </strong>
                        <span style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginLeft: '8px' }}>
                          (Rules #38 – #42)
                        </span>
                      </div>
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <span className="webcare-badge-pill webcare-badge-pill-emerald" style={{ fontSize: '10px', padding: '1px 8px' }}>
                        {[
                          wafSettings.waf_woo_carding_protection,
                          wafSettings.waf_woo_coupon_protection,
                          wafSettings.waf_woo_registration_protection,
                          wafSettings.waf_woo_cart_flood_protection,
                          wafSettings.waf_woo_scraping_protection
                        ].filter(Boolean).length}/5 Rules Active
                      </span>
                      <button
                        type="button"
                        style={{
                          background: 'transparent',
                          border: 'none',
                          cursor: 'pointer',
                          padding: '2px 4px',
                          display: 'flex',
                          alignItems: 'center',
                          color: 'var(--webcare-text-muted, #64748b)'
                        }}
                        onClick={(e) => {
                          e.stopPropagation();
                          setWooRulesExpanded(!wooRulesExpanded);
                        }}
                        title={wooRulesExpanded ? 'Collapse WooCommerce Rules' : 'Expand WooCommerce Rules'}
                      >
                        {wooRulesExpanded ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
                      </button>
                    </div>
                  </div>

                  {/* Collapsible Sub-Rules Content */}
                  {wooRulesExpanded && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', marginTop: '4px' }}>
                      {/* Sub-Rule #38: Checkout Velocity & Carding Attack Shield */}
                      <div className="webcare-firewall-rule-card" style={{
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '10px',
                        padding: '10px 14px',
                        background: 'var(--webcare-bg-panel, #ffffff)',
                        border: '1px solid var(--webcare-border, #e2e8f0)',
                        borderRadius: '6px'
                      }}>
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
                          <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                            <input
                              type="checkbox"
                              checked={wafSettings.waf_woo_carding_protection}
                              onChange={(e) => setWafSettings({ ...wafSettings, waf_woo_carding_protection: e.target.checked })}
                              style={{ accentColor: '#10b981', marginTop: '3px' }}
                            />
                            <div>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                                <span style={{
                                  fontSize: '10px',
                                  fontWeight: 700,
                                  color: '#059669',
                                  background: 'rgba(5, 150, 105, 0.1)',
                                  border: '1px solid rgba(5, 150, 105, 0.25)',
                                  padding: '1px 5px',
                                  borderRadius: '4px'
                                }}>
                                  RULE #38
                                </span>
                                <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                                  Checkout Velocity &amp; Carding Attack Shield
                                </strong>
                                <span className="webcare-badge-pill webcare-badge-pill-emerald" style={{ fontSize: '10px', padding: '1px 6px' }}>
                                  Anti-Fraud
                                </span>
                              </div>
                              <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '3px', lineHeight: 1.45 }}>
                                Mitigates automated credit card testing bots (carding fraud) on Classic Checkout and modern Store API blocks. Tracks rapid payment/validation failures in rolling 5-minute windows and locks out malicious IPs from placing further checkout requests while preserving normal browsing access.
                              </div>
                            </div>
                          </label>

                          <button
                            type="button"
                            className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_woo_carding_protection'] ? 'is-saved' : ''}`}
                            onClick={() => {
                              handleSaveSingleRule('waf_woo_carding_protection', wafSettings.waf_woo_carding_protection);
                              handleSaveSingleRule('waf_woo_checkout_max_attempts', wafSettings.waf_woo_checkout_max_attempts);
                              handleSaveSingleRule('waf_woo_carding_lockout_duration', wafSettings.waf_woo_carding_lockout_duration);
                            }}
                            disabled={savingSingleRuleKey === 'waf_woo_carding_protection'}
                            title="Save setting for WooCommerce Carding Shield"
                          >
                            {savingSingleRuleKey === 'waf_woo_carding_protection' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_woo_carding_protection'] ? <Check size={11} /> : <Save size={11} />)}
                            {savedSingleRuleSuccess['waf_woo_carding_protection'] ? 'Saved' : 'Save'}
                          </button>
                        </div>

                        {wafSettings.waf_woo_carding_protection && (
                          <div style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: '16px',
                            padding: '8px 12px',
                            background: 'var(--webcare-bg-surface, #f8fafc)',
                            border: '1px solid var(--webcare-border, #e2e8f0)',
                            borderRadius: '6px',
                            fontSize: '11px',
                            color: 'var(--webcare-text-secondary, #475569)',
                            flexWrap: 'wrap'
                          }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                              <span>Max Failed Attempts:</span>
                              <input
                                type="number"
                                min={2}
                                max={20}
                                value={wafSettings.waf_woo_checkout_max_attempts}
                                onChange={(e) => setWafSettings({ ...wafSettings, waf_woo_checkout_max_attempts: Math.max(2, Math.min(20, parseInt(e.target.value) || 3)) })}
                                className="webcare-input"
                                style={{ width: '56px', padding: '3px 6px', fontSize: '11px', height: '26px' }}
                              />
                              <span style={{ color: 'var(--webcare-text-muted, #94a3b8)' }}>fails / 5 min</span>
                            </div>

                            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                              <span>Lockout Duration:</span>
                              <input
                                type="number"
                                min={5}
                                max={1440}
                                value={wafSettings.waf_woo_carding_lockout_duration}
                                onChange={(e) => setWafSettings({ ...wafSettings, waf_woo_carding_lockout_duration: Math.max(5, Math.min(1440, parseInt(e.target.value) || 30)) })}
                                className="webcare-input"
                                style={{ width: '64px', padding: '3px 6px', fontSize: '11px', height: '26px' }}
                              />
                              <span style={{ color: 'var(--webcare-text-muted, #94a3b8)' }}>minutes</span>
                            </div>
                          </div>
                        )}
                      </div>

                      {/* Sub-Rule #39: Coupon Enumeration & Brute-Force Shield */}
                      <div className="webcare-firewall-rule-card" style={{
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '10px',
                        padding: '10px 14px',
                        background: 'var(--webcare-bg-panel, #ffffff)',
                        border: '1px solid var(--webcare-border, #e2e8f0)',
                        borderRadius: '6px'
                      }}>
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
                          <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                            <input
                              type="checkbox"
                              checked={wafSettings.waf_woo_coupon_protection}
                              onChange={(e) => setWafSettings({ ...wafSettings, waf_woo_coupon_protection: e.target.checked })}
                              style={{ accentColor: '#10b981', marginTop: '3px' }}
                            />
                            <div>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                                <span style={{
                                  fontSize: '10px',
                                  fontWeight: 700,
                                  color: '#059669',
                                  background: 'rgba(5, 150, 105, 0.1)',
                                  border: '1px solid rgba(5, 150, 105, 0.25)',
                                  padding: '1px 5px',
                                  borderRadius: '4px'
                                }}>
                                  RULE #39
                                </span>
                                <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                                  Coupon Enumeration &amp; Brute-Force Shield
                                </strong>
                                <span className="webcare-badge-pill webcare-badge-pill-emerald" style={{ fontSize: '10px', padding: '1px 6px' }}>
                                  Promo Protection
                                </span>
                              </div>
                              <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '3px', lineHeight: 1.45 }}>
                                Thwarts automated scrapers, browser extensions, and coupon brute-force bots guessing promotional discounts on cart and checkout pages. Limits repeated invalid coupon attempts in rolling 5-minute intervals and temporarily disables coupon submission for attacking IPs.
                              </div>
                            </div>
                          </label>

                          <button
                            type="button"
                            className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_woo_coupon_protection'] ? 'is-saved' : ''}`}
                            onClick={() => {
                              handleSaveSingleRule('waf_woo_coupon_protection', wafSettings.waf_woo_coupon_protection);
                              handleSaveSingleRule('waf_woo_coupon_max_failures', wafSettings.waf_woo_coupon_max_failures);
                              handleSaveSingleRule('waf_woo_coupon_lockout_duration', wafSettings.waf_woo_coupon_lockout_duration);
                            }}
                            disabled={savingSingleRuleKey === 'waf_woo_coupon_protection'}
                            title="Save setting for WooCommerce Coupon Shield"
                          >
                            {savingSingleRuleKey === 'waf_woo_coupon_protection' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_woo_coupon_protection'] ? <Check size={11} /> : <Save size={11} />)}
                            {savedSingleRuleSuccess['waf_woo_coupon_protection'] ? 'Saved' : 'Save'}
                          </button>
                        </div>

                        {wafSettings.waf_woo_coupon_protection && (
                          <div style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: '16px',
                            padding: '8px 12px',
                            background: 'var(--webcare-bg-surface, #f8fafc)',
                            border: '1px solid var(--webcare-border, #e2e8f0)',
                            borderRadius: '6px',
                            fontSize: '11px',
                            color: 'var(--webcare-text-secondary, #475569)',
                            flexWrap: 'wrap'
                          }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                              <span>Max Invalid Attempts:</span>
                              <input
                                type="number"
                                min={2}
                                max={30}
                                value={wafSettings.waf_woo_coupon_max_failures}
                                onChange={(e) => setWafSettings({ ...wafSettings, waf_woo_coupon_max_failures: Math.max(2, Math.min(30, parseInt(e.target.value) || 5)) })}
                                className="webcare-input"
                                style={{ width: '56px', padding: '3px 6px', fontSize: '11px', height: '26px' }}
                              />
                              <span style={{ color: 'var(--webcare-text-muted, #94a3b8)' }}>invalid / 5 min</span>
                            </div>

                            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                              <span>Lockout Duration:</span>
                              <input
                                type="number"
                                min={5}
                                max={1440}
                                value={wafSettings.waf_woo_coupon_lockout_duration}
                                onChange={(e) => setWafSettings({ ...wafSettings, waf_woo_coupon_lockout_duration: Math.max(5, Math.min(1440, parseInt(e.target.value) || 15)) })}
                                className="webcare-input"
                                style={{ width: '64px', padding: '3px 6px', fontSize: '11px', height: '26px' }}
                              />
                              <span style={{ color: 'var(--webcare-text-muted, #94a3b8)' }}>minutes</span>
                            </div>
                          </div>
                        )}
                      </div>

                      {/* Sub-Rule #40: Fake Customer Registration & Bot Shield */}
                      <div className="webcare-firewall-rule-card" style={{
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '10px',
                        padding: '10px 14px',
                        background: 'var(--webcare-bg-panel, #ffffff)',
                        border: '1px solid var(--webcare-border, #e2e8f0)',
                        borderRadius: '6px'
                      }}>
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
                          <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                            <input
                              type="checkbox"
                              checked={wafSettings.waf_woo_registration_protection}
                              onChange={(e) => setWafSettings({ ...wafSettings, waf_woo_registration_protection: e.target.checked })}
                              style={{ accentColor: '#10b981', marginTop: '3px' }}
                            />
                            <div>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                                <span style={{
                                  fontSize: '10px',
                                  fontWeight: 700,
                                  color: '#059669',
                                  background: 'rgba(5, 150, 105, 0.1)',
                                  border: '1px solid rgba(5, 150, 105, 0.25)',
                                  padding: '1px 5px',
                                  borderRadius: '4px'
                                }}>
                                  RULE #40
                                </span>
                                <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                                  Customer Registration &amp; Bot Shield
                                </strong>
                                <span className="webcare-badge-pill webcare-badge-pill-emerald" style={{ fontSize: '10px', padding: '1px 6px' }}>
                                  Anti-Spam
                                </span>
                              </div>
                              <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '3px', lineHeight: 1.45 }}>
                                Prevents automated spam bots and fraudulent actors from flooding customer databases with fake shopper accounts across my-account, checkout registration, and modern Store API blocks. Enforces per-IP registration rate limiting and blocks throwaway/disposable email services.
                              </div>
                            </div>
                          </label>

                          <button
                            type="button"
                            className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_woo_registration_protection'] ? 'is-saved' : ''}`}
                            onClick={() => {
                              handleSaveSingleRule('waf_woo_registration_protection', wafSettings.waf_woo_registration_protection);
                              handleSaveSingleRule('waf_woo_reg_max_per_ip', wafSettings.waf_woo_reg_max_per_ip);
                              handleSaveSingleRule('waf_woo_reg_window_hours', wafSettings.waf_woo_reg_window_hours);
                              handleSaveSingleRule('waf_woo_reg_block_disposable_emails', wafSettings.waf_woo_reg_block_disposable_emails);
                            }}
                            disabled={savingSingleRuleKey === 'waf_woo_registration_protection'}
                            title="Save setting for WooCommerce Customer Registration Shield"
                          >
                            {savingSingleRuleKey === 'waf_woo_registration_protection' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_woo_registration_protection'] ? <Check size={11} /> : <Save size={11} />)}
                            {savedSingleRuleSuccess['waf_woo_registration_protection'] ? 'Saved' : 'Save'}
                          </button>
                        </div>

                        {wafSettings.waf_woo_registration_protection && (
                          <div style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: '16px',
                            padding: '8px 12px',
                            background: 'var(--webcare-bg-surface, #f8fafc)',
                            border: '1px solid var(--webcare-border, #e2e8f0)',
                            borderRadius: '6px',
                            fontSize: '11px',
                            color: 'var(--webcare-text-secondary, #475569)',
                            flexWrap: 'wrap'
                          }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                              <span>Max New Accounts:</span>
                              <input
                                type="number"
                                min={1}
                                max={20}
                                value={wafSettings.waf_woo_reg_max_per_ip}
                                onChange={(e) => setWafSettings({ ...wafSettings, waf_woo_reg_max_per_ip: Math.max(1, Math.min(20, parseInt(e.target.value) || 3)) })}
                                className="webcare-input"
                                style={{ width: '56px', padding: '3px 6px', fontSize: '11px', height: '26px' }}
                              />
                              <span style={{ color: 'var(--webcare-text-muted, #94a3b8)' }}>accounts</span>
                            </div>

                            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                              <span>Window:</span>
                              <input
                                type="number"
                                min={1}
                                max={24}
                                value={wafSettings.waf_woo_reg_window_hours}
                                onChange={(e) => setWafSettings({ ...wafSettings, waf_woo_reg_window_hours: Math.max(1, Math.min(24, parseInt(e.target.value) || 1)) })}
                                className="webcare-input"
                                style={{ width: '56px', padding: '3px 6px', fontSize: '11px', height: '26px' }}
                              />
                              <span style={{ color: 'var(--webcare-text-muted, #94a3b8)' }}>hour(s) per IP</span>
                            </div>

                            <label style={{ display: 'flex', alignItems: 'center', gap: '6px', cursor: 'pointer', margin: 0 }}>
                              <input
                                type="checkbox"
                                checked={wafSettings.waf_woo_reg_block_disposable_emails}
                                onChange={(e) => setWafSettings({ ...wafSettings, waf_woo_reg_block_disposable_emails: e.target.checked })}
                                style={{ accentColor: '#10b981' }}
                              />
                              <span>Block Disposable / Throwaway Email Domains</span>
                            </label>
                          </div>
                        )}
                      </div>

                      {/* Sub-Rule #41: Cart Flooding & Denial of Inventory (DoI) Defense */}
                      <div className="webcare-firewall-rule-card" style={{
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '10px',
                        padding: '10px 14px',
                        background: 'var(--webcare-bg-panel, #ffffff)',
                        border: '1px solid var(--webcare-border, #e2e8f0)',
                        borderRadius: '6px'
                      }}>
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
                          <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                            <input
                              type="checkbox"
                              checked={wafSettings.waf_woo_cart_flood_protection}
                              onChange={(e) => setWafSettings({ ...wafSettings, waf_woo_cart_flood_protection: e.target.checked })}
                              style={{ accentColor: '#10b981', marginTop: '3px' }}
                            />
                            <div>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                                <span style={{
                                  fontSize: '10px',
                                  fontWeight: 700,
                                  color: '#059669',
                                  background: 'rgba(5, 150, 105, 0.1)',
                                  border: '1px solid rgba(5, 150, 105, 0.25)',
                                  padding: '1px 5px',
                                  borderRadius: '4px'
                                }}>
                                  RULE #41
                                </span>
                                <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                                  Cart Flooding &amp; Denial of Inventory Defense
                                </strong>
                                <span className="webcare-badge-pill webcare-badge-pill-emerald" style={{ fontSize: '10px', padding: '1px 6px' }}>
                                  Stock Guard
                                </span>
                              </div>
                              <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '3px', lineHeight: 1.45 }}>
                                Prevents automated competitor bots, scalper scrapers, and malicious scripts from hoarding limited-stock items in shopping carts to tie up inventory or exhaust server PHP workers. Enforces a maximum item volume per cart and throttles rapid add-to-cart bursts per IP.
                              </div>
                            </div>
                          </label>

                          <button
                            type="button"
                            className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_woo_cart_flood_protection'] ? 'is-saved' : ''}`}
                            onClick={() => {
                              handleSaveSingleRule('waf_woo_cart_flood_protection', wafSettings.waf_woo_cart_flood_protection);
                              handleSaveSingleRule('waf_woo_max_cart_items', wafSettings.waf_woo_max_cart_items);
                              handleSaveSingleRule('waf_woo_add_to_cart_rate_limit', wafSettings.waf_woo_add_to_cart_rate_limit);
                            }}
                            disabled={savingSingleRuleKey === 'waf_woo_cart_flood_protection'}
                            title="Save setting for Cart Flooding Defense"
                          >
                            {savingSingleRuleKey === 'waf_woo_cart_flood_protection' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_woo_cart_flood_protection'] ? <Check size={11} /> : <Save size={11} />)}
                            {savedSingleRuleSuccess['waf_woo_cart_flood_protection'] ? 'Saved' : 'Save'}
                          </button>
                        </div>

                        {wafSettings.waf_woo_cart_flood_protection && (
                          <div style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: '16px',
                            padding: '8px 12px',
                            background: 'var(--webcare-bg-surface, #f8fafc)',
                            border: '1px solid var(--webcare-border, #e2e8f0)',
                            borderRadius: '6px',
                            fontSize: '11px',
                            color: 'var(--webcare-text-secondary, #475569)',
                            flexWrap: 'wrap'
                          }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                              <span>Max Cart Quantity:</span>
                              <input
                                type="number"
                                min={5}
                                max={500}
                                value={wafSettings.waf_woo_max_cart_items}
                                onChange={(e) => setWafSettings({ ...wafSettings, waf_woo_max_cart_items: Math.max(5, Math.min(500, parseInt(e.target.value) || 50)) })}
                                className="webcare-input"
                                style={{ width: '56px', padding: '3px 6px', fontSize: '11px', height: '26px' }}
                              />
                              <span style={{ color: 'var(--webcare-text-muted, #94a3b8)' }}>items total / cart</span>
                            </div>

                            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                              <span>Add-to-Cart Speed Cap:</span>
                              <input
                                type="number"
                                min={3}
                                max={60}
                                value={wafSettings.waf_woo_add_to_cart_rate_limit}
                                onChange={(e) => setWafSettings({ ...wafSettings, waf_woo_add_to_cart_rate_limit: Math.max(3, Math.min(60, parseInt(e.target.value) || 15)) })}
                                className="webcare-input"
                                style={{ width: '56px', padding: '3px 6px', fontSize: '11px', height: '26px' }}
                              />
                              <span style={{ color: 'var(--webcare-text-muted, #94a3b8)' }}>actions / min per IP</span>
                            </div>
                          </div>
                        )}
                      </div>

                      {/* Sub-Rule #42: Catalog & Price Scraping Mitigation */}
                      <div className="webcare-firewall-rule-card" style={{
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '10px',
                        padding: '10px 14px',
                        background: 'var(--webcare-bg-panel, #ffffff)',
                        border: '1px solid var(--webcare-border, #e2e8f0)',
                        borderRadius: '6px'
                      }}>
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
                          <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                            <input
                              type="checkbox"
                              checked={wafSettings.waf_woo_scraping_protection}
                              onChange={(e) => setWafSettings({ ...wafSettings, waf_woo_scraping_protection: e.target.checked })}
                              style={{ accentColor: '#10b981', marginTop: '3px' }}
                            />
                            <div>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                                <span style={{
                                  fontSize: '10px',
                                  fontWeight: 700,
                                  color: '#059669',
                                  background: 'rgba(5, 150, 105, 0.1)',
                                  border: '1px solid rgba(5, 150, 105, 0.25)',
                                  padding: '1px 5px',
                                  borderRadius: '4px'
                                }}>
                                  RULE #42
                                </span>
                                <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                                  Catalog &amp; Price Scraping Mitigation
                                </strong>
                                <span className="webcare-badge-pill webcare-badge-pill-emerald" style={{ fontSize: '10px', padding: '1px 6px' }}>
                                  Anti-Scraping
                                </span>
                              </div>
                              <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '3px', lineHeight: 1.45 }}>
                                Prevents automated competitor scrapers and price monitors from rapidly crawling your store catalog, extracting inventory levels, and overloading database queries via product pagination or Store API endpoints. Automatically exempts verified search crawlers (Google, Bing) and authenticated store managers.
                              </div>
                            </div>
                          </label>

                          <button
                            type="button"
                            className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_woo_scraping_protection'] ? 'is-saved' : ''}`}
                            onClick={() => {
                              handleSaveSingleRule('waf_woo_scraping_protection', wafSettings.waf_woo_scraping_protection);
                              handleSaveSingleRule('waf_woo_scraping_max_requests', wafSettings.waf_woo_scraping_max_requests);
                              handleSaveSingleRule('waf_woo_scraping_lockout_duration', wafSettings.waf_woo_scraping_lockout_duration);
                            }}
                            disabled={savingSingleRuleKey === 'waf_woo_scraping_protection'}
                            title="Save setting for Catalog Scraping Mitigation"
                          >
                            {savingSingleRuleKey === 'waf_woo_scraping_protection' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_woo_scraping_protection'] ? <Check size={11} /> : <Save size={11} />)}
                            {savedSingleRuleSuccess['waf_woo_scraping_protection'] ? 'Saved' : 'Save'}
                          </button>
                        </div>

                        {wafSettings.waf_woo_scraping_protection && (
                          <div style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: '16px',
                            padding: '8px 12px',
                            background: 'var(--webcare-bg-surface, #f8fafc)',
                            border: '1px solid var(--webcare-border, #e2e8f0)',
                            borderRadius: '6px',
                            fontSize: '11px',
                            color: 'var(--webcare-text-secondary, #475569)',
                            flexWrap: 'wrap'
                          }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                              <span>Max Catalog Hits:</span>
                              <input
                                type="number"
                                min={10}
                                max={300}
                                value={wafSettings.waf_woo_scraping_max_requests}
                                onChange={(e) => setWafSettings({ ...wafSettings, waf_woo_scraping_max_requests: Math.max(10, Math.min(300, parseInt(e.target.value) || 60)) })}
                                className="webcare-input"
                                style={{ width: '56px', padding: '3px 6px', fontSize: '11px', height: '26px' }}
                              />
                              <span style={{ color: 'var(--webcare-text-muted, #94a3b8)' }}>requests / min per IP</span>
                            </div>

                            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                              <span>Lockout Duration:</span>
                              <input
                                type="number"
                                min={5}
                                max={1440}
                                value={wafSettings.waf_woo_scraping_lockout_duration}
                                onChange={(e) => setWafSettings({ ...wafSettings, waf_woo_scraping_lockout_duration: Math.max(5, Math.min(1440, parseInt(e.target.value) || 15)) })}
                                className="webcare-input"
                                style={{ width: '64px', padding: '3px 6px', fontSize: '11px', height: '26px' }}
                              />
                              <span style={{ color: 'var(--webcare-text-muted, #94a3b8)' }}>minutes</span>
                            </div>
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
            )}

            {/* Protective Smart Rule: Checkout Magecart & Skimmer CSP Sentinel (Commerce Only) */}
            {isCommerceOnlyDetected && (
            <div className="webcare-firewall-rule-card" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px', padding: '10px 14px' }}>
              <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                <input
                  type="checkbox"
                  checked={wafSettings.waf_nextgen_checkout_skimmer_enabled}
                  onChange={(e) => setWafSettings({ ...wafSettings, waf_nextgen_checkout_skimmer_enabled: e.target.checked })}
                  style={{ accentColor: '#10b981', marginTop: '3px' }}
                />
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <span className="webcare-badge-pill webcare-badge-clean" style={{ fontSize: '10px', padding: '1px 6px' }}>COMMERCE PROTECTIVE</span>
                    <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                      Checkout Magecart &amp; Skimmer CSP Sentinel
                    </strong>
                    <span className="webcare-smart-shield-pill-detected-emerald">
                      Detected: {status?.smart_rules?.ecosystems?.commerce?.evidence?.slice(0, 2).join(', ') || status?.commerce_telemetry?.detected_names?.slice(0, 2).join(', ') || 'Commerce Store'}
                    </span>
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '3px', lineHeight: 1.45 }}>
                    Inspects checkout script surfaces and enforces checkout Content-Security-Policy telemetry to catch unauthorized third-party payment skimmers.
                  </div>
                </div>
              </label>
              <button
                type="button"
                className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_nextgen_checkout_skimmer_enabled'] ? 'is-saved' : ''}`}
                onClick={() => handleSaveSingleRule('waf_nextgen_checkout_skimmer_enabled', wafSettings.waf_nextgen_checkout_skimmer_enabled)}
                disabled={savingSingleRuleKey === 'waf_nextgen_checkout_skimmer_enabled'}
              >
                {savingSingleRuleKey === 'waf_nextgen_checkout_skimmer_enabled' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_nextgen_checkout_skimmer_enabled'] ? <Check size={11} /> : <Save size={11} />)}
                {savedSingleRuleSuccess['waf_nextgen_checkout_skimmer_enabled'] ? 'Saved' : 'Save'}
              </button>
            </div>
            )}

            {/* Smart Rule: Smart Form Plugin Shield & Compatibility Mode (Shown ONLY when Forms plugin detected) */}
            {isFormsDetected && (
            <div className="webcare-firewall-rule-card" style={{
              display: 'flex',
              flexDirection: 'column',
              gap: '10px',
              padding: '10px 14px'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
                <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                  <input
                    type="checkbox"
                    checked={wafSettings.waf_forms_safe_mode}
                    onChange={(e) => setWafSettings({ ...wafSettings, waf_forms_safe_mode: e.target.checked })}
                    style={{ marginTop: '2px' }}
                  />
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                      <span style={{
                        fontSize: '10px',
                        fontWeight: 700,
                        textTransform: 'uppercase',
                        padding: '2px 7px',
                        borderRadius: '4px',
                        letterSpacing: '0.5px',
                        background: '#ecfdf5',
                        color: '#059669',
                        border: '1px solid #a7f3d0'
                      }}>
                        FORMS
                      </span>
                      <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                        Smart Form Plugin Shield & Compatibility Mode
                      </strong>
                      {status?.forms_telemetry?.is_active ? (
                        <span className="webcare-smart-shield-pill-detected-emerald">
                          Detected: {status?.forms_telemetry?.detected_names?.slice(0, 3).join(', ') || 'Active Forms Plugin'}
                          {(status?.forms_telemetry?.detected_names?.length || 0) > 3 ? ` +${(status?.forms_telemetry?.detected_names?.length || 0) - 3} more` : ''}
                        </span>
                      ) : (
                        <span className="webcare-smart-shield-pill-empty">
                          No Form Plugin Detected
                        </span>
                      )}
                    </div>
                    <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '3px', lineHeight: 1.45 }}>
                      Protects legitimate form submissions from Contact Form 7, WPForms, Fluent Forms, Gravity Forms, Ninja Forms, Formidable Forms, WS Form, and HappyForms. Automatically exempts known form AJAX actions and REST endpoints (<code style={{ color: '#059669', fontSize: '10px' }}>/wp-json/contact-form-7/v1/</code>, <code style={{ color: '#059669', fontSize: '10px' }}>wpforms_submit</code>, <code style={{ color: '#059669', fontSize: '10px' }}>fluentform_submit</code>) from admin-ajax rate limiting and empty-referrer drops, and normalizes common message fields (<code style={{ color: '#059669', fontSize: '10px' }}>your-message</code>, <code style={{ color: '#059669', fontSize: '10px' }}>message</code>) to reduce false positives on SQLi heuristics.
                    </div>
                  </div>
                </label>

                <button
                  type="button"
                  className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_forms_safe_mode'] ? 'is-saved' : ''}`}
                  onClick={() => handleSaveSingleRule('waf_forms_safe_mode', wafSettings.waf_forms_safe_mode)}
                  disabled={savingSingleRuleKey === 'waf_forms_safe_mode'}
                  title="Save setting for Smart Form Plugin Shield"
                >
                  {savingSingleRuleKey === 'waf_forms_safe_mode' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_forms_safe_mode'] ? <Check size={11} /> : <Save size={11} />)}
                  {savedSingleRuleSuccess['waf_forms_safe_mode'] ? 'Saved' : 'Save'}
                </button>
              </div>

              {/* Recommendation Notice: Forms detected but shield is currently OFF */}
              {status?.forms_telemetry?.is_active && !wafSettings.waf_forms_safe_mode && (
                <div className="webcare-smart-shield-rec-banner-emerald">
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <Sparkles size={13} style={{ color: '#059669', flexShrink: 0 }} />
                    <span>
                      {status?.forms_telemetry?.detected_names?.join(', ') || 'Active form plugin'} detected. Test a form submission after enabling this shield.
                    </span>
                  </div>
                  <button
                    type="button"
                    className="webcare-btn webcare-action-btn-clean"
                    style={{ fontSize: '11px', padding: '3px 8px', whiteSpace: 'nowrap' }}
                    onClick={() => {
                      setWafSettings({ ...wafSettings, waf_forms_safe_mode: true });
                      handleSaveSingleRule('waf_forms_safe_mode', true);
                    }}
                  >
                    Enable Shield
                  </button>
                </div>
              )}

              {/* Universal Smart Form Armor: Anti-Bot Defense Sub-Panel */}
              {wafSettings.waf_forms_safe_mode && (
                <div style={{
                  marginTop: '10px',
                  padding: '12px 14px',
                  background: 'var(--webcare-bg-surface, #f8fafc)',
                  border: '1px solid var(--webcare-border-default, #e2e8f0)',
                  borderRadius: '8px',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '10px'
                }}>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '8px', borderBottom: '1px solid var(--webcare-border-default, #e2e8f0)', paddingBottom: '8px' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                      <ShieldCheck size={14} style={{ color: '#059669' }} />
                      <strong style={{ fontSize: '12px', color: 'var(--webcare-text-primary, #0f172a)' }}>Smart Form Armor & Anti-Bot Defense</strong>
                      <span style={{ fontSize: '10px', background: '#ecfdf5', color: '#059669', padding: '1px 6px', borderRadius: '4px', fontWeight: 600 }}>Active Defense</span>
                    </div>
                    {typeof status?.forms_telemetry?.stats?.total_blocked === 'number' && (
                      <div style={{ fontSize: '11px', color: '#059669', fontWeight: 600, display: 'flex', alignItems: 'center', gap: '4px' }}>
                        <span>Neutralized Spam:</span>
                        <span style={{ background: '#ecfdf5', padding: '2px 7px', borderRadius: '10px', border: '1px solid #a7f3d0' }}>
                          {status.forms_telemetry.stats.total_blocked.toLocaleString()} Bot Submissions Dropped
                        </span>
                      </div>
                    )}
                  </div>

                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '10px' }}>
                    <label style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', fontSize: '11px', cursor: 'pointer', margin: 0 }}>
                      <input
                        type="checkbox"
                        checked={wafSettings.form_block_headless_browsers}
                        onChange={(e) => {
                          const val = e.target.checked;
                          setWafSettings({ ...wafSettings, form_block_headless_browsers: val });
                          handleSaveSingleRule('form_block_headless_browsers', val);
                        }}
                        style={{ marginTop: '2px' }}
                      />
                      <div>
                        <strong style={{ color: 'var(--webcare-text-primary, #0f172a)' }}>Headless Browser & WebDriver Intercept</strong>
                        <div style={{ color: 'var(--webcare-text-muted, #64748b)', fontSize: '10px', marginTop: '1px' }}>Blocks Puppeteer, Selenium, and automated scripts without mouse/touch entropy.</div>
                      </div>
                    </label>

                    <label style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', fontSize: '11px', cursor: 'pointer', margin: 0 }}>
                      <input
                        type="checkbox"
                        checked={wafSettings.form_honeypot_enabled}
                        onChange={(e) => {
                          const val = e.target.checked;
                          setWafSettings({ ...wafSettings, form_honeypot_enabled: val });
                          handleSaveSingleRule('form_honeypot_enabled', val);
                        }}
                        style={{ marginTop: '2px' }}
                      />
                      <div>
                        <strong style={{ color: 'var(--webcare-text-primary, #0f172a)' }}>Polymorphic Invisible Honeypot</strong>
                        <div style={{ color: 'var(--webcare-text-muted, #64748b)', fontSize: '10px', marginTop: '1px' }}>Accessible off-screen decoy trap fields autofilled by bots with zero human friction.</div>
                      </div>
                    </label>

                    <label style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', fontSize: '11px', cursor: 'pointer', margin: 0 }}>
                      <input
                        type="checkbox"
                        checked={wafSettings.form_speed_gate_enabled}
                        onChange={(e) => {
                          const val = e.target.checked;
                          setWafSettings({ ...wafSettings, form_speed_gate_enabled: val });
                          handleSaveSingleRule('form_speed_gate_enabled', val);
                        }}
                        style={{ marginTop: '2px' }}
                      />
                      <div>
                        <strong style={{ color: 'var(--webcare-text-primary, #0f172a)' }}>Cryptographic Speed Gate (2.5s Minimum)</strong>
                        <div style={{ color: 'var(--webcare-text-muted, #64748b)', fontSize: '10px', marginTop: '1px' }}>Rejects instantaneous millisecond form posts from automated scrapers and stale replays.</div>
                      </div>
                    </label>

                    <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                      <label style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', fontSize: '11px', cursor: 'pointer', margin: 0 }}>
                        <input
                          type="checkbox"
                          checked={wafSettings.form_flood_limit_enabled}
                          onChange={(e) => {
                            const val = e.target.checked;
                            setWafSettings({ ...wafSettings, form_flood_limit_enabled: val });
                            handleSaveSingleRule('form_flood_limit_enabled', val);
                          }}
                          style={{ marginTop: '2px' }}
                        />
                        <div>
                          <strong style={{ color: 'var(--webcare-text-primary, #0f172a)' }}>
                            High-Velocity Flood Limiter ({wafSettings.form_max_submits_per_window} submits / {wafSettings.form_flood_window_minutes >= 60 ? `${wafSettings.form_flood_window_minutes / 60}h` : `${wafSettings.form_flood_window_minutes}m`})
                          </strong>
                          <div style={{ color: 'var(--webcare-text-muted, #64748b)', fontSize: '10px', marginTop: '1px' }}>
                            Protects inbox and server email reputation against automated form blast attacks.
                          </div>
                        </div>
                      </label>

                      {wafSettings.form_flood_limit_enabled && (
                        <div style={{
                          marginLeft: '24px',
                          display: 'flex',
                          alignItems: 'center',
                          gap: '8px',
                          flexWrap: 'wrap',
                          background: 'var(--webcare-bg-deep, #ffffff)',
                          padding: '6px 10px',
                          borderRadius: '6px',
                          border: '1px solid var(--webcare-border-default, #e2e8f0)',
                          fontSize: '11px'
                        }}>
                          <span style={{ color: 'var(--webcare-text-secondary, #475569)', fontSize: '11px' }}>Limit:</span>
                          <input
                            type="number"
                            min={1}
                            max={50}
                            value={wafSettings.form_max_submits_per_window}
                            onChange={(e) => {
                              const val = Math.max(1, Math.min(50, parseInt(e.target.value) || 1));
                              setWafSettings({ ...wafSettings, form_max_submits_per_window: val });
                            }}
                            onBlur={() => handleSaveSingleRule('form_max_submits_per_window', wafSettings.form_max_submits_per_window)}
                            className="webcare-firewall-input"
                            style={{ width: '48px', padding: '2px 6px', fontSize: '11px', textAlign: 'center', borderRadius: '4px' }}
                            title="Maximum allowed submissions per IP within window"
                          />
                          <span style={{ color: 'var(--webcare-text-secondary, #475569)', fontSize: '11px' }}>submits every</span>
                          <select
                            value={wafSettings.form_flood_window_minutes}
                            onChange={(e) => {
                              const val = parseInt(e.target.value) || 10;
                              setWafSettings({ ...wafSettings, form_flood_window_minutes: val });
                              handleSaveSingleRule('form_flood_window_minutes', val);
                            }}
                            className="webcare-firewall-input"
                            style={{ padding: '2px 8px', fontSize: '11px', borderRadius: '4px', cursor: 'pointer' }}
                          >
                            <option value={5}>5 minutes</option>
                            <option value={10}>10 minutes</option>
                            <option value={15}>15 minutes</option>
                            <option value={30}>30 minutes</option>
                            <option value={60}>1 hour (60 mins)</option>
                            <option value={120}>2 hours</option>
                            <option value={360}>6 hours</option>
                            <option value={1440}>24 hours</option>
                          </select>
                        </div>
                      )}
                    </div>

                    <label style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', fontSize: '11px', cursor: 'pointer', margin: 0 }}>
                      <input
                        type="checkbox"
                        checked={wafSettings.form_content_filtering}
                        onChange={(e) => {
                          const val = e.target.checked;
                          setWafSettings({ ...wafSettings, form_content_filtering: val });
                          handleSaveSingleRule('form_content_filtering', val);
                        }}
                        style={{ marginTop: '2px' }}
                      />
                      <div>
                        <strong style={{ color: 'var(--webcare-text-primary, #0f172a)' }}>Link & Cloaking Heuristics</strong>
                        <div style={{ color: 'var(--webcare-text-muted, #64748b)', fontSize: '10px', marginTop: '1px' }}>Drops spam messages with &gt; 2 links or recognized promotional crypto/pharma keywords.</div>
                      </div>
                    </label>

                    <label style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', fontSize: '11px', cursor: 'pointer', margin: 0 }}>
                      <input
                        type="checkbox"
                        checked={wafSettings.form_campaign_fingerprinting_enabled !== false}
                        onChange={(e) => {
                          const val = e.target.checked;
                          setWafSettings({ ...wafSettings, form_campaign_fingerprinting_enabled: val });
                          handleSaveSingleRule('form_campaign_fingerprinting_enabled', val);
                        }}
                        style={{ marginTop: '2px' }}
                      />
                      <div>
                        <strong style={{ color: 'var(--webcare-text-primary, #0f172a)' }}>Cross-IP Spam Campaign Fingerprinting</strong>
                        <div style={{ color: 'var(--webcare-text-muted, #64748b)', fontSize: '10px', marginTop: '1px' }}>Correlates repeated templates, SimHash digests, and external link domains across rotating IPs without CGNAT bans (checkout/order forms exempt).</div>
                      </div>
                    </label>

                    <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                      <label style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', fontSize: '11px', cursor: 'pointer', margin: 0 }}>
                        <input
                          type="checkbox"
                          checked={wafSettings.form_quarantine_enabled !== false}
                          onChange={(e) => {
                            const val = e.target.checked;
                            setWafSettings({ ...wafSettings, form_quarantine_enabled: val });
                            handleSaveSingleRule('form_quarantine_enabled', val);
                          }}
                          style={{ marginTop: '2px' }}
                        />
                        <div>
                          <strong style={{ color: 'var(--webcare-text-primary, #0f172a)' }}>14-Day Form Quarantine Vault (PII-Redacted)</strong>
                          <div style={{ color: 'var(--webcare-text-muted, #64748b)', fontSize: '10px', marginTop: '1px' }}>Retains filtered form submissions with redacted emails/numbers for 14 days so rare false positives stay recoverable.</div>
                        </div>
                      </label>
                      <div style={{ marginLeft: '22px', display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
                        <button
                          type="button"
                          className="webcare-btn-micro"
                          onClick={() => handleSwitchTab('form_quarantine')}
                        >
                          <Archive size={11} />
                          <span>Open Form Quarantine Vault</span>
                        </button>
                      </div>
                    </div>

                    <label style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', fontSize: '11px', cursor: 'pointer', margin: 0 }}>
                      <input
                        type="checkbox"
                        checked={Boolean(wafSettings.form_shadow_drop_campaigns)}
                        onChange={(e) => {
                          const val = e.target.checked;
                          setWafSettings({ ...wafSettings, form_shadow_drop_campaigns: val });
                          handleSaveSingleRule('form_shadow_drop_campaigns', val);
                        }}
                        style={{ marginTop: '2px' }}
                      />
                      <div>
                        <strong style={{ color: 'var(--webcare-text-primary, #0f172a)' }}>Silent HTTP 200 Campaign Shadow-Drop (Opt-In)</strong>
                        <div style={{ color: 'var(--webcare-text-muted, #64748b)', fontSize: '10px', marginTop: '1px' }}>Quietly accepts &amp; quarantines high-confidence cross-IP campaign floods on Contact Form 7 / WP Comments instead of tipping off bots with an error code.</div>
                      </div>
                    </label>
                  </div>
                </div>
              )}
            </div>
            )}

            {/* Smart Rule #43: Affiliate Ecosystem Shield & Click-Fraud Armor (Only loaded if affiliate ecosystem is detected) */}
            {isAffiliateDetected && (
              <div className="webcare-firewall-rule-card" style={{
                display: 'flex',
                flexDirection: 'column',
                gap: '10px',
                padding: '10px 14px'
              }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
                <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                  <input
                    type="checkbox"
                    checked={wafSettings.waf_affiliate_shield_enabled}
                    onChange={(e) => setWafSettings({ ...wafSettings, waf_affiliate_shield_enabled: e.target.checked })}
                    style={{ marginTop: '2px', accentColor: '#10b981' }}
                  />
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                      <span style={{
                        fontSize: '10px',
                        fontWeight: 700,
                        textTransform: 'uppercase',
                        padding: '2px 7px',
                        borderRadius: '4px',
                        letterSpacing: '0.5px',
                        background: '#ecfdf5',
                        color: '#059669',
                        border: '1px solid #a7f3d0'
                      }}>
                        RULE #43
                      </span>
                      <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                        Affiliate Ecosystem Shield &amp; Click-Fraud Armor
                      </strong>
                      {status?.affiliate_telemetry?.is_active ? (
                        <span className="webcare-smart-shield-pill-detected-emerald">
                          Detected: {status?.affiliate_telemetry?.plugins?.slice(0, 3).join(', ') || status?.affiliate_telemetry?.themes?.slice(0, 2).join(', ') || 'Active Affiliate Suite'}
                          {((status?.affiliate_telemetry?.plugins?.length || 0) + (status?.affiliate_telemetry?.themes?.length || 0)) > 3 ? ` +${((status?.affiliate_telemetry?.plugins?.length || 0) + (status?.affiliate_telemetry?.themes?.length || 0)) - 3} more` : ''}
                        </span>
                      ) : (
                        <span className="webcare-smart-shield-pill-empty">
                          Zero Affiliate Plugins Detected (Dormant - 0 CPU Overhead)
                        </span>
                      )}
                    </div>
                    <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '3px', lineHeight: 1.45 }}>
                      Review affiliate link and registration checks for your active plugins. Test tracking and sign-up flows before enforcing new rules.
                    </div>
                  </div>
                </label>

                <button
                  type="button"
                  className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_affiliate_shield_enabled'] ? 'is-saved' : ''}`}
                  onClick={() => {
                    handleSaveSingleRule('waf_affiliate_shield_enabled', wafSettings.waf_affiliate_shield_enabled);
                    handleSaveSingleRule('waf_affiliate_max_clicks_min', wafSettings.waf_affiliate_max_clicks_min);
                    handleSaveSingleRule('waf_affiliate_anti_injection', wafSettings.waf_affiliate_anti_injection);
                    handleSaveSingleRule('waf_affiliate_reg_spam_protection', wafSettings.waf_affiliate_reg_spam_protection);
                    handleSaveSingleRule('waf_affiliate_direct_link_armor', wafSettings.waf_affiliate_direct_link_armor);
                    handleSaveSingleRule('waf_affiliate_cookie_stuffing_armor', wafSettings.waf_affiliate_cookie_stuffing_armor);
                    handleSaveSingleRule('waf_affiliate_enum_protection', wafSettings.waf_affiliate_enum_protection);
                    handleSaveSingleRule('waf_affiliate_enum_max_ids_min', wafSettings.waf_affiliate_enum_max_ids_min);
                    handleSaveSingleRule('waf_affiliate_self_referral_guard', wafSettings.waf_affiliate_self_referral_guard);
                    handleSaveSingleRule('waf_affiliate_payout_abuse_guard', wafSettings.waf_affiliate_payout_abuse_guard);
                  }}
                  disabled={savingSingleRuleKey === 'waf_affiliate_shield_enabled'}
                  title="Save settings for Affiliate Ecosystem Shield"
                >
                  {savingSingleRuleKey === 'waf_affiliate_shield_enabled' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_affiliate_shield_enabled'] ? <Check size={11} /> : <Save size={11} />)}
                  {savedSingleRuleSuccess['waf_affiliate_shield_enabled'] ? 'Saved' : 'Save'}
                </button>
              </div>

              {wafSettings.waf_affiliate_shield_enabled && (
                <div style={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '10px',
                  padding: '10px 14px',
                  background: 'var(--webcare-bg-surface, #f8fafc)',
                  border: '1px solid var(--webcare-border, #e2e8f0)',
                  borderRadius: '6px',
                  fontSize: '11px',
                  color: 'var(--webcare-text-secondary, #475569)',
                  marginTop: '2px'
                }}>
                  {/* Velocity Rate Limit */}
                  <div style={{ display: 'flex', alignItems: 'center', gap: '16px', flexWrap: 'wrap' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                      <span style={{ fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)' }}>Max Referral Clicks:</span>
                      <input
                        type="number"
                        min={3}
                        max={300}
                        value={wafSettings.waf_affiliate_max_clicks_min}
                        onChange={(e) => setWafSettings({ ...wafSettings, waf_affiliate_max_clicks_min: Math.max(3, Math.min(300, parseInt(e.target.value) || 10)) })}
                        className="webcare-input"
                        style={{ width: '56px', padding: '3px 6px', fontSize: '11px', height: '26px' }}
                      />
                      <span style={{ color: 'var(--webcare-text-muted, #94a3b8)' }}>clicks / min per IP (Default: 10)</span>
                    </div>
                    <span style={{ fontSize: '10px', color: 'var(--webcare-text-muted, #64748b)' }}>
                      Silently suppresses visit database writes (stops millions of spam rows in <code style={{ color: '#059669', fontSize: '10px' }}>affwp_visits</code>) while visitor browses site.
                    </span>
                  </div>

                  {/* Sub-toggles Grid */}
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '10px', paddingTop: '4px', borderTop: '1px solid var(--webcare-border, #e2e8f0)' }}>
                    <label style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', cursor: 'pointer', margin: 0 }}>
                      <input
                        type="checkbox"
                        checked={wafSettings.waf_affiliate_anti_injection}
                        onChange={(e) => {
                          const val = e.target.checked;
                          setWafSettings({ ...wafSettings, waf_affiliate_anti_injection: val });
                          handleSaveSingleRule('waf_affiliate_anti_injection', val);
                        }}
                        style={{ marginTop: '2px', accentColor: '#10b981' }}
                      />
                      <div>
                        <strong style={{ color: 'var(--webcare-text-primary, #0f172a)' }}>Referral Parameter Anti-Injection Armor</strong>
                        <div style={{ color: 'var(--webcare-text-muted, #64748b)', fontSize: '10px', marginTop: '1px' }}>
                          Inspects and drops SQL injection, XSS, null bytes, and traversal inside referral parameters before plugins store them in MySQL.
                        </div>
                      </div>
                    </label>

                    <label style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', cursor: 'pointer', margin: 0 }}>
                      <input
                        type="checkbox"
                        checked={wafSettings.waf_affiliate_reg_spam_protection}
                        onChange={(e) => {
                          const val = e.target.checked;
                          setWafSettings({ ...wafSettings, waf_affiliate_reg_spam_protection: val });
                          handleSaveSingleRule('waf_affiliate_reg_spam_protection', val);
                        }}
                        style={{ marginTop: '2px', accentColor: '#10b981' }}
                      />
                      <div>
                        <strong style={{ color: 'var(--webcare-text-primary, #0f172a)' }}>Affiliate Registration Anti-Spam Gate</strong>
                        <div style={{ color: 'var(--webcare-text-muted, #64748b)', fontSize: '10px', marginTop: '1px' }}>
                          Rejects disposable throwaway email providers (mailinator, guerrillamail, tempmail) and automated bot accounts on affiliate registration.
                        </div>
                      </div>
                    </label>

                    <label style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', cursor: 'pointer', margin: 0 }}>
                      <input
                        type="checkbox"
                        checked={wafSettings.waf_affiliate_direct_link_armor}
                        onChange={(e) => {
                          const val = e.target.checked;
                          setWafSettings({ ...wafSettings, waf_affiliate_direct_link_armor: val });
                          handleSaveSingleRule('waf_affiliate_direct_link_armor', val);
                        }}
                        style={{ marginTop: '2px', accentColor: '#10b981' }}
                      />
                      <div>
                        <strong style={{ color: 'var(--webcare-text-primary, #0f172a)' }}>Direct Link Tracking Header &amp; Bot Hygiene</strong>
                        <div style={{ color: 'var(--webcare-text-muted, #64748b)', fontSize: '10px', marginTop: '1px' }}>
                          Heuristic layer on top of AffiliateWP&apos;s approved-domain check: drops fake commission credit from crawlers, HEAD/prefetch probes, Fetch Metadata mismatches, or self/unapproved Referer headers.
                        </div>
                      </div>
                    </label>

                    <label style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', cursor: 'pointer', margin: 0 }}>
                      <input
                        type="checkbox"
                        checked={wafSettings.waf_affiliate_cookie_stuffing_armor !== false}
                        onChange={(e) => {
                          const val = e.target.checked;
                          setWafSettings({ ...wafSettings, waf_affiliate_cookie_stuffing_armor: val });
                          handleSaveSingleRule('waf_affiliate_cookie_stuffing_armor', val);
                        }}
                        style={{ marginTop: '2px', accentColor: '#10b981' }}
                      />
                      <div>
                        <strong style={{ color: 'var(--webcare-text-primary, #0f172a)' }}>Cookie-Stuffing &amp; Prefetch Visit Shield</strong>
                        <div style={{ color: 'var(--webcare-text-muted, #64748b)', fontSize: '10px', marginTop: '1px' }}>
                          Uses Fetch Metadata &amp; prefetch headers to drop hidden pixel/iframe/prerender referral planting without ever blocking real shoppers.
                        </div>
                      </div>
                    </label>

                    <label style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', cursor: 'pointer', margin: 0 }}>
                      <input
                        type="checkbox"
                        checked={wafSettings.waf_affiliate_self_referral_guard !== false}
                        onChange={(e) => {
                          const val = e.target.checked;
                          setWafSettings({ ...wafSettings, waf_affiliate_self_referral_guard: val });
                          handleSaveSingleRule('waf_affiliate_self_referral_guard', val);
                        }}
                        style={{ marginTop: '2px', accentColor: '#10b981' }}
                      />
                      <div>
                        <strong style={{ color: 'var(--webcare-text-primary, #0f172a)' }}>Self-Referral Commission Fraud Guard</strong>
                        <div style={{ color: 'var(--webcare-text-muted, #64748b)', fontSize: '10px', marginTop: '1px' }}>
                          Suppresses affiliate attribution when a logged-in user or checkout billing email matches the referenced affiliate account.
                        </div>
                      </div>
                    </label>

                    <label style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', cursor: 'pointer', margin: 0 }}>
                      <input
                        type="checkbox"
                        checked={wafSettings.waf_affiliate_payout_abuse_guard !== false}
                        onChange={(e) => {
                          const val = e.target.checked;
                          setWafSettings({ ...wafSettings, waf_affiliate_payout_abuse_guard: val });
                          handleSaveSingleRule('waf_affiliate_payout_abuse_guard', val);
                        }}
                        style={{ marginTop: '2px', accentColor: '#10b981' }}
                      />
                      <div>
                        <strong style={{ color: 'var(--webcare-text-primary, #0f172a)' }}>Payout &amp; Portal Financial Abuse Guard</strong>
                        <div style={{ color: 'var(--webcare-text-muted, #64748b)', fontSize: '10px', marginTop: '1px' }}>
                          Blocks unauthenticated or low-privilege callers on affiliate payout/batch AJAX handlers and fail-closes portal payout API rate limits.
                        </div>
                      </div>
                    </label>

                    <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                      <label style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', cursor: 'pointer', margin: 0 }}>
                        <input
                          type="checkbox"
                          checked={wafSettings.waf_affiliate_enum_protection !== false}
                          onChange={(e) => {
                            const val = e.target.checked;
                            setWafSettings({ ...wafSettings, waf_affiliate_enum_protection: val });
                            handleSaveSingleRule('waf_affiliate_enum_protection', val);
                          }}
                          style={{ marginTop: '2px', accentColor: '#10b981' }}
                        />
                        <div>
                          <strong style={{ color: 'var(--webcare-text-primary, #0f172a)' }}>Referral ID Enumeration Shield (WebCrypto PoW)</strong>
                          <div style={{ color: 'var(--webcare-text-muted, #64748b)', fontSize: '10px', marginTop: '1px' }}>
                            Detects bots cycling through distinct referral IDs/slugs and challenges them with invisible Proof-of-Work.
                          </div>
                        </div>
                      </label>
                      {wafSettings.waf_affiliate_enum_protection !== false && (
                        <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginLeft: '22px', marginTop: '2px' }}>
                          <span style={{ fontSize: '10px', fontWeight: 600, color: 'var(--webcare-text-secondary, #475569)' }}>Max Distinct IDs / min:</span>
                          <input
                            type="number"
                            min={3}
                            max={50}
                            value={wafSettings.waf_affiliate_enum_max_ids_min ?? 8}
                            onChange={(e) => setWafSettings({ ...wafSettings, waf_affiliate_enum_max_ids_min: Math.max(3, Math.min(50, parseInt(e.target.value, 10) || 8)) })}
                            className="webcare-input"
                            style={{ width: '52px', padding: '2px 6px', fontSize: '11px', height: '24px' }}
                          />
                        </div>
                      )}
                    </div>

                    <label style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', cursor: 'pointer', margin: 0 }}>
                      <input
                        type="checkbox"
                        checked={Boolean(wafSettings.waf_affiliate_allow_dynamic_conversion_amount)}
                        onChange={(e) => {
                          const val = e.target.checked;
                          setWafSettings({ ...wafSettings, waf_affiliate_allow_dynamic_conversion_amount: val });
                          handleSaveSingleRule('waf_affiliate_allow_dynamic_conversion_amount', val);
                        }}
                        style={{ marginTop: '2px', accentColor: '#d97706' }}
                      />
                      <div>
                        <strong style={{ color: 'var(--webcare-text-primary, #0f172a)' }}>Allow URL-Derived Dynamic Conversion Amounts (Opt-In)</strong>
                        <div style={{ color: 'var(--webcare-text-muted, #64748b)', fontSize: '10px', marginTop: '1px' }}>
                          Fail-closed off by default to block unverified commission inflation via query parameters. Enable only if custom non-order scripts rely on dynamic conversion amounts.
                        </div>
                      </div>
                    </label>
                  </div>
                </div>
              )}
            </div>
            )}

            {/* Smart Rule 2: Visual Page Builders & In-Admin Editors (Shown ONLY when builder plugin/theme detected) */}
            {isBuilderDetected && (
            <div className="webcare-firewall-rule-card" style={{
              display: 'flex',
              flexDirection: 'column',
              gap: '10px',
              padding: '10px 14px'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
                <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                  <input
                    type="checkbox"
                    checked={wafSettings.waf_allow_page_builders}
                    onChange={(e) => setWafSettings({ ...wafSettings, waf_allow_page_builders: e.target.checked })}
                    style={{ accentColor: '#10b981', marginTop: '3px' }}
                  />
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                      <span style={{
                        fontSize: '10px',
                        fontWeight: 700,
                        color: '#0284c7',
                        background: 'rgba(2, 132, 199, 0.1)',
                        border: '1px solid rgba(2, 132, 199, 0.25)',
                        padding: '1px 5px',
                        borderRadius: '4px'
                      }}>
                        BUILDER
                      </span>
                      <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                        Visual Page Builders & In-Admin Editor Smart Pass
                      </strong>
                      {status?.integrations_telemetry?.has_builders ? (
                        <span className="webcare-smart-shield-pill-detected-sky">
                          Detected: {status?.integrations_telemetry?.builder_names?.join(', ') || 'Active Builder'}
                        </span>
                      ) : (
                        <span className="webcare-smart-shield-pill-empty">
                          Standard WP Editor
                        </span>
                      )}
                    </div>
                    <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '3px', lineHeight: 1.45 }}>
                      Exempts verified authenticated editors using Elementor, Divi, Beaver Builder, Bricks, Breakdance, Oxygen, SeedProd, Brizy, Thrive Architect, WPBakery, Visual Composer, Themify, SiteOrigin, Droip, Live Composer, WP Site Editor (FSE), GenerateBlocks, Kadence, Spectra, and Avada Fusion Builder from AJAX rate-limiters (Rule #33), buffer caps (Rule #34), and heuristic HTML/CSS filters when saving complex design layouts.
                    </div>
                  </div>
                </label>

                <button
                  type="button"
                  className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_allow_page_builders'] ? 'is-saved' : ''}`}
                  onClick={() => handleSaveSingleRule('waf_allow_page_builders', wafSettings.waf_allow_page_builders)}
                  disabled={savingSingleRuleKey === 'waf_allow_page_builders'}
                  title="Save setting for Page Builder Smart Pass"
                >
                  {savingSingleRuleKey === 'waf_allow_page_builders' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_allow_page_builders'] ? <Check size={11} /> : <Save size={11} />)}
                  {savedSingleRuleSuccess['waf_allow_page_builders'] ? 'Saved' : 'Save'}
                </button>
              </div>

              {/* Recommendation Notice: Visual builder detected but pass is currently OFF */}
              {status?.integrations_telemetry?.has_builders && !wafSettings.waf_allow_page_builders && (
                <div className="webcare-smart-shield-rec-banner-sky">
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <Sparkles size={13} style={{ color: '#0284c7', flexShrink: 0 }} />
                    <span>
                      <strong>Recommended:</strong> {status?.integrations_telemetry?.builder_names?.join(', ') || 'Visual builder'} detected. Enable this pass to avoid saving errors on complex layouts.
                    </span>
                  </div>
                  <button
                    type="button"
                    className="webcare-btn webcare-action-btn-clean"
                    style={{ fontSize: '11px', padding: '3px 8px', whiteSpace: 'nowrap' }}
                    onClick={() => {
                      setWafSettings({ ...wafSettings, waf_allow_page_builders: true });
                      handleSaveSingleRule('waf_allow_page_builders', true);
                    }}
                  >
                    Enable Pass
                  </button>
                </div>
              )}
            </div>
            )}

            {/* Protective Smart Rule: GraphQL & Modern API Shield (Shown ONLY when WPGraphQL detected) */}
            {isGraphqlDetected && (
            <div className="webcare-firewall-rule-card" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px', padding: '10px 14px' }}>
              <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                <input
                  type="checkbox"
                  checked={wafSettings.waf_nextgen_modern_api_enabled}
                  onChange={(e) => setWafSettings({ ...wafSettings, waf_nextgen_modern_api_enabled: e.target.checked })}
                  style={{ accentColor: '#10b981', marginTop: '3px' }}
                />
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <span className="webcare-badge-pill webcare-badge-clean" style={{ fontSize: '10px', padding: '1px 6px' }}>GRAPHQL</span>
                    <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                      GraphQL, Headless &amp; Interactivity API Shield
                    </strong>
                    <span className="webcare-smart-shield-pill-detected-emerald">
                      Detected: {status?.smart_rules?.ecosystems?.graphql?.evidence?.join(', ') || 'WPGraphQL'}
                    </span>
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '3px', lineHeight: 1.45 }}>
                    Blocks unauthenticated GraphQL schema introspection, deep nested AST amplification DoS, alias flooding, and batched mutation abuse.
                  </div>
                </div>
              </label>
              <button
                type="button"
                className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_nextgen_modern_api_enabled'] ? 'is-saved' : ''}`}
                onClick={() => handleSaveSingleRule('waf_nextgen_modern_api_enabled', wafSettings.waf_nextgen_modern_api_enabled)}
                disabled={savingSingleRuleKey === 'waf_nextgen_modern_api_enabled'}
              >
                {savingSingleRuleKey === 'waf_nextgen_modern_api_enabled' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_nextgen_modern_api_enabled'] ? <Check size={11} /> : <Save size={11} />)}
                {savedSingleRuleSuccess['waf_nextgen_modern_api_enabled'] ? 'Saved' : 'Save'}
              </button>
            </div>
            )}

            {/* Smart Rule 3: Jetpack by WordPress Smart Pass (Shown ONLY when Jetpack detected) */}
            {isJetpackDetected && (
            <div className="webcare-firewall-rule-card" style={{
              display: 'flex',
              flexDirection: 'column',
              gap: '10px',
              padding: '10px 14px'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
                <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                  <input
                    type="checkbox"
                    checked={wafSettings.waf_allow_jetpack_xmlrpc}
                    onChange={(e) => setWafSettings({ ...wafSettings, waf_allow_jetpack_xmlrpc: e.target.checked })}
                    style={{ accentColor: '#10b981', marginTop: '3px' }}
                  />
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                      <span style={{
                        fontSize: '10px',
                        fontWeight: 700,
                        color: '#10b981',
                        background: 'rgba(16, 185, 129, 0.1)',
                        border: '1px solid rgba(16, 185, 129, 0.25)',
                        padding: '1px 5px',
                        borderRadius: '4px'
                      }}>
                        JETPACK
                      </span>
                      <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                        Jetpack by WordPress.com Smart Sync Pass
                      </strong>
                      {status?.integrations_telemetry?.has_jetpack ? (
                        <span className="webcare-smart-shield-pill-detected-emerald">
                          Jetpack Connection Active
                        </span>
                      ) : (
                        <span className="webcare-smart-shield-pill-empty">
                          Jetpack Not Connected
                        </span>
                      )}
                    </div>
                    <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '3px', lineHeight: 1.45 }}>
                      Permits official Automattic Jetpack sync through <code style={{ color: '#059669', fontSize: '10px' }}>/xmlrpc.php?for=jetpack</code> by strictly validating incoming IPs against Automattic CIDR subnets and signed timestamps, even when XML-RPC is blocked (Rule #5).
                    </div>
                  </div>
                </label>

                <button
                  type="button"
                  className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_allow_jetpack_xmlrpc'] ? 'is-saved' : ''}`}
                  onClick={() => handleSaveSingleRule('waf_allow_jetpack_xmlrpc', wafSettings.waf_allow_jetpack_xmlrpc)}
                  disabled={savingSingleRuleKey === 'waf_allow_jetpack_xmlrpc'}
                  title="Save setting for Jetpack Smart Pass"
                >
                  {savingSingleRuleKey === 'waf_allow_jetpack_xmlrpc' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_allow_jetpack_xmlrpc'] ? <Check size={11} /> : <Save size={11} />)}
                  {savedSingleRuleSuccess['waf_allow_jetpack_xmlrpc'] ? 'Saved' : 'Save'}
                </button>
              </div>

              {/* Recommendation Notice: Jetpack detected but pass is currently OFF */}
              {status?.integrations_telemetry?.has_jetpack && !wafSettings.waf_allow_jetpack_xmlrpc && (
                <div className="webcare-smart-shield-rec-banner-emerald">
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <Sparkles size={13} style={{ color: '#10b981', flexShrink: 0 }} />
                    <span>
                      <strong>Recommended:</strong> Jetpack detected. Enable this pass to allow Automattic sync while keeping generic XML-RPC attacks blocked.
                    </span>
                  </div>
                  <button
                    type="button"
                    className="webcare-btn webcare-action-btn-clean"
                    style={{ fontSize: '11px', padding: '3px 8px', whiteSpace: 'nowrap' }}
                    onClick={() => {
                      setWafSettings({ ...wafSettings, waf_allow_jetpack_xmlrpc: true });
                      handleSaveSingleRule('waf_allow_jetpack_xmlrpc', true);
                    }}
                  >
                    Enable Pass
                  </button>
                </div>
              )}
            </div>
            )}

            {/* Smart Rule 5: Central WordPress Management Networks (Shown ONLY when worker plugin detected; Strict Opt-In) */}
            {isCentralMgmtDetected && (
            <div className="webcare-firewall-rule-card" style={{
              display: 'flex',
              flexDirection: 'column',
              gap: '10px',
              padding: '10px 14px'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
                <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                  <input
                    type="checkbox"
                    checked={wafSettings.waf_allow_central_management}
                    onChange={(e) => setWafSettings({ ...wafSettings, waf_allow_central_management: e.target.checked })}
                    style={{ accentColor: '#10b981', marginTop: '3px' }}
                  />
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                      <span style={{
                        fontSize: '10px',
                        fontWeight: 700,
                        color: '#7c3aed',
                        background: 'rgba(124, 58, 237, 0.1)',
                        border: '1px solid rgba(124, 58, 237, 0.25)',
                        padding: '1px 5px',
                        borderRadius: '4px'
                      }}>
                        CENTRAL
                      </span>
                      <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                        Central Management Networks (ManageWP, MainWP, InfiniteWP)
                      </strong>
                      {status?.integrations_telemetry?.has_central_management ? (
                        <span className="webcare-smart-shield-pill-detected-purple">
                          Worker Active: {status?.integrations_telemetry?.management_names?.join(', ') || 'Child Plugin'}
                        </span>
                      ) : (
                        <span className="webcare-smart-shield-pill-empty">
                          No Worker Plugin Installed
                        </span>
                      )}
                    </div>
                    <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '3px', lineHeight: 1.45 }}>
                      Authenticates encrypted worker handshakes (<code style={{ color: '#7c3aed', fontSize: '10px' }}>X-MWP-Signature</code>, <code style={{ color: '#7c3aed', fontSize: '10px' }}>X-MainWP-Signature</code>, <code style={{ color: '#7c3aed', fontSize: '10px' }}>IWP_ACTION</code>) alongside active child plugins to ensure remote backups and updates run uninterrupted.
                    </div>
                  </div>
                </label>

                <button
                  type="button"
                  className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_allow_central_management'] ? 'is-saved' : ''}`}
                  onClick={() => handleSaveSingleRule('waf_allow_central_management', wafSettings.waf_allow_central_management)}
                  disabled={savingSingleRuleKey === 'waf_allow_central_management'}
                  title="Save setting for Central Management Pass"
                >
                  {savingSingleRuleKey === 'waf_allow_central_management' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_allow_central_management'] ? <Check size={11} /> : <Save size={11} />)}
                  {savedSingleRuleSuccess['waf_allow_central_management'] ? 'Saved' : 'Save'}
                </button>
              </div>

              {/* Recommendation Notice: Worker detected but pass is currently OFF */}
              {status?.integrations_telemetry?.has_central_management && !wafSettings.waf_allow_central_management && (
                <div className="webcare-smart-shield-rec-banner-purple">
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <Sparkles size={13} style={{ color: '#7c3aed', flexShrink: 0 }} />
                    <span>
                      <strong>Recommended:</strong> Remote management worker ({status?.integrations_telemetry?.management_names?.join(', ') || 'Worker'}) detected. Enable this pass to allow remote backups and updates.
                    </span>
                  </div>
                  <button
                    type="button"
                    className="webcare-btn webcare-action-btn-clean"
                    style={{ fontSize: '11px', padding: '3px 8px', whiteSpace: 'nowrap' }}
                    onClick={() => {
                      setWafSettings({ ...wafSettings, waf_allow_central_management: true });
                      handleSaveSingleRule('waf_allow_central_management', true);
                    }}
                  >
                    Enable Opt-In Pass
                  </button>
                </div>
              )}
            </div>
            )}
          </div>
          )}
        </div>

        {/* SECTION: Core Web Exploits & Injections */}
        <div className="webcare-firewall-section-group">
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '12px' }}>
            <strong style={{ fontSize: '13px', textTransform: 'uppercase', letterSpacing: '0.04em', color: '#0284c7', display: 'flex', alignItems: 'center', gap: '6px' }}>
              <Shield size={14} /> Core Web Application Exploits & Injection Defense
            </strong>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
            {[
              { num: 1, key: 'waf_block_sqli', label: 'SQL Injection (SQLi) Defense', desc: 'Detects and neutralizes UNION SELECT, schema extraction, blind delays, hex payloads, and subqueries.' },
              { num: 2, key: 'waf_block_xss', label: 'Cross-Site Scripting (XSS) Filter', desc: 'Blocks <script> injections, javascript: pseudo-protocols, onload handlers, and DOM tampering payloads.' },
              { num: 3, key: 'waf_block_traversal', label: 'Path Traversal & Local File Inclusion (LFI)', desc: 'Blocks ../ directory hops, sensitive file targets, and php://filter source disclosure vectors.' },
              { num: 4, key: 'waf_block_php_injection', label: 'PHP Script & Webshell Payload Injection', desc: 'Denies embedded script tags, dangerous code execution, and shell calls inside query or post parameters.' },
              { num: 5, key: 'waf_disable_xmlrpc', label: 'Disable XML-RPC Endpoint (/xmlrpc.php)', desc: 'Completely blocks xmlrpc.php to neutralize pingback DDoS amplification and automated brute-force.' },
              { num: 6, key: 'waf_block_malicious_uploads', label: 'Malicious File Upload Armor', desc: 'Real-time intercept for executable extensions, spoofed headers (PE/ELF/Mach-O), SVG XSS, and polyglots.' },
              { num: 7, key: 'waf_block_empty_post_ua_referer', label: 'Block Blank POST Headers', desc: 'Drops automated POST requests missing both User-Agent and Referer headers (headless bot signature).' },
              { num: 8, key: 'waf_block_unsafe_http_methods', label: 'Block Unsafe HTTP Methods', desc: 'Rejects TRACE, TRACK, CONNECT, and DEBUG requests used in cross-site tracing and proxy exploits.' },
              { num: 9, key: 'waf_block_null_byte_attacks', label: 'Null Byte Poison Shield', desc: 'Blocks %00 and null character injection attempts targeting filesystem boundaries and file extensions.' },
              { num: 10, key: 'waf_block_sensitive_file_probes', label: 'Sensitive File & Backup Probes Shield', desc: 'Drops scans for .env, .git, database dumps (.sql, .sql.gz), wp-config backups, and archive files.' },
              { num: 11, key: 'waf_block_uploads_php_exec', label: 'Uploads Directory PHP Execution Deny', desc: 'Denies direct HTTP execution of any .php files located within wp-content/uploads/ folder.' },
              { num: 12, key: 'waf_block_external_cron', label: 'Block External wp-cron.php Abuse', desc: 'Denies external HTTP triggers to wp-cron.php to prevent CPU starvation (allows localhost & CLI).' },
              { num: 13, key: 'waf_block_open_redirects', label: 'Open Redirect Phishing Guard', desc: 'Detects and drops off-site or protocol-relative redirect payloads inside redirect_to parameters.' },
              { num: 14, key: 'waf_block_ssrf_metadata', label: 'Cloud Metadata & SSRF Shield', desc: 'Blocks Server-Side Request Forgery attempts probing cloud metadata endpoints (169.254.169.254).' },
              { num: 15, key: 'waf_block_install_php', label: 'WordPress Installer & Upgrade Lockdown', desc: 'Terminates rogue external requests targeting /wp-admin/install.php or upgrade.php.' },
              { num: 16, key: 'waf_disallow_phpmyadmin_plugins', label: 'Disallow phpMyAdmin & DB Manager Plugins', desc: 'Prohibits searching, 1-click installing, or updating any phpMyAdmin/Adminer database management plugins.' },
              { num: 17, key: 'waf_disallow_filemanager_plugins', label: 'Disallow File Manager Plugins', desc: 'Prohibits installing or activating any File Manager or explorer plugins (e.g. WP File Manager, Filester, FileOrganizer).' },
              { num: 18, key: 'waf_disallow_phpmyadmin_uploads', label: 'Block phpMyAdmin & DB Script Uploads', desc: 'Blocks uploads of standalone database scripts (pma.php, adminer.php, SQL dumpers) in media, themes, or archives.' },
              { num: 19, key: 'waf_disallow_filemanager_uploads', label: 'Block File Manager & Web Shell Uploads', desc: 'Blocks uploads of standalone file managers and webshells (tinyfilemanager.php, elFinder, c99, WSO, Alfa).' },
              { num: 20, key: 'waf_block_empty_user_agent', label: 'Block Blank / Missing User-Agent', desc: 'Immediately drops unauthenticated guest requests (GET, POST, HEAD) missing a User-Agent header (neutralizes automated vulnerability scanners, raw socket probes, and headless scripts on hit #1).' },
            ].map((rule) => {
              const isChecked = !!(wafSettings as any)[rule.key];
              const isSaving = savingSingleRuleKey === rule.key;
              const isSaved = !!savedSingleRuleSuccess[rule.key];

              return (
                <Fragment key={rule.key}>
                  <div
                    className="webcare-firewall-rule-card"
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: '12px',
                      padding: '8px 12px'
                    }}
                  >
                    <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, minWidth: 0, margin: 0 }}>
                      <input
                        type="checkbox"
                        checked={isChecked}
                        onChange={(e) => setWafSettings({ ...wafSettings, [rule.key]: e.target.checked })}
                        style={{ accentColor: '#0284c7', marginTop: '3px' }}
                      />
                      <div style={{ minWidth: 0 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                          <span style={{
                            fontSize: '11px',
                            fontWeight: 700,
                            fontFamily: 'monospace',
                            color: '#0284c7',
                            background: 'rgba(2, 132, 199, 0.08)',
                            border: '1px solid rgba(2, 132, 199, 0.25)',
                            padding: '1px 6px',
                            borderRadius: '4px',
                            letterSpacing: '0.02em',
                            lineHeight: '1.4'
                          }}>
                            #{rule.num}
                          </span>
                          <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>{rule.label}</strong>
                        </div>
                        <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px', lineHeight: 1.4 }}>
                          {rule.desc}
                        </div>
                      </div>
                    </label>

                    <button
                      type="button"
                      className={`webcare-btn webcare-firewall-rule-save-btn ${isSaved ? 'is-saved' : ''}`}
                      onClick={() => handleSaveSingleRule(rule.key, isChecked)}
                      disabled={isSaving}
                      title={`Save setting for ${rule.label}`}
                    >
                      {isSaving ? <Loader2 size={11} className="webcare-spin-icon" /> : (isSaved ? <Check size={11} /> : <Save size={11} />)}
                      {isSaved ? 'Saved' : 'Save'}
                    </button>
                  </div>

                  {/* Sub-rule: Jetpack Smart Pass (Only relevant when XML-RPC is blocked AND Jetpack detected) */}
                  {rule.key === 'waf_disable_xmlrpc' && isChecked && isJetpackDetected && (
                    <div
                      className="webcare-firewall-subcard-nested"
                      style={{
                        marginLeft: '28px',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: '12px',
                        padding: '8px 12px'
                      }}
                    >
                      <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, minWidth: 0, margin: 0 }}>
                        <input
                          type="checkbox"
                          checked={!!wafSettings.waf_allow_jetpack_xmlrpc}
                          onChange={(e) => setWafSettings({ ...wafSettings, waf_allow_jetpack_xmlrpc: e.target.checked })}
                          style={{ accentColor: '#10b981', marginTop: '3px' }}
                        />
                        <div style={{ minWidth: 0 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                            <span style={{
                              fontSize: '10px',
                              fontWeight: 700,
                              color: '#059669',
                              background: 'rgba(16, 185, 129, 0.1)',
                              border: '1px solid rgba(16, 185, 129, 0.25)',
                              padding: '1px 5px',
                              borderRadius: '4px'
                            }}>
                              SMART PASS
                            </span>
                            <strong style={{ fontSize: '12px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                              Allow Verified WordPress.com Jetpack Sync
                            </strong>
                          </div>
                          <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px', lineHeight: 1.4 }}>
                            Safely permits legitimate Jetpack synchronization by cryptographically verifying official Automattic IP CIDRs and signed tokens, while keeping generic XML-RPC brute-force attacks blocked.
                          </div>
                        </div>
                      </label>

                      <button
                        type="button"
                        className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_allow_jetpack_xmlrpc'] ? 'is-saved' : ''}`}
                        onClick={() => handleSaveSingleRule('waf_allow_jetpack_xmlrpc', !!wafSettings.waf_allow_jetpack_xmlrpc)}
                        disabled={savingSingleRuleKey === 'waf_allow_jetpack_xmlrpc'}
                        title="Save setting for Jetpack Smart Pass"
                      >
                        {savingSingleRuleKey === 'waf_allow_jetpack_xmlrpc' ? (
                          <Loader2 size={11} className="webcare-spin-icon" />
                        ) : savedSingleRuleSuccess['waf_allow_jetpack_xmlrpc'] ? (
                          <Check size={11} />
                        ) : (
                          <Save size={11} />
                        )}
                        {savedSingleRuleSuccess['waf_allow_jetpack_xmlrpc'] ? 'Saved' : 'Save'}
                      </button>
                    </div>
                  )}
                </Fragment>
              );
            })}
          </div>
        </div>

        {/* SECTION: Identity, Authentication & Password Armor */}
        <div className="webcare-firewall-section-group">
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '12px' }}>
            <strong style={{ fontSize: '13px', textTransform: 'uppercase', letterSpacing: '0.04em', color: '#7c3aed', display: 'flex', alignItems: 'center', gap: '6px' }}>
              <Lock size={14} /> Identity, Authentication & Password Armor
            </strong>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            {/* Mask Login Errors */}
            <div className="webcare-firewall-rule-card" style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '12px',
              padding: '8px 12px'
            }}>
              <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                <input
                  type="checkbox"
                  checked={wafSettings.waf_mask_login_errors}
                  onChange={(e) => setWafSettings({ ...wafSettings, waf_mask_login_errors: e.target.checked })}
                  style={{ accentColor: '#7c3aed', marginTop: '3px' }}
                />
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <span style={{
                      fontSize: '11px',
                      fontWeight: 700,
                      fontFamily: 'monospace',
                      color: '#7c3aed',
                      background: 'rgba(124, 58, 237, 0.08)',
                      border: '1px solid rgba(124, 58, 237, 0.25)',
                      padding: '1px 6px',
                      borderRadius: '4px',
                      letterSpacing: '0.02em',
                      lineHeight: '1.4'
                    }}>
                      #20
                    </span>
                    <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>Mask Login Errors</strong>
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                    Obscures whether username or password was incorrect to stop automated enumeration.
                  </div>
                </div>
              </label>
              <button
                type="button"
                className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_mask_login_errors'] ? 'is-saved' : ''}`}
                onClick={() => handleSaveSingleRule('waf_mask_login_errors', wafSettings.waf_mask_login_errors)}
                disabled={savingSingleRuleKey === 'waf_mask_login_errors'}
              >
                {savingSingleRuleKey === 'waf_mask_login_errors' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_mask_login_errors'] ? <Check size={11} /> : <Save size={11} />)}
                {savedSingleRuleSuccess['waf_mask_login_errors'] ? 'Saved' : 'Save'}
              </button>
            </div>

            {/* Block Admin Registration */}
            <div className="webcare-firewall-rule-card" style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '12px',
              padding: '8px 12px'
            }}>
              <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                <input
                  type="checkbox"
                  checked={wafSettings.waf_prevent_admin_registration}
                  onChange={(e) => setWafSettings({ ...wafSettings, waf_prevent_admin_registration: e.target.checked })}
                  style={{ accentColor: '#7c3aed', marginTop: '3px' }}
                />
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <span style={{
                      fontSize: '11px',
                      fontWeight: 700,
                      fontFamily: 'monospace',
                      color: '#7c3aed',
                      background: 'rgba(124, 58, 237, 0.08)',
                      border: '1px solid rgba(124, 58, 237, 0.25)',
                      padding: '1px 6px',
                      borderRadius: '4px',
                      letterSpacing: '0.02em',
                      lineHeight: '1.4'
                    }}>
                      #21
                    </span>
                    <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>Block 'admin' Registration</strong>
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                    Prohibits new account registration using the username 'admin' even if available.
                  </div>
                </div>
              </label>
              <button
                type="button"
                className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_prevent_admin_registration'] ? 'is-saved' : ''}`}
                onClick={() => handleSaveSingleRule('waf_prevent_admin_registration', wafSettings.waf_prevent_admin_registration)}
                disabled={savingSingleRuleKey === 'waf_prevent_admin_registration'}
              >
                {savingSingleRuleKey === 'waf_prevent_admin_registration' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_prevent_admin_registration'] ? <Check size={11} /> : <Save size={11} />)}
                {savedSingleRuleSuccess['waf_prevent_admin_registration'] ? 'Saved' : 'Save'}
              </button>
            </div>

            {/* Forbidden Honeypot Usernames */}
            <div className="webcare-firewall-rule-card" style={{ padding: '12px' }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
                <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                  <input
                    type="checkbox"
                    checked={wafSettings.waf_block_forbidden_usernames}
                    onChange={(e) => setWafSettings({ ...wafSettings, waf_block_forbidden_usernames: e.target.checked })}
                    style={{ accentColor: '#7c3aed', marginTop: '3px' }}
                  />
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                      <span style={{
                        fontSize: '11px',
                        fontWeight: 700,
                        fontFamily: 'monospace',
                        color: '#7c3aed',
                        background: 'rgba(124, 58, 237, 0.08)',
                        border: '1px solid rgba(124, 58, 237, 0.25)',
                        padding: '1px 6px',
                        borderRadius: '4px',
                        letterSpacing: '0.02em',
                        lineHeight: '1.4'
                      }}>
                        #22
                      </span>
                      <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>Forbidden Honeypot Usernames Trap</strong>
                    </div>
                    <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                      Immediately permanently bans the IP of any client attempting to sign in using trap usernames.
                    </div>
                  </div>
                </label>
                <button
                  type="button"
                  className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_block_forbidden_usernames'] ? 'is-saved' : ''}`}
                  onClick={() => {
                    handleSaveSingleRule('waf_block_forbidden_usernames', wafSettings.waf_block_forbidden_usernames);
                    handleSaveSingleRule('waf_forbidden_usernames_list', wafSettings.waf_forbidden_usernames_list);
                  }}
                  disabled={savingSingleRuleKey === 'waf_block_forbidden_usernames' || savingSingleRuleKey === 'waf_forbidden_usernames_list'}
                >
                  {savingSingleRuleKey === 'waf_block_forbidden_usernames' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_block_forbidden_usernames'] ? <Check size={11} /> : <Save size={11} />)}
                  {savedSingleRuleSuccess['waf_block_forbidden_usernames'] ? 'Saved' : 'Save'}
                </button>
              </div>

              {wafSettings.waf_block_forbidden_usernames && (
                <div style={{ marginTop: '10px', paddingTop: '10px', borderTop: '1px solid var(--webcare-border, #e2e8f0)' }}>
                  <label style={{ display: 'block', fontSize: '11px', fontWeight: 600, color: 'var(--webcare-text-muted, #64748b)', marginBottom: '4px' }}>
                    Forbidden Usernames List (one per line, lowercase):
                  </label>
                  <textarea
                    rows={3}
                    value={wafSettings.waf_forbidden_usernames_list}
                    onChange={(e) => setWafSettings({ ...wafSettings, waf_forbidden_usernames_list: e.target.value })}
                    className="webcare-firewall-textarea"
                    style={{ width: '100%', fontSize: '12px', fontFamily: 'monospace', padding: '6px 8px' }}
                    placeholder="admin&#10;administrator&#10;root"
                  />
                </div>
              )}
            </div>

            {/* Enforce Strong Passwords (Interactive Role Selector) */}
            <div className="webcare-firewall-rule-card" style={{ padding: '12px' }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
                <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                  <input
                    type="checkbox"
                    checked={wafSettings.waf_enforce_strong_passwords}
                    onChange={(e) => setWafSettings({ ...wafSettings, waf_enforce_strong_passwords: e.target.checked })}
                    style={{ accentColor: '#7c3aed', marginTop: '3px' }}
                  />
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                      <span style={{
                        fontSize: '11px',
                        fontWeight: 700,
                        fontFamily: 'monospace',
                        color: '#7c3aed',
                        background: 'rgba(124, 58, 237, 0.08)',
                        border: '1px solid rgba(124, 58, 237, 0.25)',
                        padding: '1px 6px',
                        borderRadius: '4px',
                        letterSpacing: '0.02em',
                        lineHeight: '1.4'
                      }}>
                        #23
                      </span>
                      <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>Enforce Strong Passwords</strong>
                    </div>
                    <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                      Mandates 12+ characters, uppercase, lowercase, numbers, and symbols for specified roles.
                    </div>
                  </div>
                </label>
                <button
                  type="button"
                  className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_enforce_strong_passwords'] ? 'is-saved' : ''}`}
                  onClick={() => {
                    handleSaveSingleRule('waf_enforce_strong_passwords', wafSettings.waf_enforce_strong_passwords);
                    handleSaveSingleRule('waf_strong_passwords_roles', wafSettings.waf_strong_passwords_roles);
                  }}
                  disabled={savingSingleRuleKey === 'waf_enforce_strong_passwords' || savingSingleRuleKey === 'waf_strong_passwords_roles'}
                >
                  {savingSingleRuleKey === 'waf_enforce_strong_passwords' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_enforce_strong_passwords'] ? <Check size={11} /> : <Save size={11} />)}
                  {savedSingleRuleSuccess['waf_enforce_strong_passwords'] ? 'Saved' : 'Save'}
                </button>
              </div>

              {wafSettings.waf_enforce_strong_passwords && (
                <div style={{ marginTop: '12px', paddingTop: '10px', borderTop: '1px solid var(--webcare-border, #e2e8f0)' }}>
                  <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)', marginBottom: '6px' }}>
                    Active Enforced User Roles:
                  </label>

                  {/* Active Role Badges */}
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px', marginBottom: '10px' }}>
                    {wafSettings.waf_strong_passwords_roles
                      .split(',')
                      .map(r => r.trim().toLowerCase())
                      .filter(Boolean)
                      .map(roleSlug => {
                        const match = availableRoles.find(ar => ar.slug.toLowerCase() === roleSlug);
                        const displayName = match ? match.name : roleSlug.charAt(0).toUpperCase() + roleSlug.slice(1);
                        return (
                          <span
                            key={roleSlug}
                            className="webcare-firewall-role-chip"
                          >
                            {displayName}
                            <button
                              type="button"
                              onClick={() => {
                                const currentList = wafSettings.waf_strong_passwords_roles
                                  .split(',')
                                  .map(r => r.trim())
                                  .filter(Boolean);
                                const updatedList = currentList.filter(r => r.toLowerCase() !== roleSlug);
                                setWafSettings({
                                  ...wafSettings,
                                  waf_strong_passwords_roles: updatedList.join(', ')
                                });
                              }}
                              title={`Remove ${displayName}`}
                              style={{
                                background: 'transparent',
                                border: 'none',
                                cursor: 'pointer',
                                padding: 0,
                                display: 'flex',
                                alignItems: 'center',
                                color: 'inherit'
                              }}
                            >
                              <X size={13} />
                            </button>
                          </span>
                        );
                      })}
                  </div>

                  {/* Add Role Dropdown Picker */}
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <select
                      value={selectedRoleToAdd}
                      onChange={(e) => setSelectedRoleToAdd(e.target.value)}
                      className="webcare-firewall-select"
                      style={{ flex: 1, minWidth: '160px', padding: '6px 10px', fontSize: '12px' }}
                    >
                      <option value="">-- Select WordPress Role to Enforce --</option>
                      {availableRoles
                        .filter(ar => {
                          const currentList = wafSettings.waf_strong_passwords_roles
                            .split(',')
                            .map(r => r.trim().toLowerCase());
                          return !currentList.includes(ar.slug.toLowerCase());
                        })
                        .map(ar => (
                          <option key={ar.slug} value={ar.slug}>
                            {ar.name} ({ar.slug})
                          </option>
                        ))}
                    </select>

                    <button
                      type="button"
                      className="webcare-btn"
                      disabled={!selectedRoleToAdd}
                      onClick={() => {
                        if (!selectedRoleToAdd) return;
                        const currentList = wafSettings.waf_strong_passwords_roles
                          .split(',')
                          .map(r => r.trim())
                          .filter(Boolean);
                        if (!currentList.map(r => r.toLowerCase()).includes(selectedRoleToAdd.toLowerCase())) {
                          currentList.push(selectedRoleToAdd);
                          setWafSettings({
                            ...wafSettings,
                            waf_strong_passwords_roles: currentList.join(', ')
                          });
                        }
                        setSelectedRoleToAdd('');
                      }}
                      style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: '4px',
                        background: '#4f46e5',
                        color: '#fff',
                        fontSize: '12px',
                        padding: '6px 12px',
                        borderRadius: '6px'
                      }}
                    >
                      <Plus size={14} /> Add Role
                    </button>
                  </div>
                </div>
              )}
            </div>

            {/* Prevent Leaked Passwords */}
            <div className="webcare-firewall-rule-card" style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '12px',
              padding: '8px 12px'
            }}>
              <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                <input
                  type="checkbox"
                  checked={wafSettings.waf_check_pwned_passwords}
                  onChange={(e) => setWafSettings({ ...wafSettings, waf_check_pwned_passwords: e.target.checked })}
                  style={{ accentColor: '#7c3aed', marginTop: '3px' }}
                />
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <span style={{
                      fontSize: '11px',
                      fontWeight: 700,
                      fontFamily: 'monospace',
                      color: '#7c3aed',
                      background: 'rgba(124, 58, 237, 0.08)',
                      border: '1px solid rgba(124, 58, 237, 0.25)',
                      padding: '1px 6px',
                      borderRadius: '4px',
                      letterSpacing: '0.02em',
                      lineHeight: '1.4'
                    }}>
                      #24
                    </span>
                    <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>Prevent Leaked Passwords (HaveIBeenPwned API)</strong>
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                    Disallows passwords compromised in known data breaches using k-anonymity SHA-1 hash lookup.
                  </div>
                </div>
              </label>
              <button
                type="button"
                className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_check_pwned_passwords'] ? 'is-saved' : ''}`}
                onClick={() => handleSaveSingleRule('waf_check_pwned_passwords', wafSettings.waf_check_pwned_passwords)}
                disabled={savingSingleRuleKey === 'waf_check_pwned_passwords'}
              >
                {savingSingleRuleKey === 'waf_check_pwned_passwords' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_check_pwned_passwords'] ? <Check size={11} /> : <Save size={11} />)}
                {savedSingleRuleSuccess['waf_check_pwned_passwords'] ? 'Saved' : 'Save'}
              </button>
            </div>
          </div>
        </div>

        {/* SECTION: Bot Recon, AI Scrapers & 404 Scanner Rate-Limiter */}
        <div className="webcare-firewall-section-group">
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '12px' }}>
            <strong style={{ fontSize: '13px', textTransform: 'uppercase', letterSpacing: '0.04em', color: '#059669', display: 'flex', alignItems: 'center', gap: '6px' }}>
              <Activity size={14} /> Bot Recon, AI Scrapers & 404 Scanner Rate-Limiter
            </strong>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            {/* Fake Search Crawler */}
            <div className="webcare-firewall-rule-card" style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '12px',
              padding: '8px 12px'
            }}>
              <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                <input
                  type="checkbox"
                  checked={wafSettings.waf_block_fake_bots}
                  onChange={(e) => setWafSettings({ ...wafSettings, waf_block_fake_bots: e.target.checked })}
                  style={{ accentColor: '#059669', marginTop: '3px' }}
                />
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <span style={{
                      fontSize: '11px',
                      fontWeight: 700,
                      fontFamily: 'monospace',
                      color: '#059669',
                      background: 'rgba(5, 150, 105, 0.08)',
                      border: '1px solid rgba(5, 150, 105, 0.25)',
                      padding: '1px 6px',
                      borderRadius: '4px',
                      letterSpacing: '0.02em',
                      lineHeight: '1.4'
                    }}>
                      #25
                    </span>
                    <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>Fake Search Engine Crawler Defense</strong>
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                    Reverse DNS PTR/A verification for Googlebot, Bingbot, and Slurp to drop imposter user-agents.
                  </div>
                </div>
              </label>
              <button
                type="button"
                className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_block_fake_bots'] ? 'is-saved' : ''}`}
                onClick={() => handleSaveSingleRule('waf_block_fake_bots', wafSettings.waf_block_fake_bots)}
                disabled={savingSingleRuleKey === 'waf_block_fake_bots'}
              >
                {savingSingleRuleKey === 'waf_block_fake_bots' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_block_fake_bots'] ? <Check size={11} /> : <Save size={11} />)}
                {savedSingleRuleSuccess['waf_block_fake_bots'] ? 'Saved' : 'Save'}
              </button>
            </div>

            {/* AI Scraper Block */}
            <div className="webcare-firewall-rule-card" style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '12px',
              padding: '8px 12px'
            }}>
              <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                <input
                  type="checkbox"
                  checked={wafSettings.waf_block_ai_scrapers}
                  onChange={(e) => setWafSettings({ ...wafSettings, waf_block_ai_scrapers: e.target.checked })}
                  style={{ accentColor: '#059669', marginTop: '3px' }}
                />
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <span style={{
                      fontSize: '11px',
                      fontWeight: 700,
                      fontFamily: 'monospace',
                      color: '#059669',
                      background: 'rgba(5, 150, 105, 0.08)',
                      border: '1px solid rgba(5, 150, 105, 0.25)',
                      padding: '1px 6px',
                      borderRadius: '4px',
                      letterSpacing: '0.02em',
                      lineHeight: '1.4'
                    }}>
                      #26
                    </span>
                    <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>AI Harvester & Scraper Shield</strong>
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                    Blocks LLM data miners (GPTBot, CCBot, Bytespider, ClaudeBot, PerplexityBot) from content harvesting.
                  </div>
                </div>
              </label>
              <button
                type="button"
                className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_block_ai_scrapers'] ? 'is-saved' : ''}`}
                onClick={() => handleSaveSingleRule('waf_block_ai_scrapers', wafSettings.waf_block_ai_scrapers)}
                disabled={savingSingleRuleKey === 'waf_block_ai_scrapers'}
              >
                {savingSingleRuleKey === 'waf_block_ai_scrapers' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_block_ai_scrapers'] ? <Check size={11} /> : <Save size={11} />)}
                {savedSingleRuleSuccess['waf_block_ai_scrapers'] ? 'Saved' : 'Save'}
              </button>
            </div>

            {/* Virtual Robots AI */}
            <div className="webcare-firewall-rule-card" style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '12px',
              padding: '8px 12px'
            }}>
              <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                <input
                  type="checkbox"
                  checked={wafSettings.waf_dynamic_robots_ai}
                  onChange={(e) => setWafSettings({ ...wafSettings, waf_dynamic_robots_ai: e.target.checked })}
                  style={{ accentColor: '#059669', marginTop: '3px' }}
                />
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <span style={{
                      fontSize: '11px',
                      fontWeight: 700,
                      fontFamily: 'monospace',
                      color: '#059669',
                      background: 'rgba(5, 150, 105, 0.08)',
                      border: '1px solid rgba(5, 150, 105, 0.25)',
                      padding: '1px 6px',
                      borderRadius: '4px',
                      letterSpacing: '0.02em',
                      lineHeight: '1.4'
                    }}>
                      #27
                    </span>
                    <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>Inject AI Disallow Directives in robots.txt</strong>
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                    Adds Disallow rules for compliant crawler bots directly into virtual robots.txt.
                  </div>
                </div>
              </label>
              <button
                type="button"
                className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_dynamic_robots_ai'] ? 'is-saved' : ''}`}
                onClick={() => handleSaveSingleRule('waf_dynamic_robots_ai', wafSettings.waf_dynamic_robots_ai)}
                disabled={savingSingleRuleKey === 'waf_dynamic_robots_ai'}
              >
                {savingSingleRuleKey === 'waf_dynamic_robots_ai' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_dynamic_robots_ai'] ? <Check size={11} /> : <Save size={11} />)}
                {savedSingleRuleSuccess['waf_dynamic_robots_ai'] ? 'Saved' : 'Save'}
              </button>
            </div>

            {/* 404 Scanner Rate Limiter */}
            <div className="webcare-firewall-rule-card" style={{ padding: '12px' }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
                <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                  <input
                    type="checkbox"
                    checked={wafSettings.waf_block_404_scanners}
                    onChange={(e) => setWafSettings({ ...wafSettings, waf_block_404_scanners: e.target.checked })}
                    style={{ accentColor: '#059669', marginTop: '3px' }}
                  />
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                      <span style={{
                        fontSize: '11px',
                        fontWeight: 700,
                        fontFamily: 'monospace',
                        color: '#059669',
                        background: 'rgba(5, 150, 105, 0.08)',
                        border: '1px solid rgba(5, 150, 105, 0.25)',
                        padding: '1px 6px',
                        borderRadius: '4px',
                        letterSpacing: '0.02em',
                        lineHeight: '1.4'
                      }}>
                        #28
                      </span>
                      <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>Smart 404 Scanner Rate-Limiter</strong>
                    </div>
                    <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                      Enforces temporary lockout on IPs triggering rapid 404 scans (verified bots like Googlebot are exempt).
                    </div>
                  </div>
                </label>
                <button
                  type="button"
                  className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_block_404_scanners'] ? 'is-saved' : ''}`}
                  onClick={() => {
                    handleSaveSingleRule('waf_block_404_scanners', wafSettings.waf_block_404_scanners);
                    handleSaveSingleRule('waf_404_threshold', wafSettings.waf_404_threshold);
                    handleSaveSingleRule('waf_404_window_seconds', wafSettings.waf_404_window_seconds);
                    handleSaveSingleRule('waf_404_lockout_duration', wafSettings.waf_404_lockout_duration);
                  }}
                  disabled={savingSingleRuleKey === 'waf_block_404_scanners'}
                >
                  {savingSingleRuleKey === 'waf_block_404_scanners' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_block_404_scanners'] ? <Check size={11} /> : <Save size={11} />)}
                  {savedSingleRuleSuccess['waf_block_404_scanners'] ? 'Saved' : 'Save'}
                </button>
              </div>

              {wafSettings.waf_block_404_scanners && (
                <div style={{
                  marginTop: '10px',
                  paddingTop: '10px',
                  borderTop: '1px solid var(--webcare-border, #e2e8f0)',
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))',
                  gap: '12px'
                }}>
                  <div>
                    <label style={{ display: 'block', fontSize: '11px', fontWeight: 600, color: 'var(--webcare-text-muted, #64748b)', marginBottom: '4px' }}>
                      404 Threshold (Probes)
                    </label>
                    <input
                      type="number"
                      min={3}
                      max={100}
                      value={wafSettings.waf_404_threshold}
                      onChange={(e) => setWafSettings({ ...wafSettings, waf_404_threshold: Math.max(3, Number(e.target.value)) })}
                      className="webcare-input"
                      style={{ width: '100%', fontSize: '12px', padding: '5px 8px' }}
                    />
                  </div>

                  <div>
                    <label style={{ display: 'block', fontSize: '11px', fontWeight: 600, color: 'var(--webcare-text-muted, #64748b)', marginBottom: '4px' }}>
                      Time Window (Seconds)
                    </label>
                    <input
                      type="number"
                      min={10}
                      max={600}
                      value={wafSettings.waf_404_window_seconds}
                      onChange={(e) => setWafSettings({ ...wafSettings, waf_404_window_seconds: Math.max(10, Number(e.target.value)) })}
                      className="webcare-input"
                      style={{ width: '100%', fontSize: '12px', padding: '5px 8px' }}
                    />
                  </div>

                  <div>
                    <label style={{ display: 'block', fontSize: '11px', fontWeight: 600, color: 'var(--webcare-text-muted, #64748b)', marginBottom: '4px' }}>
                      Lockout Period (Minutes)
                    </label>
                    <input
                      type="number"
                      min={1}
                      max={1440}
                      value={wafSettings.waf_404_lockout_duration}
                      onChange={(e) => setWafSettings({ ...wafSettings, waf_404_lockout_duration: Math.max(1, Number(e.target.value)) })}
                      className="webcare-input"
                      style={{ width: '100%', fontSize: '12px', padding: '5px 8px' }}
                    />
                  </div>
                </div>
              )}
            </div>

            {/* Operational Perimeter Control: Uptime Monitors & Health Check Immunity (Moved out of Ecosystem Smart Rules) */}
            <div className="webcare-firewall-rule-card" style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '12px',
              padding: '10px 14px'
            }}>
              <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                <input
                  type="checkbox"
                  checked={wafSettings.waf_allow_uptime_monitors}
                  onChange={(e) => setWafSettings({ ...wafSettings, waf_allow_uptime_monitors: e.target.checked })}
                  style={{ accentColor: '#6366f1', marginTop: '3px' }}
                />
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <span className="webcare-badge-pill webcare-badge-info" style={{ fontSize: '10px', padding: '1px 6px' }}>
                      OPERATIONAL
                    </span>
                    <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                      Uptime Monitors &amp; Health Check Immunity
                    </strong>
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '3px', lineHeight: 1.45 }}>
                    Optional operational control (independent of plugins/themes). Validates genuine uptime monitors (UptimeRobot, Pingdom, StatusCake, BetterUptime, GTmetrix, NodePing, Site24x7) via 24-hour cached reverse DNS (PTR/A) verification on read-only checks.
                  </div>
                </div>
              </label>

              <button
                type="button"
                className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_allow_uptime_monitors'] ? 'is-saved' : ''}`}
                onClick={() => handleSaveSingleRule('waf_allow_uptime_monitors', wafSettings.waf_allow_uptime_monitors)}
                disabled={savingSingleRuleKey === 'waf_allow_uptime_monitors'}
                title="Save setting for Uptime Monitors Operational Exemption"
              >
                {savingSingleRuleKey === 'waf_allow_uptime_monitors' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_allow_uptime_monitors'] ? <Check size={11} /> : <Save size={11} />)}
                {savedSingleRuleSuccess['waf_allow_uptime_monitors'] ? 'Saved' : 'Save'}
              </button>
            </div>
          </div>
        </div>

        {/* SECTION: Advanced API, Protocol & Abuse Defense */}
        <div className="webcare-firewall-section-group">
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '12px' }}>
            <strong style={{ fontSize: '13px', textTransform: 'uppercase', letterSpacing: '0.04em', color: '#4f46e5', display: 'flex', alignItems: 'center', gap: '6px' }}>
              <ShieldAlert size={14} /> Advanced API, Protocol & Abuse Defense
            </strong>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            {/* Rule #29: REST API User Enumeration Interceptor */}
            <div className="webcare-firewall-rule-card" style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '12px',
              padding: '8px 12px'
            }}>
              <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                <input
                  type="checkbox"
                  checked={wafSettings.waf_block_rest_user_enum}
                  onChange={(e) => setWafSettings({ ...wafSettings, waf_block_rest_user_enum: e.target.checked })}
                  style={{ accentColor: '#4f46e5', marginTop: '3px' }}
                />
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <span style={{
                      fontSize: '11px',
                      fontWeight: 700,
                      fontFamily: 'monospace',
                      color: '#4f46e5',
                      background: 'rgba(79, 70, 229, 0.08)',
                      border: '1px solid rgba(79, 70, 229, 0.25)',
                      padding: '1px 6px',
                      borderRadius: '4px',
                      letterSpacing: '0.02em',
                      lineHeight: '1.4'
                    }}>
                      #29
                    </span>
                    <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>REST API User Enumeration Interceptor</strong>
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                    Blocks unauthenticated GET queries to <code>/wp/v2/users</code> and <code>?rest_route=/wp/v2/users</code> (allows <code>users/me</code> for logged-in users).
                  </div>
                </div>
              </label>
              <button
                type="button"
                className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_block_rest_user_enum'] ? 'is-saved' : ''}`}
                onClick={() => handleSaveSingleRule('waf_block_rest_user_enum', wafSettings.waf_block_rest_user_enum)}
                disabled={savingSingleRuleKey === 'waf_block_rest_user_enum'}
              >
                {savingSingleRuleKey === 'waf_block_rest_user_enum' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_block_rest_user_enum'] ? <Check size={11} /> : <Save size={11} />)}
                {savedSingleRuleSuccess['waf_block_rest_user_enum'] ? 'Saved' : 'Save'}
              </button>
            </div>

            {/* Rule #30: Author Permalink Query Suppression */}
            <div className="webcare-firewall-rule-card" style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '12px',
              padding: '8px 12px'
            }}>
              <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                <input
                  type="checkbox"
                  checked={wafSettings.waf_block_author_scan}
                  onChange={(e) => setWafSettings({ ...wafSettings, waf_block_author_scan: e.target.checked })}
                  style={{ accentColor: '#4f46e5', marginTop: '3px' }}
                />
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <span style={{
                      fontSize: '11px',
                      fontWeight: 700,
                      fontFamily: 'monospace',
                      color: '#4f46e5',
                      background: 'rgba(79, 70, 229, 0.08)',
                      border: '1px solid rgba(79, 70, 229, 0.25)',
                      padding: '1px 6px',
                      borderRadius: '4px',
                      letterSpacing: '0.02em',
                      lineHeight: '1.4'
                    }}>
                      #30
                    </span>
                    <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>Author Permalink Query Suppression</strong>
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                    Intercepts query scans like <code>/?author=1</code> for unauthenticated visitors and redirects cleanly to home without leaking author slugs.
                  </div>
                </div>
              </label>
              <button
                type="button"
                className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_block_author_scan'] ? 'is-saved' : ''}`}
                onClick={() => handleSaveSingleRule('waf_block_author_scan', wafSettings.waf_block_author_scan)}
                disabled={savingSingleRuleKey === 'waf_block_author_scan'}
              >
                {savingSingleRuleKey === 'waf_block_author_scan' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_block_author_scan'] ? <Check size={11} /> : <Save size={11} />)}
                {savedSingleRuleSuccess['waf_block_author_scan'] ? 'Saved' : 'Save'}
              </button>
            </div>

            {/* Rule #31: Lost-Password & Auth Flood Guard */}
            <div className="webcare-firewall-rule-card" style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '12px',
              padding: '8px 12px'
            }}>
              <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                <input
                  type="checkbox"
                  checked={wafSettings.waf_limit_lostpassword}
                  onChange={(e) => setWafSettings({ ...wafSettings, waf_limit_lostpassword: e.target.checked })}
                  style={{ accentColor: '#4f46e5', marginTop: '3px' }}
                />
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <span style={{
                      fontSize: '11px',
                      fontWeight: 700,
                      fontFamily: 'monospace',
                      color: '#4f46e5',
                      background: 'rgba(79, 70, 229, 0.08)',
                      border: '1px solid rgba(79, 70, 229, 0.25)',
                      padding: '1px 6px',
                      borderRadius: '4px',
                      letterSpacing: '0.02em',
                      lineHeight: '1.4'
                    }}>
                      #31
                    </span>
                    <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>Lost-Password & Auth Flood Guard</strong>
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                    Limits password reset submissions to max 3 per 15 minutes per IP and per target username to prevent email quota burn and user spam.
                  </div>
                </div>
              </label>
              <button
                type="button"
                className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_limit_lostpassword'] ? 'is-saved' : ''}`}
                onClick={() => handleSaveSingleRule('waf_limit_lostpassword', wafSettings.waf_limit_lostpassword)}
                disabled={savingSingleRuleKey === 'waf_limit_lostpassword'}
              >
                {savingSingleRuleKey === 'waf_limit_lostpassword' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_limit_lostpassword'] ? <Check size={11} /> : <Save size={11} />)}
                {savedSingleRuleSuccess['waf_limit_lostpassword'] ? 'Saved' : 'Save'}
              </button>
            </div>

            {/* Rule #32: Strict Host Header Allowlist */}
            <div className="webcare-firewall-rule-card" style={{ padding: '12px' }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
                <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                  <input
                    type="checkbox"
                    checked={wafSettings.waf_enforce_host_allowlist}
                    onChange={(e) => setWafSettings({ ...wafSettings, waf_enforce_host_allowlist: e.target.checked })}
                    style={{ accentColor: '#4f46e5', marginTop: '3px' }}
                  />
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                      <span style={{
                        fontSize: '11px',
                        fontWeight: 700,
                        fontFamily: 'monospace',
                        color: '#4f46e5',
                        background: 'rgba(79, 70, 229, 0.08)',
                        border: '1px solid rgba(79, 70, 229, 0.25)',
                        padding: '1px 6px',
                        borderRadius: '4px',
                        letterSpacing: '0.02em',
                        lineHeight: '1.4'
                      }}>
                        #32
                      </span>
                      <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>Strict Host Header Allowlist</strong>
                    </div>
                    <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                      Enforces <code>HTTP_HOST</code> and <code>X-Forwarded-Host</code> validation against WordPress site URL to prevent cache and password-reset poisoning.
                    </div>
                  </div>
                </label>
                <button
                  type="button"
                  className={`webcare-btn webcare-firewall-rule-save-btn ${(savedSingleRuleSuccess['waf_enforce_host_allowlist'] || savedSingleRuleSuccess['waf_allowed_host_aliases']) ? 'is-saved' : ''}`}
                  onClick={() => {
                    handleSaveSingleRule('waf_enforce_host_allowlist', wafSettings.waf_enforce_host_allowlist);
                    handleSaveSingleRule('waf_allowed_host_aliases', wafSettings.waf_allowed_host_aliases);
                  }}
                  disabled={savingSingleRuleKey === 'waf_enforce_host_allowlist' || savingSingleRuleKey === 'waf_allowed_host_aliases'}
                >
                  {savingSingleRuleKey === 'waf_enforce_host_allowlist' ? <Loader2 size={11} className="webcare-spin-icon" /> : ((savedSingleRuleSuccess['waf_enforce_host_allowlist'] || savedSingleRuleSuccess['waf_allowed_host_aliases']) ? <Check size={11} /> : <Save size={11} />)}
                  {(savedSingleRuleSuccess['waf_enforce_host_allowlist'] || savedSingleRuleSuccess['waf_allowed_host_aliases']) ? 'Saved' : 'Save'}
                </button>
              </div>

              {wafSettings.waf_enforce_host_allowlist && (
                <div style={{ marginTop: '10px', paddingTop: '10px', borderTop: '1px solid var(--webcare-border, #e2e8f0)' }}>
                  <label style={{ display: 'block', fontSize: '11px', fontWeight: 600, color: 'var(--webcare-text-muted, #64748b)', marginBottom: '4px' }}>
                    Additional Allowed Hostnames / Aliases (one per line, e.g. staging.example.com):
                  </label>
                  <textarea
                    rows={2}
                    value={wafSettings.waf_allowed_host_aliases}
                    onChange={(e) => setWafSettings({ ...wafSettings, waf_allowed_host_aliases: e.target.value })}
                    className="webcare-firewall-textarea"
                    style={{ width: '100%', fontSize: '12px', fontFamily: 'monospace', padding: '6px 8px' }}
                    placeholder="staging.mysite.com&#10;app.mysite.com"
                  />
                </div>
              )}
            </div>

            {/* Rule #33: admin-ajax.php Burst Rate-Limiter */}
            <div className="webcare-firewall-rule-card" style={{ padding: '12px' }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
                <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                  <input
                    type="checkbox"
                    checked={wafSettings.waf_limit_admin_ajax}
                    onChange={(e) => setWafSettings({ ...wafSettings, waf_limit_admin_ajax: e.target.checked })}
                    style={{ accentColor: '#4f46e5', marginTop: '3px' }}
                  />
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                      <span style={{
                        fontSize: '11px',
                        fontWeight: 700,
                        fontFamily: 'monospace',
                        color: '#4f46e5',
                        background: 'rgba(79, 70, 229, 0.08)',
                        border: '1px solid rgba(79, 70, 229, 0.25)',
                        padding: '1px 6px',
                        borderRadius: '4px',
                        letterSpacing: '0.02em',
                        lineHeight: '1.4'
                      }}>
                        #33
                      </span>
                      <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>admin-ajax.php Unauthenticated Burst Guard</strong>
                    </div>
                    <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                      Restricts rapid unauthenticated AJAX flooding (WooCommerce customer cart actions automatically exempt).
                    </div>
                  </div>
                </label>
                <button
                  type="button"
                  className={`webcare-btn webcare-firewall-rule-save-btn ${(savedSingleRuleSuccess['waf_limit_admin_ajax'] || savedSingleRuleSuccess['waf_admin_ajax_limit_per_min']) ? 'is-saved' : ''}`}
                  onClick={() => {
                    handleSaveSingleRule('waf_limit_admin_ajax', wafSettings.waf_limit_admin_ajax);
                    handleSaveSingleRule('waf_admin_ajax_limit_per_min', wafSettings.waf_admin_ajax_limit_per_min);
                  }}
                  disabled={savingSingleRuleKey === 'waf_limit_admin_ajax' || savingSingleRuleKey === 'waf_admin_ajax_limit_per_min'}
                >
                  {savingSingleRuleKey === 'waf_limit_admin_ajax' ? <Loader2 size={11} className="webcare-spin-icon" /> : ((savedSingleRuleSuccess['waf_limit_admin_ajax'] || savedSingleRuleSuccess['waf_admin_ajax_limit_per_min']) ? <Check size={11} /> : <Save size={11} />)}
                  {(savedSingleRuleSuccess['waf_limit_admin_ajax'] || savedSingleRuleSuccess['waf_admin_ajax_limit_per_min']) ? 'Saved' : 'Save'}
                </button>
              </div>

              {wafSettings.waf_limit_admin_ajax && (
                <div style={{ marginTop: '10px', paddingTop: '10px', borderTop: '1px solid var(--webcare-border, #e2e8f0)', display: 'flex', alignItems: 'center', gap: '12px' }}>
                  <label style={{ fontSize: '11px', fontWeight: 600, color: 'var(--webcare-text-muted, #64748b)' }}>
                    Max Unauthenticated Requests / Minute:
                  </label>
                  <input
                    type="number"
                    min={10}
                    max={300}
                    value={wafSettings.waf_admin_ajax_limit_per_min}
                    onChange={(e) => setWafSettings({ ...wafSettings, waf_admin_ajax_limit_per_min: Math.max(10, Number(e.target.value)) })}
                    className="webcare-input"
                    style={{ width: '90px', fontSize: '12px', padding: '4px 8px' }}
                  />
                </div>
              )}
            </div>

            {/* Rule #34: Oversized Request Buffer & Payload Guard */}
            <div className="webcare-firewall-rule-card" style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '12px',
              padding: '8px 12px'
            }}>
              <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                <input
                  type="checkbox"
                  checked={wafSettings.waf_block_oversized_requests}
                  onChange={(e) => setWafSettings({ ...wafSettings, waf_block_oversized_requests: e.target.checked })}
                  style={{ accentColor: '#4f46e5', marginTop: '3px' }}
                />
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <span style={{
                      fontSize: '11px',
                      fontWeight: 700,
                      fontFamily: 'monospace',
                      color: '#4f46e5',
                      background: 'rgba(79, 70, 229, 0.08)',
                      border: '1px solid rgba(79, 70, 229, 0.25)',
                      padding: '1px 6px',
                      borderRadius: '4px',
                      letterSpacing: '0.02em',
                      lineHeight: '1.4'
                    }}>
                      #34
                    </span>
                    <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>Oversized Request Buffer & Payload Guard</strong>
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                    Prevents buffer overflow & parameter flooding (URI &gt; 2048, Query &gt; 1024, POST vars &gt; 1000; media uploads safely exempt).
                  </div>
                </div>
              </label>
              <button
                type="button"
                className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_block_oversized_requests'] ? 'is-saved' : ''}`}
                onClick={() => handleSaveSingleRule('waf_block_oversized_requests', wafSettings.waf_block_oversized_requests)}
                disabled={savingSingleRuleKey === 'waf_block_oversized_requests'}
              >
                {savingSingleRuleKey === 'waf_block_oversized_requests' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_block_oversized_requests'] ? <Check size={11} /> : <Save size={11} />)}
                {savedSingleRuleSuccess['waf_block_oversized_requests'] ? 'Saved' : 'Save'}
              </button>
            </div>

            {/* Rule #35: AI Prompt Injection & Agent Poisoning Shield */}
            <div className="webcare-firewall-rule-card" style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '12px',
              padding: '8px 12px'
            }}>
              <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                <input
                  type="checkbox"
                  checked={wafSettings.waf_block_ai_prompt_injection}
                  onChange={(e) => setWafSettings({ ...wafSettings, waf_block_ai_prompt_injection: e.target.checked })}
                  style={{ accentColor: '#4f46e5', marginTop: '3px' }}
                />
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <span style={{
                      fontSize: '11px',
                      fontWeight: 700,
                      fontFamily: 'monospace',
                      color: '#7c3aed',
                      background: 'rgba(124, 58, 237, 0.08)',
                      border: '1px solid rgba(124, 58, 237, 0.25)',
                      padding: '1px 6px',
                      borderRadius: '4px',
                      letterSpacing: '0.02em',
                      lineHeight: '1.4'
                    }}>
                      #35
                    </span>
                    <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>AI Prompt Injection &amp; Agent Poisoning Shield</strong>
                    <span style={{
                      fontSize: '10px',
                      fontWeight: 700,
                      padding: '1px 7px',
                      borderRadius: '10px',
                      background: 'rgba(124, 58, 237, 0.12)',
                      color: '#7c3aed',
                      border: '1px solid rgba(124, 58, 237, 0.25)'
                    }}>
                      AI Shield
                    </span>
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                    Neutralizes adversarial LLM jailbreaks, system instruction overrides (&ldquo;ignore previous instructions&rdquo;, &ldquo;reveal prompt&rdquo;), and payload hijacking targeting AI tools &amp; MCP agents.
                  </div>
                </div>
              </label>
              <button
                type="button"
                className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_block_ai_prompt_injection'] ? 'is-saved' : ''}`}
                onClick={() => handleSaveSingleRule('waf_block_ai_prompt_injection', wafSettings.waf_block_ai_prompt_injection)}
                disabled={savingSingleRuleKey === 'waf_block_ai_prompt_injection'}
              >
                {savingSingleRuleKey === 'waf_block_ai_prompt_injection' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_block_ai_prompt_injection'] ? <Check size={11} /> : <Save size={11} />)}
                {savedSingleRuleSuccess['waf_block_ai_prompt_injection'] ? 'Saved' : 'Save'}
              </button>
            </div>

            {/* Rule #36 & #37: Guest admin-ajax.php / admin-post.php & REST Action Matrix */}
            <div className="webcare-firewall-rule-card" style={{ padding: '14px', marginTop: '12px', borderLeft: '3px solid #0284c7' }}>
              <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: '12px' }}>
                <div style={{ flex: 1 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <span style={{
                      fontSize: '11px',
                      fontWeight: 700,
                      fontFamily: 'monospace',
                      color: '#0284c7',
                      background: 'rgba(2, 132, 199, 0.08)',
                      border: '1px solid rgba(2, 132, 199, 0.25)',
                      padding: '1px 6px',
                      borderRadius: '4px',
                      letterSpacing: '0.02em',
                      lineHeight: '1.4'
                    }}>
                      #36 &amp; #37
                    </span>
                    <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                      Guest admin-ajax.php &amp; REST Endpoint Security Matrix
                    </strong>
                    <span style={{
                      fontSize: '10px',
                      fontWeight: 700,
                      textTransform: 'uppercase',
                      padding: '1px 7px',
                      borderRadius: '10px',
                      background: 'rgba(2, 132, 199, 0.12)',
                      color: '#0284c7',
                      border: '1px solid rgba(2, 132, 199, 0.25)'
                    }}>
                      Next-Gen WAF
                    </span>
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '4px', lineHeight: '1.5' }}>
                    Evaluates unauthenticated visitors hitting <code>admin-ajax.php</code>, <code>admin-post.php</code>, and REST API mutation routes. Tier 1 core actions (WooCommerce cart, checkout, supported form plugins, search) are always permitted.
                  </div>
                </div>

                <button
                  type="button"
                  className={`webcare-btn webcare-firewall-rule-save-btn ${(savedSingleRuleSuccess['waf_guest_ajax_policy'] || savedSingleRuleSuccess['waf_guest_ajax_custom_allowlist'] || savedSingleRuleSuccess['waf_guest_rest_policy'] || savedSingleRuleSuccess['waf_guest_rest_custom_allowlist']) ? 'is-saved' : ''}`}
                  onClick={() => {
                    handleSaveSingleRule('waf_guest_ajax_policy', wafSettings.waf_guest_ajax_policy);
                    handleSaveSingleRule('waf_guest_ajax_custom_allowlist', wafSettings.waf_guest_ajax_custom_allowlist);
                    handleSaveSingleRule('waf_guest_rest_policy', wafSettings.waf_guest_rest_policy);
                    handleSaveSingleRule('waf_guest_rest_custom_allowlist', wafSettings.waf_guest_rest_custom_allowlist);
                  }}
                  disabled={savingSingleRuleKey === 'waf_guest_ajax_policy' || savingSingleRuleKey === 'waf_guest_ajax_custom_allowlist' || savingSingleRuleKey === 'waf_guest_rest_policy' || savingSingleRuleKey === 'waf_guest_rest_custom_allowlist'}
                >
                  {(savingSingleRuleKey === 'waf_guest_ajax_policy' || savingSingleRuleKey === 'waf_guest_ajax_custom_allowlist' || savingSingleRuleKey === 'waf_guest_rest_policy' || savingSingleRuleKey === 'waf_guest_rest_custom_allowlist') ? (
                    <Loader2 size={11} className="webcare-spin-icon" />
                  ) : ((savedSingleRuleSuccess['waf_guest_ajax_policy'] || savedSingleRuleSuccess['waf_guest_ajax_custom_allowlist'] || savedSingleRuleSuccess['waf_guest_rest_policy'] || savedSingleRuleSuccess['waf_guest_rest_custom_allowlist']) ? <Check size={11} /> : <Save size={11} />)}
                  {(savedSingleRuleSuccess['waf_guest_ajax_policy'] || savedSingleRuleSuccess['waf_guest_ajax_custom_allowlist'] || savedSingleRuleSuccess['waf_guest_rest_policy'] || savedSingleRuleSuccess['waf_guest_rest_custom_allowlist']) ? 'Saved' : 'Save'}
                </button>
              </div>

              {/* Policy Selectors & Custom Allowlist */}
              <div style={{ marginTop: '14px', display: 'flex', flexDirection: 'column', gap: '12px', borderTop: '1px solid var(--webcare-border, #e2e8f0)', paddingTop: '12px' }}>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '12px' }}>
                  <div>
                    <label style={{ fontSize: '11px', fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)', display: 'block', marginBottom: '4px' }}>
                      Guest AJAX Action Policy (Rule #36):
                    </label>
                    <select
                      value={wafSettings.waf_guest_ajax_policy}
                      onChange={(e) => setWafSettings({ ...wafSettings, waf_guest_ajax_policy: e.target.value as 'monitor' | 'block' | 'off' })}
                      className="webcare-input"
                      style={{ width: '100%', fontSize: '12px', padding: '6px 10px' }}
                    >
                      <option value="monitor">Monitor &amp; Record Telemetry (Recommended - Safe Baselining)</option>
                      <option value="block">Strict Block (Terminates Unknown Guest AJAX Probes with HTTP 403)</option>
                      <option value="off">Disabled (Allow All Guest AJAX Probes)</option>
                    </select>
                    <span style={{ fontSize: '10px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px', display: 'block' }}>
                      {wafSettings.waf_guest_ajax_policy === 'monitor' && 'Records unauthorized/unknown guest actions into WAF logs with status "monitored" without dropping legitimate traffic.'}
                      {wafSettings.waf_guest_ajax_policy === 'block' && 'Terminates any unregistered guest action or empty action with HTTP 403 / 400.'}
                      {wafSettings.waf_guest_ajax_policy === 'off' && 'Policy inspection bypassed.'}
                    </span>
                  </div>

                  <div>
                    <label style={{ fontSize: '11px', fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)', display: 'block', marginBottom: '4px' }}>
                      Guest REST API Mutation Guard (Rule #37):
                    </label>
                    <select
                      value={wafSettings.waf_guest_rest_policy}
                      onChange={(e) => setWafSettings({ ...wafSettings, waf_guest_rest_policy: e.target.value as 'monitor' | 'block' | 'off' })}
                      className="webcare-input"
                      style={{ width: '100%', fontSize: '12px', padding: '6px 10px' }}
                    >
                      <option value="block">Strict Block (Terminates Unauthorized Guest REST Mutations with HTTP 403)</option>
                      <option value="monitor">Monitor &amp; Baseline Guest Write Mutations (Safe)</option>
                      <option value="off">Disabled (Allow All Guest REST Mutations)</option>
                    </select>
                    <span style={{ fontSize: '10px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px', display: 'block' }}>
                      {wafSettings.waf_guest_rest_policy === 'block' && 'Terminates unauthorized unauthenticated POST, PUT, PATCH, and DELETE mutations targeting non-public REST routes and batch endpoints with HTTP 403.'}
                      {wafSettings.waf_guest_rest_policy === 'monitor' && 'Logs unauthenticated POST, PUT, PATCH, and DELETE calls targeting non-public REST routes with status "monitored".'}
                      {wafSettings.waf_guest_rest_policy === 'off' && 'Policy inspection bypassed.'}
                    </span>
                  </div>
                </div>

                {wafSettings.waf_guest_ajax_policy !== 'off' && (
                  <div>
                    <label style={{ fontSize: '11px', fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)', display: 'block', marginBottom: '4px' }}>
                      Custom Allowed Guest AJAX Actions (One per line):
                    </label>
                    <textarea
                      value={wafSettings.waf_guest_ajax_custom_allowlist}
                      onChange={(e) => setWafSettings({ ...wafSettings, waf_guest_ajax_custom_allowlist: e.target.value })}
                      placeholder="e.g.&#10;my_custom_theme_filter&#10;get_store_locations&#10;custom_lead_capture"
                      rows={3}
                      className="webcare-input"
                      style={{ width: '100%', fontSize: '11px', fontFamily: 'monospace', resize: 'vertical' }}
                    />
                    <span style={{ fontSize: '10px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px', display: 'block' }}>
                      Permits bespoke frontend theme or plugin AJAX actions invoked by unauthenticated visitors without triggering policy flags.
                    </span>
                  </div>
                )}

                {wafSettings.waf_guest_rest_policy !== 'off' && (
                  <div>
                    <label style={{ fontSize: '11px', fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)', display: 'block', marginBottom: '4px' }}>
                      Custom Allowed Guest REST Routes & Methods (One per line):
                    </label>
                    <textarea
                      value={wafSettings.waf_guest_rest_custom_allowlist}
                      onChange={(e) => setWafSettings({ ...wafSettings, waf_guest_rest_custom_allowlist: e.target.value })}
                      placeholder="e.g.&#10;POST /my-plugin/v1/public-submit&#10;POST,PUT /custom-api/v1/lead&#10;/contact/v1/*"
                      rows={3}
                      className="webcare-input"
                      style={{ width: '100%', fontSize: '11px', fontFamily: 'monospace', resize: 'vertical' }}
                    />
                    <span style={{ fontSize: '10px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px', display: 'block' }}>
                      Permits unauthenticated visitor mutations targeting bespoke public plugin or theme REST routes without triggering Rule #37 drops. Supports optional HTTP method prefixes (e.g. <code>POST /route</code>) and trailing wildcards for subpaths; a root wildcard (<code>/*</code>) is rejected.
                    </span>
                    <span className="webcare-badge-warning" style={{ fontSize: '10px', display: 'inline-block', padding: '3px 6px', borderRadius: '4px', marginTop: '5px' }}>
                      Legacy route-only lines (e.g. <code>/route</code>) allow every mutation method on that exact route. Prefer a method-specific line such as <code>POST /route</code>. The one-click Allow action narrows an equivalent legacy line.
                    </span>
                  </div>
                )}
              </div>
            </div>

            {/* Rule #44: Runtime Privilege Escalation Guard (In-Memory RASP Hook Firewall) */}
            <div className="webcare-firewall-rule-card">
              <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1 }}>
                <input
                  type="checkbox"
                  checked={wafSettings.waf_runtime_rasp_privilege_guard}
                  onChange={(e) => setWafSettings({ ...wafSettings, waf_runtime_rasp_privilege_guard: e.target.checked })}
                  style={{ marginTop: '2px' }}
                />
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <span style={{ fontSize: '13px', fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)' }}>
                      Runtime Privilege Escalation Guard &mdash; RASP Hook Firewall (Rule #44)
                    </span>
                    <span style={{
                      fontSize: '10px',
                      fontWeight: 700,
                      padding: '1px 7px',
                      borderRadius: '10px',
                      background: 'rgba(16, 185, 129, 0.12)',
                      color: '#059669',
                      border: '1px solid rgba(16, 185, 129, 0.25)'
                    }}>
                      In-Memory RASP
                    </span>
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                    Deep in-memory hook defense intercepting guest and unprivileged execution attempts to mutate core options (<code style={{ fontSize: '10px' }}>users_can_register</code>, <code style={{ fontSize: '10px' }}>default_role</code>, <code style={{ fontSize: '10px' }}>siteurl</code>) or assign administrator capabilities via zero-day form/booking plugin exploits before database commit.
                  </div>
                </div>
              </label>
              <button
                type="button"
                className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_runtime_rasp_privilege_guard'] ? 'is-saved' : ''}`}
                onClick={() => handleSaveSingleRule('waf_runtime_rasp_privilege_guard', wafSettings.waf_runtime_rasp_privilege_guard)}
                disabled={savingSingleRuleKey === 'waf_runtime_rasp_privilege_guard'}
                title="Save Runtime RASP Privilege Guard"
              >
                {savingSingleRuleKey === 'waf_runtime_rasp_privilege_guard' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_runtime_rasp_privilege_guard'] ? <Check size={11} /> : <Save size={11} />)}
                {savedSingleRuleSuccess['waf_runtime_rasp_privilege_guard'] ? 'Saved' : 'Save'}
              </button>
            </div>

            {/* Rule #47: Deep MIME & Zip-Slip Polyglot Upload Armor */}
            <div className="webcare-firewall-rule-card">
              <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1 }}>
                <input
                  type="checkbox"
                  checked={wafSettings.waf_upload_deep_mime_sanitizer}
                  onChange={(e) => setWafSettings({ ...wafSettings, waf_upload_deep_mime_sanitizer: e.target.checked })}
                  style={{ marginTop: '2px' }}
                />
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <span style={{ fontSize: '13px', fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)' }}>
                      Deep MIME &amp; Zip-Slip Polyglot Upload Armor (Rule #47)
                    </span>
                    <span style={{
                      fontSize: '10px',
                      fontWeight: 700,
                      padding: '1px 7px',
                      borderRadius: '10px',
                      background: 'rgba(2, 132, 199, 0.12)',
                      color: '#0284c7',
                      border: '1px solid rgba(2, 132, 199, 0.25)'
                    }}>
                      Upload Armor
                    </span>
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                    Stops Zip-Slip path-traversal (<code style={{ fontSize: '10px' }}>../</code>) and null-byte filename injection, inspects binary magic bytes, and defeats disguised PHP polyglots and Phar deserialization headers inside image/media uploads.
                  </div>
                </div>
              </label>
              <button
                type="button"
                className={`webcare-btn webcare-firewall-rule-save-btn ${savedSingleRuleSuccess['waf_upload_deep_mime_sanitizer'] ? 'is-saved' : ''}`}
                onClick={() => handleSaveSingleRule('waf_upload_deep_mime_sanitizer', wafSettings.waf_upload_deep_mime_sanitizer)}
                disabled={savingSingleRuleKey === 'waf_upload_deep_mime_sanitizer'}
                title="Save Deep MIME & Zip-Slip Upload Armor"
              >
                {savingSingleRuleKey === 'waf_upload_deep_mime_sanitizer' ? <Loader2 size={11} className="webcare-spin-icon" /> : (savedSingleRuleSuccess['waf_upload_deep_mime_sanitizer'] ? <Check size={11} /> : <Save size={11} />)}
                {savedSingleRuleSuccess['waf_upload_deep_mime_sanitizer'] ? 'Saved' : 'Save'}
              </button>
            </div>

            {/* Rule #48: Fetch Metadata (Sec-Fetch-*) & Cross-Site POST Consistency */}
            <div className="webcare-firewall-rule-card" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
                <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer', flex: 1, margin: 0 }}>
                  <input
                    type="checkbox"
                    checked={wafSettings.waf_sec_fetch_consistency_enabled !== false}
                    onChange={(e) => setWafSettings({ ...wafSettings, waf_sec_fetch_consistency_enabled: e.target.checked })}
                    style={{ accentColor: '#4f46e5', marginTop: '2px' }}
                  />
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                      <span style={{ fontSize: '13px', fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)' }}>
                        Fetch Metadata (Sec-Fetch-*) &amp; Cross-Site POST Consistency (Rule #48)
                      </span>
                      <span className="webcare-badge-pill webcare-badge-info">Protocol Defense</span>
                    </div>
                    <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                      Blocks authenticated cross-site POST requests to admin/REST routes without a valid WordPress nonce or allowed Origin, and challenges modern-browser UA scripts missing <code>Sec-Fetch-*</code> headers via invisible WebCrypto PoW when corroborated.
                    </div>
                  </div>
                </label>
                <button
                  type="button"
                  className={`webcare-btn webcare-firewall-rule-save-btn ${(savedSingleRuleSuccess['waf_sec_fetch_consistency_enabled'] || savedSingleRuleSuccess['waf_strict_sec_fetch_pow']) ? 'is-saved' : ''}`}
                  onClick={() => handleSaveRuleGroup(
                    {
                      waf_sec_fetch_consistency_enabled: wafSettings.waf_sec_fetch_consistency_enabled,
                      waf_strict_sec_fetch_pow: wafSettings.waf_strict_sec_fetch_pow,
                    },
                    'waf_sec_fetch_consistency_enabled',
                    'Rule #48 (Fetch Metadata Consistency)'
                  )}
                  disabled={savingSingleRuleKey === 'waf_sec_fetch_consistency_enabled'}
                  title="Save Fetch Metadata consistency settings"
                >
                  {savingSingleRuleKey === 'waf_sec_fetch_consistency_enabled' ? <Loader2 size={11} className="webcare-spin-icon" /> : ((savedSingleRuleSuccess['waf_sec_fetch_consistency_enabled'] || savedSingleRuleSuccess['waf_strict_sec_fetch_pow']) ? <Check size={11} /> : <Save size={11} />)}
                  {(savedSingleRuleSuccess['waf_sec_fetch_consistency_enabled'] || savedSingleRuleSuccess['waf_strict_sec_fetch_pow']) ? 'Saved' : 'Save'}
                </button>
              </div>

              {wafSettings.waf_sec_fetch_consistency_enabled !== false && (
                <div style={{ marginLeft: '24px', paddingTop: '6px', borderTop: '1px solid var(--webcare-border-default, #e2e8f0)' }}>
                  <label style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', cursor: 'pointer', fontSize: '11.5px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                    <input
                      type="checkbox"
                      checked={Boolean(wafSettings.waf_strict_sec_fetch_pow)}
                      onChange={(e) => setWafSettings({ ...wafSettings, waf_strict_sec_fetch_pow: e.target.checked })}
                      style={{ accentColor: '#4f46e5', marginTop: '2px' }}
                    />
                    <div>
                      <strong>Strict Uncorroborated Sec-Fetch PoW (High-Security Mode)</strong>
                      <div style={{ fontSize: '10.5px', color: 'var(--webcare-text-muted, #64748b)' }}>
                        Issues a browser PoW challenge whenever an unauthenticated modern HTTPS browser UA lacks <code>Sec-Fetch-*</code> headers even without secondary anomalies (off by default to protect header-stripping privacy proxies).
                      </div>
                    </div>
                  </label>
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Master Save Bar */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'flex-end', gap: '12px', paddingTop: '8px' }}>
          <button
            type="button"
            className="webcare-btn webcare-btn-primary"
            style={{ background: '#0284c7', color: '#fff', fontSize: '13px', padding: '10px 24px', borderRadius: '6px' }}
            onClick={handleSaveRules}
            disabled={savingRules}
          >
            {savingRules ? <Loader2 size={15} className="webcare-spin-icon" /> : <Check size={15} />}
            {savingRules ? 'Saving Firewall Rules...' : 'Save All Firewall Rules'}
          </button>
        </div>
      </div>
    </div>
  );
}

function LearningModeCountdown({ deadline }: { deadline: number }) {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const tick = () => setNow(Date.now());
    tick();
    if (deadline * 1000 <= Date.now()) return;
    const timer = window.setInterval(() => {
      tick();
      if (deadline * 1000 <= Date.now()) window.clearInterval(timer);
    }, 1000);
    return () => window.clearInterval(timer);
  }, [deadline]);

  if (deadline <= 0) return null;
  const seconds = Math.max(0, Math.ceil(deadline - now / 1000));
  if (seconds === 0) return <div role="status">Learning Mode ended. Enforcement has resumed.</div>;

  const countdown = [
    Math.floor(seconds / 3600),
    Math.floor(seconds / 60) % 60,
    seconds % 60,
  ].map(part => String(part).padStart(2, '0')).join(':');

  return <div>Enforcement resumes in {countdown}. Review recent firewall events before the window ends.</div>;
}
