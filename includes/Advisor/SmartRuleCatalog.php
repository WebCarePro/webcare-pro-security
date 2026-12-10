<?php
declare(strict_types=1);

namespace WebCareProScanner\Advisor;

use WebCareProScanner\Contracts\SmartRuleClass;
use WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor;
use WebCareProScanner\Firewall\Core\AffiliateSecurityEngine;
use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * SmartRuleCatalog
 *
 * Authoritative source of truth classifying ecosystem Smart Rules, operational controls,
 * and universal core rules. Evaluates active plugins/themes/classes and manages
 * idempotent default auto-enablement on detection while respecting explicit admin opt-outs
 * and cleanly revoking stale compatibility exemptions on ecosystem deactivation.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class SmartRuleCatalog {

    public const OPTION_OPTOUTS             = 'webcareproscan_smart_rule_optouts';
    public const OPTION_DETECTED_ECOSYSTEMS = 'webcareproscan_smart_rule_ecosystems';

    private static bool $syncing_internal = false;

    /**
     * Universal Core rules that always operate independently of plugins/themes.
     *
     * @var array<int, array<string, string>>
     */
    private const UNIVERSAL_CORE_SUMMARY = [
        ['id' => 'WAF-CORE-EXPLOITS', 'name' => 'SQLi, XSS, LFI, RCE & Null-Byte Inspection'],
        ['id' => 'WAF-METHOD-REST-SMUGGLE', 'name' => 'HTTP Method Override & REST Route Smuggling Guard'],
        ['id' => 'WAF-AUTH-TYPE-CONFUSION', 'name' => 'Authentication & Password-Reset Type-Confusion Trap'],
        ['id' => 'WAF-SHORTCODE-GADGET', 'name' => 'Unauthenticated Shortcode & Callable Render Trap'],
        ['id' => 'WAF-INTERACTIVITY-SHIELD', 'name' => 'WordPress 7.0+ Interactivity & Block Bindings Shield'],
        ['id' => 'WAF-SQL-RASP', 'name' => 'Runtime AST SQL Injection & Privilege Mutation RASP'],
        ['id' => 'WAF-PROMPT-INJECTION', 'name' => 'AI Prompt Injection & Agent Poisoning Shield'],
        ['id' => 'WAF-RESPONSE-DLP', 'name' => 'Bounded Response Data Leak Prevention Sentinel'],
    ];

    /**
     * Detect active ecosystems across plugins, themes, and runtime symbols.
     *
     * @return array<string, mixed>
     */
    public static function detect_stack(): array {
        $active_plugins = [];
        if (function_exists('get_option')) {
            $active_plugins = (array) get_option('active_plugins', []);
        }
        if (function_exists('is_multisite') && is_multisite() && function_exists('get_site_option')) {
            $sitewide = array_keys((array) get_site_option('active_sitewide_plugins', []));
            $active_plugins = array_values(array_unique(array_merge($active_plugins, $sitewide)));
        }
        $active_plugins = array_values(array_filter($active_plugins, 'is_string'));

        $theme_slug = '';
        $parent_slug = '';
        $theme_name = '';
        if (function_exists('wp_get_theme')) {
            $theme = wp_get_theme();
            if ($theme && method_exists($theme, 'exists') && $theme->exists()) {
                $theme_slug = strtolower((string) $theme->get_stylesheet());
                $parent_slug = strtolower((string) $theme->get_template());
                $theme_name = strtolower((string) $theme->get('Name'));
            }
        }

        $ecosystems = [
            'woocommerce'        => ['detected' => false, 'evidence' => []],
            'commerce'           => ['detected' => false, 'evidence' => []],
            'membership'         => ['detected' => false, 'evidence' => []],
            'lms'                => ['detected' => false, 'evidence' => []],
            'forms'              => ['detected' => false, 'evidence' => []],
            'builder'            => ['detected' => false, 'evidence' => []],
            'affiliate'          => ['detected' => false, 'evidence' => []],
            'graphql'            => ['detected' => false, 'evidence' => []],
            'jetpack'            => ['detected' => false, 'evidence' => []],
            'central_management' => ['detected' => false, 'evidence' => []],
        ];

        $add = static function (string $eco, string $label) use (&$ecosystems): void {
            $ecosystems[$eco]['detected'] = true;
            if ($label !== '' && !in_array($label, $ecosystems[$eco]['evidence'], true)) {
                $ecosystems[$eco]['evidence'][] = $label;
            }
        };

        $plugin_rules = [
            'woocommerce' => [
                'woocommerce/' => 'WooCommerce',
            ],
            'commerce' => [
                'woocommerce/'              => 'WooCommerce',
                'easy-digital-downloads/'   => 'Easy Digital Downloads',
                'surecart/'                 => 'SureCart',
                'wp-e-commerce/'            => 'WP eCommerce',
                'fluent-cart/'              => 'FluentCart',
                'wp-easycart/'              => 'WP EasyCart',
                'give/'                     => 'GiveWP',
            ],
            'membership' => [
                'memberpress/'               => 'MemberPress',
                'paid-memberships-pro/'      => 'Paid Memberships Pro',
                'restrict-content-pro/'      => 'Restrict Content Pro',
                'armember/'                  => 'ARMember',
                'ultimate-member/'           => 'Ultimate Member',
                's2member/'                  => 's2Member',
                'buddypress/'                => 'BuddyPress',
                'buddyboss-platform/'        => 'BuddyBoss Platform',
                'bbpress/'                   => 'bbPress',
                'woocommerce-memberships/'   => 'WooCommerce Memberships',
                'paid-member-subscriptions/' => 'Paid Member Subscriptions',
            ],
            'lms' => [
                'sfwd-lms/'                                  => 'LearnDash LMS',
                'lifterlms/'                                 => 'LifterLMS',
                'tutor/'                                     => 'Tutor LMS',
                'learnpress/'                                => 'LearnPress',
                'masterstudy-lms-learning-management-system/' => 'MasterStudy LMS',
                'sensei-lms/'                                => 'Sensei LMS',
            ],
            'forms' => [
                'contact-form-7/'   => 'Contact Form 7',
                'wpforms/'          => 'WPForms',
                'wpforms-lite/'     => 'WPForms Lite',
                'gravityforms/'     => 'Gravity Forms',
                'fluentform/'       => 'Fluent Forms',
                'formidable/'       => 'Formidable Forms',
                'ninja-forms/'      => 'Ninja Forms',
                'forminator/'       => 'Forminator',
                'ws-form/'          => 'WS Form',
                'happyforms/'       => 'HappyForms',
                'everest-forms/'    => 'Everest Forms',
                'elementor-pro/'    => 'Elementor Pro Forms',
            ],
            'builder' => [
                'elementor/'                  => 'Elementor',
                'elementor-pro/'              => 'Elementor Pro',
                'beaver-builder-lite-version/' => 'Beaver Builder',
                'bb-plugin/'                  => 'Beaver Builder Pro',
                'oxygen/'                     => 'Oxygen Builder',
                'bricks/'                     => 'Bricks Builder',
                'breakdance/'                 => 'Breakdance',
                'divi-builder/'               => 'Divi Builder',
                'js_composer/'                => 'WPBakery Page Builder',
                'visualcomposer/'             => 'Visual Composer',
                'coming-soon/'                => 'SeedProd',
                'seedprod-coming-soon-pro/'   => 'SeedProd Pro',
                'brizy/'                      => 'Brizy Builder',
                'thrive-visual-editor/'       => 'Thrive Architect',
                'siteorigin-panels/'          => 'SiteOrigin Page Builder',
                'generateblocks/'             => 'GenerateBlocks',
                'kadence-blocks/'             => 'Kadence Blocks',
                'ultimate-addons-for-gutenberg/' => 'Spectra',
                'fusion-builder/'             => 'Avada Fusion Builder',
            ],
            'graphql' => [
                'wp-graphql/' => 'WPGraphQL',
            ],
            'jetpack' => [
                'jetpack/' => 'Jetpack',
            ],
            'central_management' => [
                'worker/'       => 'ManageWP Worker',
                'mainwp-child/' => 'MainWP Child',
                'iwp-client/'   => 'InfiniteWP Client',
            ],
        ];

        foreach ($active_plugins as $plugin_file) {
            foreach ($plugin_rules as $eco => $patterns) {
                foreach ($patterns as $prefix => $label) {
                    if (
                        class_exists(\WebCareProScanner\Core\CompiledStackManifest::class)
                        && method_exists(\WebCareProScanner\Core\CompiledStackManifest::class, 'plugin_matches_pattern')
                        && \WebCareProScanner\Core\CompiledStackManifest::plugin_matches_pattern((string) $plugin_file, (string) $prefix)
                    ) {
                        $add($eco, $label);
                    }
                }
            }
        }

        // Runtime symbol detection (covers manual loading, unit tests, mu-plugins, and non-standard plugin dirs)
        if (class_exists('WooCommerce')) {
            $add('woocommerce', 'WooCommerce');
            $add('commerce', 'WooCommerce');
        }
        if (class_exists('Easy_Digital_Downloads')) {
            $add('commerce', 'Easy Digital Downloads');
        }
        if (class_exists('\\SureCart\\SureCart') || defined('SURECART_PLUGIN_FILE')) {
            $add('commerce', 'SureCart');
        }
        if (defined('FLUENTCART_VERSION') || class_exists('\\FluentCart\\App\\App')) {
            $add('commerce', 'FluentCart');
        }
        if (class_exists('MeprAppCtrl') || defined('PMPRO_VERSION') || class_exists('Restrict_Content_Pro') || class_exists('UM')) {
            $add('membership', 'Membership Platform');
        }
        if (class_exists('LearnDash_Settings_Section') || class_exists('LifterLMS') || defined('TUTOR_VERSION')) {
            $add('lms', 'LMS Platform');
        }
        if (
            defined('WPCF7_VERSION') || class_exists('WPCF7')
            || defined('WPFORMS_VERSION') || class_exists('WPForms')
            || defined('FLUENTFORM_VERSION')
            || class_exists('GFForms') || class_exists('Ninja_Forms') || class_exists('FrmAppController')
            || defined('ELEMENTOR_PRO_VERSION')
        ) {
            $add('forms', 'Active Forms Plugin');
        }
        if (
            defined('ELEMENTOR_VERSION') || defined('ET_BUILDER_VERSION')
            || defined('FL_BUILDER_VERSION') || defined('BRICKS_VERSION')
            || defined('BREAKDANCE_VERSION') || defined('CT_VERSION')
            || defined('WPB_VC_VERSION') || defined('VCV_VERSION')
            || defined('GENERATEBLOCKS_VERSION') || defined('KADENCE_BLOCKS_VERSION')
            || defined('UAGB_VER') || defined('FUSION_BUILDER_VERSION')
        ) {
            $add('builder', 'Visual Page Builder');
        }
        foreach (['divi' => 'Divi Theme', 'extra' => 'Extra Theme', 'bricks' => 'Bricks Builder Theme', 'avada' => 'Avada Theme'] as $b_slug => $b_label) {
            if ($theme_slug === $b_slug || $parent_slug === $b_slug || str_starts_with($theme_slug, $b_slug . '-') || str_starts_with($parent_slug, $b_slug . '-')) {
                $add('builder', $b_label);
            }
        }
        if (class_exists('WPGraphQL') || defined('WPGRAPHQL_VERSION')) {
            $add('graphql', 'WPGraphQL');
        }
        $jetpack_verified = false;
        if (class_exists('Jetpack') || class_exists('Automattic\\Jetpack\\Connection\\Manager')) {
            $add('jetpack', 'Jetpack');
        }
        if (function_exists('get_option')) {
            $jp_priv = get_option('jetpack_private_options', []);
            if (is_array($jp_priv) && !empty($jp_priv['blog_token']) && is_string($jp_priv['blog_token'])) {
                $add('jetpack', 'Jetpack Connected');
                $jetpack_verified = true;
            }
        }
        if (class_exists('MMB_Core') || defined('MMB_WORKER_VERSION')) {
            $add('central_management', 'ManageWP Worker');
        }
        if (class_exists('MainWP_Child') || defined('MAINWP_CHILD_PLUGIN_DIR')) {
            $add('central_management', 'MainWP Child');
        }
        if (class_exists('IWP_MMB_Core') || defined('IWP_MMB_USER_AGENT')) {
            $add('central_management', 'InfiniteWP Client');
        }

        // Affiliate detection (prefer AffiliateSecurityEngine when available without mutating options)
        if (class_exists(AffiliateSecurityEngine::class)) {
            $aff = AffiliateSecurityEngine::get_detected_ecosystem();
            if (!empty($aff['is_active'])) {
                $labels = array_merge((array) ($aff['plugins'] ?? []), (array) ($aff['themes'] ?? []));
                $add('affiliate', !empty($labels) ? implode(', ', array_slice($labels, 0, 3)) : 'Affiliate Suite');
            }
        } else {
            foreach ($active_plugins as $plugin_file) {
                if (
                    is_string($plugin_file)
                    && class_exists(\WebCareProScanner\Core\CompiledStackManifest::class)
                    && method_exists(\WebCareProScanner\Core\CompiledStackManifest::class, 'matches_affiliate_plugin_slug')
                    && \WebCareProScanner\Core\CompiledStackManifest::matches_affiliate_plugin_slug($plugin_file)
                ) {
                    $add('affiliate', 'Affiliate Plugin');
                    break;
                }
            }
            if (!$ecosystems['affiliate']['detected'] && $theme_name !== '' && preg_match('/(?:affiliate|rehub|couponxl|kupon)/i', $theme_name)) {
                $add('affiliate', 'Affiliate Theme');
            }
        }

        // Merge learned 50K CAF behavioral ecosystem classifications from CompiledStackManifest
        // (Guard method_exists for in-place plugin updates where an older CompiledStackManifest is still in memory)
        $learned_ecosystems = [];
        if (
            class_exists(\WebCareProScanner\Core\CompiledStackManifest::class)
            && method_exists(\WebCareProScanner\Core\CompiledStackManifest::class, 'get_caf_contracts')
        ) {
            $caf_contracts = \WebCareProScanner\Core\CompiledStackManifest::get_caf_contracts();
            if (!empty($caf_contracts['learned_ecosystems']) && is_array($caf_contracts['learned_ecosystems'])) {
                $learned_ecosystems = array_keys($caf_contracts['learned_ecosystems']);
            }
        } elseif (
            class_exists(\WebCareProScanner\Firewall\CAF\BehaviorPackReader::class)
            && method_exists(\WebCareProScanner\Firewall\CAF\BehaviorPackReader::class, 'lookupMany')
            && method_exists(\WebCareProScanner\Firewall\CAF\BehaviorPackReader::class, 'decodeEcosystemMask')
        ) {
            $canon_ids = [];
            foreach ($active_plugins as $plugin_file) {
                if (is_string($plugin_file) && $plugin_file !== '') {
                    $slug = dirname($plugin_file);
                    $slug = ($slug === '.' || $slug === '') ? basename($plugin_file, '.php') : $slug;
                    $canon_ids[] = 'plugin:' . strtolower($slug);
                }
            }
            if (!empty($theme_slug)) {
                $canon_ids[] = 'theme:' . strtolower((string) $theme_slug);
            }
            if (!empty($parent_slug)) {
                $canon_ids[] = 'theme:' . strtolower((string) $parent_slug);
            }
            foreach (\WebCareProScanner\Firewall\CAF\BehaviorPackReader::lookupMany(array_unique($canon_ids)) as $entry) {
                $mask = (int) ($entry['m'] ?? 0);
                if ($mask > 0) {
                    foreach (\WebCareProScanner\Firewall\CAF\BehaviorPackReader::decodeEcosystemMask($mask) as $eco_tag) {
                        $learned_ecosystems[] = $eco_tag;
                    }
                }
            }
        }
        if (!empty($learned_ecosystems)) {
            $map = [
                'page_builder'   => 'builder',
                'commerce'       => 'commerce',
                'forms'          => 'forms',
                'lms_membership' => 'lms',
            ];
            foreach (array_unique($learned_ecosystems) as $eco_key) {
                if (isset($map[$eco_key])) {
                    $add($map[$eco_key], '50K Behavioral Pack (' . $eco_key . ')');
                }
            }
        }

        return [
            'ecosystems'       => $ecosystems,
            'jetpack_verified' => $jetpack_verified,
            'active_plugins'   => $active_plugins,
        ];
    }

    /**
     * Static rule specifications keyed by canonical SettingsManager setting key.
     *
     * @return array<int, array<string, mixed>>
     */
    public static function get_rule_definitions(?array $stack = null): array {
        $stack = $stack ?? self::detect_stack();
        $ecosystems = $stack['ecosystems'] ?? [];
        $jetpack_verified = !empty($stack['jetpack_verified']);

        $defs = [
            [
                'id'                        => 'SMART-ECOMMERCE-SHIELD',
                'setting_key'               => 'waf_ecommerce_safe_mode',
                'rule_class'                => SmartRuleClass::ScopedCompatibilityExemption->value,
                'title'                     => 'E-Commerce, Membership & Payment Webhook Shield',
                'badge'                     => 'COMMERCE & LMS',
                'description'               => 'Protects carts, checkouts, customer portals, LMS courses, and verified payment webhooks from false positives.',
                'requires_ecosystems'       => ['commerce', 'membership', 'lms'],
                'auto_enable_when_detected' => true,
                'strict_opt_in'             => false,
                'threshold_keys'            => [],
            ],
            [
                'id'                        => 'SMART-WOO-CARDING',
                'setting_key'               => 'waf_woo_carding_protection',
                'rule_class'                => SmartRuleClass::Protective->value,
                'title'                     => 'WooCommerce Carding Attack & Checkout Velocity Shield',
                'badge'                     => 'WOOCOMMERCE',
                'description'               => 'Throttles repeated card-testing failures and checkout abuse while isolating verified shoppers from bans.',
                'requires_ecosystems'       => ['woocommerce'],
                'auto_enable_when_detected' => true,
                'strict_opt_in'             => false,
                'threshold_keys'            => ['waf_woo_checkout_max_attempts', 'waf_woo_carding_lockout_duration'],
            ],
            [
                'id'                        => 'SMART-WOO-COUPON',
                'setting_key'               => 'waf_woo_coupon_protection',
                'rule_class'                => SmartRuleClass::Protective->value,
                'title'                     => 'WooCommerce Coupon Enumeration & Brute-Force Shield',
                'badge'                     => 'WOOCOMMERCE',
                'description'               => 'Stops promo code dictionary guessing across classic AJAX and WooCommerce Store API carts.',
                'requires_ecosystems'       => ['woocommerce'],
                'auto_enable_when_detected' => true,
                'strict_opt_in'             => false,
                'threshold_keys'            => ['waf_woo_coupon_max_failures', 'waf_woo_coupon_lockout_duration'],
            ],
            [
                'id'                        => 'SMART-WOO-REGISTRATION',
                'setting_key'               => 'waf_woo_registration_protection',
                'rule_class'                => SmartRuleClass::Protective->value,
                'title'                     => 'WooCommerce Customer Registration & Bot Shield',
                'badge'                     => 'WOOCOMMERCE',
                'description'               => 'Limits rapid customer signups per IP and blocks throwaway disposable email registration bots.',
                'requires_ecosystems'       => ['woocommerce'],
                'auto_enable_when_detected' => true,
                'strict_opt_in'             => false,
                'threshold_keys'            => ['waf_woo_reg_max_per_ip', 'waf_woo_reg_window_hours', 'waf_woo_reg_block_disposable_emails'],
            ],
            [
                'id'                        => 'SMART-WOO-CART-FLOOD',
                'setting_key'               => 'waf_woo_cart_flood_protection',
                'rule_class'                => SmartRuleClass::Protective->value,
                'title'                     => 'WooCommerce Cart Flooding & Inventory Hoarding Defense',
                'badge'                     => 'WOOCOMMERCE',
                'description'               => 'Caps excessive cart item quantities and automated add-to-cart floods targeting inventory locks.',
                'requires_ecosystems'       => ['woocommerce'],
                'auto_enable_when_detected' => true,
                'strict_opt_in'             => false,
                'threshold_keys'            => ['waf_woo_max_cart_items', 'waf_woo_add_to_cart_rate_limit'],
            ],
            [
                'id'                        => 'SMART-WOO-SCRAPING',
                'setting_key'               => 'waf_woo_scraping_protection',
                'rule_class'                => SmartRuleClass::Protective->value,
                'title'                     => 'WooCommerce Catalog & Price Scraping Mitigation',
                'badge'                     => 'WOOCOMMERCE',
                'description'               => 'Challenges aggressive pricing/SKU scrapers while keeping verified SEO crawlers unaffected.',
                'requires_ecosystems'       => ['woocommerce'],
                'auto_enable_when_detected' => true,
                'strict_opt_in'             => false,
                'threshold_keys'            => ['waf_woo_scraping_max_requests', 'waf_woo_scraping_lockout_duration'],
            ],
            [
                'id'                        => 'SMART-CHECKOUT-SKIMMER',
                'setting_key'               => 'waf_nextgen_checkout_skimmer_enabled',
                'rule_class'                => SmartRuleClass::Protective->value,
                'title'                     => 'Checkout Magecart & Skimmer CSP Sentinel',
                'badge'                     => 'COMMERCE',
                'description'               => 'Monitors checkout scripts and enforces checkout CSP reporting to detect unauthorized payment skimmers.',
                'requires_ecosystems'       => ['commerce'],
                'auto_enable_when_detected' => true,
                'strict_opt_in'             => false,
                'threshold_keys'            => ['waf_nextgen_checkout_csp_mode'],
            ],
            [
                'id'                        => 'SMART-FORMS-SAFE-MODE',
                'setting_key'               => 'waf_forms_safe_mode',
                'rule_class'                => SmartRuleClass::ScopedCompatibilityExemption->value,
                'title'                     => 'Smart Form Plugin Shield & False-Positive Immunity',
                'badge'                     => 'FORMS',
                'description'               => 'Normalizes message fields and protects legitimate AJAX/REST form submissions from false positives.',
                'requires_ecosystems'       => ['forms'],
                'auto_enable_when_detected' => true,
                'strict_opt_in'             => false,
                'threshold_keys'            => [],
            ],
            [
                'id'                        => 'SMART-FORMS-ANTISPAM',
                'setting_key'               => 'form_spam_protection_enabled',
                'rule_class'                => SmartRuleClass::Protective->value,
                'title'                     => 'Smart Form Armor & Anti-Bot Defense',
                'badge'                     => 'FORMS',
                'description'               => 'Stops headless bots, rapid flood submissions, and honeypot traps on active form plugins.',
                'requires_ecosystems'       => ['forms'],
                'auto_enable_when_detected' => true,
                'strict_opt_in'             => false,
                'threshold_keys'            => ['form_honeypot_enabled', 'form_speed_gate_enabled'],
            ],
            [
                'id'                        => 'SMART-AFFILIATE-SHIELD',
                'setting_key'               => 'waf_affiliate_shield_enabled',
                'rule_class'                => SmartRuleClass::Protective->value,
                'title'                     => 'Affiliate Ecosystem Shield & Click-Fraud Armor',
                'badge'                     => 'RULE #43',
                'description'               => 'Defends referral links, click velocity, registration gates, cookie-stuffing pixels, and payout endpoints.',
                'requires_ecosystems'       => ['affiliate'],
                'auto_enable_when_detected' => true,
                'strict_opt_in'             => false,
                'threshold_keys'            => ['waf_affiliate_max_clicks_min', 'waf_affiliate_enum_max_ids_min'],
            ],
            [
                'id'                        => 'SMART-PAGE-BUILDERS',
                'setting_key'               => 'waf_allow_page_builders',
                'rule_class'                => SmartRuleClass::ScopedCompatibilityExemption->value,
                'title'                     => 'Visual Page Builders & In-Admin Editor Smart Pass',
                'badge'                     => 'BUILDER',
                'description'               => 'Exempts authenticated editor layout saves on active visual builders from HTML/CSS WAF false positives.',
                'requires_ecosystems'       => ['builder'],
                'auto_enable_when_detected' => true,
                'strict_opt_in'             => false,
                'threshold_keys'            => [],
            ],
            [
                'id'                        => 'SMART-GRAPHQL-SHIELD',
                'setting_key'               => 'waf_nextgen_modern_api_enabled',
                'rule_class'                => SmartRuleClass::Protective->value,
                'title'                     => 'GraphQL, Headless & Interactivity API Shield',
                'badge'                     => 'GRAPHQL',
                'description'               => 'Blocks unauthenticated GraphQL introspection, nested AST depth amplification, and alias flooding.',
                'requires_ecosystems'       => ['graphql'],
                'auto_enable_when_detected' => true,
                'strict_opt_in'             => false,
                'threshold_keys'            => ['waf_nextgen_graphql_block_introspection', 'waf_nextgen_graphql_max_depth', 'waf_nextgen_graphql_max_batch'],
            ],
            [
                'id'                        => 'SMART-JETPACK-XMLRPC',
                'setting_key'               => 'waf_allow_jetpack_xmlrpc',
                'rule_class'                => SmartRuleClass::ScopedCompatibilityExemption->value,
                'title'                     => 'Jetpack by WordPress Cryptographic XML-RPC Pass',
                'badge'                     => 'JETPACK',
                'description'               => 'Permits Automattic Jetpack requests to xmlrpc.php after CIDR and Jetpack HMAC signature verification.',
                'requires_ecosystems'       => ['jetpack'],
                'auto_enable_when_detected' => $jetpack_verified,
                'strict_opt_in'             => !$jetpack_verified,
                'threshold_keys'            => [],
            ],
            [
                'id'                        => 'SMART-CENTRAL-MGMT',
                'setting_key'               => 'waf_allow_central_management',
                'rule_class'                => SmartRuleClass::ScopedCompatibilityExemption->value,
                'title'                     => 'Central Management Worker Pass (ManageWP, MainWP, InfiniteWP)',
                'badge'                     => 'CENTRAL OPT-IN',
                'description'               => 'Optional opt-in pass for cryptographically verified remote worker handshakes. Remains disabled until explicitly approved.',
                'requires_ecosystems'       => ['central_management'],
                'auto_enable_when_detected' => false,
                'strict_opt_in'             => true,
                'threshold_keys'            => [],
            ],
        ];

        return array_map(static function (array $def) use ($ecosystems): array {
            $detected = false;
            $evidence = [];
            foreach ($def['requires_ecosystems'] as $eco_key) {
                if (!empty($ecosystems[$eco_key]['detected'])) {
                    $detected = true;
                    foreach ((array) ($ecosystems[$eco_key]['evidence'] ?? []) as $label) {
                        if (!in_array($label, $evidence, true)) {
                            $evidence[] = $label;
                        }
                    }
                }
            }
            $def['detected'] = $detected;
            $def['evidence'] = $evidence;
            return $def;
        }, $defs);
    }

    /**
     * Synchronize default activation state with newly detected ecosystems while honoring explicit opt-outs,
     * and revoke stale compatibility exemptions when a previously active ecosystem is deactivated.
     *
     * @param bool $persist
     * @param array<string, mixed>|null $settings
     * @return array<string, mixed> Updated settings snapshot
     */
    public static function sync_detected_defaults(bool $persist = true, ?array $settings = null): array {
        if (self::$syncing_internal) {
            return $settings ?? SettingsManager::get_settings();
        }

        $settings = $settings ?? SettingsManager::get_settings();
        $stack    = self::detect_stack();
        $defs     = self::get_rule_definitions($stack);

        $optouts       = function_exists('get_option') ? (array) get_option(self::OPTION_OPTOUTS, []) : [];
        $prev_detected = function_exists('get_option') ? (array) get_option(self::OPTION_DETECTED_ECOSYSTEMS, []) : [];

        // Keep legacy AffiliateSecurityEngine opt-out option synchronized bidirectionally
        if (class_exists(AffiliateSecurityEngine::class) && function_exists('get_option')) {
            if (get_option(AffiliateSecurityEngine::OPTION_USER_DISABLED, false)) {
                $optouts['waf_affiliate_shield_enabled'] = true;
            }
        }

        $changes          = [];
        $current_detected = [];
        $optouts_dirty    = false;

        foreach ($defs as $def) {
            $key      = (string) $def['setting_key'];
            $detected = !empty($def['detected']);

            if ($detected) {
                $current_detected[$key] = true;

                if (!empty($def['auto_enable_when_detected']) && empty($def['strict_opt_in'])) {
                    $is_opted_out = !empty($optouts[$key]);
                    if (!$is_opted_out && empty($settings[$key])) {
                        $settings[$key] = true;
                        $changes[$key]  = true;
                    }
                }
            } else {
                // Zero-waste affiliate shutdown even without transition history
                if ($key === 'waf_affiliate_shield_enabled' && !empty($settings[$key])) {
                    $settings[$key] = false;
                    $changes[$key]  = false;
                }

                // Transition: previously detected -> now uninstalled/deactivated => revoke stale exemption
                if (
                    !empty($prev_detected[$key])
                    && $def['rule_class'] === SmartRuleClass::ScopedCompatibilityExemption->value
                    && !empty($settings[$key])
                ) {
                    $settings[$key] = false;
                    $changes[$key]  = false;
                }

                // Clear remembered opt-out if ecosystem was completely removed so fresh re-install starts clean
                if (!empty($prev_detected[$key]) && isset($optouts[$key])) {
                    unset($optouts[$key]);
                    $optouts_dirty = true;
                }
            }
        }

        if ($persist && function_exists('update_option')) {
            if ($optouts_dirty) {
                update_option(self::OPTION_OPTOUTS, $optouts, false);
            }
            if ($current_detected !== $prev_detected) {
                update_option(self::OPTION_DETECTED_ECOSYSTEMS, $current_detected, false);
            }
        }

        if ($persist && !empty($changes)) {
            self::$syncing_internal = true;
            try {
                SettingsManager::save_settings($changes, false);

                $waf_settings = get_option('webcareproscan_waf_settings', []);
                if (!is_array($waf_settings)) {
                    $waf_settings = [];
                }
                foreach ($changes as $k => $v) {
                    $waf_settings[$k] = $v;
                }
                update_option('webcareproscan_waf_settings', $waf_settings, false);
            } finally {
                self::$syncing_internal = false;
            }
        }

        return $settings;
    }

    /**
     * Record explicit admin opt-outs or re-enables for detected Smart Rules.
     *
     * @param array<string, mixed> $input Explicitly submitted settings keys only.
     */
    public static function record_optout_changes(array $input, ?array $stack = null): void {
        if (self::$syncing_internal || empty($input) || !function_exists('get_option')) {
            return;
        }

        $defs    = self::get_rule_definitions($stack);
        $by_key  = [];
        foreach ($defs as $def) {
            $by_key[$def['setting_key']] = $def;
        }

        $optouts = (array) get_option(self::OPTION_OPTOUTS, []);
        $dirty   = false;

        foreach ($input as $key => $val) {
            if (!is_string($key) || !isset($by_key[$key])) {
                continue;
            }
            $def = $by_key[$key];
            if (empty($def['detected']) || empty($def['auto_enable_when_detected']) || !empty($def['strict_opt_in'])) {
                continue;
            }

            if (empty($val)) {
                if (empty($optouts[$key])) {
                    $optouts[$key] = true;
                    $dirty = true;
                }
                if ($key === 'waf_affiliate_shield_enabled' && class_exists(AffiliateSecurityEngine::class)) {
                    update_option(AffiliateSecurityEngine::OPTION_USER_DISABLED, true, false);
                }
            } else {
                if (isset($optouts[$key])) {
                    unset($optouts[$key]);
                    $dirty = true;
                }
                if ($key === 'waf_affiliate_shield_enabled' && class_exists(AffiliateSecurityEngine::class)) {
                    delete_option(AffiliateSecurityEngine::OPTION_USER_DISABLED);
                }
            }
        }

        if ($dirty && function_exists('update_option')) {
            update_option(self::OPTION_OPTOUTS, $optouts, false);
        }
    }

    /**
     * Build the UI & API payload containing ONLY detected Smart Rules, cleanly separated
     * from Optional Operational controls (waf_allow_uptime_monitors) and Universal Core rules.
     *
     * @param array<string, mixed>|null $settings
     * @return array<string, mixed>
     */
    public static function get_ui_payload(?array $settings = null): array {
        $synced_settings = self::sync_detected_defaults(true, $settings);
        $stack           = self::detect_stack();
        $defs            = self::get_rule_definitions($stack);
        $optouts         = function_exists('get_option') ? (array) get_option(self::OPTION_OPTOUTS, []) : [];

        $detected_rules = [];
        foreach ($defs as $def) {
            if (empty($def['detected'])) {
                continue;
            }
            $key = (string) $def['setting_key'];
            $detected_rules[] = [
                'id'                  => $def['id'],
                'setting_key'         => $key,
                'rule_class'          => $def['rule_class'],
                'title'               => $def['title'],
                'badge'               => $def['badge'],
                'description'         => $def['description'],
                'requires_ecosystems' => $def['requires_ecosystems'],
                'evidence'            => $def['evidence'],
                'enabled'             => !empty($synced_settings[$key]),
                'auto_enabled'        => !empty($def['auto_enable_when_detected']) && empty($def['strict_opt_in']),
                'strict_opt_in'       => !empty($def['strict_opt_in']),
                'opted_out'           => !empty($optouts[$key]),
                'threshold_keys'      => $def['threshold_keys'],
            ];
        }

        return [
            'detected_rules'         => $detected_rules,
            'ecosystems'             => $stack['ecosystems'],
            'jetpack_verified'       => !empty($stack['jetpack_verified']),
            'operational_rules'      => ['waf_allow_uptime_monitors'],
            'universal_core_count'   => count(self::UNIVERSAL_CORE_SUMMARY),
            'universal_core_summary' => self::UNIVERSAL_CORE_SUMMARY,
            'empty_state_message'    => (function_exists('did_action') && did_action('init'))
                ? __('No stack-specific rules required — universal core shield active.', 'webcare-pro-security')
                : 'No stack-specific rules required — universal core shield active.',
        ];
    }
}
