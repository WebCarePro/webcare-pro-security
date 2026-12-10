<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall\CAF;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * ConflictAvoidanceEngine
 *
 * Evaluates active components within a StackSnapshot and synthesizes deterministic,
 * context-bound exemptions for high-friction plugins (WooCommerce, Elementor, Divi, Forms, FluentCRM).
 *
 * @package WebCareProScanner\Firewall\CAF
 * @author  Mir Alamin (WebCare Pro)
 */
final class ConflictAvoidanceEngine {

	/**
	 * Build scoped parameter and route exemptions for the detected stack.
	 *
	 * @param StackSnapshot $snapshot
	 * @return array<string, mixed>
	 */
	public function get_exemptions_for_stack( StackSnapshot $snapshot ): array {
		$exemptions = [
			'woocommerce_ajax_actions'     => [],
			'community_forum_ajax_actions' => [],
			'editor_exempt_actions'        => [],
			'form_submit_routes'           => [],
			'rest_exempt_namespaces'       => [],
			'scoped_rules'                 => [],
		];

		$active_slugs = array_keys( $snapshot->active_plugins );

		// 1. WooCommerce safe-pass rules
		if ( in_array( 'woocommerce', $active_slugs, true ) || in_array( 'woocommerce', $snapshot->detected_ecosystems, true ) ) {
			$exemptions['woocommerce_ajax_actions'] = [
				'update_order_review',
				'checkout',
				'add_to_cart',
				'get_refreshed_fragments',
				'ppc-sdk-v6-client-token',
				'ppc_create_order',
				'ppc_approve_order',
				'wc_stripe_create_order',
			];

			$exemptions['scoped_rules'][] = [
				'context'     => 'woocommerce',
				'route'       => '/?wc-ajax=',
				'description' => 'Exempt WooCommerce cart and checkout AJAX endpoints from generic serialized payload flags with JSON error formatting.',
			];
		}

		// 2. Elementor & Elementor Pro
		if ( in_array( 'elementor', $active_slugs, true ) || in_array( 'elementor-pro', $active_slugs, true ) || in_array( 'elementor', $snapshot->detected_ecosystems, true ) ) {
			$exemptions['editor_exempt_actions'][] = 'elementor_ajax';
			$exemptions['rest_exempt_namespaces'][] = 'elementor/v1';

			$exemptions['scoped_rules'][] = [
				'context'     => 'elementor',
				'route'       => 'action=elementor_ajax',
				'capability'  => 'edit_posts',
				'description' => 'Exempt authenticated editor AJAX saves and style schemas from generic CSS/SVG inline regex triggers.',
			];
		}

		// 3. Divi Builder / Divi Theme
		if ( in_array( 'divi-builder', $active_slugs, true ) || ( isset( $snapshot->active_themes['active']['slug'] ) && strtolower( (string) $snapshot->active_themes['active']['slug'] ) === 'divi' ) || in_array( 'divi', $snapshot->detected_ecosystems, true ) ) {
			$exemptions['editor_exempt_actions'][] = 'et_fb_ajax_save';
			$exemptions['editor_exempt_actions'][] = 'et_fb_retrieve_builder_data';

			$exemptions['scoped_rules'][] = [
				'context'     => 'divi',
				'route'       => 'action=et_fb_ajax_save',
				'capability'  => 'edit_posts',
				'description' => 'Exempt Divi front-end visual builder saves and shortcode attributes for authenticated editors.',
			];
		}

		// 4. Form Plugins (Gravity Forms, WPForms, Contact Form 7, Fluent Forms)
		$form_plugins = [
			'gravityforms'   => 'wp-json/gf/v2/forms/',
			'wpforms-lite'   => 'action=wpforms_submit',
			'wpforms'        => 'action=wpforms_submit',
			'contact-form-7' => 'wp-json/contact-form-7/v1/contact-forms/',
			'fluentform'     => 'action=fluentform_submit',
		];

		foreach ( $form_plugins as $plugin_slug => $target_endpoint ) {
			if ( in_array( $plugin_slug, $active_slugs, true ) ) {
				$exemptions['form_submit_routes'][] = [
					'plugin'   => $plugin_slug,
					'endpoint' => $target_endpoint,
				];
			}
		}

		// 5. FluentCRM
		if ( in_array( 'fluent-crm', $active_slugs, true ) ) {
			$exemptions['rest_exempt_namespaces'][] = 'fluent-crm/v2';
			$exemptions['scoped_rules'][] = [
				'context'     => 'fluentcrm',
				'route'       => '/wp-json/fluent-crm/',
				'capability'  => 'manage_options',
				'description' => 'Exempt email campaign HTML bodies from generic XSS filters for verified administrative users.',
			];
		}

		// 6. Transactional Email & SMTP Senders (Post SMTP, WP Mail SMTP, FluentSMTP, Easy WP SMTP, SureMails)
		if ( in_array( 'email_smtp', $snapshot->detected_ecosystems, true ) || ! empty( array_intersect( $active_slugs, [ 'post-smtp', 'wp-mail-smtp', 'wp-mail-smtp-pro', 'fluent-smtp', 'easy-wp-smtp', 'smtp-mailer', 'suremails' ] ) ) ) {
			$exemptions['rest_exempt_namespaces'][] = 'post-smtp/v1';
			$exemptions['rest_exempt_namespaces'][] = 'wp-mail-smtp/v1';
			$exemptions['rest_exempt_namespaces'][] = 'fluent-smtp/v1';

			$exemptions['scoped_rules'][] = [
				'context'     => 'email_smtp',
				'route'       => 'action=post_smtp_test,action=post_smtp_send_test_email,action=wp_mail_smtp_test,action=fluent_smtp_test_email',
				'capability'  => 'manage_options',
				'description' => 'Exempt authenticated transactional email tests, diagnostic transcripts, and OAuth authorization callbacks from WAF rate limits.',
			];
		}

		// 7. Community & Discussion Forums (bbPress, BuddyPress, BuddyBoss, wpForo, Asgaros Forum, Simple:Press)
		$has_forum = in_array( 'community_forum', $snapshot->detected_ecosystems, true )
			|| ! empty( array_intersect( $active_slugs, [ 'bbpress', 'buddypress', 'buddyboss-platform', 'wpforo', 'asgaros-forum', 'forumwp', 'simple-press' ] ) );

		if ( $has_forum ) {
			$exemptions['community_forum_ajax_actions'] = [
				'bbp_new_topic',
				'bbp_new_reply',
				'bbp_quote_reply',
				'bbp_toggle_topic_favorite',
				'bbp_toggle_topic_subscription',
				'wpforo_submit',
				'wpforo_verify_turnstile',
				'wpforo_react',
				'wpforo_vote',
				'asgarosforum_add_post',
				'asgarosforum_edit_post',
				'messages_send_message',
				'post_update',
			];

			$exemptions['rest_exempt_namespaces'][] = 'wpforo/v1';
			$exemptions['rest_exempt_namespaces'][] = 'buddyboss/v1';
			$exemptions['rest_exempt_namespaces'][] = 'buddypress/v1';

			$exemptions['scoped_rules'][] = [
				'context'     => 'community_forum',
				'route'       => 'action=bbp_new_reply,action=bbp_new_topic,action=wpforo_submit,action=asgarosforum_add_post',
				'capability'  => 'read',
				'description' => 'Exempt authenticated member forum discussions, quotes, and BBCode payloads from generic XSS/SQLi false-positive filters.',
			];
		}

		// 8. Data-Driven 50K Learned Behavioral Contracts (WCPCAF1 offline pack + WCPPKG1 TLV 0x03)
		$learned_contracts = (
			class_exists(\WebCareProScanner\Core\CompiledStackManifest::class)
			&& method_exists(\WebCareProScanner\Core\CompiledStackManifest::class, 'get_caf_contracts')
		)
			? \WebCareProScanner\Core\CompiledStackManifest::get_caf_contracts()
			: [];
		if (empty($learned_contracts) && class_exists(BehaviorPackReader::class) && method_exists(BehaviorPackReader::class, 'lookupMany')) {
			$canon_ids = [];
			foreach ($active_slugs as $plug_slug) {
				$canon_ids[] = 'plugin:' . strtolower((string) $plug_slug);
			}
			foreach (['active', 'parent'] as $tk) {
				if (!empty($snapshot->active_themes[$tk]['slug'])) {
					$canon_ids[] = 'theme:' . strtolower((string) $snapshot->active_themes[$tk]['slug']);
				}
			}
			$pack_items = BehaviorPackReader::lookupMany($canon_ids);
			if (!empty($pack_items)) {
				$learned_contracts = [
					'builder_ajax'   => [],
					'builder_rest'   => [],
					'wc_ajax'        => [],
					'webhook_routes' => [],
				];
				foreach ($pack_items as $canon_id => $item) {
					foreach ((array) ($item['r'] ?? []) as $r) {
						if (!is_array($r) || empty($r['r'])) {
							continue;
						}
						$rk = strtolower((string) $r['r']);
						$kind = (string) ($r['k'] ?? 'ajax_priv');
						$spec = ['pkg' => $canon_id, 'caps' => (array) ($r['c'] ?? []), 'flags' => (int) ($r['f'] ?? 0)];
						if ($kind === 'wc_ajax') {
							$learned_contracts['wc_ajax'][$rk] = $spec;
						} elseif ($kind === 'rest_route') {
							$learned_contracts['builder_rest'][$rk] = $spec;
						} elseif (in_array($kind, ['ajax_priv', 'admin_post_priv'], true)) {
							$learned_contracts['builder_ajax'][$rk] = $spec;
						}
					}
				}
			}
		}

		if (!empty($learned_contracts['builder_ajax']) && is_array($learned_contracts['builder_ajax'])) {
			foreach ($learned_contracts['builder_ajax'] as $act => $spec) {
				if (!in_array($act, $exemptions['editor_exempt_actions'], true)) {
					$exemptions['editor_exempt_actions'][] = (string) $act;
				}
			}
		}
		if (!empty($learned_contracts['wc_ajax']) && is_array($learned_contracts['wc_ajax'])) {
			foreach (array_keys($learned_contracts['wc_ajax']) as $wc_act) {
				if (!in_array($wc_act, $exemptions['woocommerce_ajax_actions'], true)) {
					$exemptions['woocommerce_ajax_actions'][] = (string) $wc_act;
				}
			}
		}
		if (!empty($learned_contracts['builder_rest']) && is_array($learned_contracts['builder_rest'])) {
			foreach (array_keys($learned_contracts['builder_rest']) as $rest_path) {
				$trimmed = ltrim((string) $rest_path, '/');
				$parts   = explode('/', $trimmed);
				$ns      = count($parts) >= 2 ? ($parts[0] . '/' . $parts[1]) : $trimmed;
				if ($ns !== '' && !in_array($ns, $exemptions['rest_exempt_namespaces'], true)) {
					$exemptions['rest_exempt_namespaces'][] = $ns;
				}
			}
		}
		if (!empty($learned_contracts['package_summaries']) && is_array($learned_contracts['package_summaries'])) {
			foreach ($learned_contracts['package_summaries'] as $canon_id => $meta) {
				if (!is_array($meta) || empty($meta['routes'])) {
					continue;
				}
				$exemptions['scoped_rules'][] = [
					'context'     => (string) $canon_id,
					'route'       => 'learned-50k-contracts',
					'capability'  => 'verified_nonce_and_cap',
					'description' => sprintf(
						/* translators: 1: plugin or theme canonical slug, 2: count of learned behavioral route contracts */
						__('Active component %1$s: %2$d verified capability-gated behavioral route contract(s) learned from the Project 50K offline pack.', 'webcare-pro-security'),
						(string) $canon_id,
						(int) $meta['routes']
					),
				];
			}
		}

		$exemptions['editor_exempt_actions']    = array_values(array_unique($exemptions['editor_exempt_actions']));
		$exemptions['woocommerce_ajax_actions'] = array_values(array_unique($exemptions['woocommerce_ajax_actions']));
		$exemptions['rest_exempt_namespaces']   = array_values(array_unique($exemptions['rest_exempt_namespaces']));

		return $exemptions;
	}
}
