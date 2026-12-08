<?php
declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

// Calibrated 18-axis QuorumScorer model (v0.0.1) — verified via quorum-weights.php.sig
return array (
  'version' => '0.0.1',
  'generated_at_utc' => '2026-12-08T14:55:37+00:00',
  'corpus_packages' => 6040,
  'calibration_pkgs' => 4250,
  'validation_pkgs' => 1790,
  'fp_penalty' => 25.0,
  'bias' => -2.5381,
  'weights' => 
  array (
    'superglobal_source' => 0.8788,
    'direct_code_exec_sink' => 3.0314,
    'dynamic_var_fn_invoke' => 0.0,
    'callback_exec_sink' => 0.0,
    'non_php_include_dropper' => 1.0205,
    'encoding_chain_depth' => 0.63,
    'bitwise_xor_not_invoke' => 0.6299,
    'shannon_entropy_high' => 0.0,
    'long_unbroken_literal' => 0.0,
    'high_risk_path_zone' => 4.6087,
    'js_skimmer_or_clickfix' => 1.3714,
    'stealth_sabotage_hook' => 1.0205,
    'corroborated_multi_axis' => 4.1182,
    'db_option_source_only' => -2.4282,
    'file_write_sink_only' => -3.1209,
    'wp_capability_guard' => -2.1979,
    'wp_nonce_or_sanitizer' => -2.1979,
    'vendor_or_builder_context' => -3.8109,
  ),
  'critical_threshold' => 0.75,
  'high_threshold' => 0.59,
  'medium_threshold' => 0.41,
  'clean_max_prob' => 0.008325,
  'pos_min_prob' => 0.797729,
);
