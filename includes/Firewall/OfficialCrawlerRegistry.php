<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall;

use WebCareProScanner\Firewall\FirewallEngine;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Official Crawler Registry (Pull-Only, Zero-Telemetry)
 *
 * Implements hardened pull-only background daily sync of official public JSON IP feeds:
 * - OpenAI (searchbot.json, gptbot.json)
 * - Googlebot (googlebot.json)
 * - Bingbot (bingbot.json)
 * - Applebot
 * - DuckDuckGo
 *
 * Feed Security Invariants:
 * 1. Allowlist exact HTTPS feed hosts and validate redirect destinations.
 * 2. 5s timeout, max response size 512 KB, JSON schema & CIDR/address-family validation, max 5,000 CIDRs/feed.
 * 3. Never overwrite last-known-good cache on malformed/empty/errored feeds.
 * 4. Static validated fallbacks (Anthropic, OpenAI, Googlebot, Bingbot, Applebot, DuckDuckBot).
 * 5. Strict background-only sync: never run synchronously during public frontend/firewall requests.
 *
 * Author: Mir Alamin (WebCare Pro)
 * Senior Linux SysAdmin & WordPress Security Engineer
 *
 * @package WebCareProScanner\Firewall
 */
final class OfficialCrawlerRegistry {

    public const OPTION_CACHE_KEY = 'webcareproscan_crawler_cidr_cache';
    public const CRON_HOOK        = 'webcareproscan_sync_crawler_feeds';

    private const MAX_RESPONSE_SIZE = 524288; // 512 KB
    private const HTTP_TIMEOUT       = 5;      // 5 seconds
    private const MAX_CIDRS_PER_FEED = 5000;

    /**
     * Exact allowed HTTPS feed configurations.
     * Note: Only genuine JSON feeds with exact host verification are included.
     * Crawlers without JSON feeds rely on verified static fallbacks and/or FCrDNS.
     */
    private const FEED_ENDPOINTS = [
        'googlebot' => [
            'url'          => 'https://developers.google.com/search/apis/ipranges/googlebot.json',
            'allowed_host' => 'developers.google.com',
            'json_path'    => 'prefixes',
            'format'       => 'google',
        ],
        'google-special' => [
            'url'          => 'https://developers.google.com/search/apis/ipranges/special-crawlers.json',
            'allowed_host' => 'developers.google.com',
            'json_path'    => 'prefixes',
            'format'       => 'google',
        ],
        'bingbot' => [
            'url'          => 'https://www.bing.com/toolbox/bingbot.json',
            'allowed_host' => 'www.bing.com',
            'json_path'    => 'prefixes',
            'format'       => 'bing',
        ],
        'applebot' => [
            'url'          => 'https://search.developer.apple.com/applebot.json',
            'allowed_host' => 'search.developer.apple.com',
            'json_path'    => 'prefixes',
            'format'       => 'prefixes',
        ],
        'duckduckbot' => [
            'url'          => 'https://duckduckgo.com/duckduckbot.json',
            'allowed_host' => 'duckduckgo.com',
            'json_path'    => 'prefixes',
            'format'       => 'prefixes',
        ],
        'duckassistbot' => [
            'url'          => 'https://duckduckgo.com/duckassistbot.json',
            'allowed_host' => 'duckduckgo.com',
            'json_path'    => 'prefixes',
            'format'       => 'prefixes',
        ],
        'oai-searchbot' => [
            'url'          => 'https://openai.com/searchbot.json',
            'allowed_host' => 'openai.com',
            'json_path'    => 'prefixes',
            'format'       => 'openai',
        ],
        'oai-gptbot' => [
            'url'          => 'https://openai.com/gptbot.json',
            'allowed_host' => 'openai.com',
            'json_path'    => 'prefixes',
            'format'       => 'openai',
        ],
        'perplexitybot' => [
            'url'          => 'https://www.perplexity.ai/perplexitybot.json',
            'allowed_host' => 'www.perplexity.ai',
            'json_path'    => 'prefixes',
            'format'       => 'prefixes',
        ],
        'mojeekbot' => [
            'url'          => 'https://www.mojeek.com/mojeekbot.json',
            'allowed_host' => 'www.mojeek.com',
            'json_path'    => 'prefixes',
            'format'       => 'prefixes',
        ],
    ];

    /**
     * AI foundation-model training scraper keys (governed by waf_block_ai_scrapers / waf_ai_throttle_training_scrapers,
     * never unconditionally exempted as search engines).
     */
    private const AI_TRAINING_BOT_KEYS = [
        'oai-gptbot',
        'claudebot',
        'applebot-extended',
        'google-extended',
        'meta-externalagent',
    ];

    /**
     * AI search citation & answer-engine bot keys (governed by waf_ai_allow_search_citations).
     */
    private const AI_CITATION_BOT_KEYS = [
        'oai-searchbot',
        'claude-searchbot',
        'perplexitybot',
        'duckassistbot',
    ];

    /**
     * Validated Static Fallback CIDR ranges.
     * Guaranteed safe fallback even during network, DNS, or feed outages.
     */
    private const STATIC_FALLBACK_CIDRS = [
        'googlebot' => [
            '66.249.64.0/19',
            '64.233.160.0/19',
            '72.14.192.0/18',
            '209.85.128.0/17',
            '108.177.8.0/21',
            '216.58.192.0/19',
            '34.22.85.0/27',
            '35.247.243.240/28',
            '192.178.4.0/22',
            '2001:4860::/32',
            '2404:6800::/32',
            '2a00:1450::/32',
            '2c0f:fb50::/32',
        ],
        'google-special' => [
            '66.249.64.0/19',
            '64.233.160.0/19',
            '72.14.192.0/18',
            '209.85.128.0/17',
            '108.177.8.0/21',
            '216.58.192.0/19',
            '192.178.4.0/22',
            '142.250.32.0/24',
            '2001:4860::/32',
            '2404:6800::/32',
            '2a00:1450::/32',
        ],
        'dotbot' => [
            '216.244.64.0/19',
        ],
        'geedoshopproductfinder' => [
            '83.99.206.0/24',
        ],
        'bingbot' => [
            '157.55.39.0/24', '207.46.13.0/24', '40.77.167.0/24', '13.66.139.0/24',
            '13.66.144.0/24', '52.167.144.0/24', '13.67.10.16/28', '13.69.66.240/28',
            '13.71.172.224/28', '139.217.52.0/28', '52.130.224.112/28', '191.233.204.224/28',
            '20.36.108.32/28', '20.43.120.16/28', '40.79.131.208/28', '40.79.186.176/28',
            '52.231.148.0/28', '20.79.107.240/28', '51.105.67.0/28', '20.125.163.80/28',
            '40.77.188.0/22', '65.55.210.0/24', '199.30.24.0/23', '40.77.202.0/24',
            '40.77.139.0/25', '20.74.197.0/28', '20.15.133.160/27', '40.77.177.0/24',
            '40.77.178.0/23', '2603:1030::/32',
        ],
        'applebot' => [
            '17.166.20.0/22', '17.166.24.0/23', '17.166.150.0/23', '17.166.152.0/22',
            '17.166.192.48/28', '17.166.232.0/22', '17.166.236.0/23', '17.166.240.48/28',
            '17.166.248.48/28', '17.241.193.160/27', '17.241.200.160/27', '17.241.208.160/27',
        ],
        'duckduckbot' => [
            '4.144.148.23/32', '4.144.182.50/32', '4.144.227.142/32', '4.144.251.39/32', '4.149.142.7/32', '4.149.159.71/32',
            '4.149.159.102/32', '4.149.216.220/32', '4.150.142.218/32', '4.154.193.167/32', '4.156.30.123/32', '4.156.136.79/32',
            '4.156.154.107/32', '4.157.77.76/32', '4.172.49.103/32', '4.177.16.196/32', '4.182.10.198/32', '4.182.131.108/32',
            '4.195.133.120/32', '4.201.125.59/32', '4.201.141.71/32', '4.201.197.203/32', '4.201.206.133/32', '4.201.220.8/32',
            '4.207.220.92/32', '4.209.224.56/32', '4.213.46.14/32', '4.226.40.135/32', '4.228.76.163/32', '4.237.155.54/32',
            '4.237.244.80/32', '4.242.119.13/32', '4.246.10.252/32', '4.248.234.26/32', '4.249.216.104/32', '4.249.223.51/32',
            '4.249.238.11/32', '4.254.123.56/32', '4.255.35.121/32', '4.255.39.80/32', '13.86.35.212/32', '13.89.106.77/32',
            '13.90.178.139/32', '20.3.1.178/32', '20.3.60.212/32', '20.8.252.26/32', '20.9.114.242/32', '20.12.141.99/32',
            '20.12.249.123/32', '20.12.252.21/32', '20.13.44.19/32', '20.15.142.178/32', '20.23.88.231/32', '20.29.149.44/32',
            '20.29.154.56/32', '20.40.133.240/32', '20.40.147.172/32', '20.43.150.85/32', '20.43.150.93/32', '20.43.152.28/32',
            '20.43.172.120/32', '20.44.222.1/32', '20.49.129.236/32', '20.49.136.28/32', '20.50.48.159/32', '20.50.48.192/32',
            '20.50.49.0/32', '20.50.49.25/32', '20.50.49.40/32', '20.50.49.55/32', '20.50.49.237/32', '20.50.50.46/32',
            '20.50.50.118/32', '20.50.50.121/32', '20.50.50.123/32', '20.50.50.130/32', '20.50.50.134/32', '20.50.50.145/32',
            '20.50.50.146/32', '20.50.50.163/32', '20.50.168.91/32', '20.53.78.106/32', '20.53.78.123/32', '20.53.78.138/32',
            '20.53.78.144/32', '20.53.78.236/32', '20.53.91.2/32', '20.53.92.211/32', '20.53.134.160/32', '20.54.224.39/32',
            '20.56.197.58/32', '20.56.197.63/32', '20.59.0.65/32', '20.61.34.40/32', '20.61.142.192/32', '20.62.224.44/32',
            '20.64.185.45/32', '20.69.74.250/32', '20.69.129.205/32', '20.69.131.45/32', '20.69.138.149/32', '20.69.138.189/32',
            '20.69.144.137/32', '20.69.146.171/32', '20.69.147.21/32', '20.69.171.204/32', '20.71.12.143/32', '20.71.69.210/32',
            '20.72.197.110/32', '20.72.203.250/32', '20.72.218.29/32', '20.72.221.33/32', '20.72.221.45/32', '20.72.225.13/32',
            '20.72.242.93/32', '20.72.242.209/32', '20.73.132.240/32', '20.73.202.147/32', '20.75.144.152/32', '20.75.254.61/32',
            '20.77.146.108/32', '20.79.226.26/32', '20.79.238.198/32', '20.79.239.66/32', '20.80.114.203/32', '20.80.120.41/32',
            '20.80.129.80/32', '20.80.135.7/32', '20.80.156.88/32', '20.81.115.13/32', '20.82.24.207/32', '20.84.138.61/32',
            '20.84.219.45/32', '20.84.251.223/32', '20.85.138.75/32', '20.85.167.56/32', '20.85.187.146/32', '20.88.168.65/32',
            '20.93.28.24/32', '20.93.49.96/32', '20.99.154.113/32', '20.99.255.235/32', '20.100.136.36/32', '20.100.140.155/32',
            '20.101.17.173/32', '20.102.34.205/32', '20.109.129.162/32', '20.109.130.190/32', '20.109.241.18/32', '20.112.58.44/32',
            '20.113.3.121/32', '20.113.14.159/32', '20.115.181.187/32', '20.118.11.251/32', '20.119.127.146/32', '20.121.75.32/32',
            '20.166.171.150/32', '20.170.75.54/32', '20.175.232.228/32', '20.185.79.15/32', '20.185.79.47/32', '20.190.21.172/32',
            '20.191.44.16/32', '20.191.44.22/32', '20.191.44.119/32', '20.191.44.234/32', '20.191.45.212/32', '20.193.12.126/32',
            '20.193.24.10/32', '20.193.24.251/32', '20.193.25.197/32', '20.193.27.215/32', '20.193.45.113/32', '20.195.58.189/32',
            '20.195.108.47/32', '20.197.209.11/32', '20.197.209.27/32', '20.198.132.126/32', '20.198.152.208/32', '20.201.15.208/32',
            '20.204.228.200/32', '20.204.240.172/32', '20.204.241.148/32', '20.204.242.19/32', '20.204.242.101/32', '20.204.243.55/32',
            '20.204.246.81/32', '20.204.246.254/32', '20.207.72.11/32', '20.207.72.21/32', '20.207.72.110/32', '20.207.72.113/32',
            '20.207.97.190/32', '20.207.99.197/32', '20.207.107.181/32', '20.207.117.66/32', '20.212.90.107/32', '20.212.139.34/32',
            '20.216.200.223/32', '20.219.43.246/32', '20.219.45.67/32', '20.219.45.190/32', '20.221.10.115/32', '20.221.84.185/32',
            '20.226.133.105/32', '20.231.254.179/32', '20.232.51.46/32', '20.232.249.95/32', '20.236.40.93/32', '20.236.195.196/32',
            '20.236.198.192/32', '20.236.227.113/32', '20.236.233.23/32', '20.236.247.180/32', '20.237.1.51/32', '20.241.135.19/32',
            '20.241.147.151/32', '20.241.153.203/32', '20.241.164.5/32', '20.241.241.100/32', '20.242.133.53/32', '20.242.135.165/32',
            '20.242.211.139/32', '20.242.215.53/32', '20.242.237.240/32', '20.246.132.168/32', '20.246.225.34/32', '20.247.235.11/32',
            '20.250.51.113/32', '20.252.9.6/32', '20.252.16.193/32', '20.252.41.18/32', '20.252.63.162/32', '20.252.88.10/32',
            '20.253.59.76/32', '20.253.96.199/32', '20.253.114.51/32', '40.64.67.220/32', '40.64.78.45/32', '40.64.88.145/32',
            '40.64.105.247/32', '40.64.106.11/32', '40.64.106.152/32', '40.65.78.86/32', '40.76.162.17/32', '40.76.162.191/32',
            '40.76.162.208/32', '40.76.162.247/32', '40.76.163.7/32', '40.76.163.23/32', '40.76.173.151/32', '40.81.250.205/32',
            '40.82.218.203/32', '40.88.21.235/32', '40.88.195.62/32', '40.89.243.175/32', '40.114.182.45/32', '40.114.182.153/32',
            '40.114.182.172/32', '40.114.183.88/32', '40.114.183.196/32', '40.114.183.251/32', '40.119.232.50/32', '40.119.232.146/32',
            '40.119.232.215/32', '40.119.232.218/32', '40.119.232.251/32', '40.121.121.54/32', '40.127.154.196/32', '48.192.16.86/32',
            '48.192.74.178/32', '48.200.33.227/32', '48.202.155.200/32', '48.202.171.124/32', '48.204.32.87/32', '48.206.18.152/32',
            '48.217.23.236/32', '48.217.129.210/32', '48.217.212.89/32', '48.223.209.110/32', '51.8.31.28/32', '51.8.71.117/32',
            '51.8.253.152/32', '51.104.144.31/32', '51.104.146.225/32', '51.104.146.235/32', '51.104.160.167/32', '51.104.160.177/32',
            '51.104.161.32/32', '51.104.162.149/32', '51.104.163.250/32', '51.104.164.109/32', '51.104.164.147/32', '51.104.164.189/32',
            '51.104.164.215/32', '51.104.166.111/32', '51.104.167.19/32', '51.104.167.52/32', '51.104.167.54/32', '51.104.167.61/32',
            '51.104.167.71/32', '51.104.167.87/32', '51.104.167.88/32', '51.104.167.95/32', '51.104.167.96/32', '51.104.167.104/32',
            '51.104.167.110/32', '51.104.180.26/32', '51.104.180.47/32', '51.104.180.53/32', '51.107.40.209/32', '51.116.131.221/32',
            '51.120.48.122/32', '51.138.90.161/32', '51.138.90.206/32', '51.138.90.233/32', '51.143.114.45/32', '51.145.185.16/32',
            '52.142.24.149/32', '52.142.26.175/32', '52.143.95.162/32', '52.143.95.204/32', '52.143.241.111/32', '52.143.242.6/32',
            '52.143.243.117/32', '52.143.244.81/32', '52.143.247.235/32', '52.146.57.51/32', '52.146.58.236/32', '52.146.59.12/32',
            '52.146.59.154/32', '52.146.59.156/32', '52.146.63.80/32', '52.148.161.87/32', '52.148.165.38/32', '52.149.25.43/32',
            '52.149.28.18/32', '52.149.28.83/32', '52.149.30.45/32', '52.149.56.151/32', '52.149.58.27/32', '52.149.58.69/32',
            '52.149.58.139/32', '52.149.58.173/32', '52.149.60.38/32', '52.149.61.51/32', '52.154.60.82/32', '52.154.169.50/32',
            '52.154.169.200/32', '52.154.170.26/32', '52.154.170.28/32', '52.154.170.88/32', '52.154.170.96/32', '52.154.170.113/32',
            '52.154.170.117/32', '52.154.170.122/32', '52.154.170.209/32', '52.154.170.229/32', '52.154.170.243/32', '52.154.171.0/32',
            '52.154.171.44/32', '52.154.171.70/32', '52.154.171.87/32', '52.154.171.150/32', '52.154.171.196/32', '52.154.171.205/32',
            '52.154.171.235/32', '52.154.171.250/32', '52.154.172.2/32', '52.154.204.93/32', '52.185.93.208/32', '52.186.37.211/32',
            '52.188.89.106/32', '52.189.70.103/32', '52.190.37.160/32', '52.191.82.242/32', '52.191.222.158/32', '52.224.16.221/32',
            '52.224.16.229/32', '52.224.19.152/32', '52.224.20.174/32', '52.224.20.181/32', '52.224.20.186/32', '52.224.20.190/32',
            '52.224.20.193/32', '52.224.20.203/32', '52.224.20.204/32', '52.224.20.223/32', '52.224.20.227/32', '52.224.20.249/32',
            '52.224.21.4/32', '52.224.21.19/32', '52.224.21.20/32', '52.224.21.23/32', '52.224.21.27/32', '52.224.21.49/32',
            '52.224.21.51/32', '52.224.21.53/32', '52.224.21.55/32', '52.224.21.61/32', '52.224.147.21/32', '52.224.191.245/32',
            '52.242.224.168/32', '52.250.46.221/32', '57.151.44.140/32', '57.152.17.237/32', '57.152.62.107/32', '57.152.72.128/32',
            '57.155.18.44/32', '57.165.205.172/32', '57.167.88.38/32', '64.236.15.33/32', '64.236.93.100/32', '64.236.118.43/32',
            '68.219.152.220/32', '72.144.95.185/32', '74.163.169.106/32', '74.163.208.206/32', '74.179.200.126/32', '74.179.232.116/32',
            '74.242.194.48/32', '98.70.219.37/32', '104.43.54.127/32', '104.43.55.116/31', '104.43.55.166/31', '108.141.83.74/32',
            '128.203.82.154/32', '128.203.132.152/32', '128.203.181.79/32', '128.203.214.241/32', '128.203.236.110/32', '130.107.228.224/32',
            '131.145.39.118/32', '131.189.183.241/32', '132.164.209.198/32', '132.196.106.146/32', '132.220.1.71/32', '134.33.207.189/32',
            '135.171.251.169/32', '135.233.63.237/32', '135.234.221.112/32', '135.235.183.95/32', '172.168.12.93/32', '172.168.43.43/32',
            '172.168.51.216/32', '172.168.53.53/32', '172.168.81.217/32', '172.168.94.160/32', '172.168.115.250/32', '172.168.133.76/32',
            '172.168.137.102/32', '172.168.152.88/32', '172.168.173.230/32', '172.168.190.186/32', '172.168.227.120/32', '172.168.254.119/32',
            '172.169.7.33/32', '172.169.17.165/32', '172.169.28.184/32', '172.169.36.43/32', '172.169.53.208/32', '172.169.60.134/32',
            '172.169.93.148/32', '172.169.164.109/32', '172.169.177.131/32', '172.169.181.237/32', '172.171.37.221/32', '172.179.105.87/32',
            '172.179.128.118/32', '172.188.250.220/32', '172.189.40.18/32', '172.193.184.42/32', '172.193.197.146/32', '172.193.245.229/32',
            '172.194.141.49/32', '172.199.55.212/32', '172.210.111.68/32', '191.233.3.197/32', '191.233.3.202/32', '191.234.216.4/32',
            '191.234.216.178/32', '191.235.201.214/32', '191.235.202.38/32', '191.235.202.48/32',
        ],
        'yandexbot' => [
            '5.45.192.0/18', '5.255.192.0/18', '37.9.64.0/18', '37.140.128.0/18',
            '77.88.0.0/18', '84.252.160.0/19', '87.250.224.0/19', '93.158.128.0/18',
            '95.108.128.0/17', '100.43.64.0/19', '141.8.128.0/18', '178.154.128.0/18',
            '185.32.187.0/24', '213.180.192.0/19', '2a02:6b8::/29',
        ],
        'baiduspider' => [
            '111.206.198.0/24', '111.206.221.0/24', '116.179.32.0/24',
            '123.125.71.0/24', '180.76.0.0/16', '220.181.108.0/24',
        ],
        'seznambot' => [
            '77.75.72.0/21', '185.66.188.0/22', '2a02:598::/32',
        ],
        'qwantify' => [
            '37.72.32.0/21', '185.73.248.0/22', '213.138.216.0/22',
        ],
        'mojeekbot' => [
            '5.102.173.64/28',
        ],
        'meta-crawler' => [
            // Official Meta Platforms AS32934 IPv4 & IPv6 crawler/infrastructure prefixes
            '31.13.24.0/21', '31.13.64.0/18', '45.64.40.0/22', '57.141.0.0/24',
            '57.141.2.0/23', '57.141.4.0/23', '57.141.6.0/24', '57.141.8.0/24',
            '57.141.10.0/24', '57.141.12.0/23', '57.141.14.0/24', '57.141.16.0/22',
            '57.141.20.0/24', '57.141.22.0/24', '57.141.24.0/24', '57.144.0.0/14',
            '66.220.144.0/20', '69.63.176.0/20', '69.171.224.0/19', '74.119.76.0/22',
            '102.132.96.0/20', '103.4.96.0/22', '129.134.0.0/17', '157.240.0.0/17',
            '157.240.192.0/18', '163.70.128.0/17', '163.77.132.0/23', '163.77.136.0/23',
            '163.77.160.0/20', '173.252.64.0/18', '179.60.192.0/22', '185.60.216.0/22',
            '185.89.216.0/22', '204.15.20.0/22',
            '2620:0:1c00::/40', '2a03:2880::/32',
        ],
        'pinterestbot' => [
            '8.42.112.0/20', '8.45.64.0/20', '209.140.188.0/22', '216.113.188.0/22', '2620:0:57f::/48',
        ],
        'linkedinbot' => [
            '103.20.92.0/22', '108.174.0.0/23', '108.174.5.0/24', '108.174.6.0/23',
            '108.174.8.0/24', '108.174.10.0/23', '108.174.13.0/24', '144.2.9.0/24',
            '144.2.12.0/22', '144.2.16.0/24', '144.2.23.0/24', '144.2.180.0/22',
            '144.2.185.0/24', '144.2.194.0/24', '2620:109:c001::/48', '2620:109:c002::/47',
            '2620:109:c00a::/48', '2620:119:50c0::/48', '2620:119:50c3::/48', '2620:119:50e5::/48',
            '2620:119:50e6::/47', '2620:119:50e8::/48',
        ],
        'twitterbot' => [
            '64.63.0.0/18', '103.252.112.0/22', '104.244.42.0/24', '104.244.44.0/22',
            '188.64.224.0/21', '192.133.76.0/22', '199.16.156.0/22', '199.59.148.0/22',
            '199.96.56.0/23', '202.160.128.0/22',
            '2400:6680:f000::/36', '2606:1f80:f000::/36', '2a04:9d40:f000::/36',
        ],
        'telegrambot' => [
            '91.108.4.0/22', '91.108.8.0/22', '91.108.16.0/22', '91.108.56.0/22',
            '95.161.64.0/20', '149.154.160.0/21', '149.154.168.0/22',
            '2001:67c:4e8::/48', '2001:b28:f23f::/48',
        ],
        'oai-searchbot' => [
            '4.227.36.0/25', '13.66.216.176/28', '20.14.99.96/28', '20.25.151.224/28',
            '20.42.10.176/28', '20.168.18.32/28', '20.169.6.224/28', '20.169.7.48/28',
            '20.169.77.0/25', '20.171.53.224/28', '20.171.123.64/28', '20.171.206.0/24',
            '20.171.207.0/24', '23.102.145.48/28', '40.67.175.0/25', '40.83.2.0/24',
            '40.90.214.16/28', '51.8.102.0/24', '74.7.175.0/24', '74.7.228.0/23',
            '74.7.230.0/25', '74.7.241.128/25', '74.7.242.128/25', '74.7.243.0/25',
            '74.7.244.0/24', '104.210.140.128/28', '135.234.64.0/24', '172.182.193.80/28',
            '172.182.193.224/28', '172.182.194.32/28', '172.182.194.144/28', '172.182.195.48/28',
            '172.182.209.208/28', '172.182.211.192/28', '172.182.213.192/28', '172.182.224.0/28',
            '172.203.190.80/28', '172.203.190.112/28', '172.203.190.128/28',
        ],
        'oai-gptbot' => [
            '20.171.206.0/24',
            '20.171.207.0/24',
            '40.83.2.0/24',
            '74.7.175.0/24',
            '74.7.229.0/24',
            '74.7.244.0/24',
            '51.8.102.0/24',
        ],
        'claude-searchbot' => [
            '160.79.104.0/23',
            '216.73.216.0/22',
        ],
        'claudebot' => [
            '160.79.104.0/23',
            '216.73.216.0/22',
        ],
        'perplexitybot' => [
            '3.41.218.160/29', '3.222.232.239/32', '3.224.62.45/32',
            '18.97.1.228/32', '18.97.9.96/29', '18.210.92.235/32',
            '107.20.236.150/32',
        ],
    ];

    /**
     * In-memory cache for the current request lifecycle.
     *
     * @var array<string, array<string>>|null
     */
    private static ?array $runtime_cidr_cache = null;

    /**
     * Initialize background cron registration if scheduled.
     */
    public static function init(): void {
        if (!wp_next_scheduled(self::CRON_HOOK)) {
            wp_schedule_event(time() + 3600, 'daily', self::CRON_HOOK);
        }
        add_action(self::CRON_HOOK, [self::class, 'sync_all_feeds_background']);
    }

    /**
     * Check if a client IP is an officially verified crawler for the claimed bot key or user agent.
     *
     * @param string $ip Client IP.
     * @param string $bot_key Crawler key (e.g. 'googlebot', 'oai-searchbot', 'claude-searchbot').
     * @return bool
     */
    public static function is_ip_in_crawler_cidrs(string $ip, string $bot_key): bool {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }

        $bot_key = strtolower(trim($bot_key));
        $all_cidrs = self::get_effective_cidrs_for_bot($bot_key);
        if (empty($all_cidrs)) {
            return false;
        }

        $is_v4 = str_contains($ip, '.') && !str_contains($ip, ':');
        foreach ($all_cidrs as $cidr) {
            if ($is_v4 && str_ends_with($cidr, '/32')) {
                if (substr($cidr, 0, -3) === $ip) {
                    return true;
                }
                continue;
            }
            if (FirewallEngine::ip_in_range($ip, $cidr)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Identify whether IP and User-Agent match an official crawler.
     *
     * @param string $ip
     * @param string $user_agent
     * @return string|null Returns the official bot identifier, or null if unverified.
     */
    public static function get_verified_crawler_identity(string $ip, string $user_agent): ?string {
        if (empty($user_agent)) {
            return null;
        }

        $ua_lower = strtolower($user_agent);

        // Ordered strictly from most specific / composite tokens to broader family tokens
        // (e.g. 'applebot-extended' before 'applebot', 'claude-searchbot' before '/claudebot' URL,
        // 'telegrambot' before '(like TwitterBot)', 'duckassistbot' before 'duckduckbot').
        $bot_checks = [
            'applebot-extended'      => ['cidr_key' => 'applebot', 'identity' => 'applebot-extended'],
            'google-extended'        => ['cidr_key' => 'googlebot', 'identity' => 'google-extended'],
            'meta-externalagent'     => ['cidr_key' => 'meta-crawler', 'identity' => 'meta-externalagent'],
            'adsbot-google'          => ['cidr_key' => 'google-special', 'identity' => 'google-special'],
            'google-adwords-instant' => ['cidr_key' => 'google-special', 'identity' => 'google-special'],
            'mediapartners-google'   => ['cidr_key' => 'google-special', 'identity' => 'google-special'],
            'apis-google'            => ['cidr_key' => 'google-special', 'identity' => 'google-special'],
            'google-read-aloud'      => ['cidr_key' => 'google-special', 'identity' => 'google-special'],
            'feedfetcher-google'     => ['cidr_key' => 'google-special', 'identity' => 'google-special'],
            'google-inspectiontool'  => ['cidr_key' => 'googlebot', 'identity' => 'googlebot'],
            'googleother'            => ['cidr_key' => 'googlebot', 'identity' => 'googlebot'],
            'storebot-google'        => ['cidr_key' => 'googlebot', 'identity' => 'googlebot'],
            'googlebot'              => ['cidr_key' => 'googlebot', 'identity' => 'googlebot'],
            'adidxbot'               => ['cidr_key' => 'bingbot', 'identity' => 'bingbot'],
            'bingpreview'            => ['cidr_key' => 'bingbot', 'identity' => 'bingbot'],
            'msnbot'                 => ['cidr_key' => 'bingbot', 'identity' => 'bingbot'],
            'bingbot'                => ['cidr_key' => 'bingbot', 'identity' => 'bingbot'],
            'applebot'               => ['cidr_key' => 'applebot', 'identity' => 'applebot'],
            'duckassistbot'          => ['cidr_key' => 'duckassistbot', 'identity' => 'duckassistbot'],
            'duckduckbot'            => ['cidr_key' => 'duckduckbot', 'identity' => 'duckduckbot'],
            'yandex'                 => ['cidr_key' => 'yandexbot', 'identity' => 'yandexbot'],
            'baiduspider'            => ['cidr_key' => 'baiduspider', 'identity' => 'baiduspider'],
            'seznambot'              => ['cidr_key' => 'seznambot', 'identity' => 'seznambot'],
            'qwantify'               => ['cidr_key' => 'qwantify', 'identity' => 'qwantify'],
            'qwantbot'               => ['cidr_key' => 'qwantify', 'identity' => 'qwantify'],
            'bleriot'                => ['cidr_key' => 'qwantify', 'identity' => 'qwantify'],
            'mojeekbot'              => ['cidr_key' => 'mojeekbot', 'identity' => 'mojeekbot'],
            'meta-webindexer'        => ['cidr_key' => 'meta-crawler', 'identity' => 'meta-webindexer'],
            'meta-externalfetcher'   => ['cidr_key' => 'meta-crawler', 'identity' => 'meta-crawler'],
            'facebookexternalhit'    => ['cidr_key' => 'meta-crawler', 'identity' => 'meta-crawler'],
            'facebookcatalog'        => ['cidr_key' => 'meta-crawler', 'identity' => 'meta-crawler'],
            'facebot'                => ['cidr_key' => 'meta-crawler', 'identity' => 'meta-crawler'],
            'pinterestbot'           => ['cidr_key' => 'pinterestbot', 'identity' => 'pinterestbot'],
            'linkedinbot'            => ['cidr_key' => 'linkedinbot', 'identity' => 'linkedinbot'],
            'telegrambot'            => ['cidr_key' => 'telegrambot', 'identity' => 'telegrambot'],
            'twitterbot'             => ['cidr_key' => 'twitterbot', 'identity' => 'twitterbot'],
            'dotbot'                 => ['cidr_key' => 'dotbot', 'identity' => 'dotbot'],
            'geedoshopproductfinder' => ['cidr_key' => 'geedoshopproductfinder', 'identity' => 'geedoshopproductfinder'],
            'geedoproductsearch'     => ['cidr_key' => 'geedoshopproductfinder', 'identity' => 'geedoshopproductfinder'],
            'oai-searchbot'          => ['cidr_key' => 'oai-searchbot', 'identity' => 'oai-searchbot'],
            'gptbot'                 => ['cidr_key' => 'oai-gptbot', 'identity' => 'oai-gptbot'],
            'claude-searchbot'       => ['cidr_key' => 'claude-searchbot', 'identity' => 'claude-searchbot'],
            'claudebot'              => ['cidr_key' => 'claudebot', 'identity' => 'claudebot'],
            'perplexitybot'          => ['cidr_key' => 'perplexitybot', 'identity' => 'perplexitybot'],
        ];

        foreach ($bot_checks as $token => $meta) {
            if (str_contains($ua_lower, $token)) {
                $cidr_key = $meta['cidr_key'];
                if (
                    self::is_ip_in_crawler_cidrs($ip, $cidr_key)
                    || ($cidr_key === 'google-special' && self::is_ip_in_crawler_cidrs($ip, 'googlebot'))
                ) {
                    return $meta['identity'];
                }
                if (in_array($meta['identity'], self::AI_TRAINING_BOT_KEYS, true)) {
                    return null;
                }
            }
        }

        return null;
    }

    /**
     * Check whether IP and User-Agent match an officially verified search, shopping,
     * or link-preview crawler (excluding AI bulk training scrapers).
     *
     * @param string $ip
     * @param string $user_agent
     * @param bool   $allow_ai_citations Whether verified AI citation bots (OAI-SearchBot, Claude-SearchBot, PerplexityBot, DuckAssistBot) are allowed.
     * @return bool
     */
    public static function is_verified_search_or_preview_crawler(string $ip, string $user_agent, bool $allow_ai_citations = true): bool {
        $identity = self::get_verified_crawler_identity($ip, $user_agent);
        if ($identity === null || in_array($identity, self::AI_TRAINING_BOT_KEYS, true)) {
            return false;
        }

        if (in_array($identity, self::AI_CITATION_BOT_KEYS, true)) {
            return $allow_ai_citations;
        }

        return true;
    }

    /**
     * Verified search, AI citation, e-commerce, and social link-preview crawler CIDR keys
     * (excludes AI foundation-model training scrapers).
     */
    private const SEARCH_OR_PREVIEW_CIDR_KEYS = [
        'googlebot',
        'google-special',
        'bingbot',
        'applebot',
        'duckduckbot',
        'duckassistbot',
        'yandexbot',
        'baiduspider',
        'seznambot',
        'qwantify',
        'mojeekbot',
        'meta-crawler',
        'pinterestbot',
        'linkedinbot',
        'twitterbot',
        'telegrambot',
        'dotbot',
        'geedoshopproductfinder',
        'oai-searchbot',
        'claude-searchbot',
        'perplexitybot',
    ];

    /**
     * Check whether an IP belongs to any officially verified search, citation, shopping,
     * or link-preview crawler CIDR range (excluding AI bulk training scrapers),
     * independently of the current HTTP request's User-Agent.
     *
     * @param string $ip
     * @return bool
     */
    public static function is_ip_in_any_search_or_preview_crawler_cidrs(string $ip): bool {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }

        foreach (self::SEARCH_OR_PREVIEW_CIDR_KEYS as $bot_key) {
            if (self::is_ip_in_crawler_cidrs($ip, $bot_key)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check whether an IP address or CIDR range overlaps any verified official search,
     * citation, shopping, or social-preview crawler CIDR prefix.
     *
     * @param string $target_ip_or_cidr
     * @return bool
     */
    public static function does_target_overlap_search_or_preview_crawler(string $target_ip_or_cidr): bool {
        $target = trim($target_ip_or_cidr);
        if ($target === '') {
            return false;
        }

        foreach (self::SEARCH_OR_PREVIEW_CIDR_KEYS as $bot_key) {
            foreach (self::get_effective_cidrs_for_bot($bot_key) as $cidr) {
                if (Core\ClientIpResolver::cidrs_overlap($target, $cidr)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Get effective CIDRs for a bot key, combining validated cache and static fallback.
     *
     * @param string $bot_key
     * @return array<string>
     */
    public static function get_effective_cidrs_for_bot(string $bot_key): array {
        $cache = self::load_cidr_cache();
        $cached_cidrs = $cache[$bot_key] ?? [];
        $fallback_key = match ($bot_key) {
            'duckassistbot'      => 'duckduckbot',
            'applebot-extended'  => 'applebot',
            'google-extended'    => 'googlebot',
            'meta-externalagent' => 'meta-crawler',
            default              => $bot_key,
        };
        $static_cidrs = self::STATIC_FALLBACK_CIDRS[$bot_key] ?? self::STATIC_FALLBACK_CIDRS[$fallback_key] ?? [];

        if (empty($cached_cidrs)) {
            return $static_cidrs;
        }

        // Return unified deduplicated list
        return array_values(array_unique(array_merge($static_cidrs, $cached_cidrs)));
    }

    /**
     * Load CIDR cache from WordPress options (or return static fallback on miss).
     *
     * @return array<string, array<string>>
     */
    public static function load_cidr_cache(): array {
        if (self::$runtime_cidr_cache !== null) {
            return self::$runtime_cidr_cache;
        }

        $stored = get_option(self::OPTION_CACHE_KEY, null);
        if (is_array($stored) && !empty($stored['cidrs']) && is_array($stored['cidrs'])) {
            self::$runtime_cidr_cache = $stored['cidrs'];
            return self::$runtime_cidr_cache;
        }

        self::$runtime_cidr_cache = self::STATIC_FALLBACK_CIDRS;
        return self::$runtime_cidr_cache;
    }

    /**
     * Background-only synchronization of all official feeds.
     *
     * Invariants:
     * - Only executed via WP-Cron or background CLI worker.
     * - Preserves last-known-good cache if any feed fails or yields malformed data.
     *
     * @return array<string, array<string, mixed>> Sync report per feed.
     */
    public static function sync_all_feeds_background(): array {
        // Guard to run ONLY in background context (CLI, cron, or testing)
        $is_cron = (defined('DOING_CRON') && DOING_CRON);
        $is_cli  = (defined('WP_CLI') && WP_CLI) || (PHP_SAPI === 'cli');
        if (!$is_cron && !$is_cli && !defined('WEBCAREPROSCAN_TESTING')) {
            return [];
        }

        return self::execute_feed_sync();
    }

    /**
     * Manual administrator-initiated sync from the Search Engines REST controller.
     * Strictly gated by manage_options capability so frontend traffic never triggers outbound fetches.
     *
     * @return array<string, array<string, mixed>>
     */
    public static function sync_all_feeds_manual(): array {
        if (!function_exists('current_user_can') || !current_user_can('manage_options')) {
            return [];
        }

        return self::execute_feed_sync();
    }

    /**
     * Execute pull-only validation and persistence of all configured official JSON crawler feeds.
     *
     * @return array<string, array<string, mixed>>
     */
    private static function execute_feed_sync(): array {

        $report = [];
        $existing_cache = self::load_cidr_cache();
        $updated_cache  = $existing_cache;
        $any_updated    = false;

        foreach (self::FEED_ENDPOINTS as $bot_key => $config) {
            $result = self::fetch_and_validate_feed($bot_key, $config);
            $report[$bot_key] = $result;

            if ($result['success'] && !empty($result['cidrs'])) {
                $updated_cache[$bot_key] = $result['cidrs'];
                $any_updated = true;
            }
            // If failed or empty, preserve existing cache without overwriting
        }

        if ($any_updated) {
            self::$runtime_cidr_cache = $updated_cache;
            update_option(self::OPTION_CACHE_KEY, [
                'updated_at' => time(),
                'cidrs'      => $updated_cache,
            ], false);
        }

        return $report;
    }

    /**
     * Fetch, parse, and validate a single feed with strict security controls.
     *
     * @param string $bot_key
     * @param array<string, mixed> $config
     * @return array{success: bool, cidrs: array<string>, error?: string}
     */
    public static function fetch_and_validate_feed(string $bot_key, array $config): array {
        $url          = (string) $config['url'];
        $allowed_host = (string) $config['allowed_host'];

        // 1. Verify URL starts with HTTPS and host matches exact allowlist
        $parsed = wp_parse_url($url);
        if (!is_array($parsed) || ($parsed['scheme'] ?? '') !== 'https' || ($parsed['host'] ?? '') !== $allowed_host) {
            return ['success' => false, 'cidrs' => [], 'error' => 'Disallowed or non-HTTPS feed host'];
        }

        // 2. Perform HTTP GET with 5s timeout & zero-redirect exact host enforcement
        $args = [
            'timeout'     => self::HTTP_TIMEOUT,
            'redirection' => 0,
            'httpversion' => '1.1',
            'user-agent'  => 'WebCarePro-Security-CrawlerFeedSync/1.0',
            'sslverify'   => true,
        ];

        $response = \WebCareProScanner\Kernel\PrivacyGateway::httpRequest(
            \WebCareProScanner\Kernel\PrivacyGateway::CHANNEL_CRAWLER_FEEDS,
            $url,
            array_merge(['method' => 'GET'], $args)
        );
        if (is_wp_error($response)) {
            if ($response->get_error_code() === 'webcare_privacy_blocked') {
                return ['success' => false, 'cidrs' => [], 'error' => __('Blocked by Privacy Gate (Strict Local Mode).', 'webcare-pro-security')];
            }
            return ['success' => false, 'cidrs' => [], 'error' => $response->get_error_message()];
        }

        $code = (int) wp_remote_retrieve_response_code($response);
        if ($code !== 200) {
            return ['success' => false, 'cidrs' => [], 'error' => 'HTTP response ' . $code];
        }

        $body = wp_remote_retrieve_body($response);
        if (empty($body) || strlen($body) > self::MAX_RESPONSE_SIZE) {
            return ['success' => false, 'cidrs' => [], 'error' => 'Response empty or exceeds 512KB cap'];
        }

        // 3. Strict JSON validation
        if (!json_validate($body)) {
            return ['success' => false, 'cidrs' => [], 'error' => 'Malformed JSON in feed'];
        }

        $data = json_decode($body, true);
        if (!is_array($data)) {
            return ['success' => false, 'cidrs' => [], 'error' => 'Decoded JSON is not an array'];
        }

        // 4. Parse CIDRs based on feed schema
        $valid_cidrs = self::extract_and_validate_cidrs($data, (string) ($config['format'] ?? 'prefixes'));

        if (empty($valid_cidrs)) {
            return ['success' => false, 'cidrs' => [], 'error' => 'Zero valid CIDRs extracted; preserving fallback'];
        }

        if (count($valid_cidrs) > self::MAX_CIDRS_PER_FEED) {
            return ['success' => false, 'cidrs' => [], 'error' => 'Feed exceeded max cap of 5,000 CIDRs'];
        }

        return [
            'success' => true,
            'cidrs'   => $valid_cidrs,
        ];
    }

    /**
     * Extract and validate CIDR syntax and IPv4/IPv6 address-family integrity.
     *
     * @param array<mixed> $data
     * @param string $format
     * @return array<string>
     */
    public static function extract_and_validate_cidrs(array $data, string $format): array {
        $extracted = [];

        $prefixes = $data['prefixes'] ?? null;
        if (!is_array($prefixes)) {
            return [];
        }

        foreach ($prefixes as $item) {
            if (!is_array($item)) {
                continue;
            }

            // Both Google, Bing, and OpenAI formats supply 'ipv4Prefix' and/or 'ipv6Prefix'
            $candidates = [];
            if (!empty($item['ipv4Prefix']) && is_string($item['ipv4Prefix'])) {
                $candidates[] = trim($item['ipv4Prefix']);
            }
            if (!empty($item['ipv6Prefix']) && is_string($item['ipv6Prefix'])) {
                $candidates[] = trim($item['ipv6Prefix']);
            }
            if (!empty($item['prefix']) && is_string($item['prefix'])) {
                $candidates[] = trim($item['prefix']);
            }

            foreach ($candidates as $cand) {
                if (self::validate_cidr_syntax($cand)) {
                    $extracted[] = $cand;
                }
            }
        }

        return array_values(array_unique($extracted));
    }

    /**
     * Validate CIDR syntax and ensure IP & prefix are within valid ranges.
     *
     * @param string $cidr
     * @return bool
     */
    public static function validate_cidr_syntax(string $cidr): bool {
        if (!str_contains($cidr, '/')) {
            // Standalone IP
            return filter_var($cidr, FILTER_VALIDATE_IP) !== false;
        }

        $parts = explode('/', $cidr, 2);
        if (count($parts) !== 2) {
            return false;
        }

        $ip = trim($parts[0]);
        $mask_str = trim($parts[1]);

        if (!ctype_digit($mask_str)) {
            return false;
        }

        $mask = (int) $mask_str;

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return ($mask >= 8 && $mask <= 32);
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return ($mask >= 16 && $mask <= 128);
        }

        return false;
    }

    /**
     * Force reset cache for testing or manual administrator re-sync.
     *
     * @param array<string, array<string>>|null $override
     */
    public static function set_cache_for_testing(?array $override): void {
        self::$runtime_cidr_cache = $override;
    }

    /**
     * Return structured directory metadata for all built-in verified crawlers & official JSON feeds.
     *
     * @return array{crawlers: array<int, array<string, mixed>>, last_sync_at: int}
     */
    public static function get_built_in_directory(): array {
        $stored       = get_option(self::OPTION_CACHE_KEY, []);
        $last_sync_at = is_array($stored) ? (int) ($stored['updated_at'] ?? 0) : 0;

        $catalog = [
            ['key' => 'googlebot', 'name' => 'Google Search (Googlebot)', 'category' => 'Global Search', 'tokens' => ['Googlebot', 'GoogleOther', 'Google-InspectionTool', 'Storebot-Google', 'AdsBot-Google'], 'verification' => 'Official JSON Feed + FCrDNS (*.googlebot.com, *.google.com)', 'feed_key' => 'googlebot'],
            ['key' => 'bingbot', 'name' => 'Microsoft Bing', 'category' => 'Global Search', 'tokens' => ['Bingbot', 'AdIdxBot', 'BingPreview', 'MSNBot'], 'verification' => 'Official JSON Feed + FCrDNS (*.search.msn.com, *.bing.com)', 'feed_key' => 'bingbot'],
            ['key' => 'applebot', 'name' => 'Apple Search (Applebot)', 'category' => 'Global Search', 'tokens' => ['Applebot'], 'verification' => 'Official JSON Feed + FCrDNS (*.applebot.apple.com)', 'feed_key' => 'applebot'],
            ['key' => 'duckduckbot', 'name' => 'DuckDuckGo Search', 'category' => 'Global Search', 'tokens' => ['DuckDuckBot'], 'verification' => 'Official JSON Feed + FCrDNS (*.duckduckgo.com)', 'feed_key' => 'duckduckbot'],
            ['key' => 'yandexbot', 'name' => 'Yandex Search', 'category' => 'Global Search', 'tokens' => ['YandexBot', 'YandexImages', 'YandexMobileBot'], 'verification' => 'Static ASN CIDRs + FCrDNS (*.yandex.ru, *.yandex.net, *.yandex.com)', 'feed_key' => null],
            ['key' => 'baiduspider', 'name' => 'Baidu Search', 'category' => 'Global Search', 'tokens' => ['Baiduspider'], 'verification' => 'Static CIDRs + FCrDNS (*.baidu.com, *.baidu.jp)', 'feed_key' => null],
            ['key' => 'seznambot', 'name' => 'Seznam Search', 'category' => 'Global Search', 'tokens' => ['SeznamBot'], 'verification' => 'Official CIDRs + FCrDNS (*.seznam.cz)', 'feed_key' => null],
            ['key' => 'qwantify', 'name' => 'Qwant Search', 'category' => 'Global Search', 'tokens' => ['Qwantify', 'Qwantbot', 'Bleriot'], 'verification' => 'Official CIDRs + FCrDNS (*.qwant.com)', 'feed_key' => null],
            ['key' => 'mojeekbot', 'name' => 'Mojeek Search', 'category' => 'Global Search', 'tokens' => ['MojeekBot'], 'verification' => 'Official JSON Feed + FCrDNS (*.mojeek.com)', 'feed_key' => 'mojeekbot'],
            ['key' => 'slurp', 'name' => 'Yahoo! Slurp', 'category' => 'Global Search', 'tokens' => ['Slurp'], 'verification' => 'FCrDNS (*.crawl.yahoo.net, *.yahoo.com)', 'feed_key' => null],
            ['key' => 'yeti', 'name' => 'Naver Yeti', 'category' => 'Global Search', 'tokens' => ['Yeti/', 'NaverBot'], 'verification' => 'FCrDNS (*.naver.com, *.naver.jp)', 'feed_key' => null],
            ['key' => 'meta-webindexer', 'name' => 'Meta AI Web Indexer', 'category' => 'AI Search', 'tokens' => ['meta-webindexer'], 'verification' => 'AS32934 IPv4/IPv6 CIDRs + FCrDNS (*.fbsv.net, *.tfbnw.net)', 'feed_key' => null],
            ['key' => 'oai-searchbot', 'name' => 'OpenAI SearchBot', 'category' => 'AI Search', 'tokens' => ['OAI-SearchBot'], 'verification' => 'Official JSON Feed + FCrDNS (*.openai.com)', 'feed_key' => 'oai-searchbot'],
            ['key' => 'claude-searchbot', 'name' => 'Anthropic Claude SearchBot', 'category' => 'AI Search', 'tokens' => ['Claude-SearchBot'], 'verification' => 'Official CIDRs + FCrDNS (*.anthropic.com)', 'feed_key' => null],
            ['key' => 'perplexitybot', 'name' => 'Perplexity SearchBot', 'category' => 'AI Search', 'tokens' => ['PerplexityBot'], 'verification' => 'Official JSON Feed + FCrDNS (*.perplexity.ai)', 'feed_key' => 'perplexitybot'],
            ['key' => 'duckassistbot', 'name' => 'DuckDuckGo AI Assist', 'category' => 'AI Search', 'tokens' => ['DuckAssistBot'], 'verification' => 'Official JSON Feed + FCrDNS (*.duckduckgo.com)', 'feed_key' => 'duckassistbot'],
            ['key' => 'amazonbot', 'name' => 'Amazon Search & Alexa', 'category' => 'AI Search', 'tokens' => ['Amazonbot'], 'verification' => 'FCrDNS (*.crawl.amazonbot.amazon)', 'feed_key' => null],
            ['key' => 'youbot', 'name' => 'You.com SearchBot', 'category' => 'AI Search', 'tokens' => ['YouBot'], 'verification' => 'FCrDNS (*.you.com)', 'feed_key' => null],
            ['key' => 'meta-crawler', 'name' => 'Meta / Facebook Link Preview', 'category' => 'Social Preview', 'tokens' => ['facebookexternalhit', 'Facebot', 'facebookcatalog', 'meta-externalfetcher'], 'verification' => 'AS32934 IPv4/IPv6 CIDRs + FCrDNS (*.fbsv.net, *.tfbnw.net)', 'feed_key' => null],
            ['key' => 'pinterestbot', 'name' => 'Pinterest Link Preview', 'category' => 'Social Preview', 'tokens' => ['Pinterestbot'], 'verification' => 'Official CIDRs + FCrDNS (*.pinterest.com)', 'feed_key' => null],
            ['key' => 'linkedinbot', 'name' => 'LinkedIn Link Preview', 'category' => 'Social Preview', 'tokens' => ['LinkedInBot'], 'verification' => 'Official CIDRs + FCrDNS (*.linkedin.com)', 'feed_key' => null],
            ['key' => 'twitterbot', 'name' => 'X / Twitter Card Fetcher', 'category' => 'Social Preview', 'tokens' => ['Twitterbot'], 'verification' => 'Official AS13414 CIDRs + FCrDNS', 'feed_key' => null],
            ['key' => 'telegrambot', 'name' => 'Telegram Link Preview', 'category' => 'Social Preview', 'tokens' => ['TelegramBot'], 'verification' => 'Official AS62041 CIDRs + FCrDNS', 'feed_key' => null],
            ['key' => 'geedoshopproductfinder', 'name' => 'Geedo Product Finder', 'category' => 'E-Commerce', 'tokens' => ['GeedoShopProductFinder', 'GeedoProductSearch'], 'verification' => 'Official CIDRs (83.99.206.0/24) + FCrDNS (*.geedo.com)', 'feed_key' => null],
        ];

        $rows = [];
        foreach ($catalog as $item) {
            $cidr_key = $item['key'] === 'meta-webindexer' ? 'meta-crawler' : $item['key'];
            $cidrs    = self::get_effective_cidrs_for_bot($cidr_key);
            $feed_url = ($item['feed_key'] !== null && isset(self::FEED_ENDPOINTS[$item['feed_key']]))
                ? (string) self::FEED_ENDPOINTS[$item['feed_key']]['url']
                : '';

            $rows[] = [
                'key'          => $item['key'],
                'name'         => $item['name'],
                'category'     => $item['category'],
                'tokens'       => $item['tokens'],
                'verification' => $item['verification'],
                'feed_url'     => $feed_url,
                'cidr_count'   => count($cidrs),
                'read_only'    => true,
            ];
        }

        return [
            'crawlers'     => $rows,
            'last_sync_at' => $last_sync_at,
        ];
    }
}
