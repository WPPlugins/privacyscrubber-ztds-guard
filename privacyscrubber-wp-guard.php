<?php
/**
 * Plugin Name: PrivacyScrubber ZTDS Guard
 * Plugin URI: https://privacyscrubber.com/integrations/wordpress/
 * Description: Zero-Trust Data Sanitization (ZTDS™) client-side PII sanitizer for WordPress forms (Contact Form 7, WPForms, Gravity Forms, Elementor, Fluent Forms). Masks sensitive personal, medical, and financial data on the visitor's device before sending to your server or AI.
 * Version: 2.5.6
 * Requires at least: 6.0
 * Requires PHP: 7.4
 * Author: BrandMeWeb & PrivacyScrubber Team
 * Author URI: https://brandmeweb.com
 * License: GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: privacyscrubber-ztds-guard
 */

defined('ABSPATH') || exit;

define('ZTDS_WP_VERSION', '2.5.6');
define('ZTDS_WP_PATH', plugin_dir_path(__FILE__));
define('ZTDS_WP_URL', plugin_dir_url(__FILE__));

if (!defined('ZTDS_WP_ORG_EDITION')) {
    define('ZTDS_WP_ORG_EDITION', false);
}

// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedClassFound
class ZTDS_WP_Guard {

    private static $instance = null;
    private $current_request_sealed_vault = '';
    private $current_request_clean_map = array();
    private $current_request_staff_card_url = '';
    private $current_request_ai_safe_summary = '';

    public static function get_instance() {
        if (null === self::$instance) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    public static function extract_raw_license_key($input) {
        if (!is_string($input)) {
            return '';
        }
        $str = trim($input, " \t\n\r\0\x0B\"'");
        if ($str === '') {
            return '';
        }
        if (preg_match('/(?:[?&#](?:restore|team_restore|key|ps_pro)=)([^&#\s]+)/i', $str, $m)) {
            return trim(rawurldecode($m[1]));
        }
        return $str;
    }

    public static function sanitize_license_key_input($input) {
        $extracted = self::extract_raw_license_key((string) $input);
        return function_exists('sanitize_text_field') ? sanitize_text_field($extracted) : $extracted;
    }

    public static function is_licensed_key($license_key) {
        if (empty($license_key) || !is_string($license_key)) {
            return false;
        }
        $raw_key = self::extract_raw_license_key($license_key);
        if ($raw_key === '') {
            return false;
        }
        $key = strtoupper($raw_key);

        $revoked = array(
            '33ca3f758f52a555642aee82a4c60524edb11a288385e6aad69dfe862bf4e785',
            '4320427aaa45eac645aff413113c4ea92713b1045a74f92992f000bf92cca27b',
            '12cb51d8ec1724dfe400fd5e6ebc01d2be3f108534002730ac4f8d76740ac872',
            '1d60277975973d904679cfb6fc206fa577761f7ff51107ff1d783b5046262d37',
            '33f88c0a3742a844c9df5147efeb07915b5e495c9245a68c0b4c81abfdf001a0',
            'b47998aa7730c296b7d96c713694b31f02d1926a86c71014f5c8a305a23eecc6',
            '8607836eda711003b0834e114cca4310456c81fc2e0845c3069cd50d2de17c70',
            'ef5d7ca8a7da606fb145b4b6849bec41c9b541137a38b07a42a4f4c310721f58',
            'b5cafa90a33019ab23b6685691348ce9173d168f613febb100b115061f5fd950',
            '167256cb0d0eb4e47ffd66e43c756fe985ccdd4231893b6627d8fe97f28aee6b',
            'adc54c86555a7aebee398fcd751e04ab431be6ba046d1f53e64c13fadfb21c61',
            'f51bddc3b3a4686c3d3bf6b51b35078743370a4063bf92818c46a0cb6d5e9f9e',
            '07df95ed298f165adf1cff12ab6b1858de61cd0862e92b2180674389b20cc707'
        );
        if (in_array(hash('sha256', $raw_key), $revoked, true) || in_array(hash('sha256', $key), $revoked, true)) {
            return false;
        }

        $b64url_decode = function($input) {
            $s = strtr((string) $input, '-_', '+/');
            $pad = strlen($s) % 4;
            if ($pad > 0) {
                $s .= str_repeat('=', 4 - $pad);
            }
            return base64_decode($s, true);
        };

        $canon = function($val) use (&$canon) {
            if (is_array($val)) {
                $out = array();
                foreach ($val as $item) {
                    $out[] = $canon($item);
                }
                return $out;
            }
            if (is_object($val)) {
                $vars = get_object_vars($val);
                ksort($vars, SORT_STRING);
                $sorted = new \stdClass();
                foreach ($vars as $k => $v) {
                    $sorted->$k = $canon($v);
                }
                return $sorted;
            }
            return $val;
        };

        // 1. ZTDS-LIC-v1 Ed25519 Signed Tokens (Commercial key only; EVAL keys rejected)
        if (strpos($raw_key, 'ZTDS-LIC-v1.') === 0) {
            $token_parts = explode('.', $raw_key);
            if (count($token_parts) !== 3 || $token_parts[0] !== 'ZTDS-LIC-v1') {
                return false;
            }
            $payload_bytes = $b64url_decode($token_parts[1]);
            $sig_bytes = $b64url_decode($token_parts[2]);
            if ($payload_bytes === false || $sig_bytes === false || strlen($sig_bytes) !== 64) {
                return false;
            }
            $payload_obj = json_decode($payload_bytes, false);
            if (!is_object($payload_obj)) {
                return false;
            }
            if (!function_exists('sodium_crypto_sign_verify_detached')) {
                return false;
            }
            $canon_json = json_encode($canon($payload_obj), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            if (!is_string($canon_json)) {
                return false;
            }
            $comm_pub_raw = base64_decode('g3N98ZgL4Uqbu0PmqvG8KN8vUicYkgKfUNVgwlLObr4=');
            if (!$comm_pub_raw || strlen($comm_pub_raw) !== 32) {
                return false;
            }
            try {
                if (!sodium_crypto_sign_verify_detached($sig_bytes, $canon_json, $comm_pub_raw)) {
                    return false;
                }
            } catch (\Throwable $e) {
                return false;
            }
            $raw_tier = isset($payload_obj->tier) ? strtolower(trim((string) $payload_obj->tier)) : 'developer_eval';
            $features = (isset($payload_obj->features) && is_object($payload_obj->features)) ? $payload_obj->features : new \stdClass();
            if ($raw_tier === '' || $raw_tier === 'free' || $raw_tier === 'community' || strpos($raw_tier, 'eval') !== false || $raw_tier === 'trial') {
                return false;
            }
            if (empty($features->specialized_profiles)) {
                return false;
            }
            if (!empty($payload_obj->expires_at)) {
                $exp_ts = strtotime((string) $payload_obj->expires_at);
                if ($exp_ts === false) {
                    return false;
                }
                $grace_days = (isset($payload_obj->grace_period_days) && is_numeric($payload_obj->grace_period_days) && $payload_obj->grace_period_days > 0)
                    ? (float) $payload_obj->grace_period_days
                    : 0.0;
                if (time() > ($exp_ts + ($grace_days * 86400))) {
                    return false;
                }
            }
            return true;
        }

        $rsa_pem = "-----BEGIN PUBLIC KEY-----\n"
            . "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqN700s8jMq9Rf09prTPB\n"
            . "ekrFTXi+mnzSgMzwy+rMrJ4kyZQRDTxSFO1d9r5JQIhHfK5ToPiiS/Z/AS+Ga5bb\n"
            . "BCy50SORDRn1HzrvFjNP+kogYyOeFk2lWw0Lt4/mX3M98zRE2D1HBDQJF8Y5Y/6l\n"
            . "735iwlF6T1oO0mEbb1FM5tKvO44OkTih7krc3w56R07S1WuYIhGLR6IfDbNU/drL\n"
            . "nbhUR4HqBRepIsn9mcSODw/FP5t3QlFLfDvZo/1SIUSBa9NowhPtPk0Hq3hndSvR\n"
            . "pXkyvjeA7HLyXU8hhvausn85QRdEYTMXP9BehDjhli4VELSAY3ARGzemcUgggejg\n"
            . "CwIDAQAB\n"
            . "-----END PUBLIC KEY-----\n";

        // 2. RSA-2048 Pilot & Signed Keys (PS-PILOT-... / PS-RSA-...)
        if (strpos($key, 'PS-PILOT-') === 0 || strpos($key, 'PS-RSA-') === 0) {
            if (!function_exists('openssl_public_decrypt')) {
                return false;
            }
            $b64_payload = substr($raw_key, strpos($key, 'PS-PILOT-') === 0 ? 9 : 7);
            $cipher_bytes = base64_decode($b64_payload, true);
            if ($cipher_bytes === false || strlen($cipher_bytes) !== 256) {
                return false;
            }
            $decrypted = '';
            if (!openssl_public_decrypt($cipher_bytes, $decrypted, $rsa_pem, OPENSSL_NO_PADDING)) {
                return false;
            }
            $plain = ltrim($decrypted, "\x00");
            if (strpos($key, 'PS-PILOT-') === 0 && strpos($plain, 'ZTDS-PILOT-') === 0) {
                $exp_ms = floatval(substr($plain, 11));
                return $exp_ms > 0 && (time() * 1000.0) < $exp_ms;
            }
            if (strpos($key, 'PS-RSA-') === 0 && strpos($plain, 'ZTDS-LIC-') === 0) {
                $pieces = explode('-', $plain);
                if (count($pieces) < 5) {
                    return false;
                }
                $tier = strtolower(trim($pieces[2]));
                if ($tier === 'free' || $tier === 'community' || strpos($tier, 'eval') !== false || $tier === 'trial') {
                    return false;
                }
                $exp_ms = floatval($pieces[4]);
                return $exp_ms > 0 && (time() * 1000.0) < $exp_ms;
            }
            return false;
        }

        // 3. Standard RS256 JWTs (eyJ...)
        if (strpos($raw_key, 'eyJ') === 0 && substr_count($raw_key, '.') === 2) {
            if (!function_exists('openssl_verify')) {
                return false;
            }
            $jwt_parts = explode('.', $raw_key);
            $header_json = $b64url_decode($jwt_parts[0]);
            $payload_json = $b64url_decode($jwt_parts[1]);
            $sig_bytes = $b64url_decode($jwt_parts[2]);
            if ($header_json === false || $payload_json === false || $sig_bytes === false) {
                return false;
            }
            $header = json_decode($header_json, true);
            $payload = json_decode($payload_json, true);
            if (!is_array($header) || !is_array($payload) || ($header['alg'] ?? '') !== 'RS256') {
                return false;
            }
            if (openssl_verify($jwt_parts[0] . '.' . $jwt_parts[1], $sig_bytes, $rsa_pem, OPENSSL_ALGO_SHA256) !== 1) {
                return false;
            }
            $tier = strtolower(trim((string) ($payload['tier'] ?? 'pro')));
            $features = isset($payload['features']) && is_array($payload['features']) ? $payload['features'] : array();
            if ($tier === 'free' || $tier === 'community' || strpos($tier, 'eval') !== false || $tier === 'trial') {
                return false;
            }
            if ((isset($features['specialized_profiles']) && $features['specialized_profiles'] === false)
                || (isset($payload['specialized_profiles']) && $payload['specialized_profiles'] === false)) {
                return false;
            }
            return isset($payload['exp']) && is_numeric($payload['exp']) && time() < (float) $payload['exp'];
        }

        // 4. V2 Cryptographic SHA-256 MAC + Sealed V1 Registry (PS-<TIER>-<CORE>-<TAG>)
        $parts = explode('-', $key);
        $v2_tiers = array('PRO', 'TEAMS', 'SDK', 'SDK_INTERNAL', 'SDK_OEM', 'OEM', 'ENTERPRISE', 'ENT', 'ENTERPRISE_AIRGAP');
        if (count($parts) === 4 && $parts[0] === 'PS' && in_array($parts[1], $v2_tiers, true)) {
            $tier = $parts[1];
            $core = $parts[2];
            $checksum = $parts[3];

            if (strlen($core) === 8 && preg_match('/^[A-Z0-9]{8}$/', $core) && preg_match('/^\d{4}$/', $checksum)) {
                $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
                $seal_mask = array(9,50,61,223,192,228,247,135,160,187,72,123,122,11,30,47,177,166,155,138,144,193,205,77,47,108,120,21,86,62,186,227,128,128);
                $mac_secret = '';
                for ($i = 0; $i < count($seal_mask); $i++) {
                    $mac_secret .= chr($seal_mask[$i] ^ (($i * 19 + 0x53) & 0xff));
                }
                $core6 = substr($core, 0, 6);
                $mac_hex = hash('sha256', $mac_secret . ':' . $tier . ':' . $core6);
                $c6 = $alphabet[hexdec(substr($mac_hex, 0, 4)) % 32];
                $c7 = $alphabet[hexdec(substr($mac_hex, 4, 4)) % 32];
                $expected_core = $core6 . $c6 . $c7;
                if (hash_equals($expected_core, $core)) {
                    $tag_hex = hash('sha256', $mac_secret . ':TAG:' . $tier . ':' . $expected_core);
                    $expected_checksum = str_pad((string) intval(fmod(hexdec(substr($tag_hex, 0, 8)), 9999)), 4, '0', STR_PAD_LEFT);
                    if (hash_equals($expected_checksum, $checksum)) {
                        return true;
                    }
                }
            }

            $v1_salt = implode('_', array('ZTDS', 'SALT', '2026', '!@#'));
            $v1_input = $core . $v1_salt . $tier;
            $v1_sum = 0;
            $v1_len = strlen($v1_input);
            for ($i = 0; $i < $v1_len; $i++) {
                $v1_sum += ord($v1_input[$i]) * ($i + 1);
            }
            $expected_v1 = str_pad((string) ($v1_sum % 9999), 4, '0', STR_PAD_LEFT);
            if (hash_equals($expected_v1, $checksum)) {
                $seal_digest = substr(hash('sha256', 'ZTDS_V1_SEAL:' . $key), 0, 16);
                $legacy_digests = array(
                    '033118eca25e1f0c','c3251508aef9d4ce','f078bd0a2e1a6ce7','40e104ad8620ec34','81b0b4e0fdc8ad57','9b390c563f5d6c1c','17829c87d7d2e575','fe79bb0625cb75ed',
                    '58c0c27fe81b2251','f039a411120fe019','c07b1ea2c5246e44','6cbccb5e2591a2f7','149c3dbb47345ea8','8474e2986de5244f','7dba47e2cf58a004','32398d7ebba8db89',
                    '3e65b19748916adf','c5a8de7ac2ae39f2','0d0a6ca3021d8317','87dc0bcfd7c50fa0','2f1ec5835a7f2a51','c19b0962f867be07','5d1c28e9c5758f0a','d95003a03d876c36',
                    'a4060cb422996a6b','17ec17bac5fc6ddb','342e47b25b118f04','a05dfd96f8884bef','543b792e8465a08a','6b9ffdf2ebae06bc','299145ec9e3f3835','7ff08a029a19d2de',
                    'e82831a5ed724446','1331c258c9292003','d906370417362548','d384983621377b3d','18676f4e63287b72','d6ecf9ee1b74bdf1','dfbba32b1f7eb031','0efd34f217d5d106',
                    '1291d62c2d3f654f','dc82fa4ece79a0c4','fd69afce91ae2f2d','06199e3e14b0b7e1','fe9614b29990fd12','733c5ebc9e388c91','62224c92ea1ba800','3b17fbad9a9ca3e8',
                    '5f4c7ca6e190d211','2fc910c30b5f5d3c','70219c3d2fa08ff9','62aaaf450951724b','f4feccb2c40d841e','58f537c6ef96db50','8a29ea6a33d6bcbb','a8568891bd64a5a5',
                    '471a53362894f880','10b7f510b0aa4877','8557856b895812d0','8e1df567c0f3d526','dbe1352e2e06b973','cfe97f0f04d6b128','fe1168511e01c0bd','3649f30e0c7cd06c',
                    'c54ee8e116736f7b','a9a76e64033ed774','2848e62fce3f0dee','62bf2e7d732015cd','7304a6b67f6e1839','5b02b51538334178','6ef654721133f8b4','be0ea571813ad178',
                    '77f440674c15b1f3','825fd56cf05f6d87','5b310ca4c8f8ed1a','437bc07f526c08b1','b36e458b9ca9a930','8f3100e184cffbcf','92da29485fb0160c','ae0030a642ab5099',
                    'e82d3f1d95042ae4','4f5696075e5653fc','e988d84aded3d410','abfd62e9f034b4e3','96a93ebe9a7ab6ff','8aac0699e0f135da','0dfd9092d740c1e8','0bb733665a60a20e',
                    'ceba350823df294b','e0c8748ad398a1e3','b683fea197b6dd88','698445ff5eea98e9','77fb6be562d3d274','4e09492d25fb400e','d17cf4f0aa365482','6a0edc9880e22ec9',
                    '741cd6ce8160573b','7b559fed4d23b83b','e18a79867eb41311','35bcc49e7fc4f80d','be9134977b7b5714','09f4f5d7aea73dfe','90ca95dddb3dcefd','0dba82f13b8e2248',
                    '4f00f39f37575653','c4fcc01f14aabbf6','395b9988eb49b43c','a61858277fe0db0c','51f06c70edfd4eb3','ce2cef8376ce68da','9d6792c2f94e04c6','8b321755ac4aacf7',
                    '308c995a0546a2c2','eb77da57964d88a5','f73cff5bea9751b4','27840d5127bdaaa3','74b1be944daf9bdc','03083c627fe1ad98','68708ff4675d1f14','e1fd6e57098afdbb',
                    'c861abbbfd704450','7cf84731e9a8b192','cc921c383221487d','7195b2bb7421fbc7','871e215aea574ea9','6eeb02277770dcdc','5614e6a11af71aa4','1110ce064066a1dc',
                    '8c943007e9b06483','a547c2209f2c0afb','37bbbfb6a58cd680','336e57d57f635a83','e058b2590b1eb3ca','0e662e769d8caeaa','20d243936731f627','0df87a59a2c95a18',
                    '7281803e54a57e52','d424520ba16ad7e6','0963abc2363e5edf','6640005cd57baac6','8f666fa48df4c90d','13accf89e335bc1f','d9b508271e18e7a4','e7e6453e72368fa9',
                    'a8b73a1b1656ab6f','cc24e9384cdde704','7631505e624f97ab','c5425d689b107b7d','78e9bfa542f00d58','14e6c2339528dc68','e36c208b044452be','c30c57e7d40fd7e0',
                    '259b962e916a5136','7aab5607bcdee5e4','89c38816af32fe87','1e9bb539b27f42f7','58ff9fe2ac70dda2','e28e14e8b029a5f1','7c60e20d8f6fff9d','51f24bd12c0945bf',
                    '72d8f1fb348e55f4','bcb2a22c9273c230','af63fbd2963cc4d5','dcc26d17dc198cf1','7a3228d54f08fbb6','5f7cf8a64a95345f','308146d185670bdf','6b8f5a03111f0241'
                );
                return in_array($seal_digest, $legacy_digests, true);
            }
        }

        return false;
    }

    private function __construct() {
        add_action('wp_enqueue_scripts', array($this, 'enqueue_frontend_scripts'));
        add_action('admin_enqueue_scripts', array($this, 'enqueue_admin_scripts'));
        add_action('admin_menu', array($this, 'add_admin_menu'));
        add_action('admin_init', array($this, 'register_settings'));
        add_filter('plugin_action_links_' . plugin_basename(__FILE__), array($this, 'add_plugin_action_links'));
        add_filter('plugin_row_meta', array($this, 'add_plugin_row_meta'), 10, 2);

        // Form plugins hooks
        add_filter('wpcf7_form_hidden_fields', array($this, 'add_cf7_hidden_fields'));
        add_filter('wpcf7_form_elements', array($this, 'append_ssr_badge_to_form_html'), 20, 1);
        add_filter('wpforms_frontend_output', array($this, 'render_wpforms_ssr_badge'), 25, 5);
        add_filter('gform_get_form_filter', array($this, 'append_ssr_badge_to_form_html'), 20, 2);
        add_filter('elementor/widget/render_content', array($this, 'append_elementor_ssr_badge'), 20, 2);
        add_filter('wpcf7_mail_components', array($this, 'append_cf7_mail_vault'), 10, 3);
        add_filter('flamingo_add_inbound', array($this, 'scrub_flamingo_mysql_storage'), 10, 1);
        add_action('wpforms_process_complete', array($this, 'save_wpforms_vault_payload'), 10, 4);
        add_filter('preprocess_comment', array($this, 'scrub_wp_comment_storage'), 10, 1);
        add_action('init', array($this, 'capture_encrypted_submission'), 1);
        add_action('template_redirect', array($this, 'render_staff_lead_card_endpoint'), 1);
    }

    /**
     * Return clean lowercase hostname for domain-bound Level 1 ZTDS Certificate
     */
    private static function get_clean_site_domain() {
        $host = wp_parse_url(home_url(), PHP_URL_HOST);
        if (empty($host) || !is_string($host)) {
            return 'localhost';
        }
        return strtolower(preg_replace('/^www\./i', '', trim($host)));
    }

    /**
     * Mint or retrieve Level 1 Domain Conformance Certificate from ZTDS.ai Edge Authority
     */
    private static function ensure_domain_certificate($force_refresh = false) {
        $domain = self::get_clean_site_domain();
        $cert_id = get_option('ztds_domain_cert_id', '');
        $cert_token = get_option('ztds_domain_cert_token', '');

        if (!$force_refresh && !empty($cert_id) && !empty($cert_token)) {
            return array('id' => $cert_id, 'token' => $cert_token, 'domain' => $domain);
        }

        // Strict ZTDS offline default: only contact ztds.ai when an administrator explicitly triggers $force_refresh
        if ($force_refresh === true && !ZTDS_WP_ORG_EDITION && $domain !== 'localhost' && strpos($domain, '.') !== false) {
            $api_url = 'https://ztds.ai/api/scan-domain?domain=' . rawurlencode($domain) . '&mint=1';
            $res = wp_remote_get($api_url, array('timeout' => 4, 'sslverify' => true));
            if (!is_wp_error($res) && wp_remote_retrieve_response_code($res) === 200) {
                $body = json_decode(wp_remote_retrieve_body($res), true);
                if (is_array($body) && isset($body['domainCertificate']['token'], $body['domainCertificate']['certificate_id'])) {
                    $cert_id = sanitize_text_field($body['domainCertificate']['certificate_id']);
                    $cert_token = sanitize_text_field($body['domainCertificate']['token']);
                    update_option('ztds_domain_cert_id', $cert_id, false);
                    update_option('ztds_domain_cert_token', $cert_token, false);
                }
            }
        }

        if (empty($cert_id)) {
            $slug_upper = strtoupper( substr( preg_replace('/[^a-zA-Z0-9]/', '-', $domain), 0, 16 ) );
            $cert_id = 'ZTDS-CERT-2026-' . $slug_upper . '-L1';
        }

        return array('id' => $cert_id, 'token' => $cert_token, 'domain' => $domain);
    }

    /**
     * Render official ZTDS™ Consortium Logo SVG (immune to WordPress theme SVG path CSS overrides)
     */
    public static function get_ztds_logo_svg($size = 24) {
        $px = absint($size);
        if ($px < 12) {
            $px = 24;
        }
        return '<svg width="' . $px . '" height="' . $px . '" viewBox="1.2 2.2 29.6 27.6" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true" style="width:' . $px . 'px !important;height:' . $px . 'px !important;display:block !important;flex-shrink:0;"><path d="M12.5 3C5.5 3 2 7.5 2 16C2 24.5 5.5 29 12.5 29V22C7.5 22 6.5 19 6.5 16C6.5 13 7.5 10 12.5 10V3Z" fill="#0f172a" stroke="#10b981" stroke-width="1.7" stroke-linejoin="round" style="fill:#0f172a !important;stroke:#10b981 !important;stroke-width:1.7px !important;"/><path d="M19.5 3C26.5 3 30 7.5 30 16C30 24.5 26.5 29 19.5 29V22C24.5 22 25.5 19 25.5 16C25.5 13 24.5 10 19.5 10V3Z" fill="#0f172a" stroke="#10b981" stroke-width="1.7" stroke-linejoin="round" style="fill:#0f172a !important;stroke:#10b981 !important;stroke-width:1.7px !important;"/><path d="M16 6.5L22.5 16L16 25.5L9.5 16Z" fill="#10b981" style="fill:#10b981 !important;stroke:none !important;"/><circle cx="16" cy="16" r="2.5" fill="#38bdf8" style="fill:#38bdf8 !important;stroke:none !important;"/></svg>';
    }

    /**
     * Build Server-Side Rendered (SSR) HTML Trust Badge for direct SEO & LLM crawler indexing
     */
    public static function get_ssr_trust_badge_html($force_preview = false) {
        $default_badge = self::get_default_badge_flag();
        $show_badge = get_option('ztds_show_badge', $default_badge) === '1';
        if (!$force_preview && !$show_badge) {
            return '';
        }
        $badge_links = $force_preview ? true : (get_option('ztds_badge_links', $default_badge) === '1');
        $domain = self::get_clean_site_domain();
        $cert_token = get_option('ztds_domain_cert_token', '');
        $verify_url = 'https://ztds.ai/verify/?domain=' . rawurlencode($domain) . (!empty($cert_token) ? '#cert=' . rawurlencode($cert_token) : '');
        $ps_url = 'https://privacyscrubber.com/integrations/wordpress/?utm_source=wp_guard_badge&utm_medium=form_seal&utm_campaign=' . rawurlencode($domain);
        $reg_url = 'https://ztds.ai/registry/?utm_source=wp_guard_badge&utm_medium=form_seal';

        $logo_svg = self::get_ztds_logo_svg(24);
        $logo_box = '<div aria-hidden="true" style="display:flex;align-items:center;justify-content:center;width:34px;height:34px;border-radius:8px;background:#020617;border:1px solid #1e293b;box-shadow:0 2px 4px rgba(2,6,23,0.18);flex-shrink:0;">' . $logo_svg . '</div>';

        $routing_mode = strtolower((string) get_option('ztds_routing_mode', 'smart_crm'));
        $is_strict_mode = ($routing_mode === 'strict' || $routing_mode === 'strict_zero_egress');
        $mode_copy = $is_strict_mode
            ? 'Your name, email, phone &amp; sensitive details are masked in your browser before sending &mdash; never sent unmasked.'
            : 'Sensitive IDs, payment cards &amp; secrets in your message are masked in your browser before sending (contact fields kept for reply; masked in database storage).';
        $ps_credit = $badge_links
            ? $mode_copy . ' Powered by <a href="' . esc_url($ps_url) . '" target="_blank" rel="noopener noreferrer" style="color:#0369a1;font-weight:600;text-decoration:underline;text-underline-offset:2px;">PrivacyScrubber</a>'
            : $mode_copy . ' Powered by <strong>PrivacyScrubber</strong>';

        $pills_html = '';
        if ($badge_links) {
            $cert_shield_svg = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="#059669" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" style="width:13px !important;height:13px !important;display:block !important;flex-shrink:0;"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" style="fill:rgba(16,185,129,0.15) !important;stroke:#059669 !important;stroke-width:2.3px !important;"/><path d="m9 12 2 2 4-4" style="fill:none !important;stroke:#059669 !important;stroke-width:2.5px !important;"/></svg>';
            $mini_ztds_svg = '<svg width="13" height="13" viewBox="1.2 2.2 29.6 27.6" fill="none" aria-hidden="true" style="width:13px !important;height:13px !important;display:block !important;flex-shrink:0;"><rect x="1.2" y="2.2" width="29.6" height="27.6" rx="6.5" fill="#020617" style="fill:#020617 !important;stroke:none !important;"/><path d="M16 5.5L23.5 16L16 26.5L8.5 16Z" fill="#10b981" style="fill:#10b981 !important;stroke:none !important;"/><circle cx="16" cy="16" r="2.8" fill="#38bdf8" style="fill:#38bdf8 !important;stroke:none !important;"/></svg>';
            $pills_html = '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding-top:8px;border-top:1px solid #e2e8f0;width:100%;box-sizing:border-box;">'
                . '<a class="ztds-pill-cert" href="' . esc_url($verify_url) . '" target="_blank" rel="noopener noreferrer" aria-label="Verify ZTDS security certificate for ' . esc_attr($domain) . ' (opens in new tab)" title="Verify ZTDS Level 1 Domain Conformance Certificate for ' . esc_attr($domain) . '" style="display:inline-flex;flex:1 1 180px;max-width:100%;min-height:44px;box-sizing:border-box;align-items:center;justify-content:center;gap:5px;padding:8px 10px;border-radius:6px;background:#f0fdf4;border:1px solid #86efac;color:#065f46;font-size:11px;font-weight:600;line-height:1.25;text-decoration:none;white-space:normal;overflow-wrap:anywhere;text-align:center;transition:all 0.15s ease;">' . $cert_shield_svg . '<span>Verified Certificate (' . esc_html($domain) . ')</span><span aria-hidden="true">&nearr;</span></a>'
                . '<a class="ztds-pill-reg" href="' . esc_url($reg_url) . '" target="_blank" rel="noopener noreferrer" aria-label="Open ZTDS Official Verified Registry (opens in new tab)" style="display:inline-flex;flex:1 1 140px;max-width:100%;min-height:44px;box-sizing:border-box;align-items:center;justify-content:center;gap:5px;padding:8px 10px;border-radius:6px;background:#f8fafc;border:1px solid #cbd5e1;color:#334155;font-size:11px;font-weight:600;line-height:1.25;text-decoration:none;white-space:normal;overflow-wrap:anywhere;text-align:center;transition:all 0.15s ease;">' . $mini_ztds_svg . '<span>ZTDS&trade; Registry</span><span aria-hidden="true">&nearr;</span></a>'
                . '</div>';
        }

        $scoped_css = '<style>.wpcf7-form p:has(+ .ztds-trust-badge){margin-bottom:0 !important;}.wpcf7-form p:has(+ .ztds-trust-badge) .wpcf7-spinner{position:absolute !important;margin:8px 0 0 8px !important;}.ztds-trust-badge a.ztds-pill-cert:hover{background:#dcfce7 !important;border-color:#4ade80 !important;}.ztds-trust-badge a.ztds-pill-reg:hover{background:#f1f5f9 !important;border-color:#94a3b8 !important;}.ztds-trust-badge a:focus-visible{outline:2px solid #0369a1 !important;outline-offset:2px !important;}</style>';

        return '<div class="ztds-trust-badge" role="region" aria-label="Form Privacy and Security Verification" data-ztds-ssr="1" style="display:flex;flex-direction:column;width:100%;box-sizing:border-box;gap:9px;margin-top:10px;padding:12px 14px;border-radius:10px;background:linear-gradient(180deg,#ffffff 0%,#f8fafc 100%);border:1px solid #cbd5e1;box-shadow:0 2px 8px rgba(15,23,42,0.05);font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',Roboto,sans-serif;text-align:left;">'
            . $scoped_css
            . '<div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;">'
            . '<div style="display:flex;align-items:flex-start;gap:10px;min-width:0;">'
            . $logo_box
            . '<div style="display:flex;flex-direction:column;gap:3px;line-height:1.35;min-width:0;">'
            . '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">'
            . '<span style="font-size:12px;font-weight:700;color:#0f172a;letter-spacing:-0.1px;text-box:trim-both cap alphabetic;">Protected by ZTDS&trade; Privacy Guard</span>'
            . '<span style="display:inline-flex;align-items:center;gap:4px;font-size:9.5px;font-weight:700;color:#065f46;background:#ecfdf5;border:1px solid #a7f3d0;border-radius:9999px;padding:1px 7px;letter-spacing:0.3px;text-transform:uppercase;"><span aria-hidden="true" style="width:5px;height:5px;border-radius:50%;background:#10b981;display:inline-block;"></span>RFC v1.0 Verified</span>'
            . '</div>'
            . '<div style="font-size:11px;color:#475569;">' . $ps_credit . '</div>'
            . '</div>'
            . '</div>'
            . '</div>'
            . $pills_html
            . '</div>';
    }

    public function append_ssr_badge_to_form_html($form_html) {
        if (!is_string($form_html) || strpos($form_html, 'ztds-trust-badge') !== false) {
            return $form_html;
        }
        if (preg_match('/data-ztds\s*=\s*["\']false["\']|\bdata-no-ztds\b|woocommerce-(?:checkout|EditAccountForm|form-register)|lost_reset_password/i', $form_html)) {
            return $form_html;
        }
        $badge = self::get_ssr_trust_badge_html();
        if (empty($badge)) {
            return $form_html;
        }
        if (preg_match('/(<div[^>]*class="[^"]*form-group-submit[^"]*"[^>]*>[\s\S]*?<div[^>]*class="[^"]*col-[^"]*"[^>]*>[\s\S]*?<input[^>]*type="submit"[^>]*>[\s\S]*?<\/p>)(\s*<\/div>)/i', $form_html)) {
            return preg_replace(
                '/(<div[^>]*class="[^"]*form-group-submit[^"]*"[^>]*>[\s\S]*?<div[^>]*class="[^"]*col-[^"]*"[^>]*>[\s\S]*?<input[^>]*type="submit"[^>]*>[\s\S]*?<\/p>)(\s*<\/div>)/i',
                '$1' . $badge . '$2',
                $form_html,
                1
            );
        }
        return $form_html . $badge;
    }

    public function render_wpforms_ssr_badge($form_data, $deprecated, $title, $description, $errors) {
        // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped inside get_ssr_trust_badge_html()
        echo self::get_ssr_trust_badge_html();
    }

    public function append_elementor_ssr_badge($content, $widget) {
        if (!is_object($widget) || !method_exists($widget, 'get_name') || $widget->get_name() !== 'form') {
            return $content;
        }
        if (strpos($content, 'ztds-trust-badge') !== false) {
            return $content;
        }
        $badge = self::get_ssr_trust_badge_html();
        if (empty($badge)) {
            return $content;
        }
        return str_replace('</form>', $badge . '</form>', $content);
    }

    /**
     * Retrieve or generate the admin-only vault secret (never exposed on public frontend)
     */
    private static function get_admin_vault_secret() {
        $secret = get_option('ztds_admin_vault_secret', '');
        if (empty($secret) || !is_string($secret) || strlen($secret) < 32) {
            $secret = wp_generate_password(48, false, false);
            update_option('ztds_admin_vault_secret', $secret, false);
        }
        return $secret;
    }

    /**
     * Add direct "Settings" link on the Plugins list table (wp-admin/plugins.php)
     */
    public function add_plugin_action_links($links) {
        $settings_link = '<a href="' . esc_url(admin_url('options-general.php?page=privacyscrubber-ztds')) . '" style="font-weight:600;color:#0284c7;">Settings</a>';
        array_unshift($links, $settings_link);
        return $links;
    }

    /**
     * Add "Support & Feedback" and "Rate (5/5)" links to the plugin row on wp-admin/plugins.php
     */
    public function add_plugin_row_meta($links, $file) {
        if (plugin_basename(__FILE__) === $file) {
            $links[] = '<a href="https://wordpress.org/support/plugin/privacyscrubber-ztds-guard/" target="_blank" rel="noopener noreferrer" style="font-weight:600;color:#0284c7;">Support &amp; Feedback</a>';
            $links[] = '<a href="https://wordpress.org/support/plugin/privacyscrubber-ztds-guard/reviews/#new-post" target="_blank" rel="noopener noreferrer" style="font-weight:600;color:#d97706;" title="Leave a review on WordPress.org">Rate (5/5)</a>';
        }
        return $links;
    }

    /**
     * Default badge setting: ON for Direct Commercial edition, opt-in ('0') for WordPress.org Directory edition (Guideline #10)
     */
    private static function get_default_badge_flag() {
        return ZTDS_WP_ORG_EDITION ? '0' : '1';
    }

    /**
     * Enqueue client-side ZTDS Form Guard on frontend
     */
    public function enqueue_frontend_scripts() {
        $default_badge = self::get_default_badge_flag();
        $license_key = get_option('ztds_license_key', '');
        $profile = get_option('ztds_profile', 'General');
        $routing_mode = get_option('ztds_routing_mode', 'smart_crm');
        $show_badge = get_option('ztds_show_badge', $default_badge) === '1';
        $badge_links = get_option('ztds_badge_links', $default_badge) === '1';
        $site_key = get_option('ztds_site_public_key', '');
        $custom_selectors = get_option('ztds_custom_selectors', '');
        $custom_terms_raw = get_option('ztds_custom_terms', '');
        $custom_terms = array_values(array_filter(array_map('trim', explode(',', (string) $custom_terms_raw))));

        // Generate site key if missing
        if (empty($site_key)) {
            $site_key = wp_generate_password(32, false);
            update_option('ztds_site_public_key', $site_key);
        }

        $selectors = array(
            'form.wpcf7-form',
            'form.wpforms-form',
            'form.elementor-form',
            '.gform_wrapper form',
            'form[id^="gform_"]',
            'form.fluentform',
            '#commentform',
            'form[data-ztds="true"]'
        );

        if (!empty($custom_selectors)) {
            $custom_arr = array_filter(array_map('trim', explode(',', $custom_selectors)));
            $selectors = array_merge($selectors, $custom_arr);
        }

        $fg_ver = ZTDS_WP_VERSION . '.' . (string) @filemtime(ZTDS_WP_PATH . 'assets/ztds-form-guard.js');
        wp_enqueue_script(
            'ztds-form-guard',
            ZTDS_WP_URL . 'assets/ztds-form-guard.js',
            array(),
            $fg_ver,
            true // Load in footer
        );

        $is_pro = self::is_licensed_key($license_key);
        $is_specialized = strtolower(trim($profile)) !== 'general';
        $free_char_limit = $is_specialized ? 5000 : 15000;

        $config = array(
            'profile' => sanitize_text_field($profile),
            'routingMode' => sanitize_text_field($routing_mode),
            'isPro' => $is_pro,
            'charLimit' => $is_pro ? 1000000 : $free_char_limit,
            'showBadge' => $show_badge,
            'badgeLinks' => $badge_links,
            'sitePublicKey' => $site_key,
            'siteDomain' => self::get_clean_site_domain(),
            'domainCertToken' => get_option('ztds_domain_cert_token', ''),
            'customTerms' => $custom_terms,
            'selectors' => $selectors,
            'excludeSelectors' => array(
                '.search-form',
                '.woocommerce-form-login',
                'form.woocommerce-EditAccountForm',
                'form.woocommerce-form-register',
                'form.lost_reset_password',
                '.wp-block-search',
                'form[action*="wp-login.php"]'
            )
        );

        wp_localize_script('ztds-form-guard', 'ZTDS_CONFIG', $config);
    }

    /**
     * Enqueue Admin decryption controller on form entries screens
     */
    public function enqueue_admin_scripts($hook) {
        $adm_ver = ZTDS_WP_VERSION . '.' . (string) @filemtime(ZTDS_WP_PATH . 'assets/ztds-admin.js');
        wp_enqueue_script(
            'ztds-admin-reveal',
            ZTDS_WP_URL . 'assets/ztds-admin.js',
            array(),
            $adm_ver,
            true
        );

        $site_key = get_option('ztds_site_public_key', '');
        $admin_secret = current_user_can('manage_options') ? self::get_admin_vault_secret() : '';
        wp_localize_script('ztds-admin-reveal', 'ZTDS_ADMIN_CONFIG', array(
            'sitePublicKey' => $site_key,
            'adminVaultSecret' => $admin_secret,
            'adminKeyStorageKey' => 'ztds_admin_key_' . md5(get_site_url())
        ));
    }

    /**
     * Register Admin Menu Page (both under Settings and top-level sidebar with official ZTDS™ SVG emblem)
     */
    public function add_admin_menu() {
        add_options_page(
            'PrivacyScrubber ZTDS',
            'PrivacyScrubber ZTDS',
            'manage_options',
            'privacyscrubber-ztds',
            array($this, 'render_settings_page')
        );
        $menu_svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="1.2 2.2 29.6 27.6" fill="none"><path d="M12.5 3C5.5 3 2 7.5 2 16C2 24.5 5.5 29 12.5 29V22C7.5 22 6.5 19 6.5 16C6.5 13 7.5 10 12.5 10V3Z" fill="#a7aaad"/><path d="M19.5 3C26.5 3 30 7.5 30 16C30 24.5 26.5 29 19.5 29V22C24.5 22 25.5 19 25.5 16C25.5 13 24.5 10 19.5 10V3Z" fill="#a7aaad"/><path d="M16 6.5L22.5 16L16 25.5L9.5 16Z" fill="#10b981"/></svg>';
        $icon_data_uri = 'data:image/svg+xml;base64,' . base64_encode($menu_svg);
        add_menu_page(
            'PrivacyScrubber ZTDS Guard',
            'ZTDS™ Guard',
            'manage_options',
            'privacyscrubber-ztds',
            array($this, 'render_settings_page'),
            $icon_data_uri,
            81
        );
    }

    /**
     * Register plugin settings
     */
    public function register_settings() {
        $text_args = array('type' => 'string', 'sanitize_callback' => 'sanitize_text_field');
        $key_args = array('type' => 'string', 'sanitize_callback' => array(__CLASS__, 'sanitize_license_key_input'));
        register_setting('ztds_settings_group', 'ztds_license_key', $key_args);
        register_setting('ztds_settings_group', 'ztds_profile', $text_args);
        register_setting('ztds_settings_group', 'ztds_routing_mode', $text_args);
        register_setting('ztds_settings_group', 'ztds_team_pin', $text_args);
        register_setting('ztds_settings_group', 'ztds_show_badge', $text_args);
        register_setting('ztds_settings_group', 'ztds_badge_links', $text_args);
        register_setting('ztds_settings_group', 'ztds_site_public_key', $text_args);
        register_setting('ztds_settings_group', 'ztds_custom_selectors', $text_args);
        register_setting('ztds_settings_group', 'ztds_custom_terms', $text_args);
    }

    /**
     * Inject hidden field for Contact Form 7
     */
    public function add_cf7_hidden_fields($hidden_fields) {
        $hidden_fields['_ztds_vault_payload'] = '';
        return $hidden_fields;
    }

    /**
     * Append 1-Tap Staff Lead Card, AI-Safe Prompt Copy, and Encrypted Vault Payload to Contact Form 7 emails
     */
    public function append_cf7_mail_vault($components, $contact_form, $mail_object) {
        $vault_data = $this->current_request_sealed_vault;
        if (!empty($vault_data) && is_array($components) && isset($components['body'])) {
            if (strpos($components['body'], $vault_data) === false) {
                $inbox_url = admin_url('options-general.php?page=privacyscrubber-ztds#ztds-encrypted-inbox');
                $staff_card_url = $this->current_request_staff_card_url;
                $ai_safe = $this->current_request_ai_safe_summary;

                $footer = "\n\n---\n[PrivacyScrubber ZTDS™ Guard — Lead Action & Zero-Trust Vault]\n";
                if (!empty($staff_card_url)) {
                    $footer .= "• 1-Tap Staff Lead Card (Call / WhatsApp / Reply / Save Contact on Your Device — No WP-Admin Login):\n" . $staff_card_url . "\n\n";
                }
                if (!empty($ai_safe)) {
                    $footer .= "• AI-Safe Copy (100% Sanitized for ChatGPT / Claude / CRM AI Copilots):\n" . $ai_safe . "\n\n";
                }
                $footer .= "• WP-Admin Encrypted Inbox (1-Click Reveal):\n" . $inbox_url . "\nVault Payload: " . $vault_data . "\n";
                $components['body'] .= $footer;
            }
        }
        return $components;
    }

    private static function b64u_encode($bin) {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    private static function b64u_decode($str) {
        if (!is_string($str) || $str === '') {
            return false;
        }
        $pad = strlen($str) % 4;
        if ($pad > 0) {
            $str .= str_repeat('=', 4 - $pad);
        }
        return base64_decode(strtr($str, '-_', '+/'), true);
    }

    /**
     * Decode transit payload (ztds_v1_kxor / ztds_v1_sync) in PHP RAM, validate token map schema,
     * and re-seal with admin-only secret (ztds_v3_gcm:<iv_b64u>:<ct_tag_b64u>, legacy ztds_v2_adm fallback).
     */
    private function unwrap_and_reseal_vault_payload($vault_data) {
        if (!is_string($vault_data) || strlen($vault_data) < 16 || strlen($vault_data) > 32768) {
            return '';
        }
        $site_key = get_option('ztds_site_public_key', 'ZTDS_DEFAULT_IN_BROWSER_KEY_2026');
        $json_str = '';

        if (strpos($vault_data, 'ztds_v1_gcm:') === 0) {
            if (!function_exists('openssl_decrypt')) {
                return '';
            }
            $b64 = substr($vault_data, strlen('ztds_v1_gcm:'));
            $raw = base64_decode($b64, true);
            if ($raw === false || strlen($raw) <= 28) {
                return '';
            }
            $iv = substr($raw, 0, 12);
            $tag = substr($raw, -16);
            $cipher = substr($raw, 12, -16);
            $gcm_key = substr(str_pad((string) $site_key, 32, '0'), 0, 32);
            $dec = openssl_decrypt($cipher, 'aes-256-gcm', $gcm_key, OPENSSL_RAW_DATA, $iv, $tag);
            if ($dec === false || $dec === '') {
                return '';
            }
            $json_str = $dec;
        } elseif (strpos($vault_data, 'ztds_v1_kxor:') === 0) {
            $body = substr($vault_data, strlen('ztds_v1_kxor:'));
            $iv = '';
            $b64 = $body;
            if (strpos($body, ':') !== false) {
                $parts = explode(':', $body, 2);
                $iv = $parts[0];
                $b64 = $parts[1];
            }
            $raw = base64_decode($b64, true);
            if ($raw === false || strlen($raw) === 0) {
                return '';
            }
            $key_str = $iv !== '' ? ($site_key . ':' . $iv) : $site_key;
            $key_len = strlen($key_str);
            $raw_len = strlen($raw);
            $out = '';
            for ($i = 0; $i < $raw_len; $i++) {
                $out .= chr(ord($raw[$i]) ^ ord($key_str[$i % $key_len]));
            }
            $json_str = $out;
        } elseif (strpos($vault_data, 'ztds_v1_sync:') === 0 || strpos($vault_data, 'ztds_v1_b64:') === 0 || strpos($vault_data, 'ztds_v1_plain:') === 0) {
            $b64 = substr($vault_data, strpos($vault_data, ':') + 1);
            $raw = base64_decode($b64, true);
            if ($raw === false) {
                return '';
            }
            $json_str = $raw;
        } else {
            return '';
        }

        $decoded = json_decode($json_str, true);
        if (!is_array($decoded) || empty($decoded) || count($decoded) > 100) {
            return '';
        }

        $clean_map = array();
        foreach ($decoded as $token => $val) {
            if (!is_string($token) || !is_string($val) || strlen($val) > 2000) {
                continue;
            }
            if (preg_match('/^(?:\[[A-Z0-9_]{2,32}_\d+\]|email-\d+@ztds-redacted\.org|\+1000555\d{4,8})$/i', $token)) {
                $clean_map[$token] = $val;
            }
        }
        if (empty($clean_map)) {
            return '';
        }
        $this->current_request_clean_map = $clean_map;

        $clean_json = wp_json_encode($clean_map);
        if (!is_string($clean_json) || empty($clean_json)) {
            return '';
        }

        $admin_secret = self::get_admin_vault_secret();
        if (function_exists('openssl_encrypt') && function_exists('openssl_get_cipher_methods') && in_array('aes-256-gcm', openssl_get_cipher_methods(), true)) {
            $aes_key = hash('sha256', $admin_secret, true);
            $iv = function_exists('random_bytes')
                ? random_bytes(12)
                : substr(hash('sha256', wp_generate_password(32, true, true) . uniqid('', true), true), 0, 12);
            $tag = '';
            $ct = openssl_encrypt($clean_json, 'aes-256-gcm', $aes_key, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
            if ($ct !== false && strlen($tag) === 16) {
                return 'ztds_v3_gcm:' . self::b64u_encode($iv) . ':' . self::b64u_encode($ct . $tag);
            }
        }

        // Legacy fallback only when OpenSSL AES-256-GCM is unavailable on the host
        $adm_iv = strtolower(wp_generate_password(16, false, false));
        $adm_key = $admin_secret . ':' . $adm_iv;
        $adm_key_len = strlen($adm_key);
        $json_len = strlen($clean_json);
        $cipher = '';
        for ($j = 0; $j < $json_len; $j++) {
            $cipher .= chr(ord($clean_json[$j]) ^ ord($adm_key[$j % $adm_key_len]));
        }
        $cipher_b64 = base64_encode($cipher);
        $hmac16 = substr(hash_hmac('sha256', $cipher_b64, $adm_key), 0, 16);
        return 'ztds_v2_adm:' . $adm_iv . ':' . $hmac16 . ':' . $cipher_b64;
    }

    /**
     * Unseal ztds_v3_gcm (AES-256-GCM) or legacy ztds_v2_adm payload in PHP RAM using Admin Vault Secret
     */
    private function unseal_adm_vault_in_ram($sealed_adm) {
        if (!is_string($sealed_adm)) {
            return array();
        }
        if (strpos($sealed_adm, 'ztds_v3_gcm:') === 0) {
            if (!function_exists('openssl_decrypt')) {
                return array();
            }
            $parts = explode(':', substr($sealed_adm, strlen('ztds_v3_gcm:')), 2);
            if (count($parts) < 2) {
                return array();
            }
            $iv = self::b64u_decode($parts[0]);
            $ct_and_tag = self::b64u_decode($parts[1]);
            if ($iv === false || $ct_and_tag === false || strlen($iv) !== 12 || strlen($ct_and_tag) < 16) {
                return array();
            }
            $ct = substr($ct_and_tag, 0, -16);
            $tag = substr($ct_and_tag, -16);
            $aes_key = hash('sha256', self::get_admin_vault_secret(), true);
            $plain = openssl_decrypt($ct, 'aes-256-gcm', $aes_key, OPENSSL_RAW_DATA, $iv, $tag);
            if ($plain === false || $plain === '') {
                return array();
            }
            $decoded = json_decode($plain, true);
            return is_array($decoded) ? $decoded : array();
        }
        if (strpos($sealed_adm, 'ztds_v2_adm:') !== 0) {
            return array();
        }
        $parts = explode(':', substr($sealed_adm, strlen('ztds_v2_adm:')), 3);
        if (count($parts) < 3) {
            return array();
        }
        $adm_iv = $parts[0];
        $hmac16 = $parts[1];
        $cipher_b64 = $parts[2];
        $adm_key = self::get_admin_vault_secret() . ':' . $adm_iv;
        $expected_hmac = substr(hash_hmac('sha256', $cipher_b64, $adm_key), 0, 16);
        if (!hash_equals($expected_hmac, $hmac16)) {
            return array();
        }
        $cipher = base64_decode($cipher_b64, true);
        if ($cipher === false || $cipher === '') {
            return array();
        }
        $key_len = strlen($adm_key);
        $c_len = strlen($cipher);
        $plain = '';
        for ($i = 0; $i < $c_len; $i++) {
            $plain .= chr(ord($cipher[$i]) ^ ord($adm_key[$i % $key_len]));
        }
        $decoded = json_decode($plain, true);
        return is_array($decoded) ? $decoded : array();
    }

    /**
     * Mint a client-RAM 1-Tap Staff Lead Card URL (#ztds_seal=ztds_card_v2.<eph_key>.<pin_flag>.<iv_b64u>.<ct_plus_tag_b64u>)
     * Encrypted with AES-256-GCM; fragment (#ztds_seal) never leaves the client browser over HTTP per RFC 3986.
     */
    private function mint_staff_lead_card_url($raw_fields, $ai_safe_summary, $clean_map) {
        if (empty($raw_fields) && empty($clean_map)) {
            return '';
        }
        $site_host = wp_parse_url(home_url(), PHP_URL_HOST);
        $payload_arr = array(
            'v'       => 2,
            'site'    => $site_host ? $site_host : 'wordpress',
            'ts'      => gmdate('Y-m-d H:i \U\T\C'),
            'fields'  => is_array($raw_fields) ? $raw_fields : array(),
            'ai_safe' => (string) $ai_safe_summary,
            'map'     => is_array($clean_map) ? $clean_map : array(),
        );
        $json_ascii = wp_json_encode($payload_arr);
        if (!is_string($json_ascii) || $json_ascii === '') {
            return '';
        }
        $team_pin = preg_replace('/[^0-9A-Za-z]/', '', (string) get_option('ztds_team_pin', ''));
        $pin_flag = strlen($team_pin) > 0 ? '1' : '0';
        $eph_key = strtolower(wp_generate_password(16, false, false));
        $b64u = function($bin) {
            return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
        };

        if (function_exists('openssl_encrypt') && function_exists('random_bytes')) {
            $iv = random_bytes(12);
            $tag = '';
            $aes_key = hash('sha256', $eph_key . ':' . $team_pin, true);
            $ct = openssl_encrypt($json_ascii, 'aes-256-gcm', $aes_key, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
            if ($ct !== false && strlen($tag) === 16) {
                return home_url('/?ztds_lead_card=1') . '#ztds_seal=ztds_card_v2.' . $eph_key . '.' . $pin_flag . '.' . $b64u($iv) . '.' . $b64u($ct . $tag);
            }
        }

        // Legacy v1 fallback only if OpenSSL AES-256-GCM is unavailable
        $payload_arr['v'] = 1;
        $json_v1 = wp_json_encode($payload_arr);
        $xor_key = $pin_flag === '1' ? ($eph_key . ':' . $team_pin) : $eph_key;
        $key_len = strlen($xor_key);
        $json_len = strlen($json_v1);
        $cipher = '';
        for ($i = 0; $i < $json_len; $i++) {
            $cipher .= chr(ord($json_v1[$i]) ^ ord($xor_key[$i % $key_len]));
        }
        $b64url = $b64u($cipher);
        $hmac16 = substr(hash_hmac('sha256', $b64url, self::get_admin_vault_secret() . ':' . $eph_key), 0, 16);
        return home_url('/?ztds_lead_card=1') . '#ztds_seal=ztds_card_v1.' . $eph_key . '.' . $pin_flag . '.' . $hmac16 . '.' . $b64url;
    }

    private static function safe_substr($str, $start, $len) {
        if (function_exists('mb_substr')) {
            return mb_substr($str, $start, $len, 'UTF-8');
        }
        return substr($str, $start, $len);
    }

    private static function build_reverse_token_map($clean_map) {
        $pairs = array();
        if (!is_array($clean_map)) {
            return $pairs;
        }
        $ordered = array();
        foreach ($clean_map as $tok => $real_val) {
            if (is_string($real_val) && strlen(trim($real_val)) >= 2) {
                $ordered[$tok] = $real_val;
            }
        }
        uasort($ordered, function($a, $b) {
            return strlen($b) - strlen($a);
        });
        foreach ($ordered as $tok => $real_val) {
            if (!isset($pairs[$real_val])) {
                $pairs[$real_val] = $tok;
            }
        }
        return $pairs;
    }

    private static function flatten_post_fields($data, $prefix = '', $depth = 0, &$out = array()) {
        if (!is_array($data) || $depth > 4 || count($out) >= 64) {
            return $out;
        }
        foreach ($data as $k => $v) {
            if (count($out) >= 64) {
                break;
            }
            $seg = sanitize_key((string) $k);
            if ($seg === '') {
                continue;
            }
            $flat_key = $prefix === '' ? $seg : ($prefix . '_' . $seg);
            if (is_array($v)) {
                self::flatten_post_fields($v, $flat_key, $depth + 1, $out);
            } elseif (is_string($v) && strlen(trim($v)) > 0) {
                $out[$flat_key] = $v;
            }
        }
        return $out;
    }

    /**
     * Reconstruct a 1-Tap Staff Lead Card URL in PHP RAM from a tokenized inbox summary + sealed admin vault
     */
    private function build_staff_card_url_from_inbox_item($summary, $sealed_adm) {
        $clean_map = $this->unseal_adm_vault_in_ram($sealed_adm);
        if (empty($clean_map)) {
            return '';
        }
        $raw_fields = array();
        $segments = explode(' | ', (string) $summary);
        foreach ($segments as $seg) {
            $seg = trim($seg);
            if ($seg === '') {
                continue;
            }
            if (strpos($seg, ': ') !== false) {
                $parts = explode(': ', $seg, 2);
                $raw_key = trim($parts[0]);
                $label = self::humanize_field_label($raw_key);
                $val = strtr($parts[1], $clean_map);
                self::assign_unique_field_label($raw_fields, $label, $raw_key, $val);
            }
        }
        return $this->mint_staff_lead_card_url($raw_fields, $summary, $clean_map);
    }

    /**
     * Universal capture of sanitized submissions into the local Encrypted Vault Inbox (max 50 entries, zero plaintext PII in MySQL)
     */
    public function capture_encrypted_submission() {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Captures public frontend form submissions carrying sealed _ztds_vault_payload.
        if (empty($_POST['_ztds_vault_payload'])) {
            return;
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $vault_data = sanitize_text_field(wp_unslash($_POST['_ztds_vault_payload']));
        // Strip transit vault field immediately so downstream plugins, webhooks, and public logs never receive it
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        unset($_POST['_ztds_vault_payload'], $_REQUEST['_ztds_vault_payload']);

        if (strpos($vault_data, 'ztds_v1_') !== 0) {
            return;
        }

        $sealed_adm = $this->unwrap_and_reseal_vault_payload($vault_data);
        if (empty($sealed_adm)) {
            return;
        }
        $this->current_request_sealed_vault = $sealed_adm;
        $clean_map = is_array($this->current_request_clean_map) ? $this->current_request_clean_map : array();

        $ignored_keys = array('_ztds_vault_payload', '_wpnonce', '_wp_http_referer', 'action', 'submit', 'g-recaptcha-response', 'h-captcha-response', 'cf-turnstile-response');
        $summary_parts = array();
        $ai_safe_parts = array();
        $raw_fields_ram = array();

        // Build single-pass longest-first reverse map so Smart CRM values tokenize cleanly before MySQL save
        $rev_map = self::build_reverse_token_map($clean_map);

        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $flat_post = self::flatten_post_fields($_POST);
        foreach ($flat_post as $clean_k => $v) {
            if (empty($clean_k) || in_array($clean_k, $ignored_keys, true) || strpos($clean_k, '_wpcf7') === 0 || strpos($clean_k, 'gform_') === 0) {
                continue;
            }
            $clean_v = sanitize_text_field(wp_unslash($v));
            $tokenized_v = !empty($rev_map) ? strtr($clean_v, $rev_map) : $clean_v;
            // Reconstruct unmasked value in volatile PHP RAM solely for minting the #ztds_seal fragment link (single-pass)
            $unmasked_v = !empty($clean_map) ? strtr($clean_v, $clean_map) : $clean_v;
            $human_label = self::humanize_field_label($clean_k);
            self::assign_unique_field_label($raw_fields_ram, $human_label, $clean_k, self::safe_substr($unmasked_v, 0, 500));
            $summary_parts[] = $clean_k . ': ' . self::safe_substr($tokenized_v, 0, 160);
            $ai_safe_parts[] = $human_label . ': ' . self::safe_substr($tokenized_v, 0, 240);
        }
        if (empty($summary_parts)) {
            return;
        }

        $tokenized_summary = implode(' | ', array_slice($summary_parts, 0, 8));
        $this->current_request_ai_safe_summary = implode(' | ', array_slice($ai_safe_parts, 0, 8));
        $this->current_request_staff_card_url = $this->mint_staff_lead_card_url($raw_fields_ram, $this->current_request_ai_safe_summary, $clean_map);

        $inbox = get_option('ztds_encrypted_inbox', array());
        if (!is_array($inbox)) {
            $inbox = array();
        }
        array_unshift($inbox, array(
            'time'    => current_time('mysql'),
            'summary' => $tokenized_summary,
            'payload' => $sealed_adm,
        ));
        $inbox = array_slice($inbox, 0, 50);
        update_option('ztds_encrypted_inbox', $inbox, false);
    }

    /**
     * Sanitize native WordPress comment storage (#commentform) before wp_comments MySQL insert
     */
    public function scrub_wp_comment_storage($commentdata) {
        if (!is_array($commentdata)) {
            return $commentdata;
        }
        $has_map = !empty($this->current_request_clean_map) && is_array($this->current_request_clean_map);
        $rev_map = $has_map ? self::build_reverse_token_map($this->current_request_clean_map) : array();
        if (!empty($rev_map) && !empty($commentdata['comment_content']) && is_string($commentdata['comment_content'])) {
            $commentdata['comment_content'] = strtr($commentdata['comment_content'], $rev_map);
        }
        $mode = strtolower((string) get_option('ztds_routing_mode', 'smart_crm'));
        if ($mode === 'strict' || $mode === 'strict_zero_egress') {
            if (!empty($rev_map) && !empty($commentdata['comment_author']) && is_string($commentdata['comment_author'])) {
                $commentdata['comment_author'] = strtr($commentdata['comment_author'], $rev_map);
            }
            if (!empty($commentdata['comment_author_email']) && is_string($commentdata['comment_author_email'])) {
                $raw_email = trim($commentdata['comment_author_email']);
                $mapped_email = !empty($rev_map) ? strtr($raw_email, $rev_map) : $raw_email;
                if (preg_match('/^\[EMAIL_(\d+)\]$/i', $mapped_email, $em)) {
                    $commentdata['comment_author_email'] = 'email-' . $em[1] . '@ztds-redacted.org';
                } elseif (preg_match('/^email-\d+@ztds-redacted\.org$/i', $mapped_email)) {
                    $commentdata['comment_author_email'] = $mapped_email;
                } elseif (strpos($mapped_email, '@') !== false) {
                    $commentdata['comment_author_email'] = 'email-' . substr(hash('sha256', strtolower($raw_email)), 0, 8) . '@ztds-redacted.org';
                }
            }
        }
        return $commentdata;
    }

    /**
     * Scrub Flamingo inbound messages before they are written to WordPress MySQL (wp_posts / wp_postmeta)
     * Ensures zero raw PII in MySQL even when Smart CRM Mode passes contact identity to outbound CRM/Email.
     */
    public function scrub_flamingo_mysql_storage($args) {
        if (!is_array($args) || empty($this->current_request_clean_map)) {
            return $args;
        }
        $rev_map = self::build_reverse_token_map($this->current_request_clean_map);
        if (empty($rev_map)) {
            return $args;
        }
        $replace_fn = function($val) use (&$replace_fn, $rev_map) {
            if (is_array($val)) {
                foreach ($val as $k => $v) {
                    $val[$k] = $replace_fn($v);
                }
                return $val;
            }
            if (is_string($val) && $val !== '') {
                return strtr($val, $rev_map);
            }
            return $val;
        };
        foreach (array('subject', 'from', 'from_name', 'from_email', 'fields', 'meta') as $field_key) {
            if (isset($args[$field_key])) {
                $args[$field_key] = $replace_fn($args[$field_key]);
            }
        }
        return $args;
    }

    /**
     * Render standalone 1-Tap Staff Lead Action Card (/?ztds_lead_card=1#ztds_seal=...)
     * Decrypts the RFC 3986 URI fragment 100% locally in browser RAM without requiring WP-Admin login.
     */
    public function render_staff_lead_card_endpoint() {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        if (empty($_GET['ztds_lead_card'])) {
            return;
        }
        nocache_headers();
        header('Content-Type: text/html; charset=utf-8');
        header('X-Robots-Tag: noindex, nofollow, noarchive');
        header('Referrer-Policy: no-referrer');
        $site_name = get_bloginfo('name');
        $site_host = wp_parse_url(home_url(), PHP_URL_HOST);
        $cert_info = self::ensure_domain_certificate(false);
        $verify_url = 'https://ztds.ai/verify/?domain=' . rawurlencode($site_host) . (!empty($cert_info['token']) ? '#cert=' . rawurlencode($cert_info['token']) : '');
        ?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <title>ZTDS™ 1-Tap Staff Lead Card — <?php echo esc_html($site_name ? $site_name : $site_host); ?></title>
    <style>
        :root { color-scheme: dark; }
        * { box-sizing: border-box; }
        body {
            margin: 0;
            padding: 20px 14px 48px;
            background: radial-gradient(circle at 50% 0%, #0f172a 0%, #020617 75%);
            color: #f8fafc;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            min-height: 100vh;
            line-height: 1.5;
        }
        .ztds-wrap { max-width: 640px; margin: 0 auto; }
        .ztds-card {
            background: rgba(15, 23, 42, 0.94);
            border: 1px solid rgba(16, 185, 129, 0.35);
            border-radius: 16px;
            padding: 22px 20px;
            box-shadow: 0 20px 45px rgba(2, 6, 23, 0.7), 0 0 24px rgba(16, 185, 129, 0.08);
            margin-bottom: 16px;
        }
        .ztds-header { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-bottom: 14px; }
        .ztds-brand { display: flex; align-items: center; gap: 12px; }
        .ztds-badge {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            padding: 4px 10px;
            border-radius: 9999px;
            background: rgba(16, 185, 129, 0.14);
            border: 1px solid rgba(16, 185, 129, 0.45);
            color: #34d399;
            font-size: 11px;
            font-weight: 700;
            letter-spacing: 0.4px;
            font-family: monospace;
        }
        .ztds-actions-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(135px, 1fr));
            gap: 10px;
            margin: 16px 0 20px;
        }
        .ztds-act-btn {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 8px;
            min-height: 46px;
            padding: 10px 14px;
            border-radius: 10px;
            font-size: 13.5px;
            font-weight: 700;
            text-decoration: none;
            cursor: pointer;
            border: 1px solid transparent;
            transition: transform 0.12s ease, opacity 0.12s ease;
            text-align: center;
            font-family: inherit;
        }
        .ztds-act-btn:active { transform: scale(0.98); }
        .ztds-btn-call { background: #059669; color: #ffffff; border-color: #10b981; }
        .ztds-btn-mail { background: #0284c7; color: #ffffff; border-color: #38bdf8; }
        .ztds-btn-wa { background: #15803d; color: #ffffff; border-color: #22c55e; }
        .ztds-btn-vcf { background: #1e293b; color: #e2e8f0; border-color: #475569; }
        .ztds-field-list { display: flex; flex-direction: column; gap: 10px; }
        .ztds-field-row {
            background: rgba(2, 6, 23, 0.65);
            border: 1px solid #1e293b;
            border-radius: 10px;
            padding: 12px 14px;
            display: flex;
            align-items: flex-start;
            justify-content: space-between;
            gap: 12px;
        }
        .ztds-field-label {
            font-size: 10.5px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.6px;
            color: #94a3b8;
            margin-bottom: 3px;
        }
        .ztds-field-val {
            font-size: 14.5px;
            font-weight: 600;
            color: #f8fafc;
            word-break: break-word;
            white-space: pre-wrap;
        }
        .ztds-copy-mini {
            background: #1e293b;
            color: #cbd5e1;
            border: 1px solid #334155;
            border-radius: 6px;
            padding: 5px 10px;
            font-size: 11.5px;
            font-weight: 600;
            cursor: pointer;
            flex-shrink: 0;
        }
        .ztds-ai-box {
            margin-top: 18px;
            padding: 14px 16px;
            border-radius: 12px;
            background: rgba(15, 23, 42, 0.8);
            border: 1px dashed #334155;
        }
        .ztds-pin-box {
            text-align: center;
            padding: 24px 16px;
        }
        .ztds-pin-input {
            background: #020617;
            border: 1px solid #38bdf8;
            color: #f8fafc;
            font-size: 20px;
            font-family: monospace;
            letter-spacing: 6px;
            text-align: center;
            padding: 10px 14px;
            border-radius: 10px;
            width: 180px;
            margin-right: 8px;
        }
    </style>
</head>
<body>
    <main class="ztds-wrap">
        <div class="ztds-card">
            <div class="ztds-header">
                <div class="ztds-brand">
                    <div style="width:42px;height:42px;border-radius:10px;background:#020617;border:1px solid rgba(16,185,129,0.5);display:flex;align-items:center;justify-content:center;flex-shrink:0;">
                        <?php
                        // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static SVG logo
                        echo self::get_ztds_logo_svg(28);
                        ?>
                    </div>
                    <div>
                        <h1 style="margin:0;font-size:17px;font-weight:700;color:#ffffff;">1-Tap Staff Lead Card</h1>
                        <div style="font-size:12px;color:#94a3b8;"><?php echo esc_html($site_host); ?> &middot; On-Device Unlock</div>
                    </div>
                </div>
                <span class="ztds-badge" id="ztds_card_status_badge">ON-DEVICE ONLY &middot; ZERO SERVER LOGS</span>
            </div>

            <p style="margin:0 0 12px;font-size:12.5px;color:#cbd5e1;">
                Unlocked privately in your browser (the unlock link stays on your device and is never sent to our servers). Use the 1-tap buttons below to call, reply, message on WhatsApp, or save the client contact without logging into WordPress Admin.
            </p>

            <div id="ztds_pin_gate" class="ztds-pin-box" style="display:none;">
                <div style="font-size:14px;font-weight:700;color:#f8fafc;margin-bottom:6px;">Enter Team PIN to Unlock This Lead</div>
                <div style="font-size:12px;color:#94a3b8;margin-bottom:14px;">Your PIN is remembered locally on this device so future leads open in 1 tap.</div>
                <div>
                    <input type="password" id="ztds_pin_input" class="ztds-pin-input" placeholder="••••" aria-label="Team PIN">
                    <button type="button" id="ztds_pin_submit" class="ztds-act-btn ztds-btn-call" style="display:inline-flex;">Unlock Lead</button>
                </div>
                <div id="ztds_pin_error" style="display:none;color:#f87171;font-size:12px;margin-top:8px;">Incorrect Team PIN. Please check with your site administrator.</div>
            </div>

            <div id="ztds_lead_content" style="display:none;">
                <div class="ztds-actions-grid" id="ztds_quick_actions"></div>
                <div class="ztds-field-list" id="ztds_fields_container"></div>

                <div class="ztds-ai-box" id="ztds_ai_safe_section" style="display:none;">
                    <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
                        <span style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.5px;color:#38bdf8;">AI-Safe Copy (For ChatGPT / Claude / Copilot)</span>
                        <button type="button" id="ztds_copy_ai_btn" class="ztds-copy-mini" style="border-color:#0284c7;color:#38bdf8;">Copy AI-Safe Text</button>
                    </div>
                    <div style="font-size:11.5px;color:#94a3b8;margin-bottom:6px;">Use this masked version if you paste the inquiry into ChatGPT or Claude to draft a response &mdash; zero personal data is exposed to external AI models.</div>
                    <pre id="ztds_ai_safe_text" style="margin:0;padding:10px;background:#020617;border:1px solid #1e293b;border-radius:8px;color:#cbd5e1;font-size:12px;font-family:monospace;white-space:pre-wrap;word-break:break-word;"></pre>
                </div>
            </div>

            <div id="ztds_empty_error" style="display:none;padding:18px;border-radius:10px;background:rgba(127,29,29,0.25);border:1px solid rgba(248,113,113,0.4);color:#fca5a5;font-size:13px;">
                No encrypted lead seal (<code>#ztds_seal=...</code>) was found in this link. Please open the full link directly from your notification email or WP-Admin Encrypted Inbox.
            </div>
        </div>

        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;font-size:11.5px;color:#94a3b8;padding:0 4px;">
            <span>Protected by <a href="https://privacyscrubber.com/?utm_source=wp_lead_card" target="_blank" rel="noopener noreferrer" style="color:#38bdf8;text-decoration:underline;">PrivacyScrubber ZTDS™ Guard</a></span>
            <a href="<?php echo esc_url($verify_url); ?>" target="_blank" rel="noopener noreferrer" style="color:#34d399;text-decoration:underline;">Verify Domain Certificate (<?php echo esc_html($cert_info['id']); ?>) &nearr;</a>
        </div>
    </main>

    <script>
    (async function() {
        var rawHash = window.location.hash || '';
        // Strip fragment from browser URL bar immediately after reading into volatile closure RAM
        if (rawHash && window.history && window.history.replaceState) {
            try {
                window.history.replaceState(null, document.title, window.location.pathname + window.location.search);
            } catch (_) {}
        }

        var emptyErr = document.getElementById('ztds_empty_error');
        var pinGate = document.getElementById('ztds_pin_gate');
        var pinInput = document.getElementById('ztds_pin_input');
        var pinSubmit = document.getElementById('ztds_pin_submit');
        var pinError = document.getElementById('ztds_pin_error');
        var leadContent = document.getElementById('ztds_lead_content');
        var actionsGrid = document.getElementById('ztds_quick_actions');
        var fieldsContainer = document.getElementById('ztds_fields_container');
        var aiSafeSection = document.getElementById('ztds_ai_safe_section');
        var aiSafeText = document.getElementById('ztds_ai_safe_text');
        var copyAiBtn = document.getElementById('ztds_copy_ai_btn');
        var statusBadge = document.getElementById('ztds_card_status_badge');

        var match = rawHash.match(/ztds_seal=(ztds_card_v[12]\.[A-Za-z0-9._-]+)/);
        if (!match) {
            emptyErr.style.display = 'block';
            return;
        }

        var parts = match[1].split('.');
        if (parts.length < 5) {
            emptyErr.style.display = 'block';
            return;
        }
        var sealVer = parts[0];
        var ephKey = parts[1];
        var pinFlag = parts[2];
        var part3 = parts[3];
        var part4 = parts.slice(4).join('.');
        var storageKey = 'ztds_staff_pin_' + window.location.hostname;

        function b64uToBytes(str) {
            var b64 = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
            while (b64.length % 4 !== 0) { b64 += '='; }
            var bin = atob(b64);
            var bytes = new Uint8Array(bin.length);
            for (var i = 0; i < bin.length; i++) {
                bytes[i] = bin.charCodeAt(i);
            }
            return bytes;
        }

        function safeJsonParse(jsonStr) {
            return JSON.parse(jsonStr, function(k, v) {
                return (k === '__proto__' || k === 'constructor' || k === 'prototype') ? undefined : v;
            });
        }

        async function decodeWithPin(pinVal) {
            try {
                var cleanPin = (pinFlag === '1') ? String(pinVal || '').replace(/[^0-9A-Za-z]/g, '') : '';
                if (pinFlag === '1' && !cleanPin) {
                    return null;
                }

                if (sealVer === 'ztds_card_v2') {
                    if (!window.crypto || !window.crypto.subtle) {
                        return null;
                    }
                    var ivBytes = b64uToBytes(part3);
                    var ctAndTagBytes = b64uToBytes(part4);
                    if (ivBytes.length !== 12 || ctAndTagBytes.length < 16) {
                        return null;
                    }
                    var keyMaterial = new TextEncoder().encode(ephKey + ':' + cleanPin);
                    var keyHash = await window.crypto.subtle.digest('SHA-256', keyMaterial);
                    var aesKey = await window.crypto.subtle.importKey('raw', keyHash, { name: 'AES-GCM' }, false, ['decrypt']);
                    var plainBuf = await window.crypto.subtle.decrypt({ name: 'AES-GCM', iv: ivBytes }, aesKey, ctAndTagBytes);
                    var outV2 = new TextDecoder('utf-8').decode(plainBuf);
                    var parsedV2 = safeJsonParse(outV2);
                    if (!parsedV2 || typeof parsedV2 !== 'object' || (parsedV2.v !== 2 && parsedV2.v !== 1)) {
                        return null;
                    }
                    return { data: parsedV2, isAuthenticatedV2: true };
                }

                // Legacy ztds_card_v1 fallback (unauthenticated XOR obfuscation)
                var cipherBytes = b64uToBytes(part4);
                var xorKey = (pinFlag === '1' && cleanPin) ? (ephKey + ':' + cleanPin) : ephKey;
                var outBytes = new Uint8Array(cipherBytes.length);
                for (var i = 0; i < cipherBytes.length; i++) {
                    outBytes[i] = cipherBytes[i] ^ xorKey.charCodeAt(i % xorKey.length);
                }
                var outV1 = '';
                if (typeof TextDecoder !== 'undefined') {
                    outV1 = new TextDecoder('utf-8').decode(outBytes);
                } else {
                    var bin = '';
                    for (var j = 0; j < outBytes.length; j++) {
                        bin += String.fromCharCode(outBytes[j]);
                    }
                    outV1 = decodeURIComponent(escape(bin));
                }
                var parsedV1 = safeJsonParse(outV1);
                if (!parsedV1 || typeof parsedV1 !== 'object' || parsedV1.v !== 1) return null;
                return { data: parsedV1, isAuthenticatedV2: false };
            } catch (e) {
                return null;
            }
        }

        function copyText(text, btn, labelAfter) {
            if (!navigator.clipboard || !navigator.clipboard.writeText) return;
            navigator.clipboard.writeText(text).then(function() {
                var orig = btn.textContent;
                btn.textContent = labelAfter || 'Copied!';
                setTimeout(function() { btn.textContent = orig; }, 1500);
            });
        }

        function renderLeadCard(data, isAuthenticatedV2) {
            pinGate.style.display = 'none';
            leadContent.style.display = 'block';
            if (statusBadge) {
                if (isAuthenticatedV2) {
                    statusBadge.textContent = 'VERIFIED ON-DEVICE UNLOCK · AES-256-GCM';
                } else {
                    statusBadge.textContent = 'LEGACY SEAL (UNVERIFIED)';
                    statusBadge.style.background = 'rgba(245, 158, 11, 0.14)';
                    statusBadge.style.borderColor = 'rgba(245, 158, 11, 0.45)';
                    statusBadge.style.color = '#fbbf24';
                }
            }

            var fields = data.fields || {};
            var map = data.map || {};
            if (Object.keys(fields).length === 0 && Object.keys(map).length > 0) {
                Object.keys(map).forEach(function(k) { fields[k] = map[k]; });
            }

            var nameVal = '';
            var emailVal = '';
            var phoneVal = '';
            var msgVal = '';
            var allLines = [];

            fieldsContainer.innerHTML = '';
            Object.keys(fields).forEach(function(label) {
                var val = String(fields[label] || '');
                var lLow = label.toLowerCase();
                if (!nameVal && lLow.indexOf('name') !== -1) nameVal = val;
                if (!emailVal && (lLow.indexOf('email') !== -1 || /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(val))) emailVal = val;
                if (!phoneVal && (lLow.indexOf('phone') !== -1 || lLow.indexOf('tel') !== -1)) phoneVal = val;
                if (!msgVal && (lLow.indexOf('message') !== -1 || lLow.indexOf('note') !== -1)) msgVal = val;
                allLines.push(label + ': ' + val);

                var row = document.createElement('div');
                row.className = 'ztds-field-row';
                var left = document.createElement('div');
                var lblEl = document.createElement('div');
                lblEl.className = 'ztds-field-label';
                lblEl.textContent = label;
                var valEl = document.createElement('div');
                valEl.className = 'ztds-field-val';
                valEl.textContent = val;
                left.appendChild(lblEl);
                left.appendChild(valEl);

                var cBtn = document.createElement('button');
                cBtn.type = 'button';
                cBtn.className = 'ztds-copy-mini';
                cBtn.textContent = 'Copy';
                cBtn.addEventListener('click', function() { copyText(val, cBtn, 'Copied!'); });

                row.appendChild(left);
                row.appendChild(cBtn);
                fieldsContainer.appendChild(row);
            });

            // Fallback phone detection from map or message if no dedicated Phone field
            if (!phoneVal) {
                Object.keys(map).forEach(function(tok) {
                    if (!phoneVal && (tok.indexOf('PHONE') !== -1 || /^\+1000555/.test(tok))) {
                        phoneVal = map[tok];
                    }
                });
            }

            actionsGrid.innerHTML = '';
            if (phoneVal) {
                var dialClean = phoneVal.replace(/[^+\d]/g, '');
                var waClean = phoneVal.replace(/[^\d]/g, '');
                if (dialClean.length >= 7) {
                    var callA = document.createElement('a');
                    callA.href = 'tel:' + dialClean;
                    callA.className = 'ztds-act-btn ztds-btn-call';
                    callA.textContent = 'Call Client';
                    actionsGrid.appendChild(callA);
                }
                if (waClean.length >= 7) {
                    var waA = document.createElement('a');
                    waA.href = 'https://wa.me/' + waClean;
                    waA.target = '_blank';
                    waA.rel = 'noopener noreferrer';
                    waA.className = 'ztds-act-btn ztds-btn-wa';
                    waA.textContent = 'WhatsApp Chat';
                    actionsGrid.appendChild(waA);
                }
            }
            if (emailVal) {
                var mailA = document.createElement('a');
                mailA.href = 'mailto:' + encodeURIComponent(emailVal) + '?subject=' + encodeURIComponent('Re: Your inquiry on ' + (data.site || window.location.hostname));
                mailA.className = 'ztds-act-btn ztds-btn-mail';
                mailA.textContent = 'Reply via Email';
                actionsGrid.appendChild(mailA);
            }

            var vcfBtn = document.createElement('button');
            vcfBtn.type = 'button';
            vcfBtn.className = 'ztds-act-btn ztds-btn-vcf';
            vcfBtn.textContent = 'Save Contact (.vcf)';
            vcfBtn.addEventListener('click', function() {
                var vcfLines = [
                    'BEGIN:VCARD',
                    'VERSION:3.0',
                    'FN:' + (nameVal || 'Website Lead'),
                    emailVal ? ('EMAIL;TYPE=INTERNET:' + emailVal) : '',
                    phoneVal ? ('TEL;TYPE=CELL:' + phoneVal) : '',
                    msgVal ? ('NOTE:' + msgVal.replace(/\r?\n/g, ' ')) : '',
                    'END:VCARD'
                ].filter(Boolean).join('\r\n');
                var blob = new Blob([vcfLines], { type: 'text/vcard;charset=utf-8' });
                var a = document.createElement('a');
                a.href = URL.createObjectURL(blob);
                a.download = (nameVal ? nameVal.toLowerCase().replace(/[^a-z0-9]+/g, '-') : 'lead') + '.vcf';
                document.body.appendChild(a);
                a.click();
                setTimeout(function() { URL.revokeObjectURL(a.href); a.remove(); }, 500);
            });
            actionsGrid.appendChild(vcfBtn);

            var copyAllBtn = document.createElement('button');
            copyAllBtn.type = 'button';
            copyAllBtn.className = 'ztds-act-btn ztds-btn-vcf';
            copyAllBtn.textContent = 'Copy Full Lead';
            copyAllBtn.addEventListener('click', function() {
                copyText(allLines.join('\n'), copyAllBtn, 'Copied All!');
            });
            actionsGrid.appendChild(copyAllBtn);

            if (data.ai_safe) {
                aiSafeSection.style.display = 'block';
                aiSafeText.textContent = data.ai_safe;
                copyAiBtn.onclick = function() {
                    copyText(data.ai_safe, copyAiBtn, 'Copied AI-Safe!');
                };
            }
        }

        if (pinFlag === '1') {
            var cachedPin = '';
            try { cachedPin = localStorage.getItem(storageKey) || ''; } catch (_) {}
            if (cachedPin) {
                var unlocked = await decodeWithPin(cachedPin);
                if (unlocked) {
                    renderLeadCard(unlocked.data, unlocked.isAuthenticatedV2);
                    return;
                }
            }
            pinGate.style.display = 'block';
            async function attemptUnlock() {
                var val = pinInput.value.trim();
                var res = await decodeWithPin(val);
                if (res) {
                    try { localStorage.setItem(storageKey, val); } catch (_) {}
                    pinError.style.display = 'none';
                    renderLeadCard(res.data, res.isAuthenticatedV2);
                } else {
                    pinError.style.display = 'block';
                }
            }
            pinSubmit.addEventListener('click', attemptUnlock);
            pinInput.addEventListener('keydown', function(e) { if (e.key === 'Enter') attemptUnlock(); });
        } else {
            var decoded = await decodeWithPin('');
            if (decoded) {
                renderLeadCard(decoded.data, decoded.isAuthenticatedV2);
            } else {
                emptyErr.style.display = 'block';
                emptyErr.textContent = 'Could not unlock this lead card on your device. Reopen the full link from your email or WP-Admin.';
            }
        }
    })();
    </script>
</body>
</html>
        <?php
        exit;
    }

    /**
     * Store vault payload for WPForms entries
     */
    public function save_wpforms_vault_payload($fields, $entry, $form_data, $entry_id) {
        $vault_data = $this->current_request_sealed_vault;
        if (!empty($vault_data) && $entry_id && function_exists('wpforms')) {
            wpforms()->entry_meta->add(array(
                'entry_id' => absint($entry_id),
                'form_id'  => isset($form_data['id']) ? absint($form_data['id']) : 0,
                'type'     => 'ztds_vault_payload',
                'data'     => $vault_data,
            ));
        }
    }

    /**
     * Store a field label/value pair into $fields without overwriting an existing label
     */
    private static function assign_unique_field_label(&$fields, $label, $raw_key, $value) {
        $candidate = $label;
        if (array_key_exists($candidate, $fields)) {
            $suffix = trim((string) $raw_key);
            $candidate = $suffix !== '' ? ($label . ' (' . $suffix . ')') : $label;
            $counter = 2;
            while (array_key_exists($candidate, $fields)) {
                $candidate = $label . ' #' . $counter;
                $counter++;
            }
        }
        $fields[$candidate] = $value;
    }

    /**
     * Convert technical form field names (e.g. text-799, email-257, textarea-552) into clean human-readable labels
     */
    private static function humanize_field_label($raw_key) {
        $k = strtolower(trim((string) $raw_key));
        if (strpos($k, 'email') !== false || strpos($k, 'mail') !== false) {
            return 'Email';
        }
        if (strpos($k, 'mobile') !== false) {
            return 'Mobile Phone';
        }
        if (strpos($k, 'tel') !== false || strpos($k, 'phone') !== false) {
            return 'Phone';
        }
        if (strpos($k, 'textarea') !== false || strpos($k, 'message') !== false || strpos($k, 'comment') !== false || strpos($k, 'notes') !== false) {
            return 'Message';
        }
        if (strpos($k, 'subject') !== false || strpos($k, 'topic') !== false) {
            return 'Subject';
        }
        if (strpos($k, 'first_name') !== false || strpos($k, 'first-name') !== false || strpos($k, 'firstname') !== false) {
            return 'First Name';
        }
        if (strpos($k, 'last_name') !== false || strpos($k, 'last-name') !== false || strpos($k, 'lastname') !== false) {
            return 'Last Name';
        }
        if (strpos($k, 'name') !== false || preg_match('/^text-\d+$/', $k)) {
            return 'Name';
        }
        $clean = preg_replace('/[-_]+\d+$/', '', $k);
        $clean = str_replace(array('-', '_'), ' ', $clean);
        return ucwords($clean ? $clean : $raw_key);
    }

    /**
     * Render structured HTML for a pipe-separated inbox summary while preserving text nodes for DOM TreeWalker reveal
     */
    private static function render_structured_summary($summary) {
        $segments = explode(' | ', (string) $summary);
        $out = '<div style="display:flex; flex-direction:column; gap:5px;">';
        foreach ($segments as $seg) {
            $seg = trim($seg);
            if ($seg === '') {
                continue;
            }
            if (strpos($seg, ': ') !== false) {
                $parts = explode(': ', $seg, 2);
                $label = self::humanize_field_label($parts[0]);
                $val = $parts[1];
                $out .= '<div style="display:flex; align-items:baseline; gap:8px; line-height:1.45;">'
                    . '<span style="display:inline-block; min-width:68px; font-size:10px; font-weight:700; text-transform:uppercase; letter-spacing:0.5px; color:#64748b; background:#f1f5f9; border:1px solid #e2e8f0; border-radius:4px; padding:1px 6px; text-align:center; font-family:-apple-system,BlinkMacSystemFont,sans-serif;">' . esc_html($label) . '</span>'
                    . '<span style="color:#0f172a; font-family:monospace; font-size:12.5px; word-break:break-word;">' . esc_html($val) . '</span>'
                    . '</div>';
            } else {
                $out .= '<div style="color:#0f172a; font-family:monospace; font-size:12.5px;">' . esc_html($seg) . '</div>';
            }
        }
        $out .= '</div>';
        return $out;
    }

    /**
     * Render Settings Page UI
     */
    public function render_settings_page() {
        if (!current_user_can('manage_options')) {
            return;
        }
        if (isset($_POST['ztds_clear_inbox']) && check_admin_referer('ztds_clear_inbox_action', 'ztds_clear_inbox_nonce')) {
            delete_option('ztds_encrypted_inbox');
        }
        if (isset($_POST['ztds_activate_cert_seal']) && check_admin_referer('ztds_activate_cert_action', 'ztds_activate_cert_nonce')) {
            update_option('ztds_show_badge', '1');
            update_option('ztds_badge_links', '1');
            self::ensure_domain_certificate(true);
        }
        if (isset($_POST['ztds_seed_demo_inbox']) && check_admin_referer('ztds_clear_inbox_action', 'ztds_clear_inbox_nonce')) {
            $demo_sealed = $this->unwrap_and_reseal_vault_payload(
                'ztds_v1_sync:' . base64_encode(wp_json_encode(array(
                    '[NAME_1]' => 'Dr. Sarah Jenkins',
                    'email-1@ztds-redacted.org' => 's.jenkins@apollohealth.org',
                    '[PHONE_1]' => '+1 (415) 891-0492',
                    '[SSN_1]' => '412-88-9014',
                )))
            );
            $curr_inbox = get_option('ztds_encrypted_inbox', array());
            if (!is_array($curr_inbox)) {
                $curr_inbox = array();
            }
            array_unshift($curr_inbox, array(
                'time'    => current_time('mysql'),
                'summary' => 'your-name: [NAME_1] | your-email: email-1@ztds-redacted.org | your-message: Please call me at [PHONE_1], reference ID [SSN_1]',
                'payload' => $demo_sealed,
            ));
            update_option('ztds_encrypted_inbox', array_slice($curr_inbox, 0, 50), false);
        }
        $encrypted_inbox = get_option('ztds_encrypted_inbox', array());
        if (!is_array($encrypted_inbox)) {
            $encrypted_inbox = array();
        }
        $default_badge = self::get_default_badge_flag();
        $license_key = get_option('ztds_license_key', '');
        $profile = get_option('ztds_profile', 'General');
        $routing_mode = get_option('ztds_routing_mode', 'smart_crm');
        if ($routing_mode !== 'strict' && $routing_mode !== 'smart_crm') {
            $routing_mode = 'smart_crm';
        }
        $team_pin = get_option('ztds_team_pin', '');
        $show_badge = get_option('ztds_show_badge', $default_badge);
        $badge_links = get_option('ztds_badge_links', $default_badge);
        $site_key = get_option('ztds_site_public_key', '');
        $custom_selectors = get_option('ztds_custom_selectors', '');
        $custom_terms = get_option('ztds_custom_terms', '');
        $cert_info = self::ensure_domain_certificate(false);
        $site_domain = $cert_info['domain'];
        $domain_cert_url = 'https://ztds.ai/verify/?domain=' . rawurlencode($site_domain) . (!empty($cert_info['token']) ? '#cert=' . rawurlencode($cert_info['token']) : '');

        $is_pro = self::is_licensed_key($license_key);
        $is_specialized = strtolower(trim($profile)) !== 'general';
        $badge_bg = $is_pro ? '#166534' : '#1e293b';
        $tier_label = $is_pro
            ? 'LICENSED · PLANE 6 ACTIVE'
            : ($is_specialized ? 'FREE TIER (5,000 CHAR QUOTA)' : 'FREE TIER (15,000 CHAR QUOTA)');

        $sample_payload = $this->unwrap_and_reseal_vault_payload(
            'ztds_v1_sync:' . base64_encode(wp_json_encode(array(
                '[NAME_1]' => 'Dr. Sarah Jenkins',
                'email-1@ztds-redacted.org' => 's.jenkins@apollohealth.org',
                '[PHONE_1]' => '+1 (415) 891-0492',
                '[SSN_1]' => '412-88-9014'
            )))
        );
        ?>
        <style>
            .ztds-admin-wrap > .notice:not(.ztds-own-notice):not(#setting-error-settings_updated),
            .ztds-admin-wrap > .error:not(.ztds-own-notice):not(#setting-error-settings_updated),
            .ztds-admin-wrap > .updated:not(.ztds-own-notice):not(#setting-error-settings_updated),
            .ztds-admin-wrap > div.fs-notice,
            .ztds-admin-wrap > div.update-nag {
                display: none !important;
            }
            .ztds-card {
                background: #ffffff;
                border: 1px solid #e2e8f0;
                border-radius: 14px;
                padding: 24px 28px;
                box-shadow: 0 1px 3px rgba(15, 23, 42, 0.04);
                margin-bottom: 22px;
            }
            .ztds-kpi-grid {
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
                gap: 12px;
                margin-top: 18px;
            }
            .ztds-kpi-box {
                background: rgba(30, 41, 59, 0.75);
                border: 1px solid rgba(148, 163, 184, 0.2);
                border-radius: 10px;
                padding: 12px 14px;
            }
        </style>
        <div class="wrap ztds-admin-wrap" style="max-width: 920px; margin-top: 18px;">
            <h1 class="wp-heading-inline" style="display:none;">PrivacyScrubber ZTDS Guard</h1>
            <hr class="wp-header-end" style="margin:0; border:0;">

            <!-- Executive Dark Cockpit Header -->
            <div style="background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%); color: #f8fafc; padding: 24px 28px; border-radius: 14px; border: 1px solid #334155; margin-bottom: 22px; box-shadow: 0 10px 25px -5px rgba(15, 23, 42, 0.25);">
                <div style="display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:14px;">
                    <div style="display:flex; align-items:center; gap:14px;">
                        <a href="https://ztds.ai/" target="_blank" rel="noopener noreferrer" aria-label="ZTDS RFC v1.0 Zero-Trust Data Sanitization Standard (opens in new tab)" title="ZTDS™ RFC v1.0 Zero-Trust Data Sanitization Standard" style="width:46px; height:46px; border-radius:12px; background:#020617; border:1px solid rgba(16, 185, 129, 0.45); box-shadow:0 0 18px rgba(16, 185, 129, 0.2); display:flex; align-items:center; justify-content:center; flex-shrink:0; text-decoration:none;">
                            <?php
                            // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static SVG logo
                            echo self::get_ztds_logo_svg(32);
                            ?>
                        </a>
                        <div>
                            <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;">
                                <h2 style="margin:0; font-size:21px; font-weight:700; color:#ffffff; letter-spacing:-0.3px;">PrivacyScrubber ZTDS™ Guard</h2>
                                <span style="background: <?php echo esc_attr($badge_bg); ?>; color: #fff; padding: 3px 10px; border-radius: 9999px; font-size: 11px; font-weight: 700; letter-spacing: 0.5px; border: 1px solid rgba(255,255,255,0.15);">
                                    <?php echo esc_html($tier_label); ?>
                                </span>
                                <span style="font-size:11px; font-family:monospace; color:#94a3b8;">v<?php echo esc_html(ZTDS_WP_VERSION); ?></span>
                            </div>
                            <p style="color: #cbd5e1; font-size: 13px; margin: 6px 0 0 0; line-height: 1.5;">
                                Automatically masks visitor names, emails, phones, and payment/medical details in their browser (&lt;0.4ms) before forms reach MySQL, SMTP email, CRMs, or AI webhooks &mdash; while letting you reveal real leads in 1 click inside your browser.
                            </p>
                        </div>
                    </div>
                    <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap; flex-shrink:0;">
                        <a href="https://ztds.ai/registry/?utm_source=wp_admin_header" target="_blank" rel="noopener noreferrer" style="display:inline-flex; align-items:center; gap:6px; padding:6px 12px; border-radius:8px; background:rgba(16, 185, 129, 0.14); border:1px solid rgba(16, 185, 129, 0.45); color:#34d399; font-size:12px; font-weight:700; text-decoration:none;">
                            <?php
                            // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static SVG logo
                            echo self::get_ztds_logo_svg(14);
                            ?>
                            <span>ZTDS™ Registry</span><span aria-hidden="true">&nearr;</span>
                        </a>
                        <a href="https://wordpress.org/support/plugin/privacyscrubber-ztds-guard/" target="_blank" rel="noopener noreferrer" style="display:inline-flex; align-items:center; gap:6px; padding:6px 12px; border-radius:8px; background:rgba(30, 41, 59, 0.9); border:1px solid #475569; color:#e2e8f0; font-size:12px; font-weight:600; text-decoration:none;">Support &amp; Feedback</a>
                        <a href="https://wordpress.org/support/plugin/privacyscrubber-ztds-guard/reviews/#new-post" target="_blank" rel="noopener noreferrer" aria-label="Rate PrivacyScrubber ZTDS Guard 5 stars on WordPress.org" style="display:inline-flex; align-items:center; gap:6px; padding:6px 12px; border-radius:8px; background:rgba(245, 158, 11, 0.14); border:1px solid rgba(245, 158, 11, 0.45); color:#fbbf24; font-size:12px; font-weight:700; text-decoration:none;">Rate <span>(5/5)</span></a>
                    </div>
                </div>

                <div class="ztds-kpi-grid">
                    <div class="ztds-kpi-box">
                        <div style="font-size:10px; font-weight:700; text-transform:uppercase; letter-spacing:0.6px; color:#94a3b8;">Active Compliance Profile</div>
                        <div style="font-size:14px; font-weight:700; color:#38bdf8; margin-top:3px; font-family:monospace;"><?php echo esc_html($profile); ?> &middot; &lt;0.4ms On-Device</div>
                    </div>
                    <div class="ztds-kpi-box">
                        <div style="font-size:10px; font-weight:700; text-transform:uppercase; letter-spacing:0.6px; color:#94a3b8;">Encrypted Vault Inbox</div>
                        <div style="font-size:14px; font-weight:700; color:#34d399; margin-top:3px; font-family:monospace;"><?php echo count($encrypted_inbox); ?> / 50 Sealed Leads</div>
                    </div>
                    <div class="ztds-kpi-box">
                        <div style="font-size:10px; font-weight:700; text-transform:uppercase; letter-spacing:0.6px; color:#94a3b8;">Zero-MySQL-Leakage Vault</div>
                        <div style="font-size:14px; font-weight:700; color:#f8fafc; margin-top:3px; font-family:monospace;">1-Click Reveal (AES-256-GCM)</div>
                    </div>
                    <div class="ztds-kpi-box">
                        <div style="font-size:10px; font-weight:700; text-transform:uppercase; letter-spacing:0.6px; color:#94a3b8;">Level 1 Domain Certificate</div>
                        <div style="font-size:12.5px; font-weight:700; margin-top:4px; font-family:monospace; display:flex; align-items:center; gap:6px;">
                            <?php
                            // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static SVG logo
                            echo self::get_ztds_logo_svg(15);
                            ?>
                            <a href="<?php echo esc_url($domain_cert_url); ?>" target="_blank" rel="noopener noreferrer" style="color:#34d399; text-decoration:underline; text-underline-offset:2px; white-space:nowrap;">Verify <?php echo esc_html($site_domain); ?> <span aria-hidden="true">&nearr;</span></a>
                        </div>
                    </div>
                </div>
            </div>

            <?php if ($show_badge !== '1' || $badge_links !== '1') : ?>
                <div class="ztds-card ztds-own-notice" style="background:linear-gradient(135deg,#ecfdf5 0%,#f0f9ff 100%); border:1px solid #6ee7b7; display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:14px;">
                    <div style="max-width:620px;">
                        <div style="font-size:13px; font-weight:700; color:#065f46; margin-bottom:4px;">Activate Level 1 ZTDS™ Domain Certificate &amp; Frontend Form Seal</div>
                        <div style="font-size:12px; color:#047857; line-height:1.45;">
                            Enable the visible ZTDS verification seal beneath your protected forms so visitors and search engines can verify your live Level 1 Conformance Certificate (<code><?php echo esc_html($cert_info['id']); ?></code>) on <code>ztds.ai/verify/</code>.
                        </div>
                    </div>
                    <form method="post" style="margin:0;">
                        <?php wp_nonce_field('ztds_activate_cert_action', 'ztds_activate_cert_nonce'); ?>
                        <button type="submit" name="ztds_activate_cert_seal" value="1" class="button button-primary" style="background:#059669; border-color:#047857; font-weight:600;">Enable Certificate Seal (1-Click)</button>
                    </form>
                </div>
            <?php endif; ?>

            <form method="post" action="options.php" class="ztds-card">
                <?php settings_fields('ztds_settings_group'); ?>
                <?php do_settings_sections('ztds_settings_group'); ?>

                <table class="form-table" style="margin-top:0;">
                    <tr>
                        <th scope="row"><label for="ztds_license_key">License Key</label></th>
                        <td>
                            <input type="text" id="ztds_license_key" name="ztds_license_key" value="<?php echo esc_attr($license_key); ?>" class="regular-text" placeholder="PS-SDK-XXXX or PS-TEAMS-XXXX (or paste activation URL)">
                            <p class="description">
                                Enter your PrivacyScrubber Developer SDK ($299/mo) or TEAMS ($99/mo) key to remove character quotas and enable Custom Confidential Terms across WordPress forms.
                                <?php if (!$is_pro) : ?>
                                    <a href="https://privacyscrubber.com/pricing/?tier=teams&amp;trial=true&amp;utm_source=wp_guard_admin&amp;utm_medium=license_row" target="_blank" rel="noopener noreferrer" style="font-weight:600; margin-left:4px;">Start 7-Day B2B Trial &nearr;</a>
                                    &middot;
                                    <a href="https://privacyscrubber.com/pricing/?tier=sdk&amp;utm_source=wp_guard_admin&amp;utm_medium=license_row" target="_blank" rel="noopener noreferrer" style="font-weight:600;">Developer SDK &amp; TEAMS Plans &nearr;</a>
                                <?php endif; ?>
                            </p>
                        </td>
                    </tr>

                    <tr>
                        <th scope="row"><label for="ztds_profile">Detection Profile</label></th>
                        <td>
                            <select id="ztds_profile" name="ztds_profile">
                                <option value="General" <?php selected($profile, 'General'); ?>>General Protection (Names, Phones, Emails, IDs, Cards — 15k Free Limit)</option>
                                <option value="Medical" <?php selected($profile, 'Medical'); ?>>Medical &amp; Healthcare (HIPAA Safe Harbor: MRNs, NPI, ICD-10, Patient IDs)</option>
                                <option value="Legal" <?php selected($profile, 'Legal'); ?>>Legal &amp; Attorney-Client (Matters, Privilege, Bates, Docket IDs)</option>
                                <option value="Finance" <?php selected($profile, 'Finance'); ?>>Finance &amp; Banking (IBAN, SWIFT, Routing, Tax IDs, Ledgers)</option>
                                <option value="Accounting" <?php selected($profile, 'Accounting'); ?>>CPA &amp; Tax Accounting (IRC 7216: W-2, 1040, EIN, PTIN, EFIN)</option>
                                <option value="Insurance" <?php selected($profile, 'Insurance'); ?>>Insurance &amp; Claims (Policy IDs, Claim Numbers, VIN, Adjuster Notes)</option>
                                <option value="RealEstate" <?php selected($profile, 'RealEstate'); ?>>Real Estate &amp; Title (Escrow, Parcel APN, Loan IDs, Wire Instructions)</option>
                                <option value="HR" <?php selected($profile, 'HR'); ?>>HR &amp; People Ops (Employee IDs, Payroll, Compensation, National IDs)</option>
                                <option value="DevOps" <?php selected($profile, 'DevOps'); ?>>DevOps &amp; Secrets (API Tokens, AWS Keys, JWTs, Private Keys)</option>
                            </select>
                            <p class="description">Select the primary compliance profile matching your website intake.</p>
                        </td>
                    </tr>

                    <tr>
                        <th scope="row">CRM &amp; Email Routing Mode</th>
                        <td>
                            <fieldset style="display:flex; flex-direction:column; gap:10px; max-width:680px;">
                                <legend class="screen-reader-text">CRM and Email Routing Mode</legend>
                                <label style="display:flex; align-items:flex-start; gap:10px; padding:12px 14px; border-radius:10px; border:1px solid <?php echo $routing_mode === 'smart_crm' ? '#10b981' : '#cbd5e1'; ?>; background:<?php echo $routing_mode === 'smart_crm' ? '#f0fdf4' : '#f8fafc'; ?>; cursor:pointer;">
                                    <input type="radio" name="ztds_routing_mode" value="smart_crm" <?php checked($routing_mode, 'smart_crm'); ?> style="margin-top:3px;">
                                    <span>
                                        <strong style="color:#0f172a; font-size:13.5px;">Smart CRM &amp; Email Safe Mode (Recommended for Sales &amp; Support Teams)</strong>
                                        <span style="display:inline-block; margin-left:6px; padding:1px 7px; border-radius:9999px; background:#059669; color:#ffffff; font-size:10px; font-weight:700; text-transform:uppercase;">Zero Sales Friction</span>
                                        <span style="display:block; color:#334155; font-size:12.5px; margin-top:4px; line-height:1.45;">
                                            Passes business contact fields (<strong>Name, Email, Phone</strong>) to your CRM (HubSpot, Pipedrive, or Salesforce) and Gmail <code>Reply-To</code> so sales managers work with zero extra clicks &mdash; while <strong>masking accidental high-risk PII in free-text messages</strong> (Credit Cards, SSNs, Passports, IBANs, Medical Notes, Secrets) in the visitor's browser (&lt;0.4ms) and storing <strong>zero raw PII in WordPress MySQL</strong>.
                                        </span>
                                    </span>
                                </label>
                                <label style="display:flex; align-items:flex-start; gap:10px; padding:12px 14px; border-radius:10px; border:1px solid <?php echo $routing_mode === 'strict' ? '#0284c7' : '#cbd5e1'; ?>; background:<?php echo $routing_mode === 'strict' ? '#f0f9ff' : '#f8fafc'; ?>; cursor:pointer;">
                                    <input type="radio" name="ztds_routing_mode" value="strict" <?php checked($routing_mode, 'strict'); ?> style="margin-top:3px;">
                                    <span>
                                        <strong style="color:#0f172a; font-size:13.5px;">Strict Full-Hide Mode — Zero Network &amp; Cloud Leakage (For Medical HIPAA, Legal Privilege &amp; High-Security Intake)</strong>
                                        <span style="display:block; color:#334155; font-size:12.5px; margin-top:4px; line-height:1.45;">
                                            Hides <strong>100% of fields</strong> (including Name, Email, Phone, and Message) inside the visitor's browser before sending. Staff open leads in 1 tap from email/CRM via the <strong>1-Tap Staff Lead Card</strong> (<code>#ztds_seal</code> on-device link) without logging into WordPress Admin.
                                        </span>
                                    </span>
                                </label>
                            </fieldset>
                        </td>
                    </tr>

                    <tr>
                        <th scope="row"><label for="ztds_team_pin">1-Tap Staff Card PIN (Optional)</label></th>
                        <td>
                            <input type="text" id="ztds_team_pin" name="ztds_team_pin" value="<?php echo esc_attr($team_pin); ?>" class="regular-text" style="max-width:180px; font-family:monospace; letter-spacing:2px;" placeholder="e.g. 4820 (Optional)" maxlength="12">
                            <p class="description">Optional 4–8 digit PIN required once per staff device when opening a <strong>1-Tap Staff Lead Card</strong> link from email or CRM. Leave blank for instant 1-tap opening.</p>
                        </td>
                    </tr>

                    <tr>
                        <th scope="row">Trust Badge &amp; Seal</th>
                        <td>
                            <input type="hidden" name="ztds_show_badge" value="0">
                            <label style="display:block; margin-bottom:8px;">
                                <input type="checkbox" name="ztds_show_badge" value="1" <?php checked($show_badge, '1'); ?>>
                                Display <strong>"Protected by ZTDS™ Privacy Guard &middot; RFC v1.0 Verified"</strong> cryptographic verification seal beneath protected forms (reduces visitor form hesitation &amp; builds instant trust).
                            </label>
                            <input type="hidden" name="ztds_badge_links" value="0">
                            <label style="display:block; margin-bottom:12px;">
                                <input type="checkbox" name="ztds_badge_links" value="1" <?php checked($badge_links, '1'); ?>>
                                Include clickable verification links to <code>privacyscrubber.com</code>, <code>ztds.ai/verify/</code>, and <code>ztds.ai/registry/</code> inside the seal.
                            </label>
                            <div style="max-width:480px; padding:12px 14px; border-radius:10px; background:#f8fafc; border:1px dashed #cbd5e1;">
                                <div style="font-size:10px; font-weight:700; text-transform:uppercase; letter-spacing:0.6px; color:#475569; margin-bottom:2px;">Live Frontend Seal Preview (<?php echo esc_html($site_domain); ?>)</div>
                                <?php
                                // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped inside get_ssr_trust_badge_html()
                                echo self::get_ssr_trust_badge_html(true);
                                ?>
                            </div>
                        </td>
                    </tr>

                    <tr>
                        <th scope="row"><label for="ztds_custom_terms">Custom Confidential Terms <span style="display:inline-block;padding:1px 6px;border-radius:4px;background:#e0f2fe;color:#0369a1;font-size:10px;font-weight:700;vertical-align:middle;">PRO / TEAMS</span></label></th>
                        <td>
                            <input type="text" id="ztds_custom_terms" name="ztds_custom_terms" value="<?php echo esc_attr($custom_terms); ?>" class="regular-text" placeholder="Project Helios, Client Acme, Internal Code 99" <?php if (!defined('ZTDS_WP_ORG_EDITION') || !ZTDS_WP_ORG_EDITION) { disabled(!$is_pro, true); } ?>>
                            <p class="description">Comma-separated company names, project codenames, or private phrases to hide automatically as <code>[CUSTOM_1]</code> before submission<?php if (!$is_pro && (!defined('ZTDS_WP_ORG_EDITION') || !ZTDS_WP_ORG_EDITION)) : ?> (requires an active PRO, TEAMS, or Developer SDK key)<?php endif; ?>.</p>
                        </td>
                    </tr>

                    <tr>
                        <th scope="row"><label for="ztds_custom_selectors">Custom CSS Selectors</label></th>
                        <td>
                            <input type="text" id="ztds_custom_selectors" name="ztds_custom_selectors" value="<?php echo esc_attr($custom_selectors); ?>" class="regular-text" placeholder="#my-custom-form, .my-lead-form">
                            <p class="description">Comma-separated selectors for custom or theme-specific AJAX forms. Standard forms (Contact Form 7, WPForms, Gravity Forms, Elementor, Fluent Forms) are detected automatically.</p>
                        </td>
                    </tr>

                    <tr>
                        <th scope="row"><label for="ztds_site_public_key">Site Public Key (Dual-Envelope)</label></th>
                        <td>
                            <input type="text" id="ztds_site_public_key" name="ztds_site_public_key" value="<?php echo esc_attr($site_key); ?>" class="regular-text" readonly style="background:#f8fafc; font-family:monospace;">
                            <p class="description">Unique site key used by visitors' browsers to lock each submission's private unlock envelope.</p>
                        </td>
                    </tr>
                </table>

                <?php submit_button('Save ZTDS Settings', 'primary'); ?>
            </form>

            <div style="margin-top: 24px; padding: 16px; background: #f0fdf4; border: 1px solid #bbf7d0; border-radius: 8px; color: #166534; font-size: 13px;">
                <strong>Dual-Envelope &amp; 1-Tap Staff Workflow Guarantee:</strong> Whether you use <strong>Smart CRM Mode</strong> or <strong>Strict Full-Hide Mode</strong>, WordPress MySQL stores zero raw PII, and non-technical staff can call, reply, or WhatsApp leads in 1 tap via the on-device <strong>Staff Lead Card</strong> without logging into <code>wp-admin</code>.
            </div>

            <div id="ztds-encrypted-inbox" class="ztds-card" style="margin-top: 22px;">
                <div style="display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:12px; margin-bottom:14px;">
                    <div style="max-width: 600px;">
                        <div style="display:flex; align-items:center; gap:8px;">
                            <h2 style="margin:0; font-size:16px; color:#0f172a;">Encrypted Submissions Inbox (1-Click On-Device Reveal)</h2>
                            <span style="background:#e0f2fe; color:#0369a1; border:1px solid #bae6fd; font-size:11px; font-weight:700; padding:2px 8px; border-radius:9999px;"><?php echo count($encrypted_inbox); ?> Stored</span>
                        </div>
                        <p style="color:#475569; font-size:13px; margin:5px 0 0 0; line-height:1.45;">
                            Works automatically with Contact Form 7 (even without Flamingo), WPForms, Gravity Forms, Elementor, and Fluent Forms. Raw personal data is never stored in MySQL—click <strong>Reveal Real Data</strong> to show original values on your screen, or open the <strong>1-Tap Staff Card</strong> for Call / WhatsApp / Email / vCard actions.
                        </p>
                    </div>
                    <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
                        <?php if (!empty($encrypted_inbox)) : ?>
                            <button type="button" id="ztds_reveal_all_btn" class="button button-primary">Reveal All on Screen</button>
                        <?php endif; ?>
                        <form method="post" style="margin:0; display:inline-flex; gap:8px;">
                            <?php wp_nonce_field('ztds_clear_inbox_action', 'ztds_clear_inbox_nonce'); ?>
                            <button type="submit" name="ztds_seed_demo_inbox" value="1" class="button button-secondary">+ Add Demo Lead</button>
                            <?php if (!empty($encrypted_inbox)) : ?>
                                <button type="submit" name="ztds_clear_inbox" value="1" class="button button-secondary" onclick="return confirm('Clear all encrypted inbox entries?');">Clear Inbox</button>
                            <?php endif; ?>
                        </form>
                    </div>
                </div>

                <?php if (empty($encrypted_inbox)) : ?>
                    <div style="padding:18px; background:#f8fafc; border:1px dashed #cbd5e1; border-radius:10px; color:#475569; font-size:13px; display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:12px;">
                        <span>No tokenized form submissions recorded yet. Submit a test inquiry on your site's contact form (or click <strong>+ Add Demo Lead</strong>) to see it appear here with <strong>1-Click Local Reveal</strong> and <strong>1-Tap Staff Card</strong>.</span>
                    </div>
                <?php else : ?>
                    <table class="wp-list-table widefat fixed striped" style="margin-top:10px; border-radius:8px; overflow:hidden; border-color:#e2e8f0;">
                        <thead>
                            <tr>
                                <th style="width:145px; font-weight:600; color:#334155;">Timestamp</th>
                                <th style="font-weight:600; color:#334155;">Protected Form Fields (Zero Raw Data in MySQL)</th>
                                <th style="width:175px; text-align:right; font-weight:600; color:#334155;">Reveal &amp; Staff Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($encrypted_inbox as $item) :
                                $row_summary = isset($item['summary']) ? $item['summary'] : '';
                                $row_payload = isset($item['payload']) ? $item['payload'] : '';
                                $row_card_url = $this->build_staff_card_url_from_inbox_item($row_summary, $row_payload);
                            ?>
                                <tr>
                                    <td style="font-size:12px; color:#475569; font-family:monospace; vertical-align:middle;"><?php echo esc_html(isset($item['time']) ? $item['time'] : ''); ?></td>
                                    <td data-ztds-payload="<?php echo esc_attr($row_payload); ?>" style="vertical-align:middle; padding:10px 12px;">
                                        <?php
                                        // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped inside render_structured_summary()
                                        echo self::render_structured_summary($row_summary);
                                        ?>
                                    </td>
                                    <td class="ztds-action-cell" data-ztds-card-url="<?php echo esc_attr($row_card_url); ?>" style="vertical-align:middle; text-align:right; padding:10px 12px;">
                                        <?php if (!empty($row_card_url)) : ?>
                                            <a href="<?php echo esc_url($row_card_url); ?>" target="_blank" rel="noopener noreferrer" class="button button-secondary ztds-staff-card-link" style="font-size:11.5px;padding:3px 10px;min-height:28px;line-height:1.4;font-weight:600;border-radius:6px;width:100%;text-align:center;margin-top:5px;color:#047857;border-color:#6ee7b7;background:#ecfdf5;display:inline-block;box-sizing:border-box;">1-Tap Staff Card &nearr;</a>
                                        <?php endif; ?>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                <?php endif; ?>
            </div>

            <div class="ztds-card">
                <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin-bottom:8px;">
                    <h2 style="margin:0; font-size:16px; color:#0f172a;">Local Browser Decryption Console (For Sanitized Email Notifications)</h2>
                    <button type="button" id="ztds_load_sample_btn" class="button button-secondary" style="font-size:12px;" data-sample-payload="<?php echo esc_attr($sample_payload); ?>">Load Sample Encrypted Email</button>
                </div>
                <p style="color:#475569; font-size:13px; margin:0 0 12px 0; line-height:1.45;">
                    Paste any sanitized form submission or email notification containing tokens (e.g., <code>[NAME_1]</code>, <code>email-1@ztds-redacted.org</code>, <code>[PHONE_1]</code>) along with its <code>Vault Payload</code> string (<code>ztds_v3_gcm:...</code>, <code>ztds_v2_adm:...</code>, or <code>ztds_v1_...</code>) to decrypt and reveal the real data privately in your browser.
                </p>
                <textarea id="ztds_manual_decrypt_input" aria-label="Sanitized email body and Vault Payload string for local browser decryption" rows="4" style="width:100%; font-family:monospace; font-size:13px; margin-bottom:12px; padding:10px 12px; border:1px solid #cbd5e1; border-radius:8px; background:#f8fafc;" placeholder="Paste sanitized email body and ztds_v3_gcm:... or ztds_v2_adm:... vault payload here (or click 'Load Sample Encrypted Email' above to test)"></textarea>
                <div style="display:flex; align-items:center; flex-wrap:wrap; gap:8px;">
                    <button type="button" id="ztds_manual_decrypt_btn" class="button button-primary">Unlock &amp; Reveal Locally</button>
                    <button type="button" id="ztds_manual_copy_btn" class="button button-secondary" style="display:none;">Copy Decrypted Text</button>
                    <button type="button" id="ztds_manual_clear_btn" class="button button-secondary">Clear</button>
                    <span style="font-size:12px; color:#475569; margin-left:4px;">Uses this site's isolated Admin Vault Secret directly in browser memory.</span>
                </div>
                <pre id="ztds_manual_decrypt_output" style="display:none; margin-top:14px; padding:14px 16px; background:#0f172a; color:#f8fafc; border:1px solid #334155; border-radius:8px; font-family:monospace; font-size:13px; line-height:1.55; white-space:pre-wrap; word-break:break-word;"></pre>
            </div>

            <div style="margin-top: 24px; padding: 20px 24px; background: #0f172a; color: #f8fafc; border-radius: 12px; border: 1px solid #334155;">
                <div style="display:flex; align-items:center; gap:10px; margin-bottom:8px;">
                    <?php
                    // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static SVG logo
                    echo self::get_ztds_logo_svg(20);
                    ?>
                    <h2 style="margin:0; font-size:15px; color:#38bdf8;">Enterprise AI Webhooks, Backend SDK &amp; CISO Audit Receipts</h2>
                </div>
                <p style="color:#cbd5e1; font-size:13px; line-height:1.5; margin-bottom:12px;">
                    Need to restore masked leads inside backend Node.js/Python microservices, sanitize Zapier / Make / n8n AI webhooks across 30 specialized industry verticals (HIPAA Safe Harbor, Legal Privilege, Banking SWIFT/IBAN, CPA IRC 7216), or generate cryptographic SHA-256 CISO Audit Receipts?
                </p>
                <div style="display:flex; flex-wrap:wrap; gap:10px;">
                    <a href="https://privacyscrubber.com/integrations/wordpress/" target="_blank" rel="noopener noreferrer" class="button button-secondary" style="background:#1e293b; color:#f8fafc; border-color:#475569;">WordPress &amp; Webhook Architecture Docs</a>
                    <a href="https://privacyscrubber.com/sdk/" target="_blank" rel="noopener noreferrer" class="button button-secondary" style="background:#1e293b; color:#34d399; border-color:#10b981;">Headless Node.js / Python SDK &amp; MCP Server</a>
                    <a href="https://ztds.ai/" target="_blank" rel="noopener noreferrer" class="button button-secondary" style="background:#1e293b; color:#cbd5e1; border-color:#475569;">ZTDS™ RFC v1.0 Open Standard</a>
                </div>
            </div>

            <p style="margin-top: 16px; color: #64748b; font-size: 13px;">
                If <strong>PrivacyScrubber ZTDS Guard</strong> helps protect your WordPress forms, please consider leaving a <a href="https://wordpress.org/support/plugin/privacyscrubber-ztds-guard/reviews/#new-post" target="_blank" rel="noopener noreferrer" style="color: #0284c7; font-weight: 600; text-decoration: none;">5-star review on WordPress.org</a> or opening a <a href="https://wordpress.org/support/plugin/privacyscrubber-ztds-guard/" target="_blank" rel="noopener noreferrer" style="color: #0284c7; font-weight: 600; text-decoration: none;">support thread</a> if you need assistance.
            </p>
        </div>
        <?php
    }
}

// Instantiate plugin singleton
ZTDS_WP_Guard::get_instance();
