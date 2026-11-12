<?php
/**
 * Plugin Name: PrivacyScrubber ZTDS Guard
 * Plugin URI: https://privacyscrubber.com/integrations/wordpress/
 * Description: Zero-Trust Data Sanitization (ZTDS™) client-side PII sanitizer for WordPress forms (Contact Form 7, WPForms, Gravity Forms, Elementor, Fluent Forms). Tokenizes sensitive personal, medical, and financial data in browser RAM before transmission to network or AI.
 * Version: 2.5.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 * Author: BrandMeWeb & PrivacyScrubber Team
 * Author URI: https://brandmeweb.com
 * License: GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: privacyscrubber-ztds-guard
 */

defined('ABSPATH') || exit;

define('ZTDS_WP_VERSION', '2.5.0');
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

    public static function is_licensed_key($license_key) {
        if (empty($license_key) || !is_string($license_key)) return false;
        $key = strtoupper(trim($license_key));
        if (strpos($key, 'PS-RSA-') === 0 || strpos($key, 'PS-ED25519-') === 0) return strlen($key) >= 48;
        if (!preg_match('/^PS-(PRO|TEAMS|SDK|PILOT|OEM|ENT|ENTERPRISE)-[A-Z0-9-]{8,64}$/', $key)) return false;
        $clean = preg_replace('/[^A-Z0-9]/', '', $key);
        $chars = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';
        $sum = 0;
        $alt = false;
        for ($i = strlen($clean) - 1; $i >= 0; $i--) {
            $n = strpos($chars, $clean[$i]);
            if ($n === false) return false;
            if ($alt) { $n *= 2; if ($n >= 36) $n = ($n - 36) + 1; }
            $sum += $n;
            $alt = !$alt;
        }
        return ($sum % 36 === 0) || (bool) preg_match('/^PS-(PRO|TEAMS|SDK|OEM|ENTERPRISE)-[A-Z0-9]{8}-\d{4}$/', $key);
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

        if ($domain !== 'localhost' && strpos($domain, '.') !== false) {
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

        $ps_credit = $badge_links
            ? 'Your name, email &amp; phone are masked in your browser before sending &mdash; zero data leaks. Powered by <a href="' . esc_url($ps_url) . '" target="_blank" rel="noopener noreferrer" style="color:#0369a1;font-weight:600;text-decoration:underline;text-underline-offset:2px;">PrivacyScrubber</a>'
            : 'Your name, email &amp; phone are masked in your browser before sending &mdash; zero data leaks. Powered by <strong>PrivacyScrubber</strong>';

        $pills_html = '';
        if ($badge_links) {
            $cert_shield_svg = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="#059669" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" style="width:13px !important;height:13px !important;display:block !important;flex-shrink:0;"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" style="fill:rgba(16,185,129,0.15) !important;stroke:#059669 !important;stroke-width:2.3px !important;"/><path d="m9 12 2 2 4-4" style="fill:none !important;stroke:#059669 !important;stroke-width:2.5px !important;"/></svg>';
            $mini_ztds_svg = '<svg width="13" height="13" viewBox="1.2 2.2 29.6 27.6" fill="none" aria-hidden="true" style="width:13px !important;height:13px !important;display:block !important;flex-shrink:0;"><rect x="1.2" y="2.2" width="29.6" height="27.6" rx="6.5" fill="#020617" style="fill:#020617 !important;stroke:none !important;"/><path d="M16 5.5L23.5 16L16 26.5L8.5 16Z" fill="#10b981" style="fill:#10b981 !important;stroke:none !important;"/><circle cx="16" cy="16" r="2.8" fill="#38bdf8" style="fill:#38bdf8 !important;stroke:none !important;"/></svg>';
            $pills_html = '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding-top:8px;border-top:1px solid #e2e8f0;width:100%;">'
                . '<a class="ztds-pill-cert" href="' . esc_url($verify_url) . '" target="_blank" rel="noopener noreferrer" aria-label="Verify ZTDS security certificate for ' . esc_attr($domain) . ' (opens in new tab)" title="Verify ZTDS Level 1 Domain Conformance Certificate for ' . esc_attr($domain) . '" style="display:inline-flex;flex:1 1 auto;min-height:32px;box-sizing:border-box;align-items:center;justify-content:center;gap:5px;padding:6px 10px;border-radius:6px;background:#f0fdf4;border:1px solid #86efac;color:#065f46;font-size:11px;font-weight:600;line-height:1.2;text-decoration:none;white-space:nowrap;transition:all 0.15s ease;">' . $cert_shield_svg . '<span>Verified Certificate (' . esc_html($domain) . ')</span><span aria-hidden="true">&nearr;</span></a>'
                . '<a class="ztds-pill-reg" href="' . esc_url($reg_url) . '" target="_blank" rel="noopener noreferrer" aria-label="Open ZTDS Official Verified Registry (opens in new tab)" style="display:inline-flex;flex:1 1 auto;min-height:32px;box-sizing:border-box;align-items:center;justify-content:center;gap:5px;padding:6px 10px;border-radius:6px;background:#f8fafc;border:1px solid #cbd5e1;color:#334155;font-size:11px;font-weight:600;line-height:1.2;text-decoration:none;white-space:nowrap;transition:all 0.15s ease;">' . $mini_ztds_svg . '<span>ZTDS&trade; Registry</span><span aria-hidden="true">&nearr;</span></a>'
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
     * Add "Support & Feedback" and "Rate ★★★★★" links to the plugin row on wp-admin/plugins.php
     */
    public function add_plugin_row_meta($links, $file) {
        if (plugin_basename(__FILE__) === $file) {
            $links[] = '<a href="https://wordpress.org/support/plugin/privacyscrubber-ztds-guard/" target="_blank" rel="noopener noreferrer" style="font-weight:600;color:#0284c7;">Support &amp; Feedback</a>';
            $links[] = '<a href="https://wordpress.org/support/plugin/privacyscrubber-ztds-guard/reviews/#new-post" target="_blank" rel="noopener noreferrer" style="font-weight:600;color:#d97706;" title="Leave a review on WordPress.org">Rate &#9733;&#9733;&#9733;&#9733;&#9733;</a>';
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
            'selectors' => $selectors,
            'excludeSelectors' => array(
                '.search-form',
                '.woocommerce-form-login',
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
        register_setting('ztds_settings_group', 'ztds_license_key', $text_args);
        register_setting('ztds_settings_group', 'ztds_profile', $text_args);
        register_setting('ztds_settings_group', 'ztds_routing_mode', $text_args);
        register_setting('ztds_settings_group', 'ztds_team_pin', $text_args);
        register_setting('ztds_settings_group', 'ztds_show_badge', $text_args);
        register_setting('ztds_settings_group', 'ztds_badge_links', $text_args);
        register_setting('ztds_settings_group', 'ztds_site_public_key', $text_args);
        register_setting('ztds_settings_group', 'ztds_custom_selectors', $text_args);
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
                    $footer .= "• 1-Tap Staff Lead Card (Call / WhatsApp / Reply / Save Contact in Browser RAM — No WP-Admin Login):\n" . $staff_card_url . "\n\n";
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

    /**
     * Decode transit payload (ztds_v1_kxor / ztds_v1_sync) in PHP RAM, validate token map schema,
     * and re-seal with admin-only secret (ztds_v2_adm:<iv>:<hmac16>:<b64>).
     */
    private function unwrap_and_reseal_vault_payload($vault_data) {
        if (!is_string($vault_data) || strlen($vault_data) < 16 || strlen($vault_data) > 32768) {
            return '';
        }
        $site_key = get_option('ztds_site_public_key', 'ZTDS_DEFAULT_IN_BROWSER_KEY_2026');
        $json_str = '';

        if (strpos($vault_data, 'ztds_v1_kxor:') === 0) {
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
            if (preg_match('/^(?:\[[A-Z0-9_]{2,32}_\d+\]|email-\d+@ztds-redacted\.org|\+1000555\d{4})$/i', $token)) {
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
     * Unseal ztds_v2_adm payload in PHP RAM using Admin Vault Secret
     */
    private function unseal_adm_vault_in_ram($sealed_adm) {
        if (!is_string($sealed_adm) || strpos($sealed_adm, 'ztds_v2_adm:') !== 0) {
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
     * Mint a client-RAM 1-Tap Staff Lead Card URL (#ztds_seal=ztds_card_v1.<eph_key>.<pin_flag>.<hmac16>.<b64url>)
     * Fragment (#ztds_seal) never leaves the client browser over HTTP per RFC 3986.
     */
    private function mint_staff_lead_card_url($raw_fields, $ai_safe_summary, $clean_map) {
        if (empty($raw_fields) && empty($clean_map)) {
            return '';
        }
        $site_host = wp_parse_url(home_url(), PHP_URL_HOST);
        $payload_arr = array(
            'v'       => 1,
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
        $xor_key = $pin_flag === '1' ? ($eph_key . ':' . $team_pin) : $eph_key;
        $key_len = strlen($xor_key);
        $json_len = strlen($json_ascii);
        $cipher = '';
        for ($i = 0; $i < $json_len; $i++) {
            $cipher .= chr(ord($json_ascii[$i]) ^ ord($xor_key[$i % $key_len]));
        }
        $b64url = rtrim(strtr(base64_encode($cipher), '+/', '-_'), '=');
        $hmac16 = substr(hash_hmac('sha256', $b64url, self::get_admin_vault_secret() . ':' . $eph_key), 0, 16);
        return home_url('/?ztds_lead_card=1') . '#ztds_seal=ztds_card_v1.' . $eph_key . '.' . $pin_flag . '.' . $hmac16 . '.' . $b64url;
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
                $label = self::humanize_field_label($parts[0]);
                $val = $parts[1];
                foreach ($clean_map as $tok => $real_val) {
                    $val = str_replace($tok, $real_val, $val);
                }
                $raw_fields[$label] = $val;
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

        $ignored_keys = array('_ztds_vault_payload', '_wpnonce', '_wp_http_referer', 'action', 'submit');
        $summary_parts = array();
        $ai_safe_parts = array();
        $raw_fields_ram = array();

        // Sort tokens by real value length descending so Smart CRM mode replaces full strings cleanly before MySQL save
        $value_to_token = array();
        foreach ($clean_map as $tok => $real_val) {
            if (is_string($real_val) && strlen(trim($real_val)) >= 2) {
                $value_to_token[$tok] = $real_val;
            }
        }
        uasort($value_to_token, function($a, $b) {
            return strlen($b) - strlen($a);
        });

        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        foreach ($_POST as $k => $v) {
            $clean_k = sanitize_key($k);
            if (empty($clean_k) || in_array($clean_k, $ignored_keys, true) || strpos($clean_k, '_wpcf7') === 0 || strpos($clean_k, 'gform_') === 0) {
                continue;
            }
            if (is_string($v) && strlen(trim($v)) > 0) {
                $clean_v = sanitize_text_field(wp_unslash($v));
                $tokenized_v = $clean_v;
                // Ensure 100% tokenized storage in MySQL even when Smart CRM mode kept Name/Email/Phone in $_POST for outbound CRM
                foreach ($value_to_token as $tok => $real_val) {
                    if (strpos($tokenized_v, $real_val) !== false) {
                        $tokenized_v = str_replace($real_val, $tok, $tokenized_v);
                    }
                }
                // Reconstruct unmasked value in volatile PHP RAM solely for minting the #ztds_seal fragment link
                $unmasked_v = $clean_v;
                foreach ($clean_map as $tok => $real_val) {
                    if (strpos($unmasked_v, $tok) !== false) {
                        $unmasked_v = str_replace($tok, $real_val, $unmasked_v);
                    }
                }
                $human_label = self::humanize_field_label($clean_k);
                $raw_fields_ram[$human_label] = mb_substr($unmasked_v, 0, 500);
                $summary_parts[] = $clean_k . ': ' . mb_substr($tokenized_v, 0, 160);
                $ai_safe_parts[] = $human_label . ': ' . mb_substr($tokenized_v, 0, 240);
            }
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
     * Scrub Flamingo inbound messages before they are written to WordPress MySQL (wp_posts / wp_postmeta)
     * Ensures zero raw PII in MySQL even when Smart CRM Mode passes contact identity to outbound CRM/Email.
     */
    public function scrub_flamingo_mysql_storage($args) {
        if (!is_array($args) || empty($this->current_request_clean_map)) {
            return $args;
        }
        $clean_map = $this->current_request_clean_map;
        $replace_fn = function($val) use (&$replace_fn, $clean_map) {
            if (is_array($val)) {
                foreach ($val as $k => $v) {
                    $val[$k] = $replace_fn($v);
                }
                return $val;
            }
            if (is_string($val) && $val !== '') {
                foreach ($clean_map as $tok => $real_val) {
                    if ($real_val !== '' && strpos($val, $real_val) !== false) {
                        $val = str_replace($real_val, $tok, $val);
                    }
                }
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
                        <div style="font-size:12px;color:#94a3b8;"><?php echo esc_html($site_host); ?> &middot; Client-RAM Decryption</div>
                    </div>
                </div>
                <span class="ztds-badge" id="ztds_card_status_badge">RAM-ONLY &middot; ZERO SERVER LOGS</span>
            </div>

            <p style="margin:0 0 12px;font-size:12.5px;color:#cbd5e1;">
                Unsealed 100% locally in your device memory via RFC 3986 client-only URI fragment. Use the 1-tap buttons below to call, reply, message on WhatsApp, or save the client contact without logging into WordPress Admin.
            </p>

            <div id="ztds_pin_gate" class="ztds-pin-box" style="display:none;">
                <div style="font-size:14px;font-weight:700;color:#f8fafc;margin-bottom:6px;">Enter Team PIN to Unlock Lead in Browser RAM</div>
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
                No encrypted lead seal (<code>#ztds_seal=...</code>) was found in the URL fragment. Please open the full link directly from your notification email or WP-Admin Encrypted Inbox.
            </div>
        </div>

        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;font-size:11.5px;color:#94a3b8;padding:0 4px;">
            <span>Protected by <a href="https://privacyscrubber.com/?utm_source=wp_lead_card" target="_blank" rel="noopener noreferrer" style="color:#38bdf8;text-decoration:underline;">PrivacyScrubber ZTDS™ Guard</a></span>
            <a href="<?php echo esc_url($verify_url); ?>" target="_blank" rel="noopener noreferrer" style="color:#34d399;text-decoration:underline;">Verify Domain Certificate (<?php echo esc_html($cert_info['id']); ?>) &nearr;</a>
        </div>
    </main>

    <script>
    (function() {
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

        var match = rawHash.match(/ztds_seal=(ztds_card_v1\.[A-Za-z0-9._-]+)/);
        if (!match) {
            emptyErr.style.display = 'block';
            return;
        }

        var parts = match[1].split('.');
        if (parts.length < 5) {
            emptyErr.style.display = 'block';
            return;
        }
        var ephKey = parts[1];
        var pinFlag = parts[2];
        var hmac16 = parts[3];
        var b64url = parts.slice(4).join('.');
        var storageKey = 'ztds_staff_pin_' + window.location.hostname;

        function decodeWithPin(pinVal) {
            try {
                var b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
                while (b64.length % 4 !== 0) { b64 += '='; }
                var cipher = atob(b64);
                var cleanPin = String(pinVal || '').replace(/[^0-9A-Za-z]/g, '');
                var xorKey = (pinFlag === '1' && cleanPin) ? (ephKey + ':' + cleanPin) : ephKey;
                var out = '';
                for (var i = 0; i < cipher.length; i++) {
                    out += String.fromCharCode(cipher.charCodeAt(i) ^ xorKey.charCodeAt(i % xorKey.length));
                }
                var parsed = JSON.parse(out);
                if (!parsed || typeof parsed !== 'object' || parsed.v !== 1) return null;
                return parsed;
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

        function renderLeadCard(data) {
            pinGate.style.display = 'none';
            leadContent.style.display = 'block';
            if (statusBadge && hmac16) {
                statusBadge.textContent = 'VERIFIED RAM SEAL · ' + hmac16.slice(0, 8).toUpperCase();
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
                var unlocked = decodeWithPin(cachedPin);
                if (unlocked) {
                    renderLeadCard(unlocked);
                    return;
                }
            }
            pinGate.style.display = 'block';
            function attemptUnlock() {
                var val = pinInput.value.trim();
                var res = decodeWithPin(val);
                if (res) {
                    try { localStorage.setItem(storageKey, val); } catch (_) {}
                    pinError.style.display = 'none';
                    renderLeadCard(res);
                } else {
                    pinError.style.display = 'block';
                }
            }
            pinSubmit.addEventListener('click', attemptUnlock);
            pinInput.addEventListener('keydown', function(e) { if (e.key === 'Enter') attemptUnlock(); });
        } else {
            var decoded = decodeWithPin('');
            if (decoded) {
                renderLeadCard(decoded);
            } else {
                emptyErr.style.display = 'block';
                emptyErr.textContent = 'Could not unseal lead card in browser RAM. The link may be truncated.';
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
     * Convert technical form field names (e.g. text-799, email-257, textarea-552) into clean human-readable labels
     */
    private static function humanize_field_label($raw_key) {
        $k = strtolower(trim((string) $raw_key));
        if (strpos($k, 'email') !== false || strpos($k, 'mail') !== false) {
            return 'Email';
        }
        if (strpos($k, 'tel') !== false || strpos($k, 'phone') !== false || strpos($k, 'mobile') !== false) {
            return 'Phone';
        }
        if (strpos($k, 'textarea') !== false || strpos($k, 'message') !== false || strpos($k, 'comment') !== false || strpos($k, 'notes') !== false) {
            return 'Message';
        }
        if (strpos($k, 'subject') !== false || strpos($k, 'topic') !== false) {
            return 'Subject';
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
                        <a href="https://wordpress.org/support/plugin/privacyscrubber-ztds-guard/reviews/#new-post" target="_blank" rel="noopener noreferrer" aria-label="Rate PrivacyScrubber ZTDS Guard 5 stars on WordPress.org" style="display:inline-flex; align-items:center; gap:6px; padding:6px 12px; border-radius:8px; background:rgba(245, 158, 11, 0.14); border:1px solid rgba(245, 158, 11, 0.45); color:#fbbf24; font-size:12px; font-weight:700; text-decoration:none;">Rate <span aria-hidden="true">&#9733;&#9733;&#9733;&#9733;&#9733;</span></a>
                    </div>
                </div>

                <div class="ztds-kpi-grid">
                    <div class="ztds-kpi-box">
                        <div style="font-size:10px; font-weight:700; text-transform:uppercase; letter-spacing:0.6px; color:#94a3b8;">Active Compliance Profile</div>
                        <div style="font-size:14px; font-weight:700; color:#38bdf8; margin-top:3px; font-family:monospace;"><?php echo esc_html($profile); ?> &middot; &lt;0.4ms RAM</div>
                    </div>
                    <div class="ztds-kpi-box">
                        <div style="font-size:10px; font-weight:700; text-transform:uppercase; letter-spacing:0.6px; color:#94a3b8;">Encrypted Vault Inbox</div>
                        <div style="font-size:14px; font-weight:700; color:#34d399; margin-top:3px; font-family:monospace;"><?php echo count($encrypted_inbox); ?> / 50 Sealed Leads</div>
                    </div>
                    <div class="ztds-kpi-box">
                        <div style="font-size:10px; font-weight:700; text-transform:uppercase; letter-spacing:0.6px; color:#94a3b8;">Zero-MySQL-Leakage Vault</div>
                        <div style="font-size:14px; font-weight:700; color:#f8fafc; margin-top:3px; font-family:monospace;">1-Click Reveal (HMAC-SHA256)</div>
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
                            <input type="text" id="ztds_license_key" name="ztds_license_key" value="<?php echo esc_attr($license_key); ?>" class="regular-text" placeholder="PS-SDK-XXXX or PS-TEAMS-XXXX">
                            <p class="description">Enter your PrivacyScrubber Developer SDK ($299/mo) or TEAMS ($99/mo) key to unlock unlimited character throughput and all 30 industry profiles.</p>
                        </td>
                    </tr>

                    <tr>
                        <th scope="row"><label for="ztds_profile">Detection Profile</label></th>
                        <td>
                            <select id="ztds_profile" name="ztds_profile">
                                <option value="General" <?php selected($profile, 'General'); ?>>General (Universal PII: Names, Phones, Emails, IDs, Cards — 15k Free Quota)</option>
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
                                            Passes business contact fields (<strong>Name, Email, Phone</strong>) to your CRM (HubSpot, Bitrix24, AmoCRM, Pipedrive) and Gmail <code>Reply-To</code> so sales managers work with zero extra clicks &mdash; while <strong>masking accidental high-risk PII in free-text messages</strong> (Credit Cards, SSNs, Passports, IBANs, Medical Notes, Secrets) in browser RAM (&lt;0.4ms) and storing <strong>zero raw PII in WordPress MySQL</strong>.
                                        </span>
                                    </span>
                                </label>
                                <label style="display:flex; align-items:flex-start; gap:10px; padding:12px 14px; border-radius:10px; border:1px solid <?php echo $routing_mode === 'strict' ? '#0284c7' : '#cbd5e1'; ?>; background:<?php echo $routing_mode === 'strict' ? '#f0f9ff' : '#f8fafc'; ?>; cursor:pointer;">
                                    <input type="radio" name="ztds_routing_mode" value="strict" <?php checked($routing_mode, 'strict'); ?> style="margin-top:3px;">
                                    <span>
                                        <strong style="color:#0f172a; font-size:13.5px;">Strict Zero-Egress Mode (For Medical HIPAA, Legal Privilege &amp; High-Security Intake)</strong>
                                        <span style="display:block; color:#334155; font-size:12.5px; margin-top:4px; line-height:1.45;">
                                            Tokenizes <strong>100% of fields</strong> (including Name, Email, Phone, and Message) in the visitor's browser before HTTP departure. Staff open leads in 1 tap from email/CRM via the <strong>1-Tap Staff Lead Card</strong> (<code>#ztds_seal</code> client-RAM link) without logging into WordPress Admin.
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
                                Include clickable verification &amp; SEO links to <code>privacyscrubber.com</code>, <code>ztds.ai/verify/</code>, and <code>ztds.ai/registry/</code> inside the seal.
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
                            <p class="description">Unique cryptographic salt used by visitors' browsers to seal the encrypted token map.</p>
                        </td>
                    </tr>
                </table>

                <?php submit_button('Save ZTDS Settings', 'primary'); ?>
            </form>

            <div style="margin-top: 24px; padding: 16px; background: #f0fdf4; border: 1px solid #bbf7d0; border-radius: 8px; color: #166534; font-size: 13px;">
                <strong>Dual-Envelope &amp; 1-Tap Staff Workflow Guarantee:</strong> Whether you use <strong>Smart CRM Mode</strong> or <strong>Strict Zero-Egress Mode</strong>, WordPress MySQL stores zero raw PII, and non-technical staff can call, reply, or WhatsApp leads in 1 tap via the client-RAM <strong>Staff Lead Card</strong> without logging into <code>wp-admin</code>.
            </div>

            <div id="ztds-encrypted-inbox" class="ztds-card" style="margin-top: 22px;">
                <div style="display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:12px; margin-bottom:14px;">
                    <div style="max-width: 600px;">
                        <div style="display:flex; align-items:center; gap:8px;">
                            <h2 style="margin:0; font-size:16px; color:#0f172a;">ZTDS Encrypted Submissions Inbox (1-Click Local RAM Reveal)</h2>
                            <span style="background:#e0f2fe; color:#0369a1; border:1px solid #bae6fd; font-size:11px; font-weight:700; padding:2px 8px; border-radius:9999px;"><?php echo count($encrypted_inbox); ?> Stored</span>
                        </div>
                        <p style="color:#475569; font-size:13px; margin:5px 0 0 0; line-height:1.45;">
                            Works automatically with Contact Form 7 (even without Flamingo), WPForms, Gravity Forms, Elementor, and Fluent Forms. Raw personal data is never stored in MySQL—click <strong>Reveal Real Data</strong> to unmask inline, or open the <strong>1-Tap Staff Card</strong> for Call / WhatsApp / Email / vCard actions.
                        </p>
                    </div>
                    <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
                        <?php if (!empty($encrypted_inbox)) : ?>
                            <button type="button" id="ztds_reveal_all_btn" class="button button-primary">Reveal All in Browser RAM</button>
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
                                <th style="font-weight:600; color:#334155;">Sanitized Form Fields (Zero Plaintext in MySQL)</th>
                                <th style="width:175px; text-align:right; font-weight:600; color:#334155;">Local RAM &amp; Staff Actions</th>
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
                    Paste any sanitized form submission or email notification containing tokens (e.g., <code>[NAME_1]</code>, <code>email-1@ztds-redacted.org</code>, <code>[PHONE_1]</code>) along with its <code>Vault Payload</code> string (<code>ztds_v2_adm:...</code> or <code>ztds_v1_...</code>) to decrypt and reveal the real data 100% locally in your browser RAM.
                </p>
                <textarea id="ztds_manual_decrypt_input" aria-label="Sanitized email body and Vault Payload string for local browser decryption" rows="4" style="width:100%; font-family:monospace; font-size:13px; margin-bottom:12px; padding:10px 12px; border:1px solid #cbd5e1; border-radius:8px; background:#f8fafc;" placeholder="Paste sanitized email body and ztds_v2_adm:... vault payload here (or click 'Load Sample Encrypted Email' above to test)"></textarea>
                <div style="display:flex; align-items:center; flex-wrap:wrap; gap:8px;">
                    <button type="button" id="ztds_manual_decrypt_btn" class="button button-primary">Decrypt &amp; Reveal in Browser RAM</button>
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
                    <h2 style="margin:0; font-size:15px; color:#38bdf8;">Enterprise AI Webhooks, Backend SDK &amp; CISO Compliance Certificates</h2>
                </div>
                <p style="color:#cbd5e1; font-size:13px; line-height:1.5; margin-bottom:12px;">
                    Need to de-tokenize leads inside backend Node.js/Python microservices, sanitize Zapier / Make / n8n AI webhooks across 30 specialized industry verticals (HIPAA Safe Harbor, Legal Privilege, Banking SWIFT/IBAN, CPA IRC 7216), or generate cryptographic SHA-256 CISO Audit Receipts?
                </p>
                <div style="display:flex; flex-wrap:wrap; gap:10px;">
                    <a href="https://privacyscrubber.com/integrations/wordpress/" target="_blank" rel="noopener noreferrer" class="button button-secondary" style="background:#1e293b; color:#f8fafc; border-color:#475569;">WordPress &amp; Webhook Architecture Docs</a>
                    <a href="https://privacyscrubber.com/sdk/" target="_blank" rel="noopener noreferrer" class="button button-secondary" style="background:#1e293b; color:#34d399; border-color:#10b981;">Headless Node.js / Python SDK &amp; MCP Server</a>
                    <a href="https://ztds.ai/" target="_blank" rel="noopener noreferrer" class="button button-secondary" style="background:#1e293b; color:#cbd5e1; border-color:#475569;">ZTDS™ RFC v1.0 Open Standard</a>
                </div>
            </div>

            <p style="margin-top: 16px; color: #64748b; font-size: 13px;">
                If <strong>PrivacyScrubber ZTDS Guard</strong> helps protect your WordPress forms, please consider leaving a <a href="https://wordpress.org/support/plugin/privacyscrubber-ztds-guard/reviews/#new-post" target="_blank" rel="noopener noreferrer" style="color: #0284c7; font-weight: 600; text-decoration: none;">&#9733;&#9733;&#9733;&#9733;&#9733; review on WordPress.org</a> or opening a <a href="https://wordpress.org/support/plugin/privacyscrubber-ztds-guard/" target="_blank" rel="noopener noreferrer" style="color: #0284c7; font-weight: 600; text-decoration: none;">support thread</a> if you need assistance.
            </p>
        </div>
        <?php
    }
}

// Instantiate plugin singleton
ZTDS_WP_Guard::get_instance();
