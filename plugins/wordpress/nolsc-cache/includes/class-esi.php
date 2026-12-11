<?php
if (!defined('ABSPATH')) {
    exit;
}

class Nolsc_ESI
{
    private Nolsc_Config $config;

    public function __construct(Nolsc_Config $config)
    {
        $this->config = $config;
    }

    public function register_hooks(): void
    {
        add_shortcode('nolsc_esi', [$this, 'render_shortcode']);
        add_action('init', [$this, 'maybe_handle_esi_request'], 1);
    }

    public function render_shortcode(array $atts = []): string
    {
        $block = preg_replace('/[^a-zA-Z0-9_\-]/', '', (string) ($atts['block'] ?? 'greeting'));
        $ttl   = isset($atts['ttl']) ? (int) $atts['ttl'] : 0;
        $priv  = ($atts['private'] ?? 'yes') === 'yes';

        if (!$this->config->get('esi_enabled', true)) {
            return $this->render_block_html($block);
        }

        $cc = $priv ? ($ttl > 0 ? "private,max-age={$ttl}" : 'no-cache') : ($ttl > 0 ? "public,max-age={$ttl}" : 'no-cache');
        $src = "/?nolsc_esi={$block}";
        return sprintf(
            '<esi:include src="%s" cache-control="%s" onerror="continue" />',
            htmlspecialchars($src, ENT_QUOTES, 'UTF-8'),
            htmlspecialchars($cc, ENT_QUOTES, 'UTF-8')
        );
    }

    public function render_block_html(string $block): string
    {
        if ($block === 'nonce' && function_exists('wp_create_nonce')) {
            return '<span data-nolsc-nonce="' . htmlspecialchars(wp_create_nonce('nolsc_action'), ENT_QUOTES, 'UTF-8') . '"></span>';
        }
        if ($block === 'greeting') {
            $name = 'Guest';
            if (function_exists('is_user_logged_in') && is_user_logged_in() && function_exists('wp_get_current_user')) {
                $u = wp_get_current_user();
                $name = $u->display_name ?? $u->user_login ?? 'Member';
            }
            return '<span class="nolsc-greeting">Hello, ' . htmlspecialchars((string) $name, ENT_QUOTES, 'UTF-8') . '</span>';
        }
        if ($block === 'wc_mini_cart') {
            $count = 0;
            if (function_exists('WC') && WC() && isset(WC()->cart) && method_exists(WC()->cart, 'get_cart_contents_count')) {
                $count = (int) WC()->cart->get_cart_contents_count();
            }
            return '<span class="nolsc-wc-cart">Cart (' . $count . ')</span>';
        }
        return '';
    }

    public function maybe_handle_esi_request(): void
    {
        if (empty($_GET['nolsc_esi'])) {
            return;
        }
        $block = preg_replace('/[^a-zA-Z0-9_\-]/', '', (string) $_GET['nolsc_esi']);
        if (!headers_sent()) {
            header('Content-Type: text/html; charset=utf-8');
            header('X-LiteSpeed-Cache-Control: private,max-age=60');
            header('X-LiteSpeed-Tag: esi-' . $block);
        }
        echo $this->render_block_html($block);
        exit;
    }
}
