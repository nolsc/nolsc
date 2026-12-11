<?php
if (!defined('ABSPATH')) {
    exit;
}

class Nolsc_Admin
{
    private Nolsc_Config $config;
    private Nolsc_Purger $purger;

    public function __construct(Nolsc_Config $config, Nolsc_Purger $purger)
    {
        $this->config = $config;
        $this->purger = $purger;
    }

    public function register_hooks(): void
    {
        add_action('admin_menu', [$this, 'register_menu']);
        add_action('admin_bar_menu', [$this, 'register_admin_bar'], 100);
        add_action('admin_post_nolsc_purge_all', [$this, 'handle_purge_all']);
    }

    public function register_menu(): void
    {
        if (function_exists('add_options_page')) {
            add_options_page(
                'nolsc Cache',
                'nolsc Cache',
                'manage_options',
                'nolsc-cache',
                [$this, 'render_page']
            );
        }
    }

    public function register_admin_bar(object $wp_admin_bar): void
    {
        if (!function_exists('current_user_can') || !current_user_can('manage_options')) {
            return;
        }
        if (method_exists($wp_admin_bar, 'add_node')) {
            $wp_admin_bar->add_node([
                'id'    => 'nolsc-purge-all',
                'title' => 'Purge nolsc Cache',
                'href'  => function_exists('wp_nonce_url')
                    ? wp_nonce_url(admin_url('admin-post.php?action=nolsc_purge_all'), 'nolsc_purge')
                    : '#',
            ]);
        }
    }

    public function handle_purge_all(): void
    {
        if (function_exists('check_admin_referer')) {
            check_admin_referer('nolsc_purge');
        }
        $this->purger->call_admin_api(['all' => true]);
        if (function_exists('wp_safe_redirect') && function_exists('wp_get_referer')) {
            wp_safe_redirect(wp_get_referer() ?: admin_url());
            exit;
        }
    }

    public function render_page(): void
    {
        $opts   = $this->config->all();
        $active = Nolsc_Plugin::is_server_active() ? 'Active (OpenResty nolsc detected)' : 'Not detected in $_SERVER';
        echo '<div class="wrap"><h1>nolsc Cache Settings</h1>';
        echo '<p><strong>Server Status:</strong> ' . htmlspecialchars($active, ENT_QUOTES, 'UTF-8') . '</p>';
        echo '<p><strong>Public TTL:</strong> ' . (int) $opts['public_ttl'] . 's | <strong>ESI:</strong> ' . ($opts['esi_enabled'] ? 'Enabled' : 'Disabled') . '</p>';
        echo '</div>';
    }
}
