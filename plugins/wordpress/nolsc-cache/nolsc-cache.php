<?php
/**
 * Plugin Name: nolsc Cache (OpenResty + Rust LiteSpeed Alternative)
 * Plugin URI:  https://github.com/nolsc/nolsc
 * Description: Server-side page cache, smart tag purging, dynamic vary, and ESI integration for OpenResty nolsc.
 * Version:     0.1.0
 * Author:      nolsc
 * License:     MIT
 * Requires PHP: 8.1
 */

if (!defined('ABSPATH')) {
    exit;
}

define('NOLSC_PLUGIN_VERSION', '0.1.0');
define('NOLSC_PLUGIN_DIR', __DIR__);

require_once NOLSC_PLUGIN_DIR . '/includes/class-config.php';
require_once NOLSC_PLUGIN_DIR . '/includes/class-vary-manager.php';
require_once NOLSC_PLUGIN_DIR . '/includes/class-purger.php';
require_once NOLSC_PLUGIN_DIR . '/includes/class-esi.php';
require_once NOLSC_PLUGIN_DIR . '/includes/class-header-emitter.php';
require_once NOLSC_PLUGIN_DIR . '/includes/class-admin.php';

final class Nolsc_Plugin
{
    private static ?self $instance = null;

    public Nolsc_Config $config;
    public Nolsc_Vary_Manager $vary;
    public Nolsc_Purger $purger;
    public Nolsc_ESI $esi;
    public Nolsc_Header_Emitter $emitter;
    public Nolsc_Admin $admin;

    public static function instance(): self
    {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    public static function is_server_active(): bool
    {
        if (!empty($_SERVER['LSCACHE_ADV_CACHE']) && $_SERVER['LSCACHE_ADV_CACHE'] === '1') {
            return true;
        }
        if (!empty($_SERVER['HTTP_X_LSCACHE'])) {
            return true;
        }
        return false;
    }

    private function __construct()
    {
        $this->config  = new Nolsc_Config();
        $this->vary    = new Nolsc_Vary_Manager($this->config);
        $this->purger  = new Nolsc_Purger($this->config);
        $this->esi     = new Nolsc_ESI($this->config);
        $this->emitter = new Nolsc_Header_Emitter($this->config, $this->esi);
        $this->admin   = new Nolsc_Admin($this->config, $this->purger);

        $this->vary->register_hooks();
        $this->purger->register_hooks();
        $this->esi->register_hooks();
        $this->emitter->register_hooks();
        $this->admin->register_hooks();
    }
}

add_action('plugins_loaded', static function (): void {
    Nolsc_Plugin::instance();
});
