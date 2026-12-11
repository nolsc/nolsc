<?php
if (!defined('ABSPATH')) {
    exit;
}

class Nolsc_Vary_Manager
{
    public const COOKIE_NAME = '_lscache_vary';

    private Nolsc_Config $config;

    public function __construct(Nolsc_Config $config)
    {
        $this->config = $config;
    }

    public function register_hooks(): void
    {
        add_action('wp_login', [$this, 'on_login'], 10, 2);
        add_action('wp_logout', [$this, 'on_logout']);
        add_action('woocommerce_add_to_cart', [$this, 'on_cart_change']);
        add_action('woocommerce_cart_item_removed', [$this, 'on_cart_change']);
        add_action('woocommerce_cart_emptied', [$this, 'on_cart_change']);
    }

    public function compute_vary_value(?object $user = null, string $wc_cart_hash = ''): string
    {
        $parts = [];
        if ($user && !empty($user->roles) && is_array($user->roles)) {
            $roles = $user->roles;
            sort($roles);
            $parts[] = 'role:' . implode(',', $roles);
        }
        if ($wc_cart_hash !== '') {
            $parts[] = 'cart:' . $wc_cart_hash;
        }
        return implode(';', $parts);
    }

    public function set_vary_cookie(string $val): void
    {
        if (headers_sent()) {
            return;
        }
        $expire = $val === '' ? time() - 3600 : time() + 86400 * 7;
        setcookie(self::COOKIE_NAME, $val, [
            'expires'  => $expire,
            'path'     => '/',
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }

    public function on_login(string $user_login, object $user): void
    {
        $cart_hash = (string) ($_COOKIE['woocommerce_cart_hash'] ?? '');
        $this->set_vary_cookie($this->compute_vary_value($user, $cart_hash));
    }

    public function on_logout(): void
    {
        $this->set_vary_cookie('');
    }

    public function on_cart_change(): void
    {
        $user = function_exists('wp_get_current_user') ? wp_get_current_user() : null;
        $cart_hash = '';
        if (function_exists('WC') && WC() && isset(WC()->cart) && method_exists(WC()->cart, 'get_cart_hash')) {
            $cart_hash = (string) WC()->cart->get_cart_hash();
        }
        $this->set_vary_cookie($this->compute_vary_value($user, $cart_hash));
    }
}
