<?php
if (!defined('ABSPATH')) {
    exit;
}

class Nolsc_Config
{
    public const OPTION_KEY = 'nolsc_cache_options';

    public function defaults(): array
    {
        return [
            'enabled'            => true,
            'public_ttl'         => 3600,
            'front_ttl'          => 1800,
            'feed_ttl'           => 900,
            'private_ttl'        => 1800,
            'esi_enabled'        => true,
            'exclude_uris'       => ['/cart', '/checkout', '/my-account'],
            'admin_api_url'      => 'http://127.0.0.1:9080/_nolsc/api/v1/purge',
            'admin_api_token'    => 'nolsc-dev-admin-token',
            'vhost'              => '',
        ];
    }

    public function all(): array
    {
        $saved = function_exists('get_option') ? get_option(self::OPTION_KEY, []) : [];
        if (!is_array($saved)) {
            $saved = [];
        }
        return array_merge($this->defaults(), $saved);
    }

    public function get(string $key, mixed $default = null): mixed
    {
        $opts = $this->all();
        return $opts[$key] ?? $default;
    }

    public function resolve_vhost(): string
    {
        $configured = trim((string) $this->get('vhost', ''));
        if ($configured !== '') {
            return strtolower($configured);
        }
        $host = $_SERVER['HTTP_HOST'] ?? 'localhost';
        return strtolower(preg_replace('/:\d+$/', '', (string) $host));
    }
}
