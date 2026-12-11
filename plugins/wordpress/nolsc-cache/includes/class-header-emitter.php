<?php
if (!defined('ABSPATH')) {
    exit;
}

class Nolsc_Header_Emitter
{
    private Nolsc_Config $config;
    private Nolsc_ESI $esi;

    public function __construct(Nolsc_Config $config, Nolsc_ESI $esi)
    {
        $this->config = $config;
        $this->esi    = $esi;
    }

    public function register_hooks(): void
    {
        add_action('send_headers', [$this, 'emit_cache_headers']);
    }

    public function collect_tags(): array
    {
        $tags = [];
        if (function_exists('is_front_page') && is_front_page()) {
            $tags[] = 'front';
        }
        if (function_exists('is_home') && is_home()) {
            $tags[] = 'home';
        }
        if (function_exists('is_feed') && is_feed()) {
            $tags[] = 'feed';
        }
        if (function_exists('is_archive') && is_archive()) {
            $tags[] = 'archive';
        }
        if (function_exists('is_singular') && is_singular() && function_exists('get_queried_object_id')) {
            $pid = (int) get_queried_object_id();
            if ($pid > 0) {
                $tags[] = 'post-' . $pid;
                if (function_exists('get_post_type') && get_post_type($pid) === 'product') {
                    $tags[] = 'wc-product-' . $pid;
                }
                if (function_exists('get_the_category')) {
                    $cats = get_the_category($pid);
                    if (is_array($cats)) {
                        foreach ($cats as $c) {
                            $tags[] = 'cat-' . (int) $c->term_id;
                        }
                    }
                }
                if (function_exists('get_the_tags')) {
                    $ptags = get_the_tags($pid);
                    if (is_array($ptags)) {
                        foreach ($ptags as $t) {
                            $tags[] = 'tag-' . (int) $t->term_id;
                        }
                    }
                }
            }
        }
        if (function_exists('is_category') && is_category() && function_exists('get_queried_object_id')) {
            $tags[] = 'cat-' . (int) get_queried_object_id();
        }
        if (function_exists('is_tag') && is_tag() && function_exists('get_queried_object_id')) {
            $tags[] = 'tag-' . (int) get_queried_object_id();
        }
        if (function_exists('is_author') && is_author() && function_exists('get_queried_object_id')) {
            $tags[] = 'author-' . (int) get_queried_object_id();
        }
        if (function_exists('is_tax') && is_tax('product_cat') && function_exists('get_queried_object_id')) {
            $tags[] = 'wc-cat-' . (int) get_queried_object_id();
        }

        return array_values(array_unique($tags));
    }

    public function build_headers(): array
    {
        if (!$this->config->get('enabled', true)) {
            return ['X-LiteSpeed-Cache-Control' => 'no-cache'];
        }

        if (function_exists('is_admin') && is_admin()) {
            return ['X-LiteSpeed-Cache-Control' => 'no-cache'];
        }
        if (function_exists('is_search') && is_search()) {
            return ['X-LiteSpeed-Cache-Control' => 'no-cache'];
        }

        $uri = (string) ($_SERVER['REQUEST_URI'] ?? '/');
        foreach ((array) $this->config->get('exclude_uris', []) as $excl) {
            if ($excl !== '' && str_starts_with($uri, $excl)) {
                return ['X-LiteSpeed-Cache-Control' => 'no-cache'];
            }
        }

        $is_logged_in = function_exists('is_user_logged_in') && is_user_logged_in();
        $esi_on       = (bool) $this->config->get('esi_enabled', true);

        if ($is_logged_in && !$esi_on) {
            $ttl = (int) $this->config->get('private_ttl', 1800);
            $cc  = "private,max-age={$ttl}";
        } else {
            if (function_exists('is_front_page') && is_front_page()) {
                $ttl = (int) $this->config->get('front_ttl', 1800);
            } elseif (function_exists('is_feed') && is_feed()) {
                $ttl = (int) $this->config->get('feed_ttl', 900);
            } else {
                $ttl = (int) $this->config->get('public_ttl', 3600);
            }
            $cc = "public,max-age={$ttl}" . ($esi_on ? ',esi=on' : '');
        }

        $headers = [
            'X-LiteSpeed-Cache-Control' => $cc,
        ];
        $tags = $this->collect_tags();
        if (!empty($tags)) {
            $headers['X-LiteSpeed-Tag'] = implode(',', $tags);
        }

        return $headers;
    }

    public function emit_cache_headers(): void
    {
        if (headers_sent()) {
            return;
        }
        foreach ($this->build_headers() as $k => $v) {
            header("{$k}: {$v}");
        }
    }
}
