<?php
if (!defined('ABSPATH')) {
    exit;
}

class Nolsc_Purger
{
    private Nolsc_Config $config;
    private array $queued_tags = [];
    private bool $queued_all = false;

    public function __construct(Nolsc_Config $config)
    {
        $this->config = $config;
    }

    public function register_hooks(): void
    {
        add_action('save_post', [$this, 'on_save_post'], 10, 2);
        add_action('deleted_post', [$this, 'on_deleted_post']);
        add_action('transition_post_status', [$this, 'on_transition_status'], 10, 3);
        add_action('comment_post', [$this, 'on_comment']);
        add_action('wp_set_comment_status', [$this, 'on_comment']);
        add_action('switch_theme', [$this, 'purge_all']);
        add_action('wp_update_nav_menu', [$this, 'purge_all']);
        add_action('woocommerce_product_set_stock', [$this, 'on_wc_stock']);
        add_action('woocommerce_order_status_changed', [$this, 'on_wc_order'], 10, 4);
        add_action('shutdown', [$this, 'flush_purges']);
    }

    public function queue_tags(array $tags): void
    {
        foreach ($tags as $t) {
            $t = trim((string) $t);
            if ($t !== '') {
                $this->queued_tags[$t] = true;
            }
        }
    }

    public function build_purge_header(): string
    {
        if ($this->queued_all) {
            return '*';
        }
        if (empty($this->queued_tags)) {
            return '';
        }
        $parts = ['public'];
        foreach (array_keys($this->queued_tags) as $tag) {
            $parts[] = 'tag=' . $tag;
        }
        return implode(',', $parts);
    }

    public function on_save_post(int $post_id, ?object $post = null): void
    {
        if (function_exists('wp_is_post_revision') && wp_is_post_revision($post_id)) {
            return;
        }
        $tags = ["post-{$post_id}", 'home', 'front', 'archive', 'feed'];
        if ($post && isset($post->post_type) && $post->post_type === 'product') {
            $tags[] = "wc-product-{$post_id}";
        }
        if (function_exists('wp_get_post_categories')) {
            foreach ((array) wp_get_post_categories($post_id) as $cid) {
                $tags[] = "cat-{$cid}";
            }
        }
        $this->queue_tags($tags);
    }

    public function on_deleted_post(int $post_id): void
    {
        $this->queue_tags(["post-{$post_id}", 'home', 'front', 'archive', 'feed']);
    }

    public function on_transition_status(string $new_status, string $old_status, object $post): void
    {
        if ($new_status === 'publish' || $old_status === 'publish') {
            $this->on_save_post((int) $post->ID, $post);
        }
    }

    public function on_comment(int $comment_id): void
    {
        if (function_exists('get_comment')) {
            $c = get_comment($comment_id);
            if ($c && !empty($c->comment_post_ID)) {
                $this->queue_tags(['post-' . (int) $c->comment_post_ID, 'home']);
            }
        }
    }

    public function on_wc_stock(object $product): void
    {
        if (method_exists($product, 'get_id')) {
            $pid = (int) $product->get_id();
            $this->queue_tags(["wc-product-{$pid}", "post-{$pid}", 'archive']);
        }
    }

    public function on_wc_order(int $order_id, string $old, string $new, object $order): void
    {
        if (method_exists($order, 'get_items')) {
            foreach ($order->get_items() as $item) {
                if (method_exists($item, 'get_product_id')) {
                    $pid = (int) $item->get_product_id();
                    $this->queue_tags(["wc-product-{$pid}", "post-{$pid}"]);
                }
            }
        }
    }

    public function purge_all(): void
    {
        $this->queued_all = true;
    }

    public function call_admin_api(array $payload): bool
    {
        $url   = (string) $this->config->get('admin_api_url', '');
        $token = (string) $this->config->get('admin_api_token', '');
        if ($url === '') {
            return false;
        }
        $payload['vhost'] = $payload['vhost'] ?? $this->config->resolve_vhost();
        $json = json_encode($payload);

        if (function_exists('wp_remote_post')) {
            $res = wp_remote_post($url, [
                'timeout'   => 2,
                'blocking'  => false,
                'headers'   => [
                    'Authorization' => "Bearer {$token}",
                    'Content-Type'  => 'application/json',
                ],
                'body'      => $json,
            ]);
            return !is_wp_error($res);
        }
        return false;
    }

    public function flush_purges(): void
    {
        $hdr = $this->build_purge_header();
        if ($hdr === '') {
            return;
        }
        if (!headers_sent() && PHP_SAPI !== 'cli') {
            header("X-LiteSpeed-Purge: {$hdr}");
        }
        // Also dispatch async API call so WP-CLI / cron / background saves purge immediately
        if ($this->queued_all) {
            $this->call_admin_api(['all' => true]);
        } else {
            $this->call_admin_api(['tags' => array_keys($this->queued_tags)]);
        }
        $this->queued_tags = [];
        $this->queued_all  = false;
    }
}
