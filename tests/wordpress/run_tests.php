<?php
// Lightweight WordPress hook & function stubs for testing nolsc-cache plugin
define('ABSPATH', __DIR__ . '/');

$GLOBALS['wp_actions'] = [];
$GLOBALS['wp_shortcodes'] = [];
$GLOBALS['wp_options'] = [];
$GLOBALS['wp_state'] = [
    'front' => false,
    'home' => false,
    'singular' => true,
    'queried_id' => 42,
    'post_type' => 'product',
    'logged_in' => false,
    'is_admin' => false,
    'is_search' => false,
];

function add_action(string $hook, callable $cb, int $prio = 10, int $args = 1): void {
    $GLOBALS['wp_actions'][$hook][] = $cb;
}
function add_shortcode(string $tag, callable $cb): void {
    $GLOBALS['wp_shortcodes'][$tag] = $cb;
}
function get_option(string $k, mixed $d = false): mixed { return $GLOBALS['wp_options'][$k] ?? $d; }
function is_front_page(): bool { return $GLOBALS['wp_state']['front']; }
function is_home(): bool { return $GLOBALS['wp_state']['home']; }
function is_feed(): bool { return false; }
function is_archive(): bool { return false; }
function is_singular(): bool { return $GLOBALS['wp_state']['singular']; }
function is_category(): bool { return false; }
function is_tag(): bool { return false; }
function is_author(): bool { return false; }
function is_tax(string $t = ''): bool { return false; }
function is_admin(): bool { return $GLOBALS['wp_state']['is_admin']; }
function is_search(): bool { return $GLOBALS['wp_state']['is_search']; }
function is_user_logged_in(): bool { return $GLOBALS['wp_state']['logged_in']; }
function get_queried_object_id(): int { return $GLOBALS['wp_state']['queried_id']; }
function get_post_type(int $id = 0): string { return $GLOBALS['wp_state']['post_type']; }
function get_the_category(int $id = 0): array { return [(object)['term_id' => 7]]; }
function get_the_tags(int $id = 0): array { return [(object)['term_id' => 9]]; }
function wp_is_post_revision(int $id): bool { return false; }
function wp_get_post_categories(int $id): array { return [7]; }
function wp_create_nonce(string $a): string { return 'nonce_abc'; }
function current_user_can(string $c): bool { return true; }
function admin_url(string $p = ''): string { return '/wp-admin/' . $p; }
function wp_nonce_url(string $u, string $a): string { return $u . '&_wpnonce=123'; }
function add_options_page(...$a): void {}

require_once '/var/www/nolsc-plugin/nolsc-cache.php';

$_SERVER['LSCACHE_ADV_CACHE'] = '1';
$_SERVER['HTTP_HOST'] = 'example.com:8081';
$_SERVER['REQUEST_URI'] = '/product/shoe';

$plugin = Nolsc_Plugin::instance();
assert(Nolsc_Plugin::is_server_active() === true, 'server active detection');

// 1) Header & tag emission
$hdrs = $plugin->emitter->build_headers();
assert($hdrs['X-LiteSpeed-Cache-Control'] === 'public,max-age=3600,esi=on', 'expected public+esi header');
assert(str_contains($hdrs['X-LiteSpeed-Tag'], 'post-42'), 'expected post-42 tag');
assert(str_contains($hdrs['X-LiteSpeed-Tag'], 'wc-product-42'), 'expected wc-product-42 tag');
assert(str_contains($hdrs['X-LiteSpeed-Tag'], 'cat-7'), 'expected cat-7 tag');

// 2) Vary value calculation
$user = (object)['roles' => ['customer', 'subscriber']];
$vary = $plugin->vary->compute_vary_value($user, 'cart999');
assert($vary === 'role:customer,subscriber;cart:cart999', 'vary value mismatch');

// 3) Purger hooks build X-LiteSpeed-Purge
$plugin->purger->on_save_post(42, (object)['post_type' => 'product']);
$purge_hdr = $plugin->purger->build_purge_header();
assert(str_contains($purge_hdr, 'tag=post-42'), 'expected tag=post-42 in purge');
assert(str_contains($purge_hdr, 'tag=wc-product-42'), 'expected tag=wc-product-42 in purge');
assert(str_contains($purge_hdr, 'tag=cat-7'), 'expected tag=cat-7 in purge');

// 4) ESI shortcode
$sc = $plugin->esi->render_shortcode(['block' => 'wc_mini_cart', 'ttl' => 60, 'private' => 'yes']);
assert(str_contains($sc, '<esi:include src="/?nolsc_esi=wc_mini_cart"'), 'expected esi include shortcode');
assert(str_contains($sc, 'cache-control="private,max-age=60"'), 'expected private cache-control');

echo "ALL WORDPRESS PLUGIN TESTS PASSED!\n";
