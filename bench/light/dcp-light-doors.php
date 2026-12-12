<?php
/*
 * Plugin Name: DCP lightness doors (bench only)
 * Description: UCP REST (plain and RFC 9421 signed), ACP (plain and signed) and plain MCP over the same store callbacks the
 * Sefid plugin's DCP tools call, so a request's cost differs only by its protocol (Team Sefid docs/plans/2026-12-12-dcp-lightness.md).
 * Each door at the best its spec allows, as in packages/open-action/bench (decision 0251). Local test host only.
 */
if (!defined('ABSPATH')) exit;

const LIGHT_UID = 2;                      // the bench customer
const LIGHT_BEARER = 'bench-acp-token';   // ACP's bearer (a local test value, not a secret)
const LIGHT_HMAC = 'bench-acp-hmac-key';  // ACP's request signature key (local test value)
// UCP's signer: the driver's ES256 public key (PEM), read once per request that needs it
function light_ucp_pub() { static $k = null; if ($k === null) $k = (string) @file_get_contents('/costs/ucp-agent.pem'); return $k; }

add_filter('sefid_oa_agents', function ($a) { $a[] = 'http://web/agent.json'; return $a; });
// the bench opens a new session per first-contact run on purpose; a shop keeps the plugin's limit (30 a minute)
add_filter('sefid_oa_handshake_limits', function () { return array(1000000, 1000000); });

/** One store op, exactly as the Sefid plugin's DCP tool runs it. */
function light_store($route, $cb, $args, $uid = 0) {
    sefid_ability_user($uid);
    try {
        $res = call_user_func($cb, new Sefid_OA_Request('/sefid/v1/' . $route, wp_json_encode((object) $args)));
    } finally {
        sefid_ability_user(0);
    }
    $body = $res instanceof WP_REST_Response ? $res->get_data() : (array) $res;
    return is_array($body) ? $body : array('ok' => false);
}

function light_ucp_product(array $p) {
    $cur = isset($p['currency']) ? $p['currency'] : 'IRT';
    $price = array('amount' => (int) (isset($p['salePrice']) && $p['salePrice'] ? $p['salePrice'] : $p['price']), 'currency' => $cur);
    return array('id' => (string) $p['id'], 'title' => $p['title'], 'description' => array('plain' => isset($p['description']) ? $p['description'] : ''),
        'url' => isset($p['url']) ? $p['url'] : '', 'price_range' => array('min' => $price, 'max' => $price),
        'variants' => array(array('id' => (string) $p['id'], 'title' => $p['title'], 'price' => $price, 'availability' => array('available' => !empty($p['inStock'])))));
}

/** The journey's store work, the same for every protocol: the cart emptied, two lines, the order from the saved address. */
function light_checkout(array $lines) {
    light_store('store/cart/clear', 'sefid_store_cart', array(), LIGHT_UID);
    $cart = null;
    foreach ($lines as $l) $cart = light_store('store/cart/add', 'sefid_store_cart', array('productId' => $l[0], 'quantity' => $l[1]), LIGHT_UID);
    return array($cart, light_store('store/checkout/start', 'sefid_store_checkout', array('addressId' => 'shipping', 'sefidConversation' => 'bench'), LIGHT_UID));
}

function light_lines_ucp(array $items) {
    $out = array();
    foreach ($items as $i) $out[] = array((string) (isset($i['item']['id']) ? $i['item']['id'] : (isset($i['id']) ? $i['id'] : '')), max(1, (int) (isset($i['quantity']) ? $i['quantity'] : 1)));
    return $out;
}

function light_session_out($id, $cart, $order, $status) {
    $lines = array();
    foreach ((isset($cart['lines']) ? $cart['lines'] : array()) as $l) {
        $lines[] = array('id' => (string) $l['lineId'], 'item' => array('id' => (string) $l['productId'], 'title' => $l['name'], 'price' => (int) $l['price']), 'quantity' => (int) $l['quantity'],
            'totals' => array(array('type' => 'subtotal', 'amount' => (int) $l['total'])));
    }
    $total = isset($order['total']) ? (int) $order['total'] : (int) (isset($cart['total']) ? $cart['total'] : 0);
    $out = array('id' => $id, 'status' => $status, 'currency' => 'IRT', 'line_items' => $lines,
        'totals' => array(array('type' => 'subtotal', 'amount' => (int) (isset($cart['total']) ? $cart['total'] : 0)), array('type' => 'total', 'amount' => $total)),
        'links' => array(array('type' => 'terms_of_service', 'url' => home_url('/'))));
    if (!empty($order['payUrl'])) $out['continue_url'] = $order['payUrl'];
    return $out;
}

/* ── UCP's RFC 9421 check (ES256, raw r||s), as packages/open-action/bench/httpsig.go signs ── */
function light_ucp_verify(WP_REST_Request $r) {
    $body = (string) $r->get_body();
    $hd = function ($k) use ($r) { $v = $r->get_header($k); return $v === null ? '' : (string) $v; };
    if ($body !== '' && $hd('content-digest') !== 'sha-256=:' . base64_encode(hash('sha256', $body, true)) . ':') return 'digest_mismatch';
    $in = preg_replace('/^sig1=/', '', $hd('signature-input'));
    $sv = preg_replace('/^sig1=:(.*):$/', '$1', $hd('signature'));
    if ($in === '' || $sv === '' || $in[0] !== '(' || ($end = strpos($in, ')')) === false) return 'signature_missing';
    $base = '';
    foreach (preg_split('/\s+/', trim(substr($in, 1, $end - 1))) as $f) {
        $c = trim($f, '"');
        switch ($c) {
            case '@method': $v = $r->get_method(); break;
            case '@authority': $v = isset($_SERVER['HTTP_HOST']) ? (string) $_SERVER['HTTP_HOST'] : ''; break;
            case '@path': $v = (string) wp_parse_url(isset($_SERVER['REQUEST_URI']) ? (string) $_SERVER['REQUEST_URI'] : '', PHP_URL_PATH); break;
            default: $v = $hd($c);
        }
        $base .= '"' . $c . '": ' . $v . "\n";
    }
    $base .= '"@signature-params": ' . $in;
    $sig = base64_decode($sv, true);
    if ($sig === false || strlen($sig) !== 64) return 'signature_invalid';
    $der = function ($x) { $x = ltrim($x, "\0"); if ($x === '' || ord($x[0]) > 0x7f) $x = "\0" . $x; return "\x02" . chr(strlen($x)) . $x; };
    $seq = $der(substr($sig, 0, 32)) . $der(substr($sig, 32));
    return openssl_verify($base, "\x30" . chr(strlen($seq)) . $seq, light_ucp_pub(), OPENSSL_ALGO_SHA256) === 1 ? '' : 'signature_invalid';
}

/** ACP's best reading: HMAC-SHA256 over the Timestamp and the canonical body (bench/srv_acp.go). */
function light_canon($v) {
    if (is_array($v)) {
        if (array_keys($v) !== range(0, count($v) - 1)) ksort($v, SORT_STRING);
        foreach ($v as $k => $x) $v[$k] = light_canon($x);
    }
    return $v;
}

function light_ok($v, $status = 200, array $h = array()) {
    $res = new WP_REST_Response($v, $status);
    foreach ($h as $k => $x) $res->header($k, $x);
    return $res;
}

add_action('rest_api_init', function () {
    $open = array('permission_callback' => '__return_true');
    // UCP: the business profile, the catalog, checkout sessions (create, then update with the address)
    register_rest_route('light', '/ucp/profile', $open + array('methods' => 'GET', 'callback' => function () {
        return light_ok(array('ucp' => array('version' => '2026-08-25', 'services' => array('dev.ucp.shopping' => array(array('version' => '2026-08-25', 'transport' => 'rest', 'endpoint' => rest_url('light/ucp')))),
            'capabilities' => array('dev.ucp.shopping.checkout' => array(array('version' => '2026-08-25')), 'dev.ucp.shopping.catalog.search' => array(array('version' => '2026-08-25')), 'dev.ucp.shopping.catalog.lookup' => array(array('version' => '2026-08-25')))),
            'signing_keys' => array(array('kid' => 'shop-1', 'kty' => 'EC', 'crv' => 'P-256', 'alg' => 'ES256', 'x' => 'bench', 'y' => 'bench'))), 200, array('Cache-Control' => 'public, max-age=3600'));
    }));
    $ucp = function ($f) {
        return function (WP_REST_Request $r) use ($f) {
            if ($r->get_header('signature') !== null && ($e = light_ucp_verify($r)) !== '') return light_ok(array('code' => $e), 401);
            if ($r->get_header('ucp-agent') === null) return light_ok(array('code' => 'missing_agent'), 400);
            $in = json_decode((string) $r->get_body(), true);
            return $f(is_array($in) ? $in : array(), $r);
        };
    };
    register_rest_route('light', '/ucp/catalog/search', $open + array('methods' => 'POST', 'callback' => $ucp(function ($in) {
        $s = light_store('store/products/search', 'sefid_store_products_search', array('q' => isset($in['query']) ? $in['query'] : '', 'limit' => 10));
        return light_ok(array('ucp' => array('version' => '2026-08-25', 'status' => 'success'), 'products' => array_map('light_ucp_product', isset($s['products']) ? $s['products'] : array())));
    })));
    register_rest_route('light', '/ucp/catalog/lookup', $open + array('methods' => 'POST', 'callback' => $ucp(function ($in) {
        $out = array();
        foreach ((isset($in['ids']) ? (array) $in['ids'] : array()) as $id) {
            $g = light_store('store/products/get', 'sefid_store_products_get', array('id' => $id));
            if (!empty($g['products'][0])) $out[] = light_ucp_product($g['products'][0]);
        }
        return light_ok(array('ucp' => array('version' => '2026-08-25', 'status' => 'success'), 'products' => $out));
    })));
    register_rest_route('light', '/ucp/checkout-sessions', $open + array('methods' => 'POST', 'callback' => $ucp(function ($in, $r) {
        $key = (string) $r->get_header('idempotency-key');
        if ($key !== '' && ($kept = get_transient('light_idem_' . md5('ucp' . $key)))) return light_ok($kept, 201);
        light_store('store/cart/clear', 'sefid_store_cart', array(), LIGHT_UID);
        $cart = null;
        foreach (light_lines_ucp(isset($in['line_items']) ? $in['line_items'] : array()) as $l) $cart = light_store('store/cart/add', 'sefid_store_cart', array('productId' => $l[0], 'quantity' => $l[1]), LIGHT_UID);
        $out = light_session_out('cs_' . substr(md5(microtime()), 0, 16), $cart, array(), 'incomplete');
        if (isset($in['buyer'])) $out['buyer'] = $in['buyer'];
        if ($key !== '') set_transient('light_idem_' . md5('ucp' . $key), $out, DAY_IN_SECONDS);
        return light_ok($out, 201);
    })));
    register_rest_route('light', '/ucp/checkout-sessions/(?P<id>[A-Za-z0-9_]+)', $open + array('methods' => 'PUT', 'callback' => $ucp(function ($in, $r) {
        $cart = light_store('store/cart/get', 'sefid_store_cart', array(), LIGHT_UID);
        $order = light_store('store/checkout/start', 'sefid_store_checkout', array('addressId' => 'shipping', 'sefidConversation' => 'bench'), LIGHT_UID);
        $out = light_session_out((string) $r['id'], $cart, $order, 'ready_for_complete');
        if (isset($in['fulfillment'])) $out['fulfillment'] = $in['fulfillment'];
        return light_ok($out);
    })));
    // UCP's order capability: the buyer's latest order
    register_rest_route('light', '/ucp/orders/latest', $open + array('methods' => 'GET', 'callback' => $ucp(function ($in) {
        $o = light_store('store/orders/mine', 'sefid_store_orders_mine', array('limit' => 1), LIGHT_UID);
        $x = !empty($o['orders'][0]) ? $o['orders'][0] : array();
        return light_ok(array('ucp' => array('version' => '2026-08-25', 'status' => 'success'), 'order' => array('id' => (string) (isset($x['number']) ? $x['number'] : ''),
            'status' => isset($x['status']) ? $x['status'] : '', 'totals' => array(array('type' => 'total', 'amount' => (int) (isset($x['total']) ? $x['total'] : 0))),
            'line_items' => isset($x['items']) ? $x['items'] : array(), 'fulfillment' => array('tracking' => isset($x['trackingCode']) ? $x['trackingCode'] : null))));
    })));
    // ACP: one create with the items, the buyer and the address (its spec allows all three), bearer, API-Version,
    // Idempotency-Key; signed: Timestamp and Signature
    register_rest_route('light', '/acp/checkout_sessions', $open + array('methods' => 'POST', 'callback' => function (WP_REST_Request $r) {
        if ((string) $r->get_header('authorization') !== 'Bearer ' . LIGHT_BEARER) return light_ok(array('type' => 'invalid_request', 'code' => 'unauthorized'), 401);
        if ((string) $r->get_header('api_version') === '') return light_ok(array('type' => 'invalid_request', 'code' => 'api_version'), 400);
        $raw = (string) $r->get_body();
        $in = json_decode($raw, true);
        if (!is_array($in)) return light_ok(array('type' => 'invalid_request', 'code' => 'bad_json'), 400);
        if (($sig = $r->get_header('signature')) !== null) {
            $ts = (string) $r->get_header('timestamp');
            if (abs(time() - (int) strtotime($ts)) > 300) return light_ok(array('type' => 'invalid_request', 'code' => 'stale_timestamp'), 401);
            $want = rtrim(strtr(base64_encode(hash_hmac('sha256', $ts . '.' . json_encode(light_canon($in), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), LIGHT_HMAC, true)), '+/', '-_'), '=');
            if (!hash_equals($want, (string) $sig)) return light_ok(array('type' => 'invalid_request', 'code' => 'signature_invalid'), 401);
        }
        $key = (string) $r->get_header('idempotency_key');
        if ($key !== '' && ($kept = get_transient('light_idem_' . md5('acp' . $key)))) return light_ok($kept, 201);
        $lines = array();
        foreach ((isset($in['line_items']) ? $in['line_items'] : array()) as $l) $lines[] = array((string) $l['id'], max(1, (int) $l['quantity']));
        list($cart, $order) = light_checkout($lines);
        $out = light_session_out('cs_' . substr(md5(microtime()), 0, 16), $cart, $order, 'ready_for_payment');
        $out['buyer'] = isset($in['buyer']) ? $in['buyer'] : null;
        $out['fulfillment_details'] = isset($in['fulfillment_details']) ? $in['fulfillment_details'] : null;
        $out['capabilities'] = new stdClass();
        $out['messages'] = array();
        if ($key !== '') set_transient('light_idem_' . md5('acp' . $key), $out, DAY_IN_SECONDS);
        return light_ok($out, 201);
    }));
    // plain MCP, stateless JSON (Streamable HTTP with a JSON response): initialize, tools/list, tools/call
    register_rest_route('light', '/mcp', $open + array('methods' => 'POST', 'callback' => function (WP_REST_Request $r) {
        $m = json_decode((string) $r->get_body(), true);
        $id = isset($m['id']) ? $m['id'] : null;
        $res = function ($v) use ($id) { return light_ok(array('jsonrpc' => '2.0', 'id' => $id, 'result' => $v)); };
        $tool = function ($data) use ($res) { return $res(array('content' => array(array('type' => 'text', 'text' => wp_json_encode($data))), 'structuredContent' => $data)); };
        switch (isset($m['method']) ? $m['method'] : '') {
            case 'initialize':
                return $res(array('protocolVersion' => '2025-11-25', 'capabilities' => array('tools' => new stdClass()), 'serverInfo' => array('name' => 'Light shop', 'version' => '1')));
            case 'tools/list':
                $t = function ($n, $d, $props, $req) { return array('name' => $n, 'description' => $d, 'inputSchema' => array('type' => 'object', 'properties' => $props, 'required' => $req)); };
                return $res(array('tools' => array(
                    $t('search_products', 'Search the shop.', array('query' => array('type' => 'string'), 'limit' => array('type' => 'integer')), array('query')),
                    $t('get_product', 'One product.', array('id' => array('type' => 'string')), array('id')),
                    $t('get_order', 'The buyer\'s latest order.', array('id' => array('type' => 'string')), array()),
                    $t('create_checkout', 'A checkout with lines, the buyer and the address.', array('items' => array('type' => 'array'), 'email' => array('type' => 'string'), 'address' => array('type' => 'string'), 'city' => array('type' => 'string')), array('items')),
                )));
            case 'tools/call':
                $a = isset($m['params']['arguments']) ? (array) $m['params']['arguments'] : array();
                switch (isset($m['params']['name']) ? $m['params']['name'] : '') {
                    case 'search_products':
                        $s = light_store('store/products/search', 'sefid_store_products_search', array('q' => isset($a['query']) ? $a['query'] : '', 'limit' => 10));
                        return $tool(array('products' => isset($s['products']) ? $s['products'] : array()));
                    case 'get_product':
                        $g = light_store('store/products/get', 'sefid_store_products_get', array('id' => isset($a['id']) ? $a['id'] : ''));
                        return $tool(array('products' => isset($g['products']) ? $g['products'] : array()));
                    case 'get_order':
                        $o = light_store('store/orders/mine', 'sefid_store_orders_mine', array('limit' => 1), LIGHT_UID);
                        return $tool(array('orders' => isset($o['orders']) ? $o['orders'] : array()));
                    case 'create_checkout':
                        $lines = array();
                        foreach ((isset($a['items']) ? (array) $a['items'] : array()) as $l) $lines[] = array((string) $l['productId'], max(1, (int) $l['quantity']));
                        list($cart, $order) = light_checkout($lines);
                        return $tool(light_session_out('cs_' . substr(md5(microtime()), 0, 16), $cart, $order, 'ready_for_payment'));
                }
        }
        return light_ok(array('jsonrpc' => '2.0', 'id' => $id, 'error' => array('code' => -32601, 'message' => 'Method not found')));
    }));
});

// the commerce check asks one consent purpose, as a shop with a newsletter would
add_filter('sefid_dcp_consent_purposes', function () { return array(array('purpose' => 'marketing.email', 'text' => 'Send me the newsletter')); });
