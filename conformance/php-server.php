<?php
// An Open Action business made with the PHP SDK, for the Go interop test (go test -tags interop ./oa). Run with PHP's
// built-in server as the router: php -S 127.0.0.1:PORT conformance/php-server.php. Every request is a fresh PHP
// process, so keys and sessions live in files (as a real shop keeps them in its database).
require __DIR__ . '/../php/vendor/autoload.php';
use SefidDev\OpenAction\{Crypto, Identity, KemKey, Protocol, PublicIdentity, Server};

$dir = getenv('OA_PHP_DIR') ?: sys_get_temp_dir() . '/oa-php';
@mkdir($dir, 0700, true);
$hybrid = getenv('OA_HYBRID') !== '0';
$keys = "$dir/keys.json";
if (!is_file($keys)) {
    file_put_contents($keys, json_encode(array('id' => bin2hex(Identity::generate($hybrid)->seed()), 'kem' => bin2hex(KemKey::generate($hybrid)->seed()))));
}
$k = json_decode(file_get_contents($keys), true);
$host = $_SERVER['HTTP_HOST'];
$tool = function ($name, $meta, $fn) { return array('name' => $name, 'meta' => $meta, 'handle' => $fn); };
$srv = new Server(array(
    'name' => 'PHP shop', 'interventions' => array('signin_code', 'form', 'quote', 'continue'), 'endpoint' => "http://$host/oa", 'host' => $host,
    'identity' => new Identity(hex2bin($k['id'])), 'signKid' => 's1', 'kems' => array('k1' => new KemKey(hex2bin($k['kem']))),
    'agents' => function ($url) {
        if ($url !== 'https://agent.example/.well-known/open-action.json') return null;
        $alg = getenv('OA_AGENT_ALG');
        return array('sign' => PublicIdentity::parse($alg, getenv('OA_AGENT_PUB')), 'pq' => 'preferred', 'hybrid' => $alg === Crypto::SIGN_HYBRID);
    },
    'sessionGet' => function ($sid) use ($dir) { $f = "$dir/s-$sid.json"; return is_file($f) ? json_decode(file_get_contents($f), true) : null; },
    'sessionPut' => function ($st, $agent) use ($dir) { file_put_contents("$dir/s-{$st['id']}.json", json_encode(array('st' => $st, 'agent' => $agent))); },
    'seen' => function ($sid, $nonce) use ($dir) { $f = "$dir/n-" . md5("$sid|$nonce"); if (is_file($f)) return true; touch($f); return false; },
    // a keyed call's result (§13.2), in a file as a shop keeps it in its database
    'ids' => function ($key, $value = null) use ($dir) { $f = "$dir/i-" . md5($key); if ($value === null) return is_file($f) ? json_decode(file_get_contents($f), true) : null; file_put_contents($f, json_encode($value)); return null; },
    // §13.2: a keyed call marked running with an exclusive file, let go of when it fails
    'claim' => function ($key, $hash = null, $ttl = 0) use ($dir) { $f = "$dir/c-" . md5($key); if ($hash === null) { @unlink($f); return true; } $h = @fopen($f, 'x'); if ($h === false) return false; fclose($h); return true; },
    // §4.8: the hourly ticket keys, one file an hour in this shop's own directory
    'ticketKeys' => new \SefidDev\OpenAction\FileTicketKeys("$dir/ticket-keys"),
    'kept' => function ($key, $value = null) use ($dir) { $f = "$dir/k-" . md5($key); if ($value === null) return is_file($f) ? json_decode(file_get_contents($f), true) : null; file_put_contents($f, json_encode($value)); return null; },
    'tools' => array(
        $tool('products.search', array('public' => true, 'read' => true), function ($c) { return Protocol::answer(Protocol::done('product-list@1', array('products' => array(array('id' => '1', 'title' => (string) $c['args']['q']))), array('mode' => 'ttl', 'ttl' => 60, 'scope' => 'public'))); }),
        $tool('cart.add', array('confirm' => 'none'), function ($c) {
            $who = $c['identity']['phone'] ?? $c['guest'];
            $q = (int) ($c['args']['quantity'] ?? 1);
            return Protocol::answer($q > 3 ? array_merge(Protocol::done('cart@1', array('rev' => 2, 'who' => $who)), array('reason' => array('code' => 'limited', 'text' => '3 added; more needs an inquiry.'))) : Protocol::done('cart@1', array('rev' => 1, 'who' => $who)));
        }),
        $tool('addresses.add', array('signin' => 'yes'), function ($c) { return !empty($c['inputs']['postcode']) ? Protocol::answer(Protocol::done('address-list@1', array('addresses' => array()))) : Protocol::needInput('postcode', 'Postcode?', array('type' => 'object', 'properties' => array('postcode' => array('type' => 'string')))); }),
        $tool('orders.list', array('signin' => 'yes'), function () { return Protocol::answer(Protocol::refused('refused', 'No orders yet.')); }),
        $tool('boom', array(), function () { throw new RuntimeException('db down'); }),
        // DCP 1.0's fast path (§13): a confirmed action carries a receipt
        // §9.3: the signed quote, and an order that is placed only while the quote's terms hold
        $tool('checkout.quote', array('signin' => 'yes', 'read' => true, 'key' => 'required'), function ($c) use (&$srv) { return Protocol::answer(Protocol::done('quote@1', $srv->sealQuote(array('id' => 'q-' . (string) ($c['args']['addressId'] ?? ''), 'currency' => 'IRR', 'lines' => array(array('productId' => '1', 'title' => 'Shahnameh', 'quantity' => 1, 'price' => 900, 'total' => 900)), 'totals' => array(array('type' => 'subtotal', 'amount' => 900), array('type' => 'delivery', 'amount' => 100), array('type' => 'total', 'amount' => 1000)))))); }),
        $tool('checkout.start', array('signin' => 'yes', 'confirm' => 'yes', 'key' => 'required', 'scope' => 'checkout'), function ($c) use (&$srv) {
            if (isset($c['args']['quote']) && $srv->openQuote($c['args']['quote']) === null) return Protocol::answer(Protocol::refused('totals_changed', 'The price changed; here are the new terms.'));
            return Protocol::answer(Protocol::done('order@1', array('id' => 'o-' . (string) ($c['args']['addressId'] ?? ''), 'status' => 'pending', 'links' => array(array('url' => 'https://shop.example/pay', 'label' => 'Pay', 'kind' => 'pay')))));
        }),
    ),
));
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if ($path === '/.well-known/open-action.json') { header('Content-Type: application/json'); echo $srv->discovery(); return true; }
if ($path !== '/oa') { http_response_code(404); return true; }
$headers = array_change_key_case(function_exists('getallheaders') ? getallheaders() : array(), CASE_LOWER);
if (isset($_SERVER['CONTENT_TYPE'])) $headers['content-type'] = $_SERVER['CONTENT_TYPE'];
list($status, $h, $body) = $srv->handle($_SERVER['REQUEST_METHOD'], $path, $headers, file_get_contents('php://input'));
http_response_code($status);
foreach ($h as $name => $v) header("$name: $v");
echo $body;
return true;
