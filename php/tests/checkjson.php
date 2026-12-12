<?php
// §4.6: the shared vectors every SDK runs (conformance/json-vectors.json).
require __DIR__ . '/../src/Canon.php';
use SefidDev\OpenAction\Canon;
$v = json_decode(file_get_contents(__DIR__ . '/../../conformance/json-vectors.json'), true);
$n = 0; $fail = 0;
foreach ($v['cases'] as $c) {
    $n++;
    try {
        $got = Canon::text($c['json']);
        if (!$c['ok'] || $got !== $c['canonical']) { $fail++; echo "FAIL {$c['name']}: got $got\n"; }
    } catch (\Throwable $e) {
        if ($c['ok']) { $fail++; echo "FAIL {$c['name']}: " . $e->getMessage() . "\n"; }
    }
}
$body = json_encode(array('jsonrpc' => '2.0', 'id' => 7, 'method' => 'tools/call', 'params' => array('name' => 'products.search', 'arguments' => array('q' => 'شاهنامه', 'limit' => 10))), JSON_UNESCAPED_UNICODE);
$t = microtime(true);
for ($i = 0; $i < 2000; $i++) Canon::check($body);
$us = (microtime(true) - $t) / 2000 * 1e6;
echo $fail ? "php json check: $fail of $n failed\n" : sprintf("php json check: %d of %d, %.1f us a request\n", $n, $n, $us);
exit($fail ? 1 : 0);
