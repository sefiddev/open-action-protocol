<?php
// §9.3: a quote the PHP business sealed: the agent checks its signature, the business its mac and expiry.
require __DIR__ . '/../vendor/autoload.php';
foreach (array('Canon', 'Crypto', 'Server') as $f) require_once __DIR__ . "/../src/$f.php";
use SefidDev\OpenAction\{Canon, FileTicketKeys, Identity, KemKey, Protocol, Server};
$dir = sys_get_temp_dir() . '/dcp-quote-' . getmypid();
$mk = function () use ($dir) { return new Server(array('name' => 'shop', 'endpoint' => 'https://shop.example/oa', 'host' => 'shop.example', 'identity' => Identity::generate(false), 'signKid' => 's1', 'kems' => array('k1' => KemKey::generate(false)), 'agents' => function () { return null; }, 'tools' => array(), 'ticketKeys' => new FileTicketKeys($dir . '-' . mt_rand()))); };
$s = $mk();
$q = $s->sealQuote(array('id' => 'q1', 'currency' => 'IRR', 'totals' => array(array('type' => 'subtotal', 'amount' => 900), array('type' => 'total', 'amount' => 900))));
$n = 0; $fail = 0;
$check = function ($ok, $what) use (&$n, &$fail) { $n++; if (!$ok) { $fail++; echo "FAIL $what\n"; } };
$doc = json_decode($s->discovery(), true);
$k = $doc['keys']['sign'][0];
$rest = $q; unset($rest['sig']);
$verified = true;
try { \SefidDev\OpenAction\PublicIdentity::parse($k['alg'], $k['pub'])->verify('quote', Canon::text(json_encode($rest, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)), $q['sig']); } catch (Throwable $e) { $verified = false; }
$check($verified, 'the agent verifies the business signature');
$check($s->openQuote($q) !== null, 'the business honours its own quote');
$bad = $q; $bad['totals'][1]['amount'] = 1;
$check($s->openQuote($bad) === null, 'a changed quote is refused');
$check($mk()->openQuote($q) === null, 'another business does not honour it');
$long = $s->sealQuote(array('id' => 'q2', 'expires' => gmdate('Y-m-d\TH:i:s\Z', time() + 86400)));
$check(strtotime($long['expires']) <= time() + 1801, 'a quote lives at most 30 minutes');
echo $fail ? "php quote: $fail of $n failed\n" : "php quote: $n of $n\n";
exit($fail ? 1 : 0);
