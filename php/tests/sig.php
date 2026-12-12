<?php
// The standard road's PHP pieces (decision 0257) against published vectors: RFC 9421 Appendix B.2.6 (the signature
// base and its Ed25519 signature) and RFC 8037 Appendix A.4 (an Ed25519 JWS); then DCP's own profile both ways.
// Run: php tests/sig.php
require __DIR__ . '/../vendor/autoload.php';
use SefidDev\OpenAction\{Crypto, Identity, PublicIdentity, Sig};

$fail = 0;
function check($ok, $what) { global $fail; echo ($ok ? 'ok   ' : 'FAIL ') . $what . "\n"; if (!$ok) $fail++; }
function throws($f) { try { $f(); return false; } catch (\Throwable $e) { return true; } }

// RFC 9421 B.2.6
$params = '("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"';
$headers = array('date' => 'Tue, 20 Apr 2021 02:07:55 GMT', 'content-type' => 'application/json', 'content-length' => '18');
$base = Sig::base(array('date', '@method', '@path', '@authority', 'content-type', 'content-length'), 'POST', 'example.com', '/foo', $headers, $params);
$want = "\"date\": Tue, 20 Apr 2021 02:07:55 GMT\n\"@method\": POST\n\"@path\": /foo\n\"@authority\": example.com\n\"content-type\": application/json\n\"content-length\": 18\n\"@signature-params\": " . $params;
check($base === $want, 'RFC 9421 B.2.6 signature base');
$pub = substr(base64_decode('MCowBQYDK2VwAyEAJrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs='), -32);
$sig = base64_decode('wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==');
check(sodium_crypto_sign_verify_detached($sig, $base, $pub), 'RFC 9421 B.2.6 Ed25519 signature verifies over our base');

// RFC 8037 A.4 and A.3
$x = '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo';
$jws = 'eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg';
check(Sig::verifyJWS($jws, Crypto::unb64($x), null) === 'Example of Ed25519 signing', 'RFC 8037 A.4 JWS verifies');
check(Sig::thumbprint($x) === 'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k', 'RFC 8037 A.3 thumbprint');
check(throws(function () use ($jws, $x) { Sig::verifyJWS($jws, Crypto::unb64($x), Sig::TYP_IDENTITY); }), 'a JWS without our typ is refused for an identity');

// DCP's profile, signed and checked here
$me = Identity::generate(false);
$url = 'https://agent.example/.well-known/open-action.json';
$body = '{"jsonrpc":"2.0","id":1,"method":"tools/call"}';
$h = Sig::sign($me, $url, 'POST', 'shop.example', '/dcp', $body);
$lookup = function ($signer, $kid) use ($me, $url) { return $signer === $url ? new PublicIdentity(Crypto::SIGN_CLASSIC, $me->ed25519Public(), null) : null; };
list($signer, $sigId) = Sig::verify('POST', 'shop.example', '/dcp', $h, $body, $lookup);
check($signer === $url && strlen($sigId) === 32, 'own signature verifies');
check(throws(function () use ($h, $lookup) { Sig::verify('POST', 'shop.example', '/dcp', $h, '{"changed":1}', $lookup); }), 'a changed body is refused');
check(throws(function () use ($h, $body, $lookup) { Sig::verify('POST', 'other.example', '/dcp', $h, $body, $lookup); }), 'another host is refused');
check(throws(function () use ($h, $body, $lookup) { Sig::verify('POST', 'shop.example', '/dcp', $h, $body, $lookup, time() + 120); }), 'an old signature is refused');
$h2 = $h; $h2['signature-agent'] = '"https://other.example/x.json"';
check(throws(function () use ($h2, $body, $lookup) { Sig::verify('POST', 'shop.example', '/dcp', $h2, $body, $lookup); }), 'a swapped Signature-Agent is refused');
$claims = Sig::signJWS($me, json_encode(array('phone' => '+98912', 'iat' => time(), 'exp' => time() + 300, 'aud' => 'shop.example')), Sig::TYP_IDENTITY);
$c = Sig::verifyClaimsJWS($claims, new PublicIdentity(Crypto::SIGN_CLASSIC, $me->ed25519Public(), null), 'shop.example');
check($c['phone'] === '+98912', 'identity JWS verifies');
check(throws(function () use ($claims, $me) { Sig::verifyClaimsJWS($claims, new PublicIdentity(Crypto::SIGN_CLASSIC, $me->ed25519Public(), null), 'other.example'); }), 'an identity for another host is refused');

echo $fail ? "$fail FAILED\n" : "all passed\n";
exit($fail ? 1 : 0);
