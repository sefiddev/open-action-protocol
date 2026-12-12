<?php
/**
 * The standard road (decision 0257): RFC 9421 HTTP Message Signatures with Ed25519, the profile UCP and Web Bot Auth
 * use, and JWS (RFC 7515, EdDSA per RFC 8037) for the signed objects inside messages. The same profile as the Go and
 * TypeScript SDKs. PHP has no mature RFC 9421 library, so this file builds the signature base of RFC 9421 §2.5 for
 * DCP's one fixed profile only, and is checked against RFC 9421 Appendix B.2.6 and RFC 8037 Appendix A.4 vectors
 * (tests/sig.php) and against the Go library on the wire.
 */

namespace SefidDev\OpenAction;

final class Sig
{
    const PROFILE = 'rfc9421';
    const TAG = 'dcp';
    const LABEL = 'sig1';
    const WINDOW = 60;
    const FIELDS = array('@method', '@authority', '@path', 'content-digest', 'signature-agent');
    const TYP_IDENTITY = 'dcp-identity+jwt';
    const TYP_QUOTE = 'dcp-quote+jws';
    const TYP_RECEIPT = 'dcp-receipt+jws';

    public static function thumbprint($x)
    {
        return Crypto::b64(hash('sha256', '{"crv":"Ed25519","kty":"OKP","x":"' . $x . '"}', true));
    }

    /** An Ed25519 public key (32 bytes) as an OKP JWK named by its RFC 7638 thumbprint. */
    public static function jwk($ed)
    {
        $x = Crypto::b64($ed);
        return array('kty' => 'OKP', 'crv' => 'Ed25519', 'x' => $x, 'kid' => self::thumbprint($x), 'use' => 'sig', 'alg' => 'EdDSA');
    }

    public static function contentDigest($body)
    {
        return 'sha-256=:' . base64_encode(hash('sha256', $body, true)) . ':';
    }

    /**
     * RFC 9421 §2.5: the signature base for the components listed, from the request's method, authority, path and
     * headers (lower-case keys), ending with "@signature-params" taken verbatim from Signature-Input.
     */
    public static function base(array $components, $method, $authority, $path, array $headers, $params)
    {
        $lines = array();
        foreach ($components as $c) {
            if ($c === '@method') $v = strtoupper($method);
            elseif ($c === '@authority') $v = strtolower($authority);
            elseif ($c === '@path') $v = $path === '' ? '/' : $path;
            elseif ($c[0] === '@') throw new \InvalidArgumentException('open action: component not supported: ' . $c);
            else {
                if (!isset($headers[$c])) throw new \InvalidArgumentException('open action: header missing: ' . $c);
                $v = trim(preg_replace('/\s*\r?\n\s*/', ' ', (string) $headers[$c]));
            }
            $lines[] = '"' . $c . '": ' . $v;
        }
        $lines[] = '"@signature-params": ' . $params;
        return implode("\n", $lines);
    }

    /** Signs a request: gives the headers to add (lower-case keys). */
    public static function sign(Identity $id, $signerURL, $method, $authority, $path, $body, $now = null)
    {
        $now = $now ?? time();
        $kid = self::thumbprint(Crypto::b64($id->ed25519Public()));
        $h = array('content-digest' => self::contentDigest($body), 'signature-agent' => '"' . $signerURL . '"');
        $list = '("' . implode('" "', self::FIELDS) . '")';
        $params = $list . ';created=' . $now . ';expires=' . ($now + self::WINDOW) . ';keyid="' . $kid . '";tag="' . self::TAG . '"';
        $sig = $id->ed25519Sign(self::base(self::FIELDS, $method, $authority, $path, $h, $params));
        $h['signature-input'] = self::LABEL . '=' . $params;
        $h['signature'] = self::LABEL . '=:' . base64_encode($sig) . ':';
        return $h;
    }

    /** The signer's discovery URL from Signature-Agent: https (http only for localhost), unquoted. */
    public static function signerURL(array $headers)
    {
        $v = trim(trim((string) ($headers['signature-agent'] ?? '')), '"');
        if (strpos($v, 'https://') !== 0 && strpos($v, 'http://localhost') !== 0 && strpos($v, 'http://127.0.0.1') !== 0) throw new OAError('bad-signature', 'Signature-Agent must be an https URL');
        return $v;
    }

    /**
     * Checks a signed request. $lookup(signerURL, keyid) gives the signer's PublicIdentity or null. Returns
     * [signerURL, sigId]; throws OAError otherwise. Only DCP's own profile is taken: exactly its components, Ed25519,
     * created and expires within the window, the tag "dcp", and a Content-Digest that is the body's.
     */
    public static function verify($method, $authority, $path, array $headers, $body, callable $lookup, $now = null)
    {
        $now = $now ?? time();
        $signer = self::signerURL($headers);
        $input = (string) ($headers['signature-input'] ?? '');
        $sigh = (string) ($headers['signature'] ?? '');
        $p = self::LABEL . '=';
        if (strpos($input, $p) !== 0 || strpos($sigh, $p . ':') !== 0) throw new OAError('bad-signature', 'no sig1 signature');
        $params = substr($input, strlen($p));
        if (!preg_match('/^\(((?:"[a-z@-]+"\s?)+)\)((?:;[a-z]+=(?:"[^"]*"|-?\d+))+)$/', $params, $m)) throw new OAError('bad-signature', 'bad Signature-Input');
        preg_match_all('/"([a-z@-]+)"/', $m[1], $cm);
        if ($cm[1] !== self::FIELDS) throw new OAError('bad-signature', 'not the DCP profile');
        preg_match_all('/;([a-z]+)=("([^"]*)"|-?\d+)/', $m[2], $pm, PREG_SET_ORDER);
        $kv = array();
        foreach ($pm as $x) $kv[$x[1]] = isset($x[3]) && $x[2][0] === '"' ? $x[3] : (int) $x[2];
        if (isset($kv['alg']) || ($kv['tag'] ?? '') !== self::TAG || !isset($kv['created'], $kv['expires'], $kv['keyid'])) throw new OAError('bad-signature', 'not the DCP profile');
        if ($kv['created'] > $now + 5 || $now - $kv['created'] > self::WINDOW || $now > $kv['expires'] + 5) throw new OAError('stale', 'signature out of its window');
        if (($headers['content-digest'] ?? '') !== self::contentDigest($body)) throw new OAError('bad-signature', 'the body is not the one signed');
        $pub = $lookup($signer, $kv['keyid']);
        if (!$pub instanceof PublicIdentity || self::thumbprint(Crypto::b64($pub->ed25519())) !== $kv['keyid']) throw new OAError('bad-signature', 'unknown key');
        $raw = base64_decode(substr($sigh, strlen($p) + 1, -1), true);
        if ($raw === false || strlen($raw) !== SODIUM_CRYPTO_SIGN_BYTES || substr($sigh, -1) !== ':') throw new OAError('bad-signature', 'bad Signature');
        $base = self::base(self::FIELDS, $method, $authority, $path, $headers, $params);
        if (!sodium_crypto_sign_verify_detached($raw, $base, $pub->ed25519())) throw new OAError('bad-signature', 'signature refused');
        return array($signer, bin2hex(substr(hash('sha256', $sigh, true), 0, 16)));
    }

    /** A compact JWS of type $typ signed with the identity's Ed25519 key. */
    public static function signJWS(Identity $id, $payload, $typ)
    {
        $kid = self::thumbprint(Crypto::b64($id->ed25519Public()));
        $head = Crypto::b64(json_encode(array('alg' => 'EdDSA', 'kid' => $kid, 'typ' => $typ), JSON_UNESCAPED_SLASHES));
        $input = $head . '.' . Crypto::b64($payload);
        return $input . '.' . Crypto::b64($id->ed25519Sign($input));
    }

    /** Checks a compact JWS of type $typ (null: any) against an Ed25519 public key (32 bytes); gives its payload. */
    public static function verifyJWS($jws, $ed, $typ)
    {
        $parts = explode('.', (string) $jws);
        if (count($parts) !== 3) throw new OAError('bad-signature', 'not a JWS');
        $head = json_decode(Crypto::unb64($parts[0]), true);
        if (!is_array($head) || ($head['alg'] ?? '') !== 'EdDSA' || isset($head['crit']) || ($typ !== null && ($head['typ'] ?? '') !== $typ)) throw new OAError('bad-signature', 'JWS of another kind');
        $sig = Crypto::unb64($parts[2]);
        if (strlen($sig) !== SODIUM_CRYPTO_SIGN_BYTES || !sodium_crypto_sign_verify_detached($sig, $parts[0] . '.' . $parts[1], $ed)) throw new OAError('bad-signature', 'JWS refused');
        return Crypto::unb64($parts[1]);
    }

    /** The person's identity sent as a JWS by the agent whose key is given, for this business host. */
    public static function verifyClaimsJWS($jws, PublicIdentity $agent, $aud, $now = null)
    {
        $now = $now ?? time();
        $c = json_decode(self::verifyJWS($jws, $agent->ed25519(), self::TYP_IDENTITY), true);
        if (!is_array($c)) throw new OAError('bad-signature', 'identity refused');
        $life = (int) ($c['exp'] ?? 0) - (int) ($c['iat'] ?? 0);
        if (($c['aud'] ?? '') !== $aud || $life <= 0 || $life > Protocol::MAX_IDENTITY_LIFE || $now > (int) $c['exp'] || $now + Crypto::MAX_SKEW < (int) $c['iat']) throw new OAError('bad-signature', 'identity refused');
        if (empty($c['sub']) && empty($c['phone']) && empty($c['email'])) throw new OAError('bad-signature', 'identity refused');
        return $c;
    }
}
