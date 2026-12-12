<?php
/**
 * An Open Action agent in PHP (spec §3.1, two ways): a business uses it to call another party's endpoint, for example
 * a shop telling its assistant that a payment went through. Discovery with pinning, the hybrid handshake (classic on
 * PHP below 8.1), sealed calls, MCP's per-request _meta. Framework-free: the HTTP transport, the pins and the session
 * store are callables, so WordPress, Laravel or plain PHP give their own. Same wire as the Go and TypeScript clients.
 */

namespace SefidDev\OpenAction;

final class Client
{
    /** §4.8: each site's session ticket, when it gave one */
    private $tickets = array();
    private $o;
    private $sites = array();

    /**
     * Options: identity (Identity), agentURL (this party's own discovery document), pq, http (callable method, url,
     * headers, body => [status, headers lower-case, body]), pinGet (callable url => ['alg','pub'] or null), pinSet
     * (callable url, key), sessionGet (callable url => stored session array or null), sessionPut (callable url, array),
     * clientName, road ('sealed' keeps the sealed session; by default the standard road when the other side offers it).
     */
    public function __construct(array $o)
    {
        $this->o = $o;
    }

    private function http($method, $url, array $headers, $body)
    {
        return call_user_func($this->o['http'], $method, $url, $headers, $body);
    }

    /** Reads and checks a party's document; the first key is pinned, a later change must be signed by it. */
    public function discover($docURL)
    {
        if (isset($this->sites[$docURL])) return $this->sites[$docURL];
        list($status, , $text) = $this->http('GET', $docURL, array(), '');
        if ($status !== 200) throw new OAError('open', 'discovery HTTP ' . $status);
        $pin = call_user_func($this->o['pinGet'], $docURL);
        try {
            $doc = Protocol::verifyDocument($text, $pin ? PublicIdentity::parse($pin['alg'], $pin['pub']) : null);
        } catch (\Throwable $e) {
            throw new OAError('bad-signature', $pin ? "the party's key changed; confirm it" : $e->getMessage());
        }
        if (empty($doc['endpoint'])) throw new OAError('open', 'the document has no endpoint');
        $k = $doc['keys']['sign'][0];
        if (!$pin) call_user_func($this->o['pinSet'], $docURL, array('alg' => $k['alg'], 'pub' => $k['pub']));
        return $this->sites[$docURL] = $doc;
    }

    private function request($method, array $params)
    {
        if (in_array($method, array('server/discover', 'tools/list', 'tools/call', 'resources/list', 'resources/read'), true)) {
            $meta = isset($params['_meta']) && is_array($params['_meta']) ? $params['_meta'] : array();
            $meta[Protocol::META_PROTOCOL_VERSION] = Protocol::MCP_VERSION;
            $meta[Protocol::META_CLIENT_CAPABILITIES] = array('extensions' => array(Protocol::EXTENSION => array('version' => '1')));
            $meta['io.modelcontextprotocol/clientInfo'] = array('name' => $this->o['clientName'] ?? 'open-action-php', 'version' => '1');
            $params['_meta'] = $meta;
        }
        static $id = 0;
        return Protocol::jsonText(array('jsonrpc' => '2.0', 'id' => ++$id, 'method' => $method, 'params' => $params));
    }

    private static function decode($text)
    {
        $r = json_decode($text, true);
        if (!is_array($r)) throw new OAError('open', 'bad answer');
        if (isset($r['error'])) throw new RpcError((int) $r['error']['code'], (string) $r['error']['message']);
        return $r['result'];
    }

    private function openSession(array $doc, $docURL)
    {
        $hybrid = Crypto::needHybrid($this->o['pq'] ?? 'preferred', $this->o['identity']->hybrid(), $doc['pq'], Protocol::hybridKeys($doc));
        $kem = null;
        foreach ($doc['keys']['kem'] ?? array() as $k) {
            if (!$hybrid || $k['alg'] === Crypto::KEM_HYBRID) { $kem = $k; break; }
        }
        if (!$kem) throw new OAError('pq-needed', 'no usable session key');
        $raw = Crypto::unb64($kem['pub']);
        $eph = random_bytes(32);
        $nonce = random_bytes(32);
        $req = array('agent' => $this->o['agentURL'], 'kid' => $kem['kid'], 'alg' => Crypto::KEM_CLASSIC, 'x25519' => Crypto::b64(sodium_crypto_scalarmult_base($eph)), 'nonce' => Crypto::b64($nonce), 'time' => time());
        $ikm = sodium_crypto_scalarmult($eph, substr($raw, 0, 32));
        if ($hybrid) {
            $enc = \ParagonIE\PQCrypto\MLKem768::encapsulate(new \ParagonIE\PQCrypto\MLKem768\EncapsulationKey(substr($raw, 32)));
            $req['alg'] = Crypto::KEM_HYBRID;
            $req['mlkem'] = Crypto::b64($enc['ciphertext']);
            $ikm .= $enc['sharedKey'];
        }
        $signed = Canon::text(Protocol::jsonText($req));
        $req['sig'] = $this->o['identity']->sign('session', $signed);
        // §4.8: this client carries its session, so the business keeps none
        list(, $rh, $text) = $this->post($doc, array('content-type' => 'application/json', 'mcp-protocol-version' => Protocol::MCP_VERSION, 'mcp-method' => 'oa/session.open', 'oa-tickets' => '1'), $this->request('oa/session.open', $req));
        try {
            $ans = self::decode($text);
        } catch (\Throwable $e) {
            unset($this->sites[$docURL]); // the document may be old (a key rotated); the next call reads it again
            throw $e;
        }
        $transcript = hash('sha384', $signed, true);
        list($sid, $ab, $ba) = Crypto::derive(Crypto::hkdfExtract($nonce, $ikm), $transcript);
        $k = $doc['keys']['sign'][0];
        if (($ans['sid'] ?? '') !== $sid) throw new OAError('bad-signature', 'session id differs');
        PublicIdentity::parse($k['alg'], $k['pub'])->verify('session', $sid . $transcript, (string) ($ans['sig'] ?? ''));
        $sess = new Session($sid, min((int) $ans['expires'], time() + Crypto::SESSION_MAX_AGE), $ab, $ba);
        $this->tickets[$docURL] = (string) ($rh['oa-ticket'] ?? '');
        if (isset($this->o['sessionPut'])) call_user_func($this->o['sessionPut'], $docURL, $sess->store() + array('ticket' => $this->tickets[$docURL]));
        return $sess;
    }

    private function post(array $doc, array $headers, $body)
    {
        return $this->http('POST', $doc['endpoint'], $headers, $body);
    }

    private function session(array $doc, $docURL, $fresh)
    {
        if (!$fresh && isset($this->o['sessionGet'])) {
            $st = call_user_func($this->o['sessionGet'], $docURL);
            if (is_array($st) && (int) ($st['expires'] ?? 0) - time() > 300) {
                try {
                    $this->tickets[$docURL] = (string) ($st['ticket'] ?? '');
                    return Session::load($st);
                } catch (\Throwable $e) {
                    // a new one below
                }
            }
        }
        return $this->openSession($doc, $docURL);
    }

    /** Calls a tool on the party's endpoint over a sealed session; the result array (structuredContent and the rest). */
    public function call($docURL, $tool, array $args, array $meta = array())
    {
        $doc = $this->discover($docURL);
        $body = $this->request('tools/call', array('name' => $tool, 'arguments' => (object) $args, '_meta' => (object) $meta));
        $path = (string) parse_url($doc['endpoint'], PHP_URL_PATH);
        if (($this->o['road'] ?? '') !== 'sealed' && ($doc['signatures'] ?? '') === Sig::PROFILE) {
            // the standard road (decision 0257): RFC 9421 signed as this party, over TLS, answered in plain JSON
            $host = (string) parse_url($doc['endpoint'], PHP_URL_HOST);
            $port = parse_url($doc['endpoint'], PHP_URL_PORT);
            $h = Sig::sign($this->o['identity'], $this->o['agentURL'], 'POST', $port ? $host . ':' . $port : $host, $path === '' ? '/' : $path, $body);
            $h['content-type'] = 'application/json';
            $h['mcp-protocol-version'] = Protocol::MCP_VERSION;
            list(, , $out) = $this->post($doc, $h, $body);
            return self::decode($out);
        }
        for ($attempt = 0; $attempt < 2; $attempt++) {
            $sess = $this->session($doc, $docURL, $attempt > 0);
            $m = $sess->seal('POST', $path, $body);
            $sh = array('content-type' => Protocol::SEALED_TYPE, 'mcp-protocol-version' => Protocol::MCP_VERSION, 'oa-session' => $m['session'], 'oa-nonce' => $m['nonce'], 'oa-time' => (string) $m['time']);
            if (($this->tickets[$docURL] ?? '') !== '') $sh['oa-ticket'] = $this->tickets[$docURL];
            list($status, $h, $out) = $this->post($doc, $sh, $m['body']);
            if (($h['content-type'] ?? '') !== Protocol::SEALED_TYPE) {
                try {
                    return self::decode($out);
                } catch (RpcError $e) {
                    if ($e->rpcCode === Protocol::E_SESSION_UNKNOWN && $attempt === 0) continue;
                    throw $e;
                }
            }
            $plain = $sess->open('POST', $path, array('session' => (string) ($h['oa-session'] ?? ''), 'nonce' => (string) ($h['oa-nonce'] ?? ''), 'time' => (int) ($h['oa-time'] ?? 0), 'body' => $out));
            return self::decode($plain);
        }
        throw new OAError('open', 'session refused twice');
    }
}

final class RpcError extends \RuntimeException
{
    public $rpcCode;

    public function __construct($code, $message)
    {
        parent::__construct('open action: ' . $code . ' ' . $message);
        $this->rpcCode = $code;
    }
}
