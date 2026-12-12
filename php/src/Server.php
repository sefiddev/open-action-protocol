<?php
/**
 * An Open Action business endpoint in PHP (spec §3 to §10 over MCP 2026-07-28), free of any framework: give it the
 * request (method, path, headers, body) and send back the [status, headers, body] it returns. WordPress, Laravel or
 * plain PHP glue it to a route. Same wire as the Go and TypeScript SDKs.
 */

namespace SefidDev\OpenAction;

final class Protocol
{
    const EXTENSION = 'io.github.sefiddev/open-action';
    const MCP_VERSION = '2026-07-28';
    const LEGACY_VERSIONS = array('2025-11-25', '2025-06-18', '2025-03-26');
    const META_IDENTITY = 'io.github.sefiddev/open-action-identity';
    const META_GUEST = 'io.github.sefiddev/open-action-guest';
    const META_PROTOCOL_VERSION = 'io.modelcontextprotocol/protocolVersion';
    const META_CLIENT_CAPABILITIES = 'io.modelcontextprotocol/clientCapabilities';
    const META_SERVER_INFO = 'io.modelcontextprotocol/serverInfo';
    const SEALED_TYPE = 'application/oa-sealed';
    const MAX_BODY = 1048576;
    const MAX_IDENTITY_LIFE = 300;

    const E_PARSE = -32700;
    const E_INVALID_REQUEST = -32600;
    const E_NO_METHOD = -32601;
    const E_INVALID_PARAMS = -32602;
    const E_INTERNAL = -32603;
    const E_SESSION_NEEDED = -32010;
    const E_SESSION_UNKNOWN = -32011;
    const E_REFUSED = -32012;
    const E_HEADER_MISMATCH = -32020;
    const E_UNSUPPORTED_VERSION = -32022;
    // DCP 1.0's fast path (spec §13), as the Go SDK's oa/fastpath.go: the hello, idempotency, pipelines, receipts
    const EXTENSION_DCP = 'io.github.sefiddev/dcp';
    const META_IDEMPOTENCY = 'io.github.sefiddev/dcp-idempotency';
    const META_RECEIPT = 'io.github.sefiddev/dcp-receipt';
    const E_IDENTITY_UNKNOWN = -32013;
    const E_IDEMPOTENCY_CONFLICT = -32014;
    const E_EARLY_REFUSED = -32015;
    const E_IDEMPOTENCY_REQUIRED = -32016;
    const E_TOO_MANY = -32017;
    const META_REPLAYED = 'io.github.sefiddev/dcp-replayed';
    const IDEMPOTENCY_LIFE = 86400;
    const MAX_PIPELINE = 16;

    // ---- the envelope (spec §6)

    public static function done($type, $data, $cache = null)
    {
        $e = array('oa' => '1', 'status' => 'done', 'data' => $data);
        if ($type) $e['type'] = $type;
        if ($cache) $e['cache'] = $cache;
        return $e;
    }

    public static function needs($code, $text, $data = null)
    {
        $e = array('oa' => '1', 'status' => 'needs', 'reason' => array('code' => $code, 'text' => $text));
        if ($data !== null) $e['data'] = $data;
        return $e;
    }

    public static function refused($code, $text, $data = null, array $extra = array())
    {
        $e = array('oa' => '1', 'status' => 'refused', 'reason' => array_merge(array('code' => $code, 'text' => $text), $extra));
        if ($data !== null) $e['data'] = $data;
        return $e;
    }

    /** The plain text MCP clients read: the reason in the business's words, then the data as JSON. */
    public static function text(array $e)
    {
        $parts = array();
        if (!empty($e['reason']['text'])) $parts[] = $e['reason']['text'];
        if (($e['status'] ?? '') === 'done' && array_key_exists('data', $e)) $parts[] = json_encode($e['data'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        return $parts ? implode("\n", $parts) : (string) ($e['status'] ?? '');
    }

    /** A tools/call result around an envelope. */
    public static function answer(array $e)
    {
        $r = array('resultType' => 'complete', 'content' => array(array('type' => 'text', 'text' => self::text($e))), 'structuredContent' => $e);
        if (($e['status'] ?? '') === 'refused') $r['isError'] = true;
        return $r;
    }

    /** Missing input (spec §6.3): a flat form of only the missing fields. */
    public static function needInput($key, $message, $schema)
    {
        return array('resultType' => 'input_required', 'inputRequests' => array($key => array('method' => 'elicitation/create', 'params' => array('mode' => 'form', 'message' => $message, 'requestedSchema' => $schema))));
    }

    // ---- discovery (spec §3) and identities (§4.7)

    public static function jsonText($v)
    {
        return json_encode($v, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    /**
     * Signs a discovery document (sig over its canonical form without sig) and gives the published text. After a key
     * change, $prev (the identity before $id) vouches for the new key, for at least 7 days (§3.3).
     */
    public static function signDocument(array $doc, Identity $id, $now = null, $prev = null)
    {
        unset($doc['sig'], $doc['rotation']);
        $doc['openAction'] = '1';
        if (empty($doc['issued'])) $doc['issued'] = gmdate('Y-m-d\TH:i:s\Z', $now === null ? time() : $now);
        if ($prev instanceof Identity) {
            $from = $prev->publicKey();
            $to = $id->publicKey();
            $doc['rotation'] = array('fromAlg' => $from->alg, 'from' => $from->encode(), 'sig' => $prev->sign('rotation', self::rotationBytes($from->alg, $from->encode(), $to->alg, $to->encode(), $doc['issued'])));
        }
        $doc['sig'] = $id->sign('discovery', Canon::text(self::jsonText($doc)));
        return self::jsonText($doc);
    }

    /** §3.3: what the old key signs when it vouches for the new one. */
    public static function rotationBytes($fromAlg, $from, $toAlg, $to, $issued)
    {
        return Canon::of((object) array('fromAlg' => (string) $fromAlg, 'from' => (string) $from, 'toAlg' => (string) $toAlg, 'to' => (string) $to, 'issued' => (string) $issued));
    }

    /** Reads a discovery document and checks its signature with its own first key, or the pinned one. */
    public static function verifyDocument($text, $pinned = null)
    {
        $d = json_decode($text, true);
        if (!is_array($d) || ($d['openAction'] ?? '') !== '1' || empty($d['keys']['sign'][0])) throw new OAError('open', 'bad discovery document');
        $k = $d['keys']['sign'][0];
        $own = PublicIdentity::parse((string) $k['alg'], (string) $k['pub']);
        $signed = Canon::without($text, 'sig');
        $sig = (string) ($d['sig'] ?? '');
        if (!$pinned || ($pinned->alg === $own->alg && $pinned->encode() === $own->encode())) {
            $own->verify('discovery', $signed, $sig);
        } else {
            $byPinned = true;
            try {
                $pinned->verify('discovery', $signed, $sig); // the rule before §3.3: the pinned key signed the new document
            } catch (\Throwable $e) {
                $byPinned = false;
            }
            if (!$byPinned) {
                // §3.3: signed by its own new key, and the pinned (old) key vouches for that key
                $own->verify('discovery', $signed, $sig);
                $r = $d['rotation'] ?? null;
                if (!is_array($r) || ($r['fromAlg'] ?? '') !== $pinned->alg || ($r['from'] ?? '') !== $pinned->encode()) throw new OAError('open', 'the key changed and the pinned key does not vouch for the new one');
                $pinned->verify('rotation', self::rotationBytes($pinned->alg, $pinned->encode(), (string) $k['alg'], (string) $k['pub'], (string) ($d['issued'] ?? '')), (string) ($r['sig'] ?? ''));
            }
        }
        if (!in_array($d['pq'] ?? '', array('required', 'preferred', 'none'), true)) throw new OAError('open', 'bad pq');
        return $d;
    }

    /** Whether a document lists hybrid keys for signing and sessions. */
    public static function hybridKeys(array $d)
    {
        $sign = false;
        foreach ($d['keys']['sign'] ?? array() as $k) $sign = $sign || ($k['alg'] ?? '') === Crypto::SIGN_HYBRID;
        $kems = $d['keys']['kem'] ?? array();
        $kem = !$kems;
        foreach ($kems as $k) $kem = $kem || ($k['alg'] ?? '') === Crypto::KEM_HYBRID;
        return $sign && $kem;
    }

    /** Checks the person an agent acts for, sent to this business host. $claimsJson is the claims object as JSON. */
    public static function verifyClaims($claimsJson, PublicIdentity $agent, $aud, $now = null)
    {
        $now = $now === null ? time() : $now;
        $c = json_decode($claimsJson, true);
        if (!is_array($c)) throw new OAError('bad-signature', 'identity refused');
        $agent->verify('identity', Canon::without($claimsJson, 'sig'), (string) ($c['sig'] ?? ''));
        $life = (int) ($c['exp'] ?? 0) - (int) ($c['iat'] ?? 0);
        if (($c['aud'] ?? '') !== $aud || $life <= 0 || $life > self::MAX_IDENTITY_LIFE || $now > (int) $c['exp'] || $now + Crypto::MAX_SKEW < (int) $c['iat']) throw new OAError('bad-signature', 'identity refused');
        if (empty($c['sub']) && empty($c['phone']) && empty($c['email'])) throw new OAError('bad-signature', 'identity names no one');
        return $c;
    }
}

final class Server
{
    /** this request came on the standard road (decision 0257) */
    private $signedRoad = false;
    private $o;
    private $tools = array();
    /** §4.8: this request's agent carries its session (OA-Tickets: 1), and the ticket made for it */
    private $wantTicket = false;
    private $ticketOut = '';
    private $tickets = null;
    private $docText;
    private $pq;

    /**
     * Options: name, endpoint (public URL), host (aud of identities), pq, profiles, version, notices, identity
     * (Identity), signKid, kems (kid => KemKey), agents (callable url => ['sign' => PublicIdentity, 'pq', 'hybrid'] or
     * null), sessionGet (callable sid => ['st' => array, 'agent' => string] or null), sessionPut (callable st, agent),
     * seen (callable sid, nonce, ttl => bool), tools (list of ['name', 'meta', 'handle' => callable(array $call):
     * array result, 'description'?, 'inputSchema'?]), allowOrigins (list), log (callable level, message), legacy ('draft':
     * the Open Action draft only, no §13), kept (callable key, value = null, ttl = 0: the result of a keyed call,
     * read with one argument and written with three; a WordPress transient), ids (the same shape: a verified
     * identity held by its reference until it expires, §4.7.1; without it every call's identity is verified), docCache
     * (callable key, callable make => string: keeps the signed document between requests, so it is signed once and its
     * ETag stays the same; a WordPress transient, APCu, a file), ticketKeys (TicketKeys: the hourly ticket keys every
     * worker shares, §4.8; without it no tickets), claim (callable key, hash = null, ttl = 0: marks a keyed call as
     * running, atomically, and gives true, or false when another request holds it; with a null hash it lets go of a
     * run that failed; an INSERT IGNORE row, a file opened with "x"; without it two copies of one keyed call that
     * arrive at the same moment can both run, §13.2), handshakeLimit (callable agent => 0, or the seconds it must wait:
     * counts handshakes per agent and in all, per minute, and is asked before any cryptography, §4.9).
     */
    public function __construct(array $o)
    {
        $this->o = $o;
        $this->pq = $o['pq'] ?? 'preferred';
        foreach ($o['tools'] as $t) $this->tools[$t['name']] = $t;
        // §4.8: tickets need a store for the hourly keys that every PHP worker shares (WordPress options, a directory of
        // the site's own); without one the business keeps sessions as before
        if (($o['legacy'] ?? '') !== 'draft' && isset($o['identity']) && ($o['ticketKeys'] ?? null) instanceof TicketKeys) $this->tickets = new Tickets($o['ticketKeys']);
    }

    /** The signed discovery document to serve at /.well-known/open-action.json (made once per request lifetime). */
    public function discovery()
    {
        if ($this->docText === null) {
            $kem = array();
            $kids = array_keys($this->o['kems']);
            sort($kids);
            foreach ($kids as $kid) $kem[] = array_merge(array('kid' => $kid), $this->o['kems'][$kid]->publicKey());
            $pub = $this->o['identity']->publicKey();
            $doc = array('name' => $this->o['name'], 'endpoint' => $this->o['endpoint'], 'mcp' => array(Protocol::MCP_VERSION), 'pq' => $this->pq,
                'keys' => array('sign' => array(array('kid' => $this->o['signKid'], 'alg' => $pub->alg, 'pub' => $pub->encode())), 'kem' => $kem));
            if (!empty($this->o['notices'])) $doc['notices'] = $this->o['notices'];
            if (!empty($this->o['profiles'])) $doc['profiles'] = $this->o['profiles'];
            if (!empty($this->o['interventions'])) $doc['interventions'] = array_values($this->o['interventions']); // §3.4
            // a business that speaks DCP 1.0's fast path (§13) says so, signed with the rest; an agent uses it only then
            if ($this->full()) $doc['dcp'] = '1';
            // the standard road (decision 0257): RFC 9421 signatures over TLS, the key as a JWK named by its thumbprint
            $doc['signatures'] = Sig::PROFILE;
            $doc['signing_keys'] = array(Sig::jwk($this->o['identity']->ed25519Public()));
            $identity = $this->o['identity'];
            $prev = $this->o['previousIdentity'] ?? null; // §3.3: the old identity vouches for this one after a key change
            $make = function () use ($doc, $identity, $prev) { return Protocol::signDocument($doc, $identity, null, $prev); };
            // the same inputs give the same key, so a new key or endpoint signs a new document at once
            $this->docText = isset($this->o['docCache']) ? (string) call_user_func($this->o['docCache'], 'oa-doc-' . substr(hash('sha256', Protocol::jsonText($doc)), 0, 32), $make) : $make();
        }
        return $this->docText;
    }

    /**
     * The discovery answer [status, headers, body] with the document's ETag; give the request's If-None-Match and an
     * agent that has the document already gets 304 and no body, about 0.3 kB in place of 9 kB (decision 0251).
     */
    public function discoveryResponse($ifNoneMatch = '')
    {
        $text = $this->discovery();
        $tag = self::etag($text);
        $headers = array('Content-Type' => 'application/json', 'Cache-Control' => 'public, max-age=3600', 'ETag' => $tag);
        if (self::etagMatch((string) $ifNoneMatch, $tag)) return array(304, $headers, '');
        return array(200, $headers, $text);
    }

    /** A document's strong ETag: the first 16 bytes of its SHA-256, base64url, quoted (as the Go and TypeScript SDKs). */
    public static function etag($text)
    {
        return '"' . rtrim(strtr(base64_encode(substr(hash('sha256', (string) $text, true), 0, 16)), '+/', '-_'), '=') . '"';
    }

    /** Whether an If-None-Match header names $tag (RFC 9110 §13.1.2: a list, «*», weak tags compared weakly). */
    public static function etagMatch($header, $tag)
    {
        $want = preg_replace('#^W/#', '', $tag);
        foreach (explode(',', (string) $header) as $t) {
            $t = preg_replace('#^W/#', '', trim($t));
            if ($t === '*' || ($t !== '' && $t === $want)) return true;
        }
        return false;
    }

    private function log($level, $msg)
    {
        if (isset($this->o['log'])) call_user_func($this->o['log'], $level, $msg);
    }

    private static function json($status, $v)
    {
        return array($status, array('Content-Type' => 'application/json', 'Cache-Control' => 'no-store'), Protocol::jsonText($v));
    }

    private static function err($id, $code, $message, $data = null)
    {
        $e = array('code' => $code, 'message' => $message);
        if ($data !== null) $e['data'] = $data;
        return array('jsonrpc' => '2.0', 'id' => $id, 'error' => $e);
    }

    private static function ok($id, $result)
    {
        return array('jsonrpc' => '2.0', 'id' => $id, 'result' => $result);
    }

    /**
     * The endpoint. $headers keys are lower case. Returns [status, headers, body].
     * @return array{0:int,1:array,2:string}
     */
    public function handle($method, $path, array $headers, $body)
    {
        if ($method !== 'POST') return array(405, array('Allow' => 'POST'), 'POST only');
        if (strlen($body) > Protocol::MAX_BODY) return array(413, array(), 'too large');
        $origin = $headers['origin'] ?? '';
        if ($origin !== '' && !in_array($origin, $this->o['allowOrigins'] ?? array(), true)) return array(403, array(), 'origin not allowed');
        if (isset($headers['signature-input'])) {
            // the standard road (decision 0257): RFC 9421 signed, over TLS, answered in plain JSON; nothing kept per agent
            $agents = $this->o['agents'];
            try {
                list($signer, $sigId) = Sig::verify('POST', (string) ($headers['host'] ?? ''), $path, $headers, $body, function ($url, $kid) use ($agents) {
                    $a = call_user_func($agents, $url);
                    return is_array($a) ? ($a['sign'] ?? null) : null;
                });
            } catch (\Throwable $e) {
                $this->log('warning', 'open action: signature refused: ' . $e->getMessage());
                return self::json(401, self::err(null, Protocol::E_REFUSED, 'signature refused'));
            }
            // a write is refused the second time its signature is seen; a read is answered again
            if (isset($this->o['seen']) && !$this->readOnly($body) && call_user_func($this->o['seen'], $signer, $sigId, Sig::WINDOW)) {
                return self::json(401, self::err(null, Protocol::E_REFUSED, 'signature already used'));
            }
            $this->signedRoad = true;
            return self::json(200, $this->dispatch($body, true, $signer, (string) ($headers['mcp-protocol-version'] ?? ''), $path));
        }
        if (($headers['content-type'] ?? '') !== Protocol::SEALED_TYPE) {
            $probe = json_decode($body, true);
            if (is_array($probe) && !array_key_exists('id', $probe) && is_string($probe['method'] ?? null) && strpos($probe['method'], 'notifications/') === 0) {
                return array(202, array(), '');
            }
            $this->wantTicket = ($headers['oa-tickets'] ?? '') === '1' && $this->tickets !== null;
            $this->ticketOut = '';
            $out = $this->dispatch($body, null, '', (string) ($headers['mcp-protocol-version'] ?? ''), $path);
            $bad = isset($out['error']) && in_array($out['error']['code'], array(Protocol::E_PARSE, Protocol::E_INVALID_REQUEST, Protocol::E_INVALID_PARAMS, Protocol::E_HEADER_MISMATCH, Protocol::E_UNSUPPORTED_VERSION), true);
            $res = self::json($bad ? 400 : 200, $out);
            if ($this->ticketOut !== '') $res[1]['OA-Ticket'] = $this->ticketOut;
            return $res;
        }
        $sid = (string) ($headers['oa-session'] ?? '');
        $got = null;
        // §4.8: the session the agent carries, opened with today's or yesterday's key; else the one kept here
        if ($this->tickets !== null && ($tk = (string) ($headers['oa-ticket'] ?? '')) !== '') {
            $t = $this->tickets->openTicket($tk);
            if ($t && $t['st']['id'] === $sid) $got = $t;
        }
        if (!$got && isset($this->o['sessionGet'])) $got = preg_match('/^[A-Za-z0-9_-]{10,40}$/', $sid) ? call_user_func($this->o['sessionGet'], $sid) : null;
        try {
            if (!$got) throw new OAError('expired', 'unknown');
            $sess = Session::load($got['st']);
        } catch (\Throwable $e) {
            return self::json(200, self::err(null, Protocol::E_SESSION_UNKNOWN, 'session unknown or expired'));
        }
        try {
            $nonce = (string) ($headers['oa-nonce'] ?? '');
            $plain = $sess->open('POST', $path, array('session' => $sid, 'nonce' => $nonce, 'time' => (int) ($headers['oa-time'] ?? 0), 'body' => $body), null);
            // §4.5: a message that changes anything is refused the second time its nonce is seen; one that only reads
            // is answered again (its answer is sealed to the agent; a replay changes nothing), so a store's reads,
            // 98% of its day, write nothing
            if (isset($this->o['seen']) && !$this->readOnly($plain) && call_user_func($this->o['seen'], $sid, $nonce, Crypto::REPLAY_WINDOW)) throw new OAError('replay', 'message seen before');
        } catch (\Throwable $e) {
            $this->log('warning', 'open action: sealed message refused: ' . $e->getMessage());
            return self::json(200, self::err(null, Protocol::E_SESSION_UNKNOWN, 'message refused'));
        }
        $out = $this->dispatch($plain, $sess, (string) $got['agent'], '', $path);
        $m = $sess->seal('POST', $path, Protocol::jsonText($out));
        return array(200, array('Content-Type' => Protocol::SEALED_TYPE, 'OA-Session' => $m['session'], 'OA-Nonce' => $m['nonce'], 'OA-Time' => (string) $m['time'], 'Cache-Control' => 'no-store'), $m['body']);
    }

    private static function checkMeta($id, array $p, $header)
    {
        $m = isset($p['_meta']) && is_array($p['_meta']) ? $p['_meta'] : array();
        $version = $m[Protocol::META_PROTOCOL_VERSION] ?? null;
        if (!is_string($version) || $version === '') {
            if ($header === '' || in_array($header, Protocol::LEGACY_VERSIONS, true)) return null; // an older MCP client
            return self::err($id, Protocol::E_INVALID_PARAMS, '_meta needs ' . Protocol::META_PROTOCOL_VERSION);
        }
        if (!isset($m[Protocol::META_CLIENT_CAPABILITIES]) || !is_array($m[Protocol::META_CLIENT_CAPABILITIES])) return self::err($id, Protocol::E_INVALID_PARAMS, '_meta needs ' . Protocol::META_CLIENT_CAPABILITIES);
        if ($header !== '' && $header !== $version) return self::err($id, Protocol::E_HEADER_MISMATCH, 'MCP-Protocol-Version differs from _meta');
        if ($version !== Protocol::MCP_VERSION) return self::err($id, Protocol::E_UNSUPPORTED_VERSION, 'unsupported protocol version', array('supported' => array(Protocol::MCP_VERSION), 'requested' => $version));
        return null;
    }

    private function capabilities()
    {
        $x = array(Protocol::EXTENSION => array('version' => '1', 'profiles' => $this->o['profiles'] ?? array(), 'pq' => $this->pq, 'changes' => false));
        if ($this->full()) {
            $x[Protocol::EXTENSION]['identityRef'] = isset($this->o['ids']) || $this->tickets !== null;
            $x[Protocol::EXTENSION_DCP] = array('version' => '1.0', 'hello' => true, 'idempotency' => true, 'pipeline' => true, 'receipts' => true, 'listen' => false, 'tickets' => $this->tickets !== null);
        }
        return array('tools' => new \stdClass(), 'resources' => new \stdClass(), 'extensions' => $x);
    }

    private function full()
    {
        return ($this->o['legacy'] ?? '') !== 'draft';
    }

    private function dispatch($text, $sess, $agent, $header, $path = '')
    {
        try {
            Canon::check($text); // §4.6: refused before anything reads it
        } catch (\InvalidArgumentException $e) {
            return self::err(null, Protocol::E_PARSE, 'parse error');
        }
        $req = json_decode($text, true);
        if (!is_array($req)) return self::err(null, Protocol::E_PARSE, 'parse error');
        $id = $req['id'] ?? null;
        $method = $req['method'] ?? '';
        if (($req['jsonrpc'] ?? '') !== '2.0' || !is_string($method) || $method === '') return self::err($id, Protocol::E_INVALID_REQUEST, 'invalid request');
        $p = isset($req['params']) && is_array($req['params']) ? $req['params'] : array();
        if (in_array($method, array('server/discover', 'tools/list', 'tools/call', 'resources/list', 'resources/read'), true)) {
            $bad = self::checkMeta($id, $p, $header);
            if ($bad) return $bad;
        }
        try {
            switch ($method) {
                case 'ping':
                    return self::ok($id, new \stdClass());
                case 'initialize':
                    $asked = (string) ($p['protocolVersion'] ?? '');
                    $v = in_array($asked, Protocol::LEGACY_VERSIONS, true) || $asked === Protocol::MCP_VERSION ? $asked : Protocol::LEGACY_VERSIONS[0];
                    return self::ok($id, array('protocolVersion' => $v, 'capabilities' => $this->capabilities(), 'serverInfo' => array('name' => $this->o['name'], 'version' => $this->o['version'] ?? '1')));
                case 'server/discover':
                    return self::ok($id, array('resultType' => 'complete', 'supportedVersions' => array(Protocol::MCP_VERSION), 'capabilities' => $this->capabilities(),
                        '_meta' => array(Protocol::META_SERVER_INFO => array('name' => $this->o['name'], 'version' => $this->o['version'] ?? '1')), 'ttlMs' => 3600000, 'cacheScope' => 'public'));
                case 'oa/session.open':
                    return $this->sessionOpen($id, $text);
                case 'dcp/hello':
                    if (!$this->full()) return self::err($id, Protocol::E_NO_METHOD, 'method not found');
                    return $this->hello($id, $text, $path);
                case 'dcp/pipeline':
                    if (!$this->full()) return self::err($id, Protocol::E_NO_METHOD, 'method not found');
                    if (!$sess) return self::err($id, Protocol::E_SESSION_NEEDED, 'this needs a sealed session');
                    return $this->pipeline($id, $text, $agent);
                case 'dcp/listen':
                    // a PHP request cannot be held open for a listening agent; the capability says listen: false
                    return self::err($id, Protocol::E_NO_METHOD, 'this business does not offer listen');
                case 'tools/list':
                    $list = array();
                    foreach ($this->tools as $t) {
                        $d = array('name' => $t['name'], 'inputSchema' => $t['inputSchema'] ?? array('type' => 'object'), '_meta' => array(Protocol::EXTENSION => $t['meta']));
                        if (!empty($t['description'])) $d['description'] = $t['description'];
                        $list[] = $d;
                    }
                    return self::ok($id, array('resultType' => 'complete', 'tools' => $list, 'ttlMs' => 3600000, 'cacheScope' => 'public'));
                case 'tools/call':
                    return $this->call($id, $p, $text, $sess !== null, $agent);
                case 'resources/list':
                    return self::ok($id, array('resultType' => 'complete', 'resources' => array()));
            }
            return self::err($id, Protocol::E_NO_METHOD, 'method not found');
        } catch (\Throwable $e) {
            $this->log('error', 'open action: handler failed: ' . $e->getMessage());
            return self::err($id, Protocol::E_INTERNAL, 'internal error');
        }
    }

    private function sessionOpen($id, $text)
    {
        // the params exactly as sent: the signature covers every field the agent sent
        $params = json_decode($text, false);
        $raw = isset($params->params) ? Protocol::jsonText($params->params) : '{}';
        $req = json_decode($raw, true);
        $kem = $this->o['kems'][(string) ($req['kid'] ?? '')] ?? null;
        if (!$kem) return self::err($id, Protocol::E_REFUSED, 'unknown kid');
        if (($wait = $this->limited((string) ($req['agent'] ?? ''))) > 0) return self::tooMany($id, $wait); // §4.9
        $a = call_user_func($this->o['agents'], (string) ($req['agent'] ?? ''));
        if (!$a) return self::err($id, Protocol::E_REFUSED, 'unknown agent');
        try {
            $must = Crypto::needHybrid($this->pq, $this->o['identity']->hybrid() && $kem->hybrid(), $a['pq'], $a['hybrid']);
            list($sess, $answer) = Crypto::acceptSession($this->o['identity'], $kem, $raw, $a['sign'], $must);
            $this->keepSession($sess, (string) $req['agent']);
            return self::ok($id, $answer);
        } catch (\Throwable $e) {
            $this->log('warning', 'open action: session refused: ' . $e->getMessage());
            return self::err($id, Protocol::E_REFUSED, 'session refused');
        }
    }

    private function call($id, array $p, $text, $sealed, $agent)
    {
        $t = $this->tools[(string) ($p['name'] ?? '')] ?? null;
        if (!$t) return self::err($id, Protocol::E_INVALID_PARAMS, 'unknown tool');
        $meta = isset($p['_meta']) && is_array($p['_meta']) ? $p['_meta'] : array();
        if (!$sealed && empty($t['meta']['public'])) return self::err($id, Protocol::E_SESSION_NEEDED, 'this tool needs a sealed session');
        $call = array('name' => $t['name'], 'args' => isset($p['arguments']) && is_array($p['arguments']) ? $p['arguments'] : array(), 'inputs' => $p['inputResponses'] ?? null,
            'state' => $p['requestState'] ?? null, 'agent' => $agent, 'identity' => null, 'guest' => is_string($meta[Protocol::META_GUEST] ?? null) ? $meta[Protocol::META_GUEST] : null);
        if (isset($meta[Protocol::META_IDENTITY])) {
            if (!$sealed) return self::err($id, Protocol::E_SESSION_NEEDED, 'an identity travels only sealed');
            $a = call_user_func($this->o['agents'], $agent);
            if (!$a) return self::err($id, Protocol::E_REFUSED, 'unknown agent');
            // the claims exactly as sent
            $obj = json_decode($text, false);
            $idv = $obj->params->_meta->{Protocol::META_IDENTITY};
            if (is_string($idv)) {
                // the standard road (decision 0257): the identity as a JWS the agent signed; nothing is held for it
                try {
                    $call['identity'] = Sig::verifyClaimsJWS($idv, $a['sign'], $this->o['host']);
                } catch (\Throwable $e) {
                    return self::ok($id, Protocol::answer(Protocol::needs('signin', 'The sign-in is not valid any more; sign in again.')));
                }
                $idv = null;
            }
            // §4.7.1: a reference to an identity this agent already proved, or the full identity, verified once and held
            // until it expires (the ids option); without it, every call's identity is verified, as in the draft. In pure
            // PHP a hybrid verification is about 10 ms of a small host's vCPU (DCP lightness, 2026-12-12).
            $ids = $this->full() && isset($this->o['ids']) ? $this->o['ids'] : null;
            $sealedRefs = $this->full() && $this->tickets !== null;
            if ($idv === null) {
                /* verified as a JWS above */
            } elseif (is_object($idv) && isset($idv->ref) && count(get_object_vars($idv)) === 1 && ($sealedRefs || $ids)) {
                $ref = (string) $idv->ref;
                if ($sealedRefs && strpos($ref, 'r2.') === 0) {
                    // §4.7.1 with §4.8: the identity this business verified, sealed for this agent; nothing kept here
                    $cj = $this->tickets->openRef($ref, $agent);
                    $held = $cj === null ? null : json_decode($cj, true);
                } else {
                    $held = $ids ? call_user_func($ids, $agent . "\0" . $ref) : null;
                }
                if (!is_array($held) || (int) ($held['exp'] ?? 0) < time()) return self::err($id, Protocol::E_IDENTITY_UNKNOWN, 'identity reference unknown; send the identity');
                $call['identity'] = $held;
            } else {
                $claimsJson = Protocol::jsonText($idv);
                $ref = Crypto::b64(substr(hash('sha256', $claimsJson, true), 0, 16));
                $held = $ids ? call_user_func($ids, $agent . "\0" . $ref) : null;
                if (is_array($held) && (int) ($held['exp'] ?? 0) >= time()) {
                    $call['identity'] = $held;
                } else {
                    try {
                        $call['identity'] = Protocol::verifyClaims($claimsJson, $a['sign'], $this->o['host']);
                    } catch (\Throwable $e) {
                        return self::ok($id, Protocol::answer(Protocol::needs('signin', 'The sign-in is not valid any more; sign in again.')));
                    }
                    if ($ids && !$sealedRefs) call_user_func($ids, $agent . "\0" . $ref, $call['identity'], max(1, (int) $call['identity']['exp'] - time()));
                }
                if ($sealedRefs) {
                    $cl = $call['identity'];
                    unset($cl['sig']); // verified once here; the 4.4 kB signature need not travel again
                    $refOut = $this->tickets->sealRef($agent, json_encode($cl, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), (int) $cl['exp']);
                } elseif ($ids) {
                    $refOut = $ref;
                }
            }
        }
        if (($t['meta']['signin'] ?? '') === 'yes' && !$call['identity']) return self::ok($id, Protocol::answer(Protocol::needs('signin', 'Sign in first.')));
        $maxAge = (int) ($t['meta']['maxAge'] ?? 0);
        if ($maxAge > 0 && is_array($call['identity']) && time() - (int) ($call['identity']['iat'] ?? 0) > $maxAge) {
            return self::ok($id, Protocol::answer(Protocol::needs('signin', 'Sign in again for this step.', array('maxAge' => $maxAge))));
        }
        $scope = (string) ($t['meta']['scope'] ?? '');
        $allowed = is_array($call['identity']) && isset($call['identity']['scope']) && is_array($call['identity']['scope']) ? $call['identity']['scope'] : array();
        if ($scope !== '' && $allowed && !in_array($scope, $allowed, true)) {
            // §9.4: the person let this agent do less than this; the agent asks them, it never widens the scope itself
            return self::ok($id, Protocol::answer(Protocol::needs('scope', 'The person has not allowed this step for this agent.', array('scope' => $scope))));
        }
        // the arguments exactly as sent: an idempotency key and a receipt are over them, not over PHP's arrays
        $sent = json_decode($text, false);
        $argsJson = Protocol::jsonText(isset($sent->params->arguments) ? $sent->params->arguments : new \stdClass());
        if ($argsJson === '[]') $argsJson = '{}';
        $key = is_string($meta[Protocol::META_IDEMPOTENCY] ?? null) && strlen($meta[Protocol::META_IDEMPOTENCY]) <= 128 ? $meta[Protocol::META_IDEMPOTENCY] : '';
        $keyed = $key !== '' && $sealed && $this->full();
        $hash = hash('sha256', $t['name'] . "\0" . Canon::text($argsJson));
        $store = $agent . "\0" . $key;
        // §13.2: a call that places an order, makes a payment link or changes an address is taken only with a key
        if ($key === '' && !$this->chainKeyed && ($t['meta']['key'] ?? '') === 'required' && $sealed && $this->full()) return self::err($id, Protocol::E_IDEMPOTENCY_REQUIRED, 'this tool is called only with an idempotency key');
        $replayed = false;
        $was = $keyed ? $this->kept($store) : null;
        if ($keyed && $was === null && isset($this->o['claim']) && call_user_func($this->o['claim'], $store, $hash, 120) !== true) {
            // the same key is running in another request right now: wait a little for its answer, then say busy
            for ($i = 0; $i < 60 && ($was = $this->kept($store)) === null; $i++) usleep(50000);
            if ($was === null) {
                $busy = Protocol::answer(Protocol::refused('busy', 'The same request is still running; try again in a moment.', null, array('retryAfter' => 2)));
                $busy['resultType'] = 'complete';
                if ($this->full() && $sealed) $busy['content'] = array();
                return self::ok($id, $busy);
            }
        }
        if ($keyed && $was !== null) {
            // the same key is the same call: it ran once, and a retry gets the first answer (§13.2)
            if (($was['hash'] ?? '') !== $hash) return self::err($id, Protocol::E_IDEMPOTENCY_CONFLICT, 'this idempotency key was used with another request');
            $res = $was['res'];
            unset($res['_meta']);
            $replayed = true;
        } else {
            $failed = false;
            try {
                $res = call_user_func($t['handle'], $call);
            } catch (\Throwable $e) {
                $failed = true;
                $this->log('error', 'open action: tool ' . $t['name'] . ' failed: ' . $e->getMessage());
                $res = Protocol::answer(Protocol::refused('busy', 'The shop did not answer; try again in a moment.', null, array('retryAfter' => 5)));
            }
            if ($keyed && !$failed) $this->kept($store, array('hash' => $hash, 'res' => $res), Protocol::IDEMPOTENCY_LIFE);
            if ($keyed && $failed && isset($this->o['claim'])) call_user_func($this->o['claim'], $store, null); // a failure is never kept
        }
        if ($replayed) {
            if (!isset($res['_meta']) || !is_array($res['_meta'])) $res['_meta'] = array();
            $res['_meta'][Protocol::META_REPLAYED] = true;
        }
        if (!isset($res['resultType'])) $res['resultType'] = 'complete';
        // a receipt for what the person said yes to: the business's signature over the request and its answer (§13.4)
        if ($this->full() && $sealed && ($t['meta']['confirm'] ?? '') === 'yes' && (($res['structuredContent']['status'] ?? '') === 'done')) {
            $time = time();
            $body = Canon::text('{"agent":' . Protocol::jsonText($agent) . ',"arguments":' . $argsJson . ',"business":' . Protocol::jsonText($this->o['host'])
                . ',"result":' . Protocol::jsonText($res['structuredContent']) . ',"time":' . $time . ',"tool":' . Protocol::jsonText($t['name']) . '}');
            if (!isset($res['_meta']) || !is_array($res['_meta'])) $res['_meta'] = array();
            // the standard road (decision 0257): the receipt as a JWS over the same bytes
            $res['_meta'][Protocol::META_RECEIPT] = $this->signedRoad ? array('time' => $time, 'jws' => Sig::signJWS($this->o['identity'], $body, Sig::TYP_RECEIPT)) : array('time' => $time, 'sig' => $this->o['identity']->sign('receipt', $body));
        }
        if (isset($refOut)) {
            if (!isset($res['_meta']) || !is_array($res['_meta'])) $res['_meta'] = array();
            $res['_meta'][Protocol::META_IDENTITY] = array('ref' => $refOut);
        }
        // only a DCP client reads a sealed answer, and it reads structuredContent: the text copy MCP asks for plain
        // clients is left out, about half of every read's bytes (spec §4.5; DCP lightness, 2026-12-12)
        if ($this->full() && $sealed) $res['content'] = array();
        return self::ok($id, $res);
    }

    /** §4.8: the session to its agent as a ticket when it asked for one; kept here too with keepSessions, or when it did not. */
    private function keepSession($sess, $agent)
    {
        if ($this->wantTicket) {
            $this->ticketOut = $this->tickets->sealTicket($sess->store(), $agent);
            if (empty($this->o['keepSessions'])) return;
        }
        call_user_func($this->o['sessionPut'], $sess->store(), $agent);
    }

    /** §4.5: whether a sealed request only reads (a tool marked read, a pipeline of them, tools/list, resources, ping). */
    private function readOnly($plain)
    {
        $r = json_decode($plain, true);
        if (!is_array($r)) return false;
        $read = function ($name) { $t = $this->tools[(string) $name] ?? null; return $t !== null && !empty($t['meta']['read']); };
        switch ((string) ($r['method'] ?? '')) {
            case 'tools/list': case 'resources/list': case 'resources/read': case 'ping':
                return true;
            case 'tools/call':
                return $read($r['params']['name'] ?? '');
            case 'dcp/pipeline':
                $steps = $r['params']['steps'] ?? array();
                if (!is_array($steps) || !$steps) return false;
                foreach ($steps as $st) if (!$read($st['name'] ?? '')) return false;
                return true;
        }
        return false;
    }

    /** A keyed call's kept result: read with one argument, written with three (the kept option, or this request's memory). */
    private $keptHere = array();
    private $chainKeyed = false;

    /** A PHP array as the JSON value it is sent as (objects as stdClass), for canonical bytes. */
    private static function asJson(array $v)
    {
        return json_decode(json_encode($v, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), false);
    }

    /** §3.4: whether the calling agent's own document lists an intervention; ask for a step only when it does. */
    public function agentCan($agent, $what) {
        if ((string) $agent === '') return false;
        $a = call_user_func($this->o['agents'], (string) $agent);
        return is_array($a) && isset($a['interventions']) && in_array($what, (array) $a['interventions'], true);
    }

    /** §9.3: a quote out of the business's terms: expires (at most 30 minutes ahead), then mac and sig. */
    public function sealQuote(array $q)
    {
        if ($this->tickets === null) throw new \RuntimeException('dcp: quotes need tickets (§4.8)');
        unset($q['sig'], $q['mac']);
        $now = time();
        $exp = isset($q['expires']) ? strtotime((string) $q['expires']) : false;
        if ($exp === false || $exp > $now + 1800) $q['expires'] = gmdate('Y-m-d\TH:i:s\Z', $now + 1800);
        $q['mac'] = $this->tickets->quoteMac(Canon::of(self::asJson($q)), $now);
        $q['sig'] = $this->o['identity']->sign('quote', Canon::of(self::asJson($q)));
        return $q;
    }

    /** §9.3: a quote this business issued, checked by its mac (this hour or the last) and its expiry; null otherwise. */
    public function openQuote($q)
    {
        if ($this->tickets === null || !is_array($q) || !is_string($q['mac'] ?? null)) return null;
        $rest = $q;
        unset($rest['mac'], $rest['sig']);
        if (!$this->tickets->checkQuoteMac(Canon::of(self::asJson($rest)), $q['mac'])) return null;
        $exp = strtotime((string) ($q['expires'] ?? ''));
        return ($exp !== false && $exp > time()) ? $q : null;
    }

    /** §4.9: the seconds an agent must wait before another handshake (the handshakeLimit option), or 0. */
    private function limited($agent)
    {
        return isset($this->o['handshakeLimit']) ? (int) call_user_func($this->o['handshakeLimit'], (string) $agent) : 0;
    }

    private static function tooMany($id, $wait)
    {
        return array('jsonrpc' => '2.0', 'id' => $id, 'error' => array('code' => Protocol::E_TOO_MANY, 'message' => 'too many handshakes; try again later', 'data' => array('retryAfter' => (int) $wait)));
    }
    private function kept($key, $value = null, $ttl = 0)
    {
        if (isset($this->o['kept'])) return $value === null ? call_user_func($this->o['kept'], $key) : call_user_func($this->o['kept'], $key, $value, $ttl);
        if ($value === null) return $this->keptHere[$key] ?? null;
        $this->keptHere[$key] = $value;
        return null;
    }

    /** dcp/hello (§13.1): one round trip to a session, the first call inside it. */
    private function hello($id, $text, $path)
    {
        $sent = json_decode($text, false);
        if (!isset($sent->params->hello) || !is_object($sent->params->hello)) return self::err($id, Protocol::E_INVALID_PARAMS, 'bad dcp/hello');
        $raw = Protocol::jsonText($sent->params->hello); // exactly as sent: the signature covers every field
        $h = json_decode($raw, true);
        $kem = $this->o['kems'][(string) ($h['kid'] ?? '')] ?? null;
        if (!$kem) return self::err($id, Protocol::E_REFUSED, 'unknown kid');
        $agent = (string) ($h['agent'] ?? '');
        if (($wait = $this->limited($agent)) > 0) return self::tooMany($id, $wait); // §4.9
        $a = call_user_func($this->o['agents'], $agent);
        if (!$a) return self::err($id, Protocol::E_REFUSED, 'unknown agent');
        try {
            $must = Crypto::needHybrid($this->pq, $this->o['identity']->hybrid() && $kem->hybrid(), $a['pq'], $a['hybrid']);
            list($sess, $early, $answer) = Crypto::acceptHello($kem, $raw, $a['sign'], $must);
        } catch (\Throwable $e) {
            $this->log('warning', 'dcp: hello refused: ' . $e->getMessage());
            return self::err($id, Protocol::E_REFUSED, 'hello refused');
        }
        // a hello is taken once: a resent one (with its early request) is refused inside the clock window, the clock after
        if (isset($this->o['seen']) && call_user_func($this->o['seen'], "hello\0" . $agent, (string) ($h['nonce'] ?? ''), 2 * Crypto::MAX_SKEW + 60)) {
            return self::err($id, Protocol::E_REFUSED, 'hello already used');
        }
        $this->keepSession($sess, $agent);
        $out = array('answer' => $answer);
        if (isset($sent->params->early) && is_object($sent->params->early)) {
            $e = $sent->params->early;
            try {
                $plain = $early->open('POST', $path, array('session' => $early->id, 'nonce' => (string) ($e->nonce ?? ''), 'time' => (int) ($e->time ?? 0), 'body' => Crypto::unb64((string) ($e->body ?? ''))), null);
            } catch (\Throwable $x) {
                $plain = null;
            }
            if ($plain === null) $resp = self::err(null, Protocol::E_EARLY_REFUSED, 'the early request did not open');
            elseif (!$this->earlyAllowed($plain)) $resp = self::err(null, Protocol::E_EARLY_REFUSED, 'only a read or a keyed call may ride the hello; send it in the session');
            else $resp = $this->dispatch($plain, $sess, $agent, '', $path);
            $m = $sess->seal('POST', $path, Protocol::jsonText($resp));
            $out['early'] = array('nonce' => $m['nonce'], 'time' => $m['time'], 'body' => Crypto::b64($m['body']));
        }
        return self::ok($id, $out);
    }

    /** The first flight has no forward secrecy: a call to a tool marked read, or a keyed call (§13.1). */
    private function earlyAllowed($plain)
    {
        $r = json_decode($plain, true);
        if (!is_array($r) || ($r['method'] ?? '') !== 'tools/call') return false;
        $t = $this->tools[(string) ($r['params']['name'] ?? '')] ?? null;
        if (!$t) return false;
        return !empty($t['meta']['read']) || is_string($r['params']['_meta'][Protocol::META_IDEMPOTENCY] ?? null);
    }

    /** dcp/pipeline (§13.3): a chain of calls in one round trip; a step may read an earlier step's result. */
    private function pipeline($id, $text, $agent)
    {
        $sent = json_decode($text, false);
        $steps = isset($sent->params->steps) && is_array($sent->params->steps) ? $sent->params->steps : array();
        if (count($steps) === 0 || count($steps) > Protocol::MAX_PIPELINE) return self::err($id, Protocol::E_INVALID_PARAMS, 'bad dcp/pipeline');
        $meta = isset($sent->params->_meta) && is_object($sent->params->_meta) ? $sent->params->_meta : new \stdClass();
        $base = is_string($meta->{Protocol::META_IDEMPOTENCY} ?? null) ? $meta->{Protocol::META_IDEMPOTENCY} : '';
        $data = array();
        $out = array();
        // a keyed pipeline keeps its steps' answers in one place, written after each step (so a pipeline cut halfway
        // and sent again runs nothing twice): one row for the whole chain, not one per step (DCP lightness, 2026-12-12:
        // a four-step checkout wrote eight wp_options rows)
        $pkey = $base !== '' && $this->full() ? 'pipeline' . "\0" . $agent . "\0" . $base : '';
        $hash = hash('sha256', Protocol::jsonText($sent->params->steps));
        $kept = $pkey !== '' ? $this->kept($pkey) : null;
        if (is_array($kept) && ($kept['hash'] ?? '') !== $hash) return self::err($id, Protocol::E_IDEMPOTENCY_CONFLICT, 'this idempotency key was used with another request');
        if (!is_array($kept)) $kept = array('hash' => $hash, 'steps' => array());
        foreach ($steps as $st) {
            $sid = (string) ($st->id ?? '');
            $name = (string) ($st->name ?? '');
            if ($sid === '' || $name === '') return self::err($id, Protocol::E_INVALID_PARAMS, 'a step needs an id and a name');
            if (array_key_exists($sid, $data)) return self::err($id, Protocol::E_INVALID_PARAMS, 'step ids must differ');
            try {
                $args = self::resolveFrom(isset($st->arguments) ? $st->arguments : new \stdClass(), $data);
            } catch (\Throwable $e) {
                $out[] = array('id' => $sid, 'error' => array('code' => Protocol::E_INVALID_PARAMS, 'message' => $e->getMessage()));
                break;
            }
            $m = clone $meta;
            if ($pkey !== '') {
                unset($m->{Protocol::META_IDEMPOTENCY}); // kept here, for the whole chain
            } elseif ($base !== '') {
                $m->{Protocol::META_IDEMPOTENCY} = $base . ':' . $sid; // a draft business keeps each step under its own key
            }
            if ($pkey !== '' && isset($kept['steps'][$sid])) {
                $resp = array('result' => $kept['steps'][$sid]); // this step ran before: its first answer
            } else {
                $stepText = Protocol::jsonText((object) array('jsonrpc' => '2.0', 'id' => $id, 'method' => 'tools/call', 'params' => (object) array('name' => $name, 'arguments' => $args, '_meta' => $m)));
                $step = json_decode($stepText, true);
                $this->chainKeyed = $pkey !== ''; // the chain's key covers its steps (§13.2, §13.3)
                $resp = $this->call($id, $step['params'], $stepText, true, $agent);
                $this->chainKeyed = false;
                if ($pkey !== '' && !isset($resp['error']) && ($resp['result']['structuredContent']['status'] ?? '') !== 'refused') {
                    $kept['steps'][$sid] = $resp['result'];
                    $this->kept($pkey, $kept, Protocol::IDEMPOTENCY_LIFE);
                }
            }
            if (isset($resp['error'])) {
                $out[] = array('id' => $sid, 'error' => $resp['error']);
                break;
            }
            $res = $resp['result'];
            $out[] = array('id' => $sid, 'result' => $res);
            if (($res['structuredContent']['status'] ?? '') !== 'done') break; // needs something, or refused: the agent decides
            $data[$sid] = json_decode(Protocol::jsonText($res['structuredContent']['data'] ?? null), false);
        }
        return self::ok($id, array('resultType' => 'complete', 'steps' => $out));
    }

    /** Replaces every {"$from", "path"} (decoded as objects) by the value it names in an earlier step's data. */
    private static function resolveFrom($v, array $data)
    {
        if (is_array($v)) {
            foreach ($v as $i => $x) $v[$i] = self::resolveFrom($x, $data);
            return $v;
        }
        if (is_object($v)) {
            $keys = array_keys(get_object_vars($v));
            if (count($keys) === 2 && isset($v->{'$from'}, $v->path) && is_string($v->{'$from'}) && is_string($v->path)) {
                if (!array_key_exists($v->{'$from'}, $data)) throw new \RuntimeException('dcp: step "' . $v->{'$from'} . '" has no result to read');
                $cur = $data[$v->{'$from'}];
                if ($v->path !== '') {
                    if ($v->path[0] !== '/') throw new \RuntimeException('dcp: nothing at "' . $v->path . '"');
                    foreach (explode('/', substr($v->path, 1)) as $tok) {
                        $tok = str_replace(array('~1', '~0'), array('/', '~'), $tok);
                        if (is_object($cur) && property_exists($cur, $tok)) $cur = $cur->{$tok};
                        elseif (is_array($cur) && ctype_digit($tok) && array_key_exists((int) $tok, $cur)) $cur = $cur[(int) $tok];
                        else throw new \RuntimeException('dcp: nothing at "' . $v->path . '" in step "' . $v->{'$from'} . '"');
                    }
                }
                return $cur;
            }
            foreach ($keys as $k) $v->{$k} = self::resolveFrom($v->{$k}, $data);
        }
        return $v;
    }
}
