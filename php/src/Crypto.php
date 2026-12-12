<?php
/**
 * Open Action security (spec §4) in PHP: hybrid identities (Ed25519 from PHP's sodium + ML-DSA-65), hybrid sessions
 * (X25519 + ML-KEM-768, HKDF-SHA-384, AES-256-GCM), the downgrade guard and replay protection. Same wire as the Go
 * and TypeScript SDKs. The post-quantum half comes from paragonie/pqcrypto_compat on PHP 8.1 or later; on older PHP a
 * party is classic only, which the protocol allows (it then never claims hybrid keys).
 */

namespace SefidDev\OpenAction;

final class Crypto
{
    const CONTEXT = 'io.github.sefiddev/open-action';
    const SIGN_HYBRID = 'ed25519+mldsa65';
    const SIGN_CLASSIC = 'ed25519';
    const KEM_HYBRID = 'x25519+mlkem768';
    const KEM_CLASSIC = 'x25519';
    const MAX_SKEW = 300;
    const REPLAY_WINDOW = 600;
    const SESSION_MAX_AGE = 86400;

    /** Whether this PHP can do the post-quantum half. */
    public static function pqAvailable()
    {
        return PHP_VERSION_ID >= 80100 && PHP_INT_SIZE === 8 && class_exists('\\ParagonIE\\PQCrypto\\MLDSA65') && class_exists('\\ParagonIE\\PQCrypto\\MLKem768');
    }

    public static function b64($s)
    {
        return rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
    }

    public static function unb64($s)
    {
        if (!is_string($s) || !preg_match('/^[A-Za-z0-9_-]*$/', $s)) throw new OAError('open', 'bad base64url');
        $out = base64_decode(strtr($s, '-_', '+/') . str_repeat('=', (4 - strlen($s) % 4) % 4), true);
        if ($out === false) throw new OAError('open', 'bad base64url');
        return $out;
    }

    public static function signedMessage($purpose, $payload)
    {
        return self::CONTEXT . "\n" . $purpose . "\n" . $payload;
    }

    /** The downgrade guard (spec §4.4): whether this pair must use a hybrid session. */
    public static function needHybrid($selfPQ, $selfHybrid, $peerPQ, $peerHybrid)
    {
        $both = $selfHybrid && $peerHybrid;
        if ($selfPQ === 'required' || $peerPQ === 'required') {
            if (!$both) throw new OAError('pq-needed', 'post-quantum required but a side has no post-quantum key');
            return true;
        }
        return $both && $selfPQ !== 'none' && $peerPQ !== 'none';
    }

    public static function hkdfExtract($salt, $ikm)
    {
        return hash_hmac('sha384', $ikm, $salt, true);
    }

    public static function hkdfExpand($prk, $info, $len)
    {
        $t = '';
        $okm = '';
        for ($i = 1; strlen($okm) < $len; $i++) {
            $t = hash_hmac('sha384', $t . $info . chr($i), $prk, true);
            $okm .= $t;
        }
        return substr($okm, 0, $len);
    }

    /** @return array{0:string,1:string,2:string} sid, k_ab, k_ba */
    public static function derive($prk, $transcript)
    {
        return array(
            self::b64(self::hkdfExpand($prk, 'oa1 sid' . $transcript, 16)),
            self::hkdfExpand($prk, 'oa1 a->b' . $transcript, 32),
            self::hkdfExpand($prk, 'oa1 b->a' . $transcript, 32),
        );
    }

    /**
     * The business's side of oa/session.open (spec §4.3). $raw is the request JSON as received; $agent its signing key.
     * @return array{0:Session,1:array} the session and the answer
     */
    public static function acceptSession(Identity $self, KemKey $kem, $raw, PublicIdentity $agent, $mustHybrid, $now = null)
    {
        $now = $now === null ? time() : $now;
        $req = json_decode($raw, true);
        if (!is_array($req)) throw new OAError('open', 'bad session.open');
        if (abs($now - (int) ($req['time'] ?? 0)) > self::MAX_SKEW) throw new OAError('stale', 'time too far off');
        $signed = Canon::without($raw, 'sig');
        $agent->verify('session', $signed, (string) ($req['sig'] ?? ''));
        $alg = (string) ($req['alg'] ?? '');
        if ($alg === self::KEM_CLASSIC && $mustHybrid) throw new OAError('downgrade', 'classic session refused, both sides can do post-quantum');
        $eph = self::unb64((string) ($req['x25519'] ?? ''));
        if (strlen($eph) !== 32) throw new OAError('open', 'bad x25519');
        $ikm = $kem->shared($eph);
        if ($alg === self::KEM_HYBRID) {
            $ikm .= $kem->decapsulate(self::unb64((string) ($req['mlkem'] ?? '')));
        } elseif ($alg !== self::KEM_CLASSIC) {
            throw new OAError('open', 'unknown kem alg');
        }
        $nonce = self::unb64((string) ($req['nonce'] ?? ''));
        if (strlen($nonce) !== 32) throw new OAError('open', 'bad nonce');
        $transcript = hash('sha384', $signed, true);
        list($sid, $ab, $ba) = self::derive(self::hkdfExtract($nonce, $ikm), $transcript);
        $expires = $now + self::SESSION_MAX_AGE;
        $sig = $self->sign('session', $sid . $transcript);
        // the business sends with b->a and receives with a->b
        return array(new Session($sid, $expires, $ba, $ab), array('sid' => $sid, 'expires' => $expires, 'sig' => $sig));
    }

    /**
     * The business's side of dcp/hello (spec §13.1), the same derivation as the Go SDK's oacrypto/hello.go:
     *   secret0 = X25519(S_x, e_x) || ss(ct)   prk0 = Extract(salt = nonce, secret0)   th0 = SHA-384(the signed hello)
     *   secret1 = X25519(f, e_x) || ss(ct2)    prk1 = Extract(salt = prk0, secret1)    th1 = SHA-384(th0 || {x25519, mlkem, expires})
     * $raw is the hello JSON as received; $agent its signing key.
     * @return array{0:Session,1:Session,2:array} the session, the first flight's one-way session, the answer
     */
    public static function acceptHello(KemKey $kem, $raw, PublicIdentity $agent, $mustHybrid, $now = null)
    {
        $now = $now === null ? time() : $now;
        $req = json_decode($raw, true);
        if (!is_array($req)) throw new OAError('open', 'bad hello');
        if (abs($now - (int) ($req['time'] ?? 0)) > self::MAX_SKEW) throw new OAError('stale', 'time too far off');
        $signed = Canon::without($raw, 'sig');
        $agent->verify('hello', $signed, (string) ($req['sig'] ?? ''));
        $alg = (string) ($req['alg'] ?? '');
        if ($alg === self::KEM_CLASSIC && $mustHybrid) throw new OAError('downgrade', 'classic hello refused, both sides can do post-quantum');
        $ex = self::unb64((string) ($req['x25519'] ?? ''));
        if (strlen($ex) !== 32) throw new OAError('open', 'bad x25519');
        $secret0 = $kem->shared($ex);
        $f = random_bytes(32);
        $secret1 = sodium_crypto_scalarmult($f, $ex);
        $part = array('x25519' => self::b64(sodium_crypto_scalarmult_base($f)), 'expires' => $now + self::SESSION_MAX_AGE);
        if ($alg === self::KEM_HYBRID) {
            $secret0 .= $kem->decapsulate(self::unb64((string) ($req['mlkem'] ?? '')));
            $ek = self::unb64((string) ($req['ek'] ?? ''));
            if (strlen($ek) !== 1184) throw new OAError('open', 'bad ek');
            try {
                $enc = \ParagonIE\PQCrypto\MLKem768::encapsulate(new \ParagonIE\PQCrypto\MLKem768\EncapsulationKey($ek));
            } catch (\Throwable $e) {
                throw new OAError('open', 'hello does not open');
            }
            $secret1 .= $enc['sharedKey'];
            $part['mlkem'] = self::b64($enc['ciphertext']);
        } elseif ($alg !== self::KEM_CLASSIC || !empty($req['mlkem']) || !empty($req['ek'])) {
            throw new OAError('open', 'unknown kem alg');
        }
        $nonce = self::unb64((string) ($req['nonce'] ?? ''));
        if (strlen($nonce) !== 32) throw new OAError('open', 'bad nonce');
        $th0 = hash('sha384', $signed, true);
        $prk0 = self::hkdfExtract($nonce, $secret0);
        // the first flight: the business only receives under it; nothing is ever sent back under its keys
        $early = new Session(self::b64(self::hkdfExpand($prk0, 'dcp1 early sid' . $th0, 16)), $now + 2 * self::MAX_SKEW,
            self::hkdfExpand($prk0, 'dcp1 early unused' . $th0, 32), self::hkdfExpand($prk0, 'dcp1 early' . $th0, 32));
        $th1 = hash('sha384', $th0 . Canon::text(json_encode($part, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)), true);
        $prk1 = self::hkdfExtract($prk0, $secret1);
        $sid = self::b64(self::hkdfExpand($prk1, 'dcp1 sid' . $th1, 16));
        $ab = self::hkdfExpand($prk1, 'dcp1 a->b' . $th1, 32);
        $ba = self::hkdfExpand($prk1, 'dcp1 b->a' . $th1, 32);
        $confirm = self::hkdfExpand($prk1, 'dcp1 confirm' . $th1, 32);
        // the business sends with b->a and receives with a->b
        return array(new Session($sid, $part['expires'], $ba, $ab), $early, $part + array('sid' => $sid, 'confirm' => self::b64($confirm)));
    }
}

final class OAError extends \RuntimeException
{
    public $kind;

    public function __construct($kind, $message)
    {
        parent::__construct('open action: ' . $message);
        $this->kind = $kind;
    }
}

/** A party's signing key: Ed25519 always, ML-DSA-65 when hybrid. Seed: 32 bytes classic, 64 bytes hybrid. */
final class Identity
{
    private $ed;
    private $edSeed;
    private $mlSeed;
    private $ml; // array{signingKey, verificationKey}, made from the seed the first time it is needed

    public function __construct($seed)
    {
        if (strlen($seed) !== 32 && strlen($seed) !== 64) throw new \InvalidArgumentException('open action: identity seed must be 32 or 64 bytes');
        $this->edSeed = substr($seed, 0, 32);
        $this->ed = sodium_crypto_sign_seed_keypair($this->edSeed);
        if (strlen($seed) === 64) {
            if (!Crypto::pqAvailable()) throw new \RuntimeException('open action: this PHP cannot use a hybrid identity');
            $this->mlSeed = substr($seed, 32);
        }
    }

    /** The ML-DSA-65 key pair, made from its seed once and only when something is signed or the public key is
     *  published: about 10 ms of pure PHP on a small host's vCPU, which every request paid before (DCP lightness,
     *  2026-12-12), though a sealed call with an open session signs nothing. */
    private function ml()
    {
        if ($this->ml === null && $this->mlSeed !== null) $this->ml = (new \ParagonIE\PQCrypto\MLDSA65())->keyFromSeed($this->mlSeed);
        return $this->ml;
    }

    public static function generate($hybrid = true)
    {
        return new self(random_bytes($hybrid && Crypto::pqAvailable() ? 64 : 32));
    }

    public function seed()
    {
        return $this->edSeed . ($this->mlSeed === null ? '' : $this->mlSeed);
    }

    public function hybrid()
    {
        return $this->mlSeed !== null;
    }

    public function publicKey()
    {
        $ed = sodium_crypto_sign_publickey($this->ed);
        if ($this->mlSeed === null) return new PublicIdentity(Crypto::SIGN_CLASSIC, $ed, null);
        return new PublicIdentity(Crypto::SIGN_HYBRID, $ed, $this->ml()['verificationKey']->bytes());
    }

    /** The Ed25519 public half, without making the ML-DSA key (decision 0257: the standard road signs with Ed25519). */
    public function ed25519Public()
    {
        return sodium_crypto_sign_publickey($this->ed);
    }

    /** Signs bytes with the Ed25519 half, as RFC 9421 and JWS ask (no DCP purpose prefix). */
    public function ed25519Sign($bytes)
    {
        return sodium_crypto_sign_detached($bytes, sodium_crypto_sign_secretkey($this->ed));
    }

    public function sign($purpose, $payload)
    {
        $msg = Crypto::signedMessage($purpose, $payload);
        $edSig = sodium_crypto_sign_detached($msg, sodium_crypto_sign_secretkey($this->ed));
        if ($this->mlSeed === null) return 'oa1c.' . Crypto::b64($edSig);
        return 'oa1.' . Crypto::b64($edSig) . '.' . Crypto::b64($this->ml()['signingKey']->sign($msg, Crypto::CONTEXT)->bytes());
    }
}

final class PublicIdentity
{
    public $alg;
    private $ed;
    private $ml;

    public function __construct($alg, $ed, $ml)
    {
        $this->alg = $alg;
        $this->ed = $ed;
        $this->ml = $ml;
    }

    public static function parse($alg, $pub)
    {
        $raw = Crypto::unb64($pub);
        if ($alg === Crypto::SIGN_CLASSIC) {
            if (strlen($raw) !== 32) throw new \InvalidArgumentException('open action: ed25519 key must be 32 bytes');
            return new self($alg, $raw, null);
        }
        if ($alg === Crypto::SIGN_HYBRID) {
            if (strlen($raw) !== 32 + 1952) throw new \InvalidArgumentException('open action: hybrid sign key has the wrong size');
            return new self($alg, substr($raw, 0, 32), substr($raw, 32));
        }
        throw new \InvalidArgumentException('open action: unknown sign alg');
    }

    public function hybrid()
    {
        return $this->ml !== null;
    }

    public function encode()
    {
        return Crypto::b64($this->ed . ($this->ml === null ? '' : $this->ml));
    }

    /** The Ed25519 half (decision 0257). */
    public function ed25519()
    {
        return $this->ed;
    }

    /** A hybrid key accepts only a hybrid signature with both halves valid (spec §4.4). */
    public function verify($purpose, $payload, $sig)
    {
        $msg = Crypto::signedMessage($purpose, $payload);
        $parts = explode('.', (string) $sig);
        $good = false;
        try {
            if (count($parts) === 2 && $parts[0] === 'oa1c' && $this->ml === null) {
                $good = sodium_crypto_sign_verify_detached(Crypto::unb64($parts[1]), $msg, $this->ed);
            } elseif (count($parts) === 3 && $parts[0] === 'oa1' && $this->ml !== null && Crypto::pqAvailable()) {
                $good = sodium_crypto_sign_verify_detached(Crypto::unb64($parts[1]), $msg, $this->ed)
                    && \ParagonIE\PQCrypto\MLDSA65\VerificationKey::fromBytes($this->ml)->verify(\ParagonIE\PQCrypto\MLDSA65\Signature::fromBytes(Crypto::unb64($parts[2])), $msg, Crypto::CONTEXT);
            }
        } catch (\Throwable $e) {
            $good = false;
        }
        if (!$good) throw new OAError('bad-signature', 'bad signature');
    }
}

/** A party's session key pair: X25519 always, ML-KEM-768 when hybrid. Seed: 32 bytes classic, 96 bytes hybrid. */
final class KemKey
{
    private $x;
    private $mlSeed;

    public function __construct($seed)
    {
        if (strlen($seed) !== 32 && strlen($seed) !== 96) throw new \InvalidArgumentException('open action: kem seed must be 32 or 96 bytes');
        $this->x = substr($seed, 0, 32);
        if (strlen($seed) === 96) {
            if (!Crypto::pqAvailable()) throw new \RuntimeException('open action: this PHP cannot use a hybrid session key');
            $this->mlSeed = substr($seed, 32);
        }
    }

    public static function generate($hybrid = true)
    {
        return new self(random_bytes($hybrid && Crypto::pqAvailable() ? 96 : 32));
    }

    public function seed()
    {
        return $this->x . ($this->mlSeed === null ? '' : $this->mlSeed);
    }

    public function hybrid()
    {
        return $this->mlSeed !== null;
    }

    /** @return array{alg:string,pub:string} */
    public function publicKey()
    {
        $x = sodium_crypto_scalarmult_base($this->x);
        if ($this->mlSeed === null) return array('alg' => Crypto::KEM_CLASSIC, 'pub' => Crypto::b64($x));
        $keys = \ParagonIE\PQCrypto\MLKem768::keyGenInternal(substr($this->mlSeed, 0, 32), substr($this->mlSeed, 32, 32));
        return array('alg' => Crypto::KEM_HYBRID, 'pub' => Crypto::b64($x . $keys['encapsulationKey']));
    }

    public function shared($eph)
    {
        $s = sodium_crypto_scalarmult($this->x, $eph);
        if ($s === str_repeat("\0", 32)) throw new OAError('open', 'bad x25519');
        return $s;
    }

    public function decapsulate($ct)
    {
        if ($this->mlSeed === null) throw new OAError('pq-needed', 'no post-quantum key');
        try {
            return (new \ParagonIE\PQCrypto\MLKem768\DecapsulationKey($this->mlSeed))->decapsulate($ct);
        } catch (\Throwable $e) {
            throw new OAError('open', 'handshake does not open');
        }
    }
}

/** One session: one key to send, one to receive (spec §4.5). */
final class Session
{
    public $id;
    public $expires;
    private $send;
    private $recv;

    public function __construct($id, $expires, $send, $recv)
    {
        $this->id = $id;
        $this->expires = (int) $expires;
        $this->send = $send;
        $this->recv = $recv;
    }

    /** What a server keeps (a transient, a database row); keep it like a password. */
    public function store()
    {
        return array('id' => $this->id, 'expires' => $this->expires, 'send' => Crypto::b64($this->send), 'recv' => Crypto::b64($this->recv));
    }

    public static function load(array $st, $now = null)
    {
        $now = $now === null ? time() : $now;
        if ((int) ($st['expires'] ?? 0) <= $now) throw new OAError('expired', 'session expired');
        return new self((string) $st['id'], (int) $st['expires'], Crypto::unb64((string) $st['send']), Crypto::unb64((string) $st['recv']));
    }

    private static function aad($sid, $t, $method, $path)
    {
        return "oa1\n" . $sid . "\n" . $t . "\n" . $method . "\n" . $path;
    }

    /** @return array{session:string,nonce:string,time:int,body:string} */
    public function seal($method, $path, $plain, $now = null)
    {
        $now = $now === null ? time() : $now;
        if ($now >= $this->expires) throw new OAError('expired', 'session expired');
        $nonce = random_bytes(12);
        $tag = '';
        $ct = openssl_encrypt($plain, 'aes-256-gcm', $this->send, OPENSSL_RAW_DATA, $nonce, $tag, self::aad($this->id, $now, $method, $path), 16);
        return array('session' => $this->id, 'nonce' => Crypto::b64($nonce), 'time' => $now, 'body' => $ct . $tag);
    }

    /**
     * Opens a sealed message. $seen(sid, nonce, ttl) returns true when the pair was seen; it runs only after the
     * message opened, so a forged message cannot burn a real nonce.
     */
    public function open($method, $path, array $m, $seen = null, $now = null)
    {
        $now = $now === null ? time() : $now;
        if ($m['session'] !== $this->id) throw new OAError('open', 'other session');
        if ($now >= $this->expires) throw new OAError('expired', 'session expired');
        if (abs($now - (int) $m['time']) > Crypto::MAX_SKEW) throw new OAError('stale', 'time too far off');
        $nonce = Crypto::unb64((string) $m['nonce']);
        $body = (string) $m['body'];
        if (strlen($nonce) !== 12 || strlen($body) < 16) throw new OAError('open', 'message does not open');
        $plain = openssl_decrypt(substr($body, 0, -16), 'aes-256-gcm', $this->recv, OPENSSL_RAW_DATA, $nonce, substr($body, -16), self::aad($this->id, (int) $m['time'], $method, $path));
        if ($plain === false) throw new OAError('open', 'message does not open');
        if ($seen !== null && call_user_func($seen, $this->id, (string) $m['nonce'], Crypto::REPLAY_WINDOW)) throw new OAError('replay', 'message seen before');
        return $plain;
    }
}

/**
 * A business's ticket keys (spec §4.8): one random 32-byte key per hour, shared by all its instances (one record an
 * hour, never one per agent). get() gives the key for an hour; with $create it makes a random one when there is none,
 * atomically (the first writer wins and every instance then reads that one), and null when there is none. A store
 * erases keys older than Tickets::KEY_HOURS: once a key is gone no secret the business holds opens that hour's tickets,
 * so recorded traffic stays closed even if the identity seed leaks later.
 */
interface TicketKeys
{
    /** @return string|null the 32-byte key */
    public function get($hour, $create);
}

/**
 * Keys as one file per hour in a directory only this business can read (created with an exclusive open, so the
 * first writer wins). Never point it at a temporary directory shared with other sites.
 */
final class FileTicketKeys implements TicketKeys
{
    private $dir;

    public function __construct($dir)
    {
        $this->dir = rtrim((string) $dir, '/');
    }

    public function get($hour, $create)
    {
        $f = $this->dir . '/t' . (int) $hour . '.key';
        $k = @file_get_contents($f);
        if (is_string($k) && strlen($k) === 32) return $k;
        if (!$create) return null;
        if (!is_dir($this->dir)) @mkdir($this->dir, 0700, true);
        $h = @fopen($f, 'x');
        if ($h !== false) {
            fwrite($h, random_bytes(32));
            fclose($h);
            @chmod($f, 0600);
            foreach ((array) glob($this->dir . '/t*.key') as $old) {
                if ((int) substr(basename($old), 1) <= (int) $hour - Tickets::KEY_HOURS) @unlink($old);
            }
        }
        $k = @file_get_contents($f);
        return is_string($k) && strlen($k) === 32 ? $k : null;
    }
}

/**
 * Session tickets and sealed references (spec §4.8, §4.7.1): a business that keeps nothing per agent. The session's
 * state travels with its agent, sealed with AES-256-GCM under the hour's random key from a TicketKeys store; any
 * instance sharing the store opens it. The same wire form as the Go and TypeScript SDKs: "t2.<hour>.<b64url(nonce ‖
 * ciphertext ‖ tag)>", a reference "r2.…". (Until 2026-12-12 a key derived from the identity seed each day, "t1.":
 * no longer opened.)
 */
final class Tickets
{
    const KEY_HOURS = 48;
    const ACCEPT_HOURS = 25;

    private $store;
    private $keys = array();

    public function __construct(TicketKeys $store)
    {
        $this->store = $store;
    }

    private function key($hour, $create)
    {
        if (isset($this->keys[$hour])) return $this->keys[$hour];
        $k = $this->store->get($hour, $create);
        if (!is_string($k) || strlen($k) !== 32) return null;
        return $this->keys[$hour] = $k;
    }

    private function seal($kind, array $body, $now)
    {
        $hour = intdiv((int) $now, 3600);
        $key = $this->key($hour, true);
        if ($key === null) throw new \RuntimeException('dcp: no ticket key');
        $nonce = random_bytes(12);
        $tag = '';
        $ct = openssl_encrypt(json_encode($body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, 'dcp1 ' . $kind . "\n" . $hour, 16);
        return $kind . '.' . $hour . '.' . Crypto::b64($nonce . $ct . $tag);
    }

    private function open($kind, $s, $now)
    {
        $parts = explode('.', (string) $s, 3);
        if (count($parts) !== 3 || $parts[0] !== $kind || strlen($s) > 4096 || !ctype_digit($parts[1])) return null;
        $hour = (int) $parts[1];
        $cur = intdiv((int) $now, 3600);
        if ($hour > $cur || $hour < $cur - self::ACCEPT_HOURS) return null;
        $key = $this->key($hour, false);
        if ($key === null) return null;
        $raw = Crypto::unb64($parts[2]);
        if (strlen($raw) < 28) return null;
        $plain = openssl_decrypt(substr($raw, 12, -16), 'aes-256-gcm', $key, OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, -16), 'dcp1 ' . $kind . "\n" . $parts[1]);
        if ($plain === false) return null;
        $b = json_decode($plain, true);
        if (!is_array($b) || (int) ($b['exp'] ?? 0) <= $now) return null;
        return $b;
    }

    /** The session's state for its agent to carry. */
    public function sealTicket(array $st, $agent, $now = null)
    {
        return $this->seal('t2', array('agent' => (string) $agent, 'exp' => (int) $st['expires'], 'id' => (string) $st['id'], 'recv' => (string) $st['recv'], 'send' => (string) $st['send']), $now === null ? time() : $now);
    }

    /** array('st' => stored session, 'agent' => url), or null. */
    public function openTicket($s, $now = null)
    {
        $b = $this->open('t2', $s, $now === null ? time() : $now);
        if (!$b || empty($b['id'])) return null;
        return array('st' => array('id' => (string) $b['id'], 'expires' => (int) $b['exp'], 'send' => (string) $b['send'], 'recv' => (string) $b['recv']), 'agent' => (string) $b['agent']);
    }

    /** A verified identity (its claims, without the signature) sealed for the agent that presented it. */
    public function sealRef($agent, $claimsJson, $exp, $now = null)
    {
        return $this->seal('r2', array('agent' => (string) $agent, 'claims' => (string) $claimsJson, 'exp' => (int) $exp), $now === null ? time() : $now);
    }

    /** The claims JSON a reference seals, when it was sealed for this agent; null otherwise. */
    public function openRef($s, $agent, $now = null)
    {
        $b = $this->open('r2', $s, $now === null ? time() : $now);
        if (!$b || ($b['agent'] ?? '') !== (string) $agent || empty($b['claims'])) return null;
        return (string) $b['claims'];
    }

    /** §9.3: the business's own check on a quote it issued, keyed by the hour's ticket key ("<hour>.<b64>"). */
    public function quoteMac($canonical, $now = null)
    {
        $m = $this->mac($canonical, intdiv($now === null ? time() : (int) $now, 3600), true);
        if ($m === null) throw new \RuntimeException('dcp: no ticket key');
        return $m;
    }

    public function checkQuoteMac($canonical, $mac, $now = null)
    {
        $h = intdiv($now === null ? time() : (int) $now, 3600);
        foreach (array($h, $h - 1) as $hour) {
            $m = $this->mac($canonical, $hour, false);
            if ($m !== null && hash_equals($m, (string) $mac)) return true;
        }
        return false;
    }

    private function mac($canonical, $hour, $create)
    {
        $k = $this->key($hour, $create);
        if ($k === null) return null;
        $qk = hash_hkdf('sha256', $k, 32, 'dcp1 quote', str_repeat("\0", 32));
        return $hour . '.' . Crypto::b64(hash_hmac('sha256', (string) $canonical, $qk, true));
    }
}
