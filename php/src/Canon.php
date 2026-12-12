<?php
/**
 * Canonical JSON (spec §4.6, RFC 8785 JCS): object keys sorted by UTF-16 code units, no whitespace, numbers in their
 * shortest round-trip form, strings with only the escapes JCS requires. Signatures cover these exact bytes, so it
 * must match the Go and TypeScript SDKs byte for byte. Objects are stdClass (json_decode without assoc), so {} and []
 * stay apart. PHP 7.4 or later.
 */

namespace SefidDev\OpenAction;

final class Canon
{
    /**
     * §4.6 (I-JSON, RFC 7493): throws on JSON two correct parsers could read differently: a key twice in one object, an
     * integer whose double does not print back as the same digits (9007199254740993), an unpaired UTF-16 surrogate
     * escape. One pass, no decoding: it runs on every request. Text that is not JSON at all is left to json_decode.
     */
    public static function check($json)
    {
        $json = (string) $json;
        $n = strlen($json);
        $stack = array();
        for ($i = 0; $i < $n; $i++) {
            $c = $json[$i];
            if ($c === '{') { $stack[] = array(true, true, array()); }
            elseif ($c === '[') { $stack[] = array(false, false, array()); }
            elseif ($c === '}' || $c === ']') { array_pop($stack); }
            elseif ($c === ',') { $t = count($stack) - 1; if ($t >= 0 && $stack[$t][0]) $stack[$t][1] = true; }
            elseif ($c === '"') {
                $esc = false;
                for ($j = $i + 1; $j < $n; $j++) {
                    $d = $json[$j];
                    if ($d === '"') break;
                    if ($d === '\\') {
                        $esc = true;
                        if (($json[$j + 1] ?? '') === 'u') {
                            $u = hexdec(substr($json, $j + 2, 4));
                            if ($u >= 0xD800 && $u <= 0xDBFF) {
                                $lo = (($json[$j + 6] ?? '') === '\\' && ($json[$j + 7] ?? '') === 'u') ? hexdec(substr($json, $j + 8, 4)) : -1;
                                if ($lo < 0xDC00 || $lo > 0xDFFF) throw new \InvalidArgumentException('dcp: an unpaired UTF-16 surrogate in a JSON string');
                                $j += 11;
                                continue;
                            }
                            if ($u >= 0xDC00 && $u <= 0xDFFF) throw new \InvalidArgumentException('dcp: an unpaired UTF-16 surrogate in a JSON string');
                            $j += 5;
                            continue;
                        }
                        $j++;
                    }
                }
                if ($j >= $n) return; // no closing quote: json_decode refuses it
                $t = count($stack) - 1;
                if ($t >= 0 && $stack[$t][0] && $stack[$t][1]) {
                    $key = substr($json, $i + 1, $j - $i - 1);
                    if ($esc) { $k = json_decode(substr($json, $i, $j - $i + 1)); if (!is_string($k)) return; $key = $k; }
                    if (isset($stack[$t][2][$key])) throw new \InvalidArgumentException('dcp: a key twice in one JSON object: ' . $key);
                    $stack[$t][2][$key] = true;
                    $stack[$t][1] = false;
                }
                $i = $j;
            } elseif ($c === '-' || ($c >= '0' && $c <= '9')) {
                $j = $i;
                while ($j < $n && strpos('+-0123456789.eE', $json[$j]) !== false) $j++;
                if ($j - $i >= 16) {
                    $num = substr($json, $i, $j - $i);
                    if (strpbrk($num, '.eE') === false) {
                        $digits = ltrim(ltrim($num, '-'), '0');
                        if (strlen($digits) >= 16 && self::number((float) $digits) !== $digits) throw new \InvalidArgumentException('dcp: an integer a double cannot hold exactly: ' . $num);
                    }
                }
                $i = $j - 1;
            }
        }
    }

    /** The canonical form of JSON text. */
    public static function text($json)
    {
        self::check($json);
        $v = json_decode($json, false);
        if ($v === null && trim($json) !== 'null') {
            throw new \InvalidArgumentException('open action: not JSON');
        }
        return self::of($v);
    }

    /** The canonical form of a JSON object without one top-level field: what a signature field signs. */
    public static function without($json, $field)
    {
        self::check($json);
        $v = json_decode($json, false);
        if (!($v instanceof \stdClass)) {
            throw new \InvalidArgumentException('open action: not a JSON object');
        }
        unset($v->{$field});
        return self::of($v);
    }

    /** The canonical form of a decoded value (stdClass for objects, list arrays for arrays). */
    public static function of($v)
    {
        if ($v === null) return 'null';
        if ($v === true) return 'true';
        if ($v === false) return 'false';
        if (is_int($v)) return (string) $v;
        if (is_float($v)) return self::number($v);
        if (is_string($v)) return self::str($v);
        if (is_array($v)) {
            if ($v !== array() && array_keys($v) !== range(0, count($v) - 1)) {
                return self::of((object) $v);
            }
            $out = array();
            foreach ($v as $x) $out[] = self::of($x);
            return '[' . implode(',', $out) . ']';
        }
        if ($v instanceof \stdClass) {
            $keys = array_map('strval', array_keys(get_object_vars($v)));
            usort($keys, function ($a, $b) {
                return strcmp(self::utf16($a), self::utf16($b));
            });
            $out = array();
            foreach ($keys as $k) $out[] = self::str($k) . ':' . self::of($v->{$k});
            return '{' . implode(',', $out) . '}';
        }
        throw new \InvalidArgumentException('open action: not JSON');
    }

    private static function utf16($s)
    {
        return function_exists('mb_convert_encoding') ? mb_convert_encoding($s, 'UTF-16BE', 'UTF-8') : $s;
    }

    private static function str($s)
    {
        $out = '"';
        $n = strlen($s);
        for ($i = 0; $i < $n; $i++) {
            $c = $s[$i];
            $o = ord($c);
            if ($c === '"') $out .= '\\"';
            elseif ($c === '\\') $out .= '\\\\';
            elseif ($o === 0x08) $out .= '\\b';
            elseif ($o === 0x0c) $out .= '\\f';
            elseif ($o === 0x0a) $out .= '\\n';
            elseif ($o === 0x0d) $out .= '\\r';
            elseif ($o === 0x09) $out .= '\\t';
            elseif ($o < 0x20) $out .= sprintf('\\u%04x', $o);
            else $out .= $c;
        }
        return $out . '"';
    }

    /** ECMAScript Number.prototype.toString of a double: the shortest round-trip digits, ES exponent rules. */
    private static function number($f)
    {
        if (is_nan($f) || is_infinite($f)) throw new \InvalidArgumentException('open action: number out of range');
        if ($f == 0.0) return '0';
        $digits = '';
        $exp = 0;
        for ($p = 1; $p <= 17; $p++) {
            $s = sprintf('%.' . ($p - 1) . 'e', $f);
            if ((float) $s === $f) {
                list($mant, $e) = explode('e', $s);
                $digits = str_replace(array('-', '.'), '', $mant);
                $exp = (int) $e;
                break;
            }
        }
        $digits = rtrim($digits, '0');
        if ($digits === '') $digits = '0';
        $k = strlen($digits);
        $n = $exp + 1; // the decimal point sits after n digits
        $sign = $f < 0 ? '-' : '';
        if ($k <= $n && $n <= 21) return $sign . $digits . str_repeat('0', $n - $k);
        if (0 < $n && $n <= 21) return $sign . substr($digits, 0, $n) . '.' . substr($digits, $n);
        if (-6 < $n && $n <= 0) return $sign . '0.' . str_repeat('0', -$n) . $digits;
        $e = $n - 1;
        $m = $k === 1 ? $digits : $digits[0] . '.' . substr($digits, 1);
        return $sign . $m . 'e' . ($e >= 0 ? '+' : '-') . abs($e);
    }
}
