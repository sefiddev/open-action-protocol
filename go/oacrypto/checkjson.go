package oacrypto

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

// CheckJSON refuses JSON that two correct parsers could read differently (spec §4.6, I-JSON, RFC 7493): a key twice in
// one object, an integer outside ±(2^53 − 1) (JavaScript rounds it, Go and PHP do not), an unpaired UTF-16 surrogate
// escape (one parser keeps it, another replaces it), and bytes that are not UTF-8. Signatures cover canonical JSON that
// each SDK rebuilds from what it parsed; these are the cases where the rebuilt bytes, or the meaning, could differ.
func CheckJSON(raw []byte) error {
	if !utf8.Valid(raw) {
		return errors.New("oacrypto: JSON is not UTF-8")
	}
	// one pass over the bytes, no decoding and almost no allocation: it runs on every request, so it must cost well
	// under a microsecond for a small one (the decoder that follows refuses anything that is not JSON at all). Keys are
	// kept as spans of raw, all objects' keys in one slice; each object remembers where its keys begin.
	type container struct {
		obj     bool
		wantKey bool
		from    int // index into keys where this object's keys begin
	}
	type span struct{ a, b int }
	var stackArr [16]container
	var keysArr [64]span
	stack, keys := stackArr[:0], keysArr[:0]
	var decoded [][]byte // escaped keys, decoded (rare)
	keyBytes := func(k span) []byte {
		if k.a < 0 {
			return decoded[-k.a-1]
		}
		return raw[k.a:k.b]
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c == '{':
			stack = append(stack, container{obj: true, wantKey: true, from: len(keys)})
		case c == '[':
			stack = append(stack, container{})
		case c == '}' || c == ']':
			if n := len(stack); n > 0 {
				if stack[n-1].obj {
					keys = keys[:stack[n-1].from]
				}
				stack = stack[:n-1]
			}
		case c == ',':
			if n := len(stack); n > 0 && stack[n-1].obj {
				stack[n-1].wantKey = true
			}
		case c == '"':
			end, esc, err := scanString(raw, i)
			if err != nil {
				return err
			}
			if end < 0 {
				return nil
			}
			if n := len(stack); n > 0 && stack[n-1].obj && stack[n-1].wantKey {
				k := span{i + 1, end}
				if esc {
					decoded = append(decoded, unescapeKey(raw[i:end+1]))
					k = span{-len(decoded), 0}
				}
				kb := keyBytes(k)
				for _, other := range keys[stack[n-1].from:] {
					if bytes.Equal(keyBytes(other), kb) {
						return errors.New("oacrypto: a key twice in one JSON object: " + string(kb))
					}
				}
				keys = append(keys, k)
				stack[n-1].wantKey = false
			}
			i = end
		case c == '-' || (c >= '0' && c <= '9'):
			j := i
			for j < len(raw) && strings.IndexByte("+-0123456789.eE", raw[j]) >= 0 {
				j++
			}
			if j-i >= 16 {
				if err := checkNumber(string(raw[i:j])); err != nil {
					return err
				}
			}
			i = j - 1
		}
	}
	return nil
}

// scanString finds the closing quote of the string that opens at raw[at]; esc says whether it has escapes. It refuses
// an unpaired UTF-16 surrogate escape.
func scanString(raw []byte, at int) (end int, esc bool, err error) {
	for i := at + 1; i < len(raw); i++ {
		switch raw[i] {
		case '"':
			return i, esc, nil
		case '\\':
			esc = true
			if i+1 < len(raw) && raw[i+1] == 'u' {
				u, ok := hex4(raw, i+2)
				if ok {
					switch {
					case u >= 0xD800 && u <= 0xDBFF:
						lo, ok2 := uint16(0), false
						if i+7 < len(raw) && raw[i+6] == '\\' && raw[i+7] == 'u' {
							lo, ok2 = hex4(raw, i+8)
						}
						if !ok2 || lo < 0xDC00 || lo > 0xDFFF {
							return 0, esc, errors.New("oacrypto: an unpaired UTF-16 surrogate in a JSON string")
						}
						i += 11
						continue
					case u >= 0xDC00 && u <= 0xDFFF:
						return 0, esc, errors.New("oacrypto: an unpaired UTF-16 surrogate in a JSON string")
					}
					i += 5
					continue
				}
			}
			i++
		}
	}
	return -1, esc, nil // no closing quote: not JSON, which the decoder refuses
}

// unescapeKey decodes an escaped key, so "\u0061" and "a" are the same key.
func unescapeKey(quoted []byte) []byte {
	var s string
	if json.Unmarshal(quoted, &s) != nil {
		return quoted
	}
	return []byte(s)
}

// checkNumber refuses an integer whose double does not print back as the same digits (§4.6 prints a number as its
// double's shortest form): 9007199254740993 is …992 once parsed, in JavaScript and in the canonical bytes, but a PHP
// or Go program that kept it as an integer would act on …993. An integer that prints back the same, however large
// (123456789012345680000, JCS's own example), and any number with a fraction or exponent, pass.
func checkNumber(n string) error {
	if strings.ContainsAny(n, ".eE") {
		return nil
	}
	d := strings.TrimLeft(strings.TrimPrefix(n, "-"), "0")
	if len(d) < 16 { // below 10^15 every integer is exact
		return nil
	}
	f, err := strconv.ParseFloat(d, 64)
	if err != nil || jcsNumber(f) != d {
		return errors.New("oacrypto: an integer a double cannot hold exactly: " + n)
	}
	return nil
}

func hex4(raw []byte, at int) (uint16, bool) {
	if at+4 > len(raw) {
		return 0, false
	}
	var v uint16
	for _, c := range raw[at : at+4] {
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v |= uint16(c - '0')
		case c >= 'a' && c <= 'f':
			v |= uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v |= uint16(c-'A') + 10
		default:
			return 0, false
		}
	}
	return v, true
}
