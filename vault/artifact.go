package vault

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"unicode/utf8"
)

// Payload holds the public payload nonce and ciphertext shared identically by
// all three member artifacts of a generation.
type Payload struct {
	Nonce      [NonceBytes]byte
	Ciphertext []byte
}

// MemberShare holds the public salt, nonce, and wrapped share for one member.
type MemberShare struct {
	Salt    [SaltBytes]byte
	Nonce   [NonceBytes]byte
	Wrapped [WrappedShareBytes]byte
}

// Artifact is the parsed v1 member artifact representation. It contains public
// fields only; no plaintext, passphrase, or derived key is stored in it.
type Artifact struct {
	Format      string
	VaultID     [VaultIDBytes]byte
	Generation  uint64
	MemberIndex int
	Payload     Payload
	MemberShare MemberShare
}

// zeroArtifact best-effort clears the mutable fields of a locally owned
// Artifact value. It is never called on caller-owned parsed results.
func zeroArtifact(a *Artifact) {
	if a == nil {
		return
	}
	a.Format = ""
	zeroBytes(a.VaultID[:])
	a.Generation = 0
	a.MemberIndex = 0
	zeroBytes(a.Payload.Nonce[:])
	zeroBytes(a.Payload.Ciphertext)
	a.Payload.Ciphertext = nil
	zeroBytes(a.MemberShare.Salt[:])
	zeroBytes(a.MemberShare.Nonce[:])
	zeroBytes(a.MemberShare.Wrapped[:])
}

// ParseArtifact strictly parses and validates one v1 member artifact.
//
// Every malformed input is rejected with an error wrapping ErrStructural before
// any prompt or cryptographic operation. The parser is a strict token-level
// decoder for the fixed v1 schema: it rejects invalid UTF-8, invalid JSON
// syntax, trailing bytes (including trailing whitespace/newlines), duplicate
// names at any level, unknown or missing members, nulls, wrong types,
// non-canonical integer lexemes, unsupported formats, non-canonical base64url,
// out-of-range lengths, and artifacts larger than MaxArtifactBytes.
func ParseArtifact(data []byte) (Artifact, error) {
	var a Artifact
	if len(data) > MaxArtifactBytes {
		return Artifact{}, fmt.Errorf("%w: artifact exceeds %d bytes", ErrStructural, MaxArtifactBytes)
	}
	if len(data) == 0 {
		return Artifact{}, fmt.Errorf("%w: empty artifact", ErrStructural)
	}
	if !utf8.Valid(data) {
		return Artifact{}, fmt.Errorf("%w: artifact is not valid UTF-8", ErrStructural)
	}
	p := parser{data: data}
	if err := p.parseArtifact(&a); err != nil {
		zeroArtifact(&a)
		return Artifact{}, fmt.Errorf("%w: %v", ErrStructural, err)
	}
	return a, nil
}

// MarshalArtifact encodes a validated Artifact in canonical compact v1 JSON
// form with the stable field order used by the test vectors.
func MarshalArtifact(a Artifact) ([]byte, error) {
	if err := validateArtifactForMarshal(a); err != nil {
		return nil, fmt.Errorf("%w: invalid artifact: %v", ErrStructural, err)
	}
	enc := base64.RawURLEncoding
	ctEncLen := enc.EncodedLen(len(a.Payload.Ciphertext))
	capacity := 256 + ctEncLen
	buf := make([]byte, 0, capacity)

	buf = append(buf, `{"format":"`...)
	buf = append(buf, a.Format...)
	buf = append(buf, `","vault_id":"`...)
	buf = appendBase64URL(buf, a.VaultID[:])
	buf = append(buf, `","generation":`...)
	buf = strconv.AppendUint(buf, a.Generation, 10)
	buf = append(buf, `,"member_index":`...)
	buf = strconv.AppendInt(buf, int64(a.MemberIndex), 10)
	buf = append(buf, `,"payload":{"nonce":"`...)
	buf = appendBase64URL(buf, a.Payload.Nonce[:])
	buf = append(buf, `","ciphertext":"`...)
	buf = appendBase64URL(buf, a.Payload.Ciphertext)
	buf = append(buf, `"},"member_share":{"salt":"`...)
	buf = appendBase64URL(buf, a.MemberShare.Salt[:])
	buf = append(buf, `","nonce":"`...)
	buf = appendBase64URL(buf, a.MemberShare.Nonce[:])
	buf = append(buf, `","wrapped":"`...)
	buf = appendBase64URL(buf, a.MemberShare.Wrapped[:])
	buf = append(buf, `"}}`...)
	if len(buf) > MaxArtifactBytes {
		return nil, fmt.Errorf("%w: encoded artifact exceeds %d bytes", ErrStructural, MaxArtifactBytes)
	}
	return buf, nil
}

func appendBase64URL(dst, src []byte) []byte {
	enc := base64.RawURLEncoding
	n := enc.EncodedLen(len(src))
	start := len(dst)
	dst = append(dst, make([]byte, n)...)
	enc.Encode(dst[start:], src)
	return dst
}

func validateArtifactForMarshal(a Artifact) error {
	if a.Format != FormatV1 {
		return errors.New("format must be exactly " + FormatV1)
	}
	if a.Generation < 1 {
		return errors.New("generation must be at least 1")
	}
	if a.MemberIndex < 1 || a.MemberIndex > 3 {
		return errors.New("member_index must be 1..3")
	}
	if len(a.Payload.Ciphertext) < MinCiphertextBytes || len(a.Payload.Ciphertext) > MaxCiphertextBytes {
		return fmt.Errorf("payload ciphertext length %d outside %d..%d", len(a.Payload.Ciphertext), MinCiphertextBytes, MaxCiphertextBytes)
	}
	return nil
}

type parser struct {
	data []byte
	pos  int
}

func (p *parser) skipWS() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) parseArtifact(a *Artifact) error {
	p.skipWS()
	if p.pos >= len(p.data) || p.data[p.pos] != '{' {
		return errors.New("expected top-level object")
	}
	var seen struct {
		format, vaultID, generation, memberIndex, payload, memberShare bool
	}
	err := p.parseObject(func(key []byte) error {
		switch {
		case bytesEqualString(key, "format"):
			if seen.format {
				return errors.New("duplicate field format")
			}
			seen.format = true
			s, err := p.parseStringValue()
			if err != nil {
				return fmt.Errorf("format: %v", err)
			}
			ok := bytesEqualString(s, FormatV1)
			zeroBytes(s)
			if !ok {
				return errors.New("unsupported format")
			}
			a.Format = FormatV1
		case bytesEqualString(key, "vault_id"):
			if seen.vaultID {
				return errors.New("duplicate field vault_id")
			}
			seen.vaultID = true
			s, err := p.parseStringValue()
			if err != nil {
				return fmt.Errorf("vault_id: %v", err)
			}
			dec, err := decodeBase64URLStrict(s, VaultIDBytes, VaultIDBytes)
			zeroBytes(s)
			if err != nil {
				return fmt.Errorf("vault_id: %v", err)
			}
			copy(a.VaultID[:], dec)
			zeroBytes(dec)
		case bytesEqualString(key, "generation"):
			if seen.generation {
				return errors.New("duplicate field generation")
			}
			seen.generation = true
			n, err := p.parseUint64Value()
			if err != nil {
				return fmt.Errorf("generation: %v", err)
			}
			if n < 1 {
				return errors.New("generation must be at least 1")
			}
			a.Generation = n
		case bytesEqualString(key, "member_index"):
			if seen.memberIndex {
				return errors.New("duplicate field member_index")
			}
			seen.memberIndex = true
			n, err := p.parseUint64Value()
			if err != nil {
				return fmt.Errorf("member_index: %v", err)
			}
			if n < 1 || n > 3 {
				return errors.New("member_index must be 1..3")
			}
			a.MemberIndex = int(n)
		case bytesEqualString(key, "payload"):
			if seen.payload {
				return errors.New("duplicate field payload")
			}
			seen.payload = true
			return p.parsePayload(a)
		case bytesEqualString(key, "member_share"):
			if seen.memberShare {
				return errors.New("duplicate field member_share")
			}
			seen.memberShare = true
			return p.parseMemberShare(a)
		default:
			return errors.New("unknown field")
		}
		return nil
	})
	if err != nil {
		return err
	}
	if !seen.format || !seen.vaultID || !seen.generation || !seen.memberIndex || !seen.payload || !seen.memberShare {
		return errors.New("missing required field")
	}
	// Reject any trailing bytes, including trailing whitespace/newlines.
	if p.pos != len(p.data) {
		return errors.New("trailing data after object")
	}
	return nil
}

func (p *parser) parsePayload(a *Artifact) error {
	var seen struct{ nonce, ciphertext bool }
	err := p.parseObject(func(key []byte) error {
		switch {
		case bytesEqualString(key, "nonce"):
			if seen.nonce {
				return errors.New("duplicate field payload.nonce")
			}
			seen.nonce = true
			s, err := p.parseStringValue()
			if err != nil {
				return fmt.Errorf("payload.nonce: %v", err)
			}
			dec, err := decodeBase64URLStrict(s, NonceBytes, NonceBytes)
			zeroBytes(s)
			if err != nil {
				return fmt.Errorf("payload.nonce: %v", err)
			}
			copy(a.Payload.Nonce[:], dec)
			zeroBytes(dec)
		case bytesEqualString(key, "ciphertext"):
			if seen.ciphertext {
				return errors.New("duplicate field payload.ciphertext")
			}
			seen.ciphertext = true
			s, err := p.parseStringValue()
			if err != nil {
				return fmt.Errorf("payload.ciphertext: %v", err)
			}
			dec, err := decodeBase64URLStrict(s, MinCiphertextBytes, MaxCiphertextBytes)
			zeroBytes(s)
			if err != nil {
				return fmt.Errorf("payload.ciphertext: %v", err)
			}
			zeroBytes(a.Payload.Ciphertext)
			a.Payload.Ciphertext = dec
		default:
			return errors.New("unknown field in payload")
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("payload: %v", err)
	}
	if !seen.nonce || !seen.ciphertext {
		return errors.New("payload: missing required field")
	}
	return nil
}

func (p *parser) parseMemberShare(a *Artifact) error {
	var seen struct{ salt, nonce, wrapped bool }
	err := p.parseObject(func(key []byte) error {
		switch {
		case bytesEqualString(key, "salt"):
			if seen.salt {
				return errors.New("duplicate field member_share.salt")
			}
			seen.salt = true
			s, err := p.parseStringValue()
			if err != nil {
				return fmt.Errorf("member_share.salt: %v", err)
			}
			dec, err := decodeBase64URLStrict(s, SaltBytes, SaltBytes)
			zeroBytes(s)
			if err != nil {
				return fmt.Errorf("member_share.salt: %v", err)
			}
			copy(a.MemberShare.Salt[:], dec)
			zeroBytes(dec)
		case bytesEqualString(key, "nonce"):
			if seen.nonce {
				return errors.New("duplicate field member_share.nonce")
			}
			seen.nonce = true
			s, err := p.parseStringValue()
			if err != nil {
				return fmt.Errorf("member_share.nonce: %v", err)
			}
			dec, err := decodeBase64URLStrict(s, NonceBytes, NonceBytes)
			zeroBytes(s)
			if err != nil {
				return fmt.Errorf("member_share.nonce: %v", err)
			}
			copy(a.MemberShare.Nonce[:], dec)
			zeroBytes(dec)
		case bytesEqualString(key, "wrapped"):
			if seen.wrapped {
				return errors.New("duplicate field member_share.wrapped")
			}
			seen.wrapped = true
			s, err := p.parseStringValue()
			if err != nil {
				return fmt.Errorf("member_share.wrapped: %v", err)
			}
			dec, err := decodeBase64URLStrict(s, WrappedShareBytes, WrappedShareBytes)
			zeroBytes(s)
			if err != nil {
				return fmt.Errorf("member_share.wrapped: %v", err)
			}
			copy(a.MemberShare.Wrapped[:], dec)
			zeroBytes(dec)
		default:
			return errors.New("unknown field in member_share")
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("member_share: %v", err)
	}
	if !seen.salt || !seen.nonce || !seen.wrapped {
		return errors.New("member_share: missing required field")
	}
	return nil
}

// parseObject parses a JSON object, calling handle for each decoded key with
// the parser positioned at the value. Duplicate/unknown/missing checks are the
// handler's responsibility.
func (p *parser) parseObject(handle func(key []byte) error) error {
	p.skipWS()
	if p.pos >= len(p.data) || p.data[p.pos] != '{' {
		return errors.New("expected object")
	}
	p.pos++
	p.skipWS()
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return nil
	}
	for {
		p.skipWS()
		key, err := p.parseString()
		if err != nil {
			return fmt.Errorf("invalid object key: %v", err)
		}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			zeroBytes(key)
			return errors.New("expected ':' after object key")
		}
		p.pos++
		herr := handle(key)
		zeroBytes(key)
		if herr != nil {
			return herr
		}
		p.skipWS()
		if p.pos >= len(p.data) {
			return errors.New("unterminated object")
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
			continue
		case '}':
			p.pos++
			return nil
		default:
			return errors.New("expected ',' or '}' in object")
		}
	}
}

func (p *parser) parseStringValue() ([]byte, error) {
	p.skipWS()
	return p.parseString()
}

func (p *parser) parseString() ([]byte, error) {
	if p.pos >= len(p.data) || p.data[p.pos] != '"' {
		return nil, errors.New("expected string")
	}
	p.pos++
	out := make([]byte, 0, 32)
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		if c == '"' {
			p.pos++
			return out, nil
		}
		if c < 0x20 {
			zeroBytes(out)
			return nil, errors.New("unescaped control character in string")
		}
		if c != '\\' {
			out = append(out, c)
			p.pos++
			continue
		}
		p.pos++
		if p.pos >= len(p.data) {
			zeroBytes(out)
			return nil, errors.New("unterminated escape")
		}
		esc := p.data[p.pos]
		p.pos++
		switch esc {
		case '"', '\\', '/':
			out = append(out, esc)
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			r, err := p.parseHex4()
			if err != nil {
				zeroBytes(out)
				return nil, err
			}
			if r >= 0xD800 && r <= 0xDBFF {
				if p.pos+2 > len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
					zeroBytes(out)
					return nil, errors.New("unpaired high surrogate")
				}
				p.pos += 2
				r2, err := p.parseHex4()
				if err != nil {
					zeroBytes(out)
					return nil, err
				}
				if r2 < 0xDC00 || r2 > 0xDFFF {
					zeroBytes(out)
					return nil, errors.New("invalid surrogate pair")
				}
				cp := rune(0x10000 + (r-0xD800)*0x400 + (r2 - 0xDC00))
				out = utf8.AppendRune(out, cp)
			} else if r >= 0xDC00 && r <= 0xDFFF {
				zeroBytes(out)
				return nil, errors.New("unpaired low surrogate")
			} else {
				out = utf8.AppendRune(out, r)
			}
		default:
			zeroBytes(out)
			return nil, errors.New("invalid escape sequence")
		}
	}
	zeroBytes(out)
	return nil, errors.New("unterminated string")
}

func (p *parser) parseHex4() (rune, error) {
	if p.pos+4 > len(p.data) {
		return 0, errors.New("truncated unicode escape")
	}
	var r rune
	for i := 0; i < 4; i++ {
		c := p.data[p.pos+i]
		var v rune
		switch {
		case c >= '0' && c <= '9':
			v = rune(c - '0')
		case c >= 'a' && c <= 'f':
			v = rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v = rune(c-'A') + 10
		default:
			return 0, errors.New("invalid unicode escape")
		}
		r = r*16 + v
	}
	p.pos += 4
	return r, nil
}

func (p *parser) parseUint64Value() (uint64, error) {
	p.skipWS()
	if p.pos >= len(p.data) {
		return 0, errors.New("expected integer")
	}
	c := p.data[p.pos]
	if c < '0' || c > '9' {
		return 0, errors.New("expected unsigned integer")
	}
	first := c
	var n uint64
	digits := 0
	overflow := false
	for p.pos < len(p.data) {
		c = p.data[p.pos]
		if c < '0' || c > '9' {
			break
		}
		d := uint64(c - '0')
		if !overflow {
			if n > (^uint64(0)-d)/10 {
				overflow = true
			} else {
				n = n*10 + d
			}
		}
		digits++
		p.pos++
	}
	if first == '0' && digits > 1 {
		return 0, errors.New("integer has leading zero")
	}
	if overflow {
		return 0, errors.New("integer overflows uint64")
	}
	if p.pos < len(p.data) {
		c = p.data[p.pos]
		if c == '.' || c == 'e' || c == 'E' {
			return 0, errors.New("integer must not have fraction or exponent")
		}
	}
	return n, nil
}

func decodeBase64URLStrict(s []byte, minLen, maxLen int) ([]byte, error) {
	for _, c := range s {
		if c == '=' {
			return nil, errors.New("base64url padding is not allowed")
		}
		if !(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' && c != '_' {
			return nil, errors.New("invalid base64url character")
		}
	}
	if len(s)%4 == 1 {
		return nil, errors.New("invalid base64url length")
	}
	enc := base64.RawURLEncoding.Strict()
	dst := make([]byte, enc.DecodedLen(len(s)))
	n, err := enc.Decode(dst, s)
	if err != nil {
		zeroBytes(dst)
		return nil, errors.New("invalid base64url encoding")
	}
	dst = dst[:n]
	canon := make([]byte, enc.EncodedLen(n))
	enc.Encode(canon, dst)
	canonical := bytes.Equal(canon, s)
	zeroBytes(canon)
	if !canonical {
		zeroBytes(dst)
		return nil, errors.New("non-canonical base64url encoding")
	}
	if n < minLen || n > maxLen {
		zeroBytes(dst)
		return nil, fmt.Errorf("decoded length %d outside expected range", n)
	}
	return dst, nil
}

func bytesEqualString(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := 0; i < len(b); i++ {
		if b[i] != s[i] {
			return false
		}
	}
	return true
}
