package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

func TestGoldenArtifactsParseMarshalSHA(t *testing.T) {
	tests := []struct {
		name string
		json string
		sha  string
		idx  int
		salt string
		sn   string
		wrap string
	}{
		{"artifact1", vecArtifact1JSON, vecArtifact1SHA, 1, vecSalt1Hex, vecShareNonce1Hex, vecWrapped1B64},
		{"artifact2", vecArtifact2JSON, vecArtifact2SHA, 2, vecSalt2Hex, vecShareNonce2Hex, vecWrapped2B64},
		{"artifact3", vecArtifact3JSON, vecArtifact3SHA, 3, vecSalt3Hex, vecShareNonce3Hex, vecWrapped3B64},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data := []byte(tc.json)
			a, err := ParseArtifact(data)
			if err != nil {
				t.Fatalf("ParseArtifact: %v", err)
			}
			if a.Format != FormatV1 || a.Generation != 1 || a.MemberIndex != tc.idx {
				t.Fatalf("unexpected artifact fields: %+v", a)
			}
			if !bytes.Equal(a.VaultID[:], mustHex(t, vecVaultIDHex)) {
				t.Fatalf("vault_id mismatch")
			}
			if !bytes.Equal(a.Payload.Nonce[:], mustHex(t, vecPayloadNonceHex)) {
				t.Fatalf("payload nonce mismatch")
			}
			if !bytes.Equal(a.Payload.Ciphertext, mustHex(t, vecPayloadCTHex)) {
				t.Fatalf("payload ciphertext mismatch")
			}
			if !bytes.Equal(a.MemberShare.Salt[:], mustHex(t, tc.salt)) {
				t.Fatalf("salt mismatch")
			}
			if !bytes.Equal(a.MemberShare.Nonce[:], mustHex(t, tc.sn)) {
				t.Fatalf("share nonce mismatch")
			}
			wantWrap, err := base64.RawURLEncoding.DecodeString(tc.wrap)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(a.MemberShare.Wrapped[:], wantWrap) {
				t.Fatalf("wrapped mismatch")
			}
			got, err := MarshalArtifact(a)
			if err != nil {
				t.Fatalf("MarshalArtifact: %v", err)
			}
			if string(got) != tc.json {
				t.Fatalf("marshal mismatch:\n got: %s\nwant: %s", got, tc.json)
			}
			sum := sha256.Sum256(got)
			if hex.EncodeToString(sum[:]) != tc.sha {
				t.Fatalf("sha256 mismatch: got %x want %s", sum, tc.sha)
			}
			// Re-parse round trip.
			a2, err := ParseArtifact(got)
			if err != nil {
				t.Fatalf("re-parse: %v", err)
			}
			got2, err := MarshalArtifact(a2)
			if err != nil || !bytes.Equal(got2, got) {
				t.Fatalf("round-trip mismatch: %v", err)
			}
		})
	}
}

func TestArtifactParserAcceptsValidAlternativeJSONForms(t *testing.T) {
	// Reordered fields, pretty whitespace, leading whitespace, and valid JSON
	// escapes should all be accepted.
	pretty := "  \n\t{\n  \"member_share\": {\n    \"wrapped\": \"" + vecWrapped1B64 + "\",\n    \"nonce\": \"MDEyMzQ1Njc4OTo7\",\n    \"salt\": \"ICEiIyQlJicoKSorLC0uLw\"\n  },\n  \"payload\": {\n    \"ciphertext\": \"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG\",\n    \"nonce\": \"EBESExQVFhcYGRob\"\n  },\n  \"member_index\": 1,\n  \"generation\": 1,\n  \"vault_id\": \"AAECAwQFBgcICQoLDA0ODw\",\n  \"format\": \"family-vault-member/v1\"\n}\n"
	// Trailing newline is deliberately stripped: strict parser rejects any
	// trailing bytes after the closing brace.
	pretty = strings.TrimSuffix(pretty, "\n")
	a, err := ParseArtifact([]byte(pretty))
	if err != nil {
		t.Fatalf("pretty/reordered artifact rejected: %v", err)
	}
	got, err := MarshalArtifact(a)
	if err != nil || string(got) != vecArtifact1JSON {
		t.Fatalf("pretty parse did not yield canonical artifact: %v", err)
	}

	escaped := strings.Replace(vecArtifact1JSON, `"format":"family-vault-member/v1"`, `"\u0066ormat":"family-vault-member\/v1"`, 1)
	if _, err := ParseArtifact([]byte(escaped)); err != nil {
		t.Fatalf("valid JSON escapes rejected: %v", err)
	}
}

func TestArtifactParserRejectsMalformed(t *testing.T) {
	base := vecArtifact1JSON
	replace := func(old, new string) []byte {
		if !strings.Contains(base, old) {
			t.Fatalf("test setup: %q not found in base", old)
		}
		return []byte(strings.Replace(base, old, new, 1))
	}

	longCT := base64.RawURLEncoding.EncodeToString(make([]byte, MaxCiphertextBytes+1))
	shortCT := base64.RawURLEncoding.EncodeToString(make([]byte, MinCiphertextBytes-1))
	tooLongCTJSON := []byte(fmt.Sprintf(`{"format":"family-vault-member/v1","vault_id":"AAECAwQFBgcICQoLDA0ODw","generation":1,"member_index":1,"payload":{"nonce":"EBESExQVFhcYGRob","ciphertext":"%s"},"member_share":{"salt":"ICEiIyQlJicoKSorLC0uLw","nonce":"MDEyMzQ1Njc4OTo7","wrapped":"%s"}}`, longCT, vecWrapped1B64))
	tooShortCTJSON := []byte(fmt.Sprintf(`{"format":"family-vault-member/v1","vault_id":"AAECAwQFBgcICQoLDA0ODw","generation":1,"member_index":1,"payload":{"nonce":"EBESExQVFhcYGRob","ciphertext":"%s"},"member_share":{"salt":"ICEiIyQlJicoKSorLC0uLw","nonce":"MDEyMzQ1Njc4OTo7","wrapped":"%s"}}`, shortCT, vecWrapped1B64))

	b64Short := func(n int) string {
		return base64.RawURLEncoding.EncodeToString(make([]byte, n))
	}
	b64Long := func(n int) string {
		return base64.RawURLEncoding.EncodeToString(make([]byte, n))
	}
	// Non-canonical base64: alter trailing bits of a 16-byte field (last char
	// 'w' -> 'x' changes unused padding bits).
	nonCanon := replace(`"vault_id":"AAECAwQFBgcICQoLDA0ODw"`, `"vault_id":"AAECAwQFBgcICQoLDA0ODx"`)
	// Standard base64 '-' -> '+' in ciphertext.
	stdAlphabet := replace(`ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG`, `ff+aVwvJMEwq4c5tFukRdsb7pnfbzLcG`)
	// Padding.
	padded := replace(`"vault_id":"AAECAwQFBgcICQoLDA0ODw"`, `"vault_id":"AAECAwQFBgcICQoLDA0ODw=="`)
	// Invalid UTF-8 and overlong / standalone bytes.
	invalidUTF8 := []byte(strings.Replace(base, "family-vault-member", "family\xff-vault-member", 1))
	invalidUTF8Out := append([]byte(" "), 0xff)
	invalidUTF8Out = append(invalidUTF8Out, []byte(base)...)

	cases := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"oversize", bytes.Repeat([]byte(" "), MaxArtifactBytes+1)},
		{"not object array", []byte("[]")},
		{"not object string", []byte(`"x"`)},
		{"not object null", []byte("null")},
		{"truncated", []byte(vecArtifact1JSON[:len(vecArtifact1JSON)-1])},
		{"trailing garbage", append([]byte(base), 'x')},
		{"trailing object", append([]byte(base), []byte("{}")...)},
		{"trailing newline", append([]byte(base), '\n')},
		{"trailing space", append([]byte(base), ' ')},
		{"trailing tab", append([]byte(base), '\t')},
		{"trailing nul", append([]byte(base), 0)},
		{"leading comma", []byte("," + base)},
		{"invalid utf8 value", invalidUTF8},
		{"invalid utf8 outside", invalidUTF8Out},
		{"duplicate top format", replace(`{"format":"family-vault-member/v1"`, `{"format":"family-vault-member/v1","format":"family-vault-member/v1"`)},
		{"duplicate top format escaped key", replace(`{"format":"family-vault-member/v1"`, `{"format":"family-vault-member/v1","\u0066ormat":"family-vault-member/v1"`)},
		{"duplicate top vault_id", replace(`"generation":1`, `"generation":1,"vault_id":"AAECAwQFBgcICQoLDA0ODw"`)},
		{"duplicate top generation", replace(`"generation":1`, `"generation":1,"generation":1`)},
		{"duplicate top member_index", replace(`"member_index":1`, `"member_index":1,"member_index":1`)},
		{"duplicate payload", replace(`"payload":{"nonce":"EBESExQVFhcYGRob","ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"}`, `"payload":{"nonce":"EBESExQVFhcYGRob","ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"},"payload":{"nonce":"EBESExQVFhcYGRob","ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"}`)},
		{"duplicate member_share", replace(`"member_share":{"salt":"ICEiIyQlJicoKSorLC0uLw","nonce":"MDEyMzQ1Njc4OTo7","wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"}`, `"member_share":{"salt":"ICEiIyQlJicoKSorLC0uLw","nonce":"MDEyMzQ1Njc4OTo7","wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"},"member_share":{"salt":"ICEiIyQlJicoKSorLC0uLw","nonce":"MDEyMzQ1Njc4OTo7","wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"}`)},
		{"duplicate payload nonce", replace(`"nonce":"EBESExQVFhcYGRob"`, `"nonce":"EBESExQVFhcYGRob","nonce":"EBESExQVFhcYGRob"`)},
		{"duplicate payload ciphertext", replace(`"ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`, `"ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG","ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`)},
		{"duplicate share nonce", replace(`"nonce":"MDEyMzQ1Njc4OTo7"`, `"nonce":"MDEyMzQ1Njc4OTo7","nonce":"MDEyMzQ1Njc4OTo7"`)},
		{"unknown top field", replace(`"generation":1`, `"extra":1,"generation":1`)},
		{"unknown payload field", replace(`"nonce":"EBESExQVFhcYGRob"`, `"extra":1,"nonce":"EBESExQVFhcYGRob"`)},
		{"unknown share field", replace(`"salt":"ICEiIyQlJicoKSorLC0uLw"`, `"kdf":1,"salt":"ICEiIyQlJicoKSorLC0uLw"`)},
		{"null format", replace(`"format":"family-vault-member/v1"`, `"format":null`)},
		{"null vault_id", replace(`"vault_id":"AAECAwQFBgcICQoLDA0ODw"`, `"vault_id":null`)},
		{"null generation", replace(`"generation":1`, `"generation":null`)},
		{"null member_index", replace(`"member_index":1`, `"member_index":null`)},
		{"null payload", replace(`"payload":{"nonce":"EBESExQVFhcYGRob","ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"}`, `"payload":null`)},
		{"null payload nonce", replace(`"nonce":"EBESExQVFhcYGRob"`, `"nonce":null`)},
		{"null payload ciphertext", replace(`"ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`, `"ciphertext":null`)},
		{"null member_share", replace(`"member_share":{"salt":"ICEiIyQlJicoKSorLC0uLw","nonce":"MDEyMzQ1Njc4OTo7","wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"}`, `"member_share":null`)},
		{"null salt", replace(`"salt":"ICEiIyQlJicoKSorLC0uLw"`, `"salt":null`)},
		{"null share nonce", replace(`"nonce":"MDEyMzQ1Njc4OTo7"`, `"nonce":null`)},
		{"null wrapped", replace(`"wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"`, `"wrapped":null`)},
		{"wrong type format number", replace(`"format":"family-vault-member/v1"`, `"format":1`)},
		{"wrong type vault_id number", replace(`"vault_id":"AAECAwQFBgcICQoLDA0ODw"`, `"vault_id":1`)},
		{"wrong type generation string", replace(`"generation":1`, `"generation":"1"`)},
		{"wrong type generation bool", replace(`"generation":1`, `"generation":true`)},
		{"wrong type member_index string", replace(`"member_index":1`, `"member_index":"1"`)},
		{"wrong type payload array", replace(`"payload":{"nonce":"EBESExQVFhcYGRob","ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"}`, `"payload":[]`)},
		{"wrong type nonce number", replace(`"nonce":"EBESExQVFhcYGRob"`, `"nonce":1`)},
		{"wrong type ciphertext array", replace(`"ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`, `"ciphertext":[]`)},
		{"wrong type salt bool", replace(`"salt":"ICEiIyQlJicoKSorLC0uLw"`, `"salt":false`)},
		{"wrong type wrapped object", replace(`"wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"`, `"wrapped":{}`)},
		{"missing format", replace(`"format":"family-vault-member/v1",`, ``)},
		{"missing vault_id", replace(`"vault_id":"AAECAwQFBgcICQoLDA0ODw",`, ``)},
		{"missing generation", replace(`"generation":1,`, ``)},
		{"missing member_index", replace(`"member_index":1,`, ``)},
		{"missing payload", replace(`"payload":{"nonce":"EBESExQVFhcYGRob","ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"},`, ``)},
		{"missing member_share", replace(`,"member_share":{"salt":"ICEiIyQlJicoKSorLC0uLw","nonce":"MDEyMzQ1Njc4OTo7","wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"}`, ``)},
		{"missing payload nonce", replace(`"nonce":"EBESExQVFhcYGRob",`, ``)},
		{"missing payload ciphertext", replace(`"ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`, ``)},
		{"missing salt", replace(`"salt":"ICEiIyQlJicoKSorLC0uLw",`, ``)},
		{"missing share nonce", replace(`"nonce":"MDEyMzQ1Njc4OTo7",`, ``)},
		{"missing wrapped", replace(`"wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"`, ``)},
		{"unsupported format v2", replace(`family-vault-member/v1`, `family-vault-member/v2`)},
		{"unsupported format empty", replace(`family-vault-member/v1`, ``)},
		{"generation zero", replace(`"generation":1`, `"generation":0`)},
		{"generation overflow", replace(`"generation":1`, `"generation":18446744073709551616`)},
		{"generation negative", replace(`"generation":1`, `"generation":-1`)},
		{"generation plus", replace(`"generation":1`, `"generation":+1`)},
		{"generation leading zero", replace(`"generation":1`, `"generation":01`)},
		{"generation double zero", replace(`"generation":1`, `"generation":00`)},
		{"generation fraction", replace(`"generation":1`, `"generation":1.0`)},
		{"generation exponent", replace(`"generation":1`, `"generation":1e0`)},
		{"generation exponent uppercase", replace(`"generation":1`, `"generation":1E0`)},
		{"member_index zero", replace(`"member_index":1`, `"member_index":0`)},
		{"member_index four", replace(`"member_index":1`, `"member_index":4`)},
		{"member_index negative", replace(`"member_index":1`, `"member_index":-1`)},
		{"member_index leading zero", replace(`"member_index":1`, `"member_index":01`)},
		{"member_index fraction", replace(`"member_index":1`, `"member_index":1.0`)},
		{"member_index exponent", replace(`"member_index":1`, `"member_index":1e0`)},
		{"member_index overflow", replace(`"member_index":1`, `"member_index":18446744073709551616`)},
		{"padded vault_id", padded},
		{"noncanonical vault_id", nonCanon},
		{"standard alphabet ciphertext", stdAlphabet},
		{"invalid base64 char", replace(`ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG`, `ff.aVwvJMEwq4c5tFukRdsb7pnfbzLcG`)},
		{"wrong vault_id length short", replace(`"vault_id":"AAECAwQFBgcICQoLDA0ODw"`, `"vault_id":"`+b64Short(15)+`"`)},
		{"wrong vault_id length long", replace(`"vault_id":"AAECAwQFBgcICQoLDA0ODw"`, `"vault_id":"`+b64Long(17)+`"`)},
		{"wrong payload nonce length short", replace(`"nonce":"EBESExQVFhcYGRob"`, `"nonce":"`+b64Short(11)+`"`)},
		{"wrong payload nonce length long", replace(`"nonce":"EBESExQVFhcYGRob"`, `"nonce":"`+b64Long(13)+`"`)},
		{"wrong salt length short", replace(`"salt":"ICEiIyQlJicoKSorLC0uLw"`, `"salt":"`+b64Short(15)+`"`)},
		{"wrong salt length long", replace(`"salt":"ICEiIyQlJicoKSorLC0uLw"`, `"salt":"`+b64Long(17)+`"`)},
		{"wrong share nonce length short", replace(`"nonce":"MDEyMzQ1Njc4OTo7"`, `"nonce":"`+b64Short(11)+`"`)},
		{"wrong share nonce length long", replace(`"nonce":"MDEyMzQ1Njc4OTo7"`, `"nonce":"`+b64Long(13)+`"`)},
		{"wrong wrapped length short", replace(`"wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"`, `"wrapped":"`+b64Short(48)+`"`)},
		{"wrong wrapped length long", replace(`"wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"`, `"wrapped":"`+b64Long(50)+`"`)},
		{"ciphertext too short", tooShortCTJSON},
		{"ciphertext too long", tooLongCTJSON},
		{"unescaped control in string", replace(`"format":"family-vault-member/v1"`, "\"format\":\"family-vault\x01\"/v1\"")},
		{"invalid escape", replace(`"format":"family-vault-member/v1"`, `"format":"family-vault-member\/v1\q"`)},
		{"bad surrogate", replace(`"format":"family-vault-member/v1"`, `"format":"\ud800"`)},
		{"trailing comma", replace(`"member_index":1,`, `"member_index":1,,`)},
		{"missing colon", replace(`"generation":1`, `"generation" 1`)},
		// Additional duplicate/escaped/nested/type/base64/trailing corpus.
		{"duplicate payload nonce escaped key", replace(`"nonce":"EBESExQVFhcYGRob"`, `"nonce":"EBESExQVFhcYGRob","\u006eonce":"EBESExQVFhcYGRob"`)},
		{"duplicate payload ciphertext escaped key", replace(`"ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`, `"ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG","\u0063iphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`)},
		{"duplicate share salt escaped key", replace(`"salt":"ICEiIyQlJicoKSorLC0uLw"`, `"salt":"ICEiIyQlJicoKSorLC0uLw","\u0073alt":"ICEiIyQlJicoKSorLC0uLw"`)},
		{"duplicate share wrapped escaped key", replace(`"wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"`, `"wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw","\u0077rapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"`)},
		{"unknown escaped field", replace(`"generation":1`, `"\u0065xtra":1,"generation":1`)},
		{"wrong type format bool", replace(`"format":"family-vault-member/v1"`, `"format":true`)},
		{"wrong type format object", replace(`"format":"family-vault-member/v1"`, `"format":{}`)},
		{"wrong type vault_id bool", replace(`"vault_id":"AAECAwQFBgcICQoLDA0ODw"`, `"vault_id":true`)},
		{"wrong type vault_id array", replace(`"vault_id":"AAECAwQFBgcICQoLDA0ODw"`, `"vault_id":[]`)},
		{"wrong type generation array", replace(`"generation":1`, `"generation":[]`)},
		{"wrong type member_index bool", replace(`"member_index":1`, `"member_index":true`)},
		{"wrong type member_index object", replace(`"member_index":1`, `"member_index":{}`)},
		{"wrong type payload string", replace(`"payload":{"nonce":"EBESExQVFhcYGRob","ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"}`, `"payload":"x"`)},
		{"wrong type payload number", replace(`"payload":{"nonce":"EBESExQVFhcYGRob","ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"}`, `"payload":1`)},
		{"wrong type nonce bool", replace(`"nonce":"EBESExQVFhcYGRob"`, `"nonce":false`)},
		{"wrong type nonce object", replace(`"nonce":"EBESExQVFhcYGRob"`, `"nonce":{}`)},
		{"wrong type ciphertext bool", replace(`"ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`, `"ciphertext":true`)},
		{"wrong type member_share string", replace(`"member_share":{"salt":"ICEiIyQlJicoKSorLC0uLw","nonce":"MDEyMzQ1Njc4OTo7","wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"}`, `"member_share":"x"`)},
		{"wrong type member_share array", replace(`"member_share":{"salt":"ICEiIyQlJicoKSorLC0uLw","nonce":"MDEyMzQ1Njc4OTo7","wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"}`, `"member_share":[]`)},
		{"wrong type salt number", replace(`"salt":"ICEiIyQlJicoKSorLC0uLw"`, `"salt":1`)},
		{"wrong type salt array", replace(`"salt":"ICEiIyQlJicoKSorLC0uLw"`, `"salt":[]`)},
		{"wrong type share nonce bool", replace(`"nonce":"MDEyMzQ1Njc4OTo7"`, `"nonce":true`)},
		{"wrong type share nonce object", replace(`"nonce":"MDEyMzQ1Njc4OTo7"`, `"nonce":{}`)},
		{"wrong type wrapped number", replace(`"wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"`, `"wrapped":1`)},
		{"wrong type wrapped array", replace(`"wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"`, `"wrapped":[]`)},
		{"padded payload nonce", replace(`"nonce":"EBESExQVFhcYGRob"`, `"nonce":"EBESExQVFhcYGRob=="`)},
		{"padded salt", replace(`"salt":"ICEiIyQlJicoKSorLC0uLw"`, `"salt":"ICEiIyQlJicoKSorLC0uLw=="`)},
		{"padded wrapped", replace(`"wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"`, `"wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw="`)},
		{"standard plus in wrapped", replace(`"wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"`, `"wrapped":"FKJs+eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"`)},
		{"standard slash in wrapped", replace(`"wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"`, `"wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG/Xze3muYaNsOS-Rw"`)},
		{"whitespace in base64", replace(`ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG`, `ff-aVwvJMEwq4c5tFukRdsb7pnfbzLc G`)},
		{"noncanonical salt trailing bits", replace(`"salt":"ICEiIyQlJicoKSorLC0uLw"`, `"salt":"ICEiIyQlJicoKSorLC0uLx"`)},
		{"noncanonical wrapped trailing bits", replace(`"wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"`, `"wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rx"`)},
		{"base64 length mod4 one", replace(`"vault_id":"AAECAwQFBgcICQoLDA0ODw"`, `"vault_id":"AAAAAAAAAAAAAAAAAAAAA"`)},
		{"empty vault_id", replace(`"vault_id":"AAECAwQFBgcICQoLDA0ODw"`, `"vault_id":""`)},
		{"empty payload nonce", replace(`"nonce":"EBESExQVFhcYGRob"`, `"nonce":""`)},
		{"empty ciphertext", replace(`"ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`, `"ciphertext":""`)},
		{"empty salt", replace(`"salt":"ICEiIyQlJicoKSorLC0uLw"`, `"salt":""`)},
		{"empty share nonce", replace(`"nonce":"MDEyMzQ1Njc4OTo7"`, `"nonce":""`)},
		{"empty wrapped", replace(`"wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"`, `"wrapped":""`)},
		{"trailing CR", append([]byte(base), '\r')},
		{"trailing vertical tab", append([]byte(base), '\v')},
		{"trailing form feed", append([]byte(base), '\f')},
		{"trailing comma", append([]byte(base), ',')},
		{"trailing two objects", append(append([]byte(base), []byte("{}")...), []byte("{}")...)},
		{"leading BOM", append([]byte{0xef, 0xbb, 0xbf}, []byte(base)...)},
		{"member_index max", replace(`"member_index":1`, `"member_index":18446744073709551615`)},
		{"member_index fraction nonzero", replace(`"member_index":1`, `"member_index":1.5`)},
		{"generation negative zero", replace(`"generation":1`, `"generation":-0`)},
		{"oversize trailing whitespace", append([]byte(base), bytes.Repeat([]byte(" "), MaxArtifactBytes-len(base)+1)...)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseArtifact(tc.data)
			if err == nil {
				t.Fatalf("ParseArtifact accepted malformed input (%s)", tc.name)
			}
			assertErrIs(t, err, ErrStructural)
		})
	}

	// Sanity: generation max is lexically valid but the member_share field in
	// that case is still valid structurally; ParseArtifact should accept it.
	if _, err := ParseArtifact(replace(`"generation":1`, `"generation":18446744073709551615`)); err != nil {
		t.Fatalf("generation max should parse: %v", err)
	}
}

func TestArtifactParserRejectsEveryTruncationPrefix(t *testing.T) {
	// Every proper prefix of a valid artifact (including every field/object
	// boundary) must reject with ErrStructural, never panic or accept.
	base := []byte(vecArtifact1JSON)
	for n := 0; n < len(base); n++ {
		if _, err := ParseArtifact(base[:n]); err == nil {
			t.Fatalf("ParseArtifact accepted truncated prefix of length %d", n)
		} else {
			assertErrIs(t, err, ErrStructural)
		}
	}
	// Nested-object and array of reordered fields also reject every prefix.
	pretty := []byte(" {\n\"member_share\":{\"salt\":\"ICEiIyQlJicoKSorLC0uLw\",\"nonce\":\"MDEyMzQ1Njc4OTo7\",\"wrapped\":\"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw\"},\"payload\":{\"nonce\":\"EBESExQVFhcYGRob\",\"ciphertext\":\"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG\"},\"format\":\"family-vault-member/v1\",\"vault_id\":\"AAECAwQFBgcICQoLDA0ODw\",\"generation\":1,\"member_index\":1}")
	for n := 0; n < len(pretty); n++ {
		if _, err := ParseArtifact(pretty[:n]); err == nil {
			t.Fatalf("reordered artifact accepted truncated prefix of length %d", n)
		} else {
			assertErrIs(t, err, ErrStructural)
		}
	}
}

func TestArtifactParseInputNonAliasing(t *testing.T) {
	in := []byte(vecArtifact1JSON)
	a, err := ParseArtifact(in)
	if err != nil {
		t.Fatal(err)
	}
	// Parser-owned decoded payload slice must not alias input JSON bytes.
	for i := range in {
		in[i] = 'X'
	}
	if !bytes.Equal(a.Payload.Ciphertext, mustHex(t, vecPayloadCTHex)) {
		t.Fatal("parsed artifact aliases input buffer")
	}
	if a.Format != FormatV1 || a.Generation != 1 || a.MemberIndex != 1 {
		t.Fatal("parsed scalar fields changed after input mutation")
	}
}

func TestKDFSuiteConstantsPinned(t *testing.T) {
	if ScryptN != 131072 || ScryptR != 8 || ScryptP != 1 || ScryptKeyLen != 32 {
		t.Fatalf("KDF constants changed: N=%d r=%d p=%d keyLen=%d", ScryptN, ScryptR, ScryptP, ScryptKeyLen)
	}
	if MaxArtifactBytes != 2097152 || MaxSecretBytes != 1048576 || MaxRawPassphraseBytes != 512 || MaxPassphraseBytes != 512 || MinPassphraseRunes != 14 {
		t.Fatal("v1 policy constants changed")
	}
	if FormatV1 != "family-vault-member/v1" {
		t.Fatal("format constant changed")
	}
}

func TestArtifactCiphertextBoundaries(t *testing.T) {
	makeArtifact := func(n int) []byte {
		a := Artifact{
			Format:      FormatV1,
			Generation:  1,
			MemberIndex: 1,
			Payload:     Payload{Ciphertext: make([]byte, n)},
		}
		for i := range a.VaultID {
			a.VaultID[i] = byte(i)
		}
		for i := range a.Payload.Nonce {
			a.Payload.Nonce[i] = byte(i)
		}
		for i := range a.MemberShare.Salt {
			a.MemberShare.Salt[i] = byte(i)
		}
		for i := range a.MemberShare.Nonce {
			a.MemberShare.Nonce[i] = byte(i)
		}
		for i := range a.MemberShare.Wrapped {
			a.MemberShare.Wrapped[i] = byte(i)
		}
		b, err := MarshalArtifact(a)
		if err != nil {
			t.Fatalf("MarshalArtifact len %d: %v", n, err)
		}
		return b
	}
	for _, n := range []int{MinCiphertextBytes, MaxCiphertextBytes} {
		data := makeArtifact(n)
		a, err := ParseArtifact(data)
		if err != nil {
			t.Fatalf("ParseArtifact ciphertext len %d: %v", n, err)
		}
		if len(a.Payload.Ciphertext) != n {
			t.Fatalf("ciphertext length %d != %d", len(a.Payload.Ciphertext), n)
		}
	}
	for _, n := range []int{0, MinCiphertextBytes - 1, MaxCiphertextBytes + 1} {
		a := Artifact{
			Format:      FormatV1,
			Generation:  1,
			MemberIndex: 1,
			Payload:     Payload{Ciphertext: make([]byte, n)},
		}
		if _, err := MarshalArtifact(a); err == nil {
			t.Fatalf("MarshalArtifact accepted ciphertext len %d", n)
		} else {
			assertErrIs(t, err, ErrStructural)
		}
	}
}

func TestMarshalArtifactValidation(t *testing.T) {
	good := Artifact{Format: FormatV1, Generation: 1, MemberIndex: 1, Payload: Payload{Ciphertext: make([]byte, MinCiphertextBytes)}}
	if _, err := MarshalArtifact(good); err != nil {
		t.Fatalf("valid artifact rejected: %v", err)
	}
	bad := []struct {
		name string
		mod  func(*Artifact)
	}{
		{"format empty", func(a *Artifact) { a.Format = "" }},
		{"format v2", func(a *Artifact) { a.Format = "family-vault-member/v2" }},
		{"generation zero", func(a *Artifact) { a.Generation = 0 }},
		{"index zero", func(a *Artifact) { a.MemberIndex = 0 }},
		{"index four", func(a *Artifact) { a.MemberIndex = 4 }},
		{"ciphertext short", func(a *Artifact) { a.Payload.Ciphertext = nil }},
		{"ciphertext long", func(a *Artifact) { a.Payload.Ciphertext = make([]byte, MaxCiphertextBytes+1) }},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			a := good
			tc.mod(&a)
			_, err := MarshalArtifact(a)
			assertErrIs(t, err, ErrStructural)
		})
	}
}
