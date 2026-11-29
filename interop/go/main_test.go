package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/cloudflare/circl/blindsign/blindrsa/partiallyblindrsa"
	"github.com/cloudflare/pat-go/util"
	pp "go.vitalvas.com/kasper/privacypass"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestPublicIdentityLocalTransport(t *testing.T) {
	b, err := os.ReadFile("../../common/test-fixtures/privacy-pass/rfc9578-a2.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Vectors []struct {
			Key string `json:"pkI"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	spki, err := hex.DecodeString(fixture.Vectors[0].Key)
	if err != nil {
		t.Fatal(err)
	}
	c := &pp.TokenChallenge{TokenType: 2, IssuerName: "issuer.test", OriginInfo: "origin.test", RedemptionContext: make([]byte, 32)}
	cb, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var issued atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/private-token-issuer-directory":
			fmt.Fprintf(w, `{"issuer-request-uri":"https://issuer.test/private-token/issue","token-keys":[{"token-type":2,"token-key":%q}]}`, base64.URLEncoding.EncodeToString(spki))
		case "/private-token/protected":
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`PrivateToken challenge="%s", token-key="%s", max-age=60`, base64.URLEncoding.EncodeToString(cb), base64.URLEncoding.EncodeToString(spki)))
			w.WriteHeader(401)
		case "/private-token/issue":
			issued.Store(true)
			// Return an error so that the test stops after proving that issuance uses loopback.
			w.WriteHeader(400)
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	invitation := filepath.Join(t.TempDir(), "invitation")
	if err := os.WriteFile(invitation, []byte("test-admission"), 0600); err != nil {
		t.Fatal(err)
	}
	err = client(server.URL, server.URL, invitation)
	if !issued.Load() || err == nil || err.Error() != "issuance response" {
		t.Fatalf("local issuance not reached: %v", err)
	}
}

func TestRFCVectors(t *testing.T) {
	b, e := os.ReadFile("../../common/test-fixtures/privacy-pass/rfc9578-a2.json")
	if e != nil {
		t.Fatal(e)
	}
	var fixture struct {
		Vectors []map[string]json.RawMessage `json:"vectors"`
	}
	if e = json.Unmarshal(b, &fixture); e != nil {
		t.Fatal(e)
	}
	for _, v := range fixture.Vectors {
		field := func(name string) []byte {
			var s string
			if e := json.Unmarshal(v[name], &s); e != nil {
				t.Fatal(e)
			}
			b, e := hex.DecodeString(s)
			if e != nil {
				t.Fatal(e)
			}
			return b
		}
		spki := field("pkI")
		if _, e := key(spki); e != nil {
			t.Fatal(e)
		}
		if _, e := key(append(append([]byte{}, spki...), 0)); e == nil {
			t.Fatal("accepted trailing SPKI")
		}
		cb := field("token_challenge")
		if _, e := challenge(cb); e != nil {
			t.Fatal(e)
		}
		if _, e := challenge(append(append([]byte{}, cb...), 0)); e == nil {
			t.Fatal("accepted trailing challenge")
		}
		for name, n := range map[string]int{"token_request": 259, "token_response": 256, "token": 354} {
			if len(field(name)) != n {
				t.Fatal(name, "length")
			}
		}
		tok, e := pp.UnmarshalToken(field("token"))
		if e != nil {
			t.Fatal(e)
		}
		out, e := tok.Marshal()
		if e != nil || !bytes.Equal(out, field("token")) {
			t.Fatal("token roundtrip")
		}
		dir := t.TempDir()
		for name, data := range map[string][]byte{"spki.der": spki, "challenge.bin": cb, "token.bin": out} {
			if e := os.WriteFile(filepath.Join(dir, name), data, 0600); e != nil {
				t.Fatal(e)
			}
		}
		if e := verify(dir); e != nil {
			t.Fatal(e)
		}
	}
}

func TestLoopbackOnly(t *testing.T) {
	for _, s := range []string{"http://localhost:80", "https://127.0.0.1", "http://192.0.2.1", "http://127.0.0.1/path", "http://user@127.0.0.1"} {
		if _, e := base(s); e == nil {
			t.Fatal("accepted endpoint")
		}
	}
	for _, s := range []string{"http://127.0.0.1:8080", "http://[::1]:8080"} {
		if _, e := base(s); e != nil {
			t.Fatal(e)
		}
	}
}

func TestDirectoryKeySelection(t *testing.T) {
	b, err := os.ReadFile("../../common/test-fixtures/privacy-pass/rfc9578-a2.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Vectors []struct {
			Key string `json:"pkI"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	current, err := hex.DecodeString(fixture.Vectors[0].Key)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	scheduled, err := util.MarshalTokenKeyPSSOID(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.URLEncoding.EncodeToString
	currentKey := directoryKey{Type: 2, Key: enc(current)}
	scheduledKey := func(notBefore string) directoryKey {
		k := directoryKey{Type: 2, Key: enc(scheduled)}
		if notBefore != "" {
			k.NotBefore = json.RawMessage(notBefore)
		}
		return k
	}
	const now = 1000
	for _, tc := range []struct {
		name  string
		keys  []directoryKey
		key   []byte
		valid bool
	}{
		{"current only", []directoryKey{currentKey}, current, true},
		{"future scheduled key is not usable", []directoryKey{scheduledKey("2000"), currentKey}, scheduled, false},
		{"current key with a future scheduled key", []directoryKey{scheduledKey("2000"), currentKey}, current, true},
		{"scheduled key usable at its time", []directoryKey{scheduledKey("1000"), currentKey}, scheduled, true},
		{"scheduled key usable after its time", []directoryKey{scheduledKey("500"), currentKey}, scheduled, true},
		{"string not-before", []directoryKey{scheduledKey(`"500"`), currentKey}, current, false},
		{"negative not-before", []directoryKey{scheduledKey("-1"), currentKey}, current, false},
		{"fractional not-before", []directoryKey{scheduledKey("1.5"), currentKey}, current, false},
		{"null not-before", []directoryKey{scheduledKey("null"), currentKey}, current, false},
		{"no keys", nil, current, false},
		{"three keys", []directoryKey{currentKey, currentKey, currentKey}, current, false},
		{"non-type-2 key", []directoryKey{{Type: 1, Key: enc(current)}}, current, false},
	} {
		err := usableKey(tc.keys, enc(tc.key), now)
		if (err == nil) != tc.valid {
			t.Fatalf("%s: got %v", tc.name, err)
		}
	}
	// Check the JSON decoding path too, because a `null` member must not be treated as absent.
	var nullEntry directoryKey
	if err := json.Unmarshal([]byte(`{"token-type":2,"token-key":"`+enc(scheduled)+`","not-before":null}`), &nullEntry); err != nil {
		t.Fatal(err)
	}
	if usableKey([]directoryKey{nullEntry, currentKey}, enc(current), now) == nil {
		t.Fatal("accepted null not-before")
	}
}

// metadataVector is the recorded type 0xDA7A exchange from interop/ts, decoded from hex.
type metadataVector struct {
	spki, challenge, extensions, request, token []byte
}

func loadMetadataVector(t *testing.T) metadataVector {
	t.Helper()
	b, err := os.ReadFile("../../common/test-fixtures/privacy-pass/public-metadata-03-privacypass-ts.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Exchange struct {
			TokenKey             string `json:"token_key"`
			TokenChallenge       string `json:"token_challenge"`
			Extensions           string `json:"extensions"`
			ExtendedTokenRequest string `json:"extended_token_request"`
			Token                string `json:"token"`
		} `json:"exchange"`
	}
	if err := json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	x := fixture.Exchange
	return metadataVector{
		spki:       fromHex(t, x.TokenKey),
		challenge:  fromHex(t, x.TokenChallenge),
		extensions: fromHex(t, x.Extensions),
		request:    fromHex(t, x.ExtendedTokenRequest),
		token:      fromHex(t, x.Token),
	}
}

func fromHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMetadataExtensionsEncoding(t *testing.T) {
	scopeBytes := encodeExtensions([]extension{{kind: scopeExtension, value: []byte("pool:7")}})
	if !bytes.Equal(scopeBytes, fromHex(t, "000afb010006706f6f6c3a37")) {
		t.Fatalf("scope-only encoding: %x", scopeBytes)
	}
	withExpiry := encodeExtensions([]extension{expirationEntry(86400), {kind: scopeExtension, value: []byte("pool:7")}})
	if !bytes.Equal(withExpiry, fromHex(t, "001e000100100000000000000e100000000000015180fb010006706f6f6c3a37")) {
		t.Fatalf("expiration encoding: %x", withExpiry)
	}
	entries, err := parseExtensions(withExpiry)
	if err != nil || len(entries) != 2 || entries[0].kind != expirationExtension || entries[1].kind != scopeExtension {
		t.Fatalf("parse: %v", err)
	}
	if err := scopeOnly(withExpiry, "pool:7"); err == nil {
		t.Fatal("accepted expiration entry as scope-only")
	}
	for _, bad := range [][]byte{
		append(append([]byte{}, scopeBytes...), 0),
		scopeBytes[:len(scopeBytes)-1],
		{0, 2},
	} {
		if _, err := parseExtensions(bad); err == nil {
			t.Fatalf("accepted malformed Extensions %x", bad)
		}
	}
}

func TestMetadataFixtureRequest(t *testing.T) {
	v := loadMetadataVector(t)
	if len(v.request) != 274 || !bytes.HasPrefix(v.request, []byte{0xda, 0x7a}) {
		t.Fatalf("request shape: %d bytes", len(v.request))
	}
	if !bytes.Equal(v.request[259:], v.extensions) {
		t.Fatal("trailing Extensions differ from the fixture")
	}
	if _, err := parseExtensions(v.request[259:]); err != nil {
		t.Fatal(err)
	}
	if err := scopeOnly(v.extensions, "ballot:42"); err != nil {
		t.Fatal(err)
	}
	keyID := sha256.Sum256(v.spki)
	if v.request[2] != keyID[31] {
		t.Fatal("truncated key ID")
	}
}

func TestMetadataFixtureToken(t *testing.T) {
	v := loadMetadataVector(t)
	if len(v.token) != 354 {
		t.Fatalf("token length %d", len(v.token))
	}
	pk, err := key(v.spki)
	if err != nil {
		t.Fatal(err)
	}
	input, signature := v.token[:98], v.token[98:]
	challengeDigest := sha256.Sum256(v.challenge)
	keyID := sha256.Sum256(v.spki)
	if !bytes.Equal(input[:2], []byte{0xda, 0x7a}) || !bytes.Equal(input[34:66], challengeDigest[:]) || !bytes.Equal(input[66:], keyID[:]) {
		t.Fatal("token input binding")
	}
	verifier := partiallyblindrsa.NewVerifier(pk, crypto.SHA384)
	if err := verifier.Verify(input, v.extensions, signature); err != nil {
		t.Fatalf("fixture token rejected: %v", err)
	}
	other := encodeExtensions([]extension{{kind: scopeExtension, value: []byte("ballot:43")}})
	if verifier.Verify(input, other, signature) == nil {
		t.Fatal("token accepted with ballot:43 Extensions")
	}
}

func TestMetadataChallengeAndHeader(t *testing.T) {
	v := loadMetadataVector(t)
	issuer, origin, redemption, err := metadataChallenge(v.challenge)
	if err != nil || issuer != "issuer.example" || origin != "origin.example" || len(redemption) != 32 {
		t.Fatalf("challenge fields: %v", err)
	}
	for _, bad := range [][]byte{
		v.challenge[:len(v.challenge)-1],
		append(append([]byte{}, v.challenge...), 0),
		append([]byte{0, 2}, v.challenge[2:]...),
	} {
		if _, _, _, err := metadataChallenge(bad); err == nil {
			t.Fatalf("accepted malformed challenge %x", bad)
		}
	}
	enc := base64.URLEncoding.EncodeToString
	full := fmt.Sprintf(`PrivateToken challenge="%s", token-key="%s", extensions="%s", max-age=60`, enc(v.challenge), enc(v.spki), enc(v.extensions))
	c, s, x, err := parseMetadataHeader(full)
	if err != nil || !bytes.Equal(c, v.challenge) || !bytes.Equal(s, v.spki) || !bytes.Equal(x, v.extensions) {
		t.Fatalf("header parse: %v", err)
	}
	reordered := fmt.Sprintf(`PrivateToken extensions="%s", token-key="%s", challenge="%s"`, enc(v.extensions), enc(v.spki), enc(v.challenge))
	if _, _, _, err := parseMetadataHeader(reordered); err != nil {
		t.Fatalf("reordered header: %v", err)
	}
	missing := fmt.Sprintf(`PrivateToken challenge="%s", token-key="%s", max-age=60`, enc(v.challenge), enc(v.spki))
	for _, bad := range []string{
		missing,
		fmt.Sprintf(`PrivateToken challenge="%s", token-key="%s", extensions="%s", extensions="%s"`, enc(v.challenge), enc(v.spki), enc(v.extensions), enc(v.extensions)),
		fmt.Sprintf(`PrivateToken challenge=%s, token-key="%s", extensions="%s"`, enc(v.challenge), enc(v.spki), enc(v.extensions)),
		fmt.Sprintf(`PrivateToken challenge="%s", token-key="%s", extensions="%s", cost=1`, enc(v.challenge), enc(v.spki), enc(v.extensions)),
		fmt.Sprintf(`Bearer challenge="%s", token-key="%s", extensions="%s"`, enc(v.challenge), enc(v.spki), enc(v.extensions)),
	} {
		if _, _, _, err := parseMetadataHeader(bad); err == nil {
			t.Fatalf("accepted header %q", bad)
		}
	}
	// A header whose challenge is malformed parses, but the challenge check rejects it.
	truncated := fmt.Sprintf(`PrivateToken challenge="%s", token-key="%s", extensions="%s"`, enc(v.challenge[:10]), enc(v.spki), enc(v.extensions))
	challenge, _, _, err := parseMetadataHeader(truncated)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := metadataChallenge(challenge); err == nil {
		t.Fatal("accepted truncated challenge")
	}
}

func TestMetadataKeySelection(t *testing.T) {
	v := loadMetadataVector(t)
	b, err := os.ReadFile("../../common/test-fixtures/privacy-pass/rfc9578-a2.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Vectors []struct {
			Key string `json:"pkI"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	typeTwo := fromHex(t, fixture.Vectors[0].Key)
	enc := base64.URLEncoding.EncodeToString
	current := directoryKey{Type: 2, Key: enc(typeTwo)}
	metadataKey := directoryKey{Type: metadataTokenType, Key: enc(v.spki)}
	if err := usableMetadataKey([]directoryKey{current, metadataKey}, enc(v.spki), 1000); err != nil {
		t.Fatalf("usable metadata key rejected: %v", err)
	}
	if usableMetadataKey([]directoryKey{current, metadataKey}, enc(typeTwo), 1000) == nil {
		t.Fatal("type-2 key accepted as a metadata key")
	}
	future := metadataKey
	future.NotBefore = json.RawMessage("2000")
	if usableMetadataKey([]directoryKey{future, current}, enc(v.spki), 1000) == nil {
		t.Fatal("future metadata key accepted")
	}
	if usableMetadataKey([]directoryKey{current}, enc(v.spki), 1000) == nil {
		t.Fatal("directory without a metadata key accepted")
	}
}
