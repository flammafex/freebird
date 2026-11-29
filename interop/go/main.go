// This program checks interoperability with an independent implementation of RFC 9577 and RFC 9578.
// It limits diagnostic output to avoid exposing credentials.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/cloudflare/circl/blindsign/blindrsa/partiallyblindrsa"
	"github.com/cloudflare/pat-go/tokens/type2"
	"github.com/cloudflare/pat-go/util"
	pp "go.vitalvas.com/kasper/privacypass"
)

func key(b []byte) (*rsa.PublicKey, error) {
	if len(b) < 256 || len(b) > 1024 {
		return nil, errors.New("SPKI length")
	}
	p, e := util.UnmarshalTokenKey(b)
	if e != nil {
		return nil, errors.New("SPKI parse")
	}
	canonical, e := util.MarshalTokenKeyPSSOID(p)
	if e != nil || !bytes.Equal(b, canonical) {
		return nil, errors.New("noncanonical SPKI")
	}
	other, e := pp.MarshalPublicKey(p)
	if e != nil || !bytes.Equal(b, other) {
		return nil, errors.New("Kasper SPKI mismatch")
	}
	id, e := pp.TokenKeyID(p)
	want := sha256.Sum256(b)
	if e != nil || !bytes.Equal(id, want[:]) {
		return nil, errors.New("key ID mismatch")
	}
	return p, nil
}
func challenge(b []byte) (*pp.TokenChallenge, error) {
	c, e := pp.UnmarshalTokenChallenge(b)
	if e != nil {
		return nil, errors.New("challenge parse")
	}
	out, e := c.Marshal()
	if e != nil || !bytes.Equal(b, out) {
		return nil, errors.New("challenge roundtrip")
	}
	return c, nil
}
func readBounded(r io.Reader, n int64) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, n+1))
	if e != nil || int64(len(b)) > n {
		return nil, errors.New("bounded read failed")
	}
	return b, nil
}
func file(p string, n int64) ([]byte, error) {
	f, e := os.Open(p)
	if e != nil {
		return nil, errors.New("input file unavailable")
	}
	defer f.Close()
	return readBounded(f, n)
}
func verify(dir string) error {
	b, e := file(filepath.Join(dir, "spki.der"), 1024)
	if e != nil {
		return e
	}
	p, e := key(b)
	if e != nil {
		return e
	}
	cb, e := file(filepath.Join(dir, "challenge.bin"), 131104)
	if e != nil {
		return e
	}
	c, e := challenge(cb)
	if e != nil {
		return e
	}
	tb, e := file(filepath.Join(dir, "token.bin"), 354)
	if e != nil {
		return e
	}
	if len(tb) != 354 {
		return errors.New("token length")
	}
	t, e := pp.UnmarshalToken(tb)
	if e != nil {
		return errors.New("token parse")
	}
	cache := pp.NewMemoryNonceCache()
	if e = pp.VerifyToken(context.Background(), p, c, t, cache, 0); e != nil {
		return errors.New("Kasper verification failed")
	}
	if !errors.Is(pp.VerifyToken(context.Background(), p, c, t, cache, 0), pp.ErrReplay) {
		return errors.New("replay accepted")
	}
	wrong := *c
	wrong.OriginInfo += ".wrong"
	if !errors.Is(pp.VerifyToken(context.Background(), p, &wrong, t, pp.NewMemoryNonceCache(), 0), pp.ErrChallengeMismatch) {
		return errors.New("challenge mismatch accepted")
	}
	id := sha256.Sum256(b)
	fmt.Printf("key_id=%x verify=ok replay=rejected wrong_challenge=rejected\n", id)
	return nil
}
func base(s string) (*url.URL, error) {
	u, e := url.Parse(s)
	if e != nil {
		return nil, errors.New("invalid endpoint")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "http" || ip == nil || !ip.IsLoopback() || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("numeric loopback HTTP required")
	}
	u.Path = ""
	return u, nil
}

var authPattern = regexp.MustCompile(`^PrivateToken challenge="([A-Za-z0-9_=-]+)", token-key="([A-Za-z0-9_=-]+)", max-age=([0-9]+)$`)

type directoryKey struct {
	Type      int             `json:"token-type"`
	Key       string          `json:"token-key"`
	NotBefore json.RawMessage `json:"not-before"`
}

var notBeforePattern = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

// RFC 9578 Section 4: the directory lists at most one scheduled key with `not-before`, then the current key.
// Accept one or two type-2 keys and require the challenge key to be one that is usable at now (Unix seconds).
func usableKey(keys []directoryKey, challengeKey string, now int64) error {
	if len(keys) < 1 || len(keys) > 2 {
		return errors.New("directory keys")
	}
	for _, k := range keys {
		if k.Type != 2 {
			return errors.New("directory keys")
		}
	}
	return usableAmong(keys, challengeKey, now)
}

// Public metadata (type 0xDA7A) directories list type-2 keys and 0xDA7A keys, four at most, and
// at most two keys of the metadata type. The Origin's key must be a usable metadata key.
const metadataTokenType = 55930

func usableMetadataKey(keys []directoryKey, challengeKey string, now int64) error {
	if len(keys) < 1 || len(keys) > 4 {
		return errors.New("directory keys")
	}
	var typed []directoryKey
	for _, k := range keys {
		switch k.Type {
		case 2:
		case metadataTokenType:
			typed = append(typed, k)
		default:
			return errors.New("directory keys")
		}
	}
	if len(typed) < 1 || len(typed) > 2 {
		return errors.New("directory keys")
	}
	return usableAmong(typed, challengeKey, now)
}

// usableAmong applies the not-before rule to keys of one token type.
func usableAmong(keys []directoryKey, challengeKey string, now int64) error {
	found := false
	for _, k := range keys {
		b, e := decode(k.Key)
		if e != nil {
			return e
		}
		if _, e := key(b); e != nil {
			return e
		}
		if len(k.NotBefore) > 0 {
			if !notBeforePattern.Match(k.NotBefore) {
				return errors.New("directory not-before")
			}
			t, e := strconv.ParseInt(string(k.NotBefore), 10, 64)
			if e != nil {
				return errors.New("directory not-before")
			}
			if t > now {
				continue
			}
		}
		found = found || k.Key == challengeKey
	}
	if !found {
		return errors.New("directory key mismatch")
	}
	return nil
}

func decode(s string) ([]byte, error) {
	b, e := base64.URLEncoding.Strict().DecodeString(s)
	if e != nil || base64.URLEncoding.EncodeToString(b) != s {
		return nil, errors.New("noncanonical base64url")
	}
	return b, nil
}
func client(issuer, origin, invitation string) error {
	i, e := base(issuer)
	if e != nil {
		return e
	}
	o, e := base(origin)
	if e != nil {
		return e
	}
	admission, e := file(invitation, 8192)
	if e != nil {
		return e
	}
	admission = bytes.TrimSpace(admission)
	if len(admission) == 0 || bytes.ContainsAny(admission, "\r\n") {
		return errors.New("invalid invitation")
	}
	get, closeIdle := newFetch()
	defer closeIdle()
	status, _, db, e := get("GET", i.String()+"/.well-known/private-token-issuer-directory", nil, nil)
	if e != nil {
		return e
	}
	if status != 200 {
		return errors.New("directory status")
	}
	var d struct {
		URI  string         `json:"issuer-request-uri"`
		Keys []directoryKey `json:"token-keys"`
	}
	if json.Unmarshal(db, &d) != nil || d.URI != "https://issuer.test/private-token/issue" {
		return errors.New("directory identity")
	}
	status, headers, _, e := get("GET", o.String()+"/private-token/protected", nil, nil)
	if e != nil {
		return e
	}
	values := headers.Values("WWW-Authenticate")
	if status != 401 || len(values) != 1 {
		return errors.New("origin challenge status")
	}
	m := authPattern.FindStringSubmatch(values[0])
	if m == nil {
		return errors.New("challenge header")
	}
	cb, e := decode(m[1])
	if e != nil {
		return e
	}
	spki, e := decode(m[2])
	if e != nil {
		return e
	}
	if e := usableKey(d.Keys, m[2], time.Now().Unix()); e != nil {
		return e
	}
	p, e := key(spki)
	if e != nil {
		return e
	}
	c, e := challenge(cb)
	if e != nil {
		return e
	}
	if c.IssuerName != "issuer.test" || c.OriginInfo != "origin.test" || len(c.RedemptionContext) != 32 {
		return errors.New("challenge identity")
	}
	nonce := make([]byte, 32)
	if _, e = rand.Read(nonce); e != nil {
		return errors.New("randomness failed")
	}
	id := sha256.Sum256(spki)
	state, e := type2.NewBasicPublicClient().CreateTokenRequest(cb, nonce, id[:], p)
	if e != nil {
		return errors.New("request creation")
	}
	request := state.Request().Marshal()
	if len(request) != 259 {
		return errors.New("request length")
	}
	// Send the request to the validated loopback address to keep issuance local.
	status, _, response, e := get("POST", i.String()+"/private-token/issue", request, map[string]string{"Freebird-Admission": string(admission), "Content-Type": "application/private-token-request"})
	if e != nil {
		return e
	}
	if status != 200 || len(response) != 256 {
		return errors.New("issuance response")
	}
	token, e := state.FinalizeToken(response)
	if e != nil {
		return errors.New("finalization")
	}
	wire := token.Marshal()
	if len(wire) != 354 {
		return errors.New("token length")
	}
	auth := map[string]string{"Authorization": `PrivateToken token="` + base64.URLEncoding.EncodeToString(wire) + `"`}
	status, _, _, e = get("GET", o.String()+"/private-token/protected", nil, auth)
	if e != nil {
		return e
	}
	if status != 200 {
		return errors.New("redemption failed")
	}
	status, _, _, e = get("GET", o.String()+"/private-token/protected", nil, auth)
	if e != nil {
		return e
	}
	if status != 401 {
		return errors.New("replay accepted")
	}
	fmt.Printf("key_id=%x issuance=ok redemption=ok replay=rejected\n", id)
	return nil
}

// newFetch returns a bounded HTTP helper that never follows redirects and ignores proxy settings.
type fetch func(method, endpoint string, body []byte, headers map[string]string) (int, http.Header, []byte, error)

func newFetch() (fetch, func()) {
	h := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func(method, endpoint string, body []byte, headers map[string]string) (int, http.Header, []byte, error) {
		req, e := http.NewRequest(method, endpoint, bytes.NewReader(body))
		if e != nil {
			return 0, nil, nil, errors.New("request construction")
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, e := h.Do(req)
		if e != nil {
			return 0, nil, nil, errors.New("HTTP request failed")
		}
		defer resp.Body.Close()
		b, e := readBounded(resp.Body, 65536)
		return resp.StatusCode, resp.Header, b, e
	}, h.CloseIdleConnections
}

// secretFile reads a bounded regular file that only its owner can read or write.
func secretFile(p string, n int64) ([]byte, error) {
	f, e := os.Open(p)
	if e != nil {
		return nil, errors.New("input file unavailable")
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return nil, errors.New("code file must be a regular 0600 file")
	}
	return readBounded(f, n)
}

// visible reports whether b contains only printable ASCII without spaces.
func visible(b []byte) bool {
	for _, c := range b {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

// Extension types from draft-ietf-privacypass-public-metadata-issuance-03 and Freebird's scope entry.
const (
	expirationExtension = 0x0001
	scopeExtension      = 0xfb01
)

type extension struct {
	kind  uint16
	value []byte
}

// parseExtensions reads a u16-prefixed Extensions list and rejects truncated or trailing bytes.
func parseExtensions(b []byte) ([]extension, error) {
	bad := errors.New("extensions")
	if len(b) < 2 || int(binary.BigEndian.Uint16(b)) != len(b)-2 {
		return nil, bad
	}
	var out []extension
	for rest := b[2:]; len(rest) > 0; {
		if len(rest) < 4 {
			return nil, bad
		}
		n := int(binary.BigEndian.Uint16(rest[2:4]))
		if len(rest) < 4+n {
			return nil, bad
		}
		out = append(out, extension{kind: binary.BigEndian.Uint16(rest), value: rest[4 : 4+n]})
		rest = rest[4+n:]
	}
	return out, nil
}

func encodeExtensions(entries []extension) []byte {
	var body []byte
	for _, e := range entries {
		body = binary.BigEndian.AppendUint16(body, e.kind)
		body = binary.BigEndian.AppendUint16(body, uint16(len(e.value)))
		body = append(body, e.value...)
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(body))), body...)
}

// scopeOnly requires the Origin's Extensions to be exactly one canonical Freebird scope entry.
func scopeOnly(raw []byte, scope string) error {
	entries, e := parseExtensions(raw)
	if e != nil || !bytes.Equal(encodeExtensions(entries), raw) {
		return errors.New("extensions")
	}
	if len(entries) != 1 || entries[0].kind != scopeExtension || string(entries[0].value) != scope {
		return errors.New("scope extension")
	}
	return nil
}

// expirationEntry is the Expiration extension: u64 precision (seconds) and u64 expiry (Unix seconds).
func expirationEntry(expires int64) extension {
	v := make([]byte, 16)
	binary.BigEndian.PutUint64(v, 3600)
	binary.BigEndian.PutUint64(v[8:], uint64(expires))
	return extension{kind: expirationExtension, value: v}
}

func validScope(s string) bool {
	return len(s) >= 1 && len(s) <= 128 && visible([]byte(s))
}

// metadataChallenge parses a 0xDA7A challenge: token_type, issuer_name, a one-byte
// redemption_context of 32 bytes, and origin_info. Every byte must be consumed.
func metadataChallenge(b []byte) (string, string, []byte, error) {
	bad := errors.New("metadata challenge")
	if len(b) < 2 || binary.BigEndian.Uint16(b) != metadataTokenType {
		return "", "", nil, bad
	}
	rest := b[2:]
	vector := func(width int) ([]byte, bool) {
		if len(rest) < width {
			return nil, false
		}
		n := 0
		for _, c := range rest[:width] {
			n = n<<8 | int(c)
		}
		rest = rest[width:]
		if len(rest) < n {
			return nil, false
		}
		out := rest[:n]
		rest = rest[n:]
		return out, true
	}
	issuerName, ok1 := vector(2)
	redemption, ok2 := vector(1)
	originInfo, ok3 := vector(2)
	if !ok1 || !ok2 || !ok3 || len(rest) != 0 || len(issuerName) == 0 || len(originInfo) == 0 || len(redemption) != 32 {
		return "", "", nil, bad
	}
	return string(issuerName), string(originInfo), redemption, nil
}

var metadataParam = regexp.MustCompile(`^([a-z-]+)=(?:"([A-Za-z0-9_=-]+)"|([0-9]+))$`)

// parseMetadataHeader reads challenge, token-key and extensions (all quoted base64url) plus an
// optional unquoted max-age, in any order. Missing or duplicate parameters are rejected.
func parseMetadataHeader(header string) ([]byte, []byte, []byte, error) {
	bad := errors.New("challenge header")
	rest, ok := strings.CutPrefix(header, "PrivateToken ")
	if !ok {
		return nil, nil, nil, bad
	}
	values := map[string]string{}
	for _, part := range strings.Split(rest, ",") {
		m := metadataParam.FindStringSubmatch(strings.TrimSpace(part))
		if m == nil {
			return nil, nil, nil, bad
		}
		name := m[1]
		if _, dup := values[name]; dup {
			return nil, nil, nil, bad
		}
		switch {
		case name == "max-age" && m[3] != "":
		case (name == "challenge" || name == "token-key" || name == "extensions") && m[2] != "":
		default:
			return nil, nil, nil, bad
		}
		values[name] = m[2] + m[3]
	}
	for _, name := range []string{"challenge", "token-key", "extensions"} {
		if values[name] == "" {
			return nil, nil, nil, bad
		}
	}
	challenge, e := decode(values["challenge"])
	if e != nil {
		return nil, nil, nil, e
	}
	spki, e := decode(values["token-key"])
	if e != nil {
		return nil, nil, nil, e
	}
	extensions, e := decode(values["extensions"])
	if e != nil {
		return nil, nil, nil, e
	}
	return challenge, spki, extensions, nil
}

// metadataIssue runs the type 0xDA7A flow against loopback HTTP. The code file is read only
// after its mode is checked, and the Origin requests send Freebird-Scope in place of nginx.
// Output never includes the code or any token.
func metadataIssue(issuer, originURL, codeFile, scope string, expires int64, fixed bool) error {
	i, e := base(issuer)
	if e != nil {
		return e
	}
	if !validScope(scope) {
		return errors.New("scope")
	}
	if fixed && (expires <= time.Now().Unix() || expires%3600 != 0) {
		return errors.New("expiry")
	}
	target, e := url.Parse(originURL)
	if e != nil || target.Scheme != "http" || target.User != nil || target.Fragment != "" || target.RawQuery != "" || target.Opaque != "" {
		return errors.New("invalid Origin URL")
	}
	if _, e := base(target.Scheme + "://" + target.Host); e != nil {
		return e
	}
	origin := target.String()
	code, e := secretFile(codeFile, 8192)
	if e != nil {
		return e
	}
	code = bytes.TrimSpace(code)
	if len(code) == 0 || len(code) > 4096 || !visible(code) {
		return errors.New("invalid code")
	}
	get, closeIdle := newFetch()
	defer closeIdle()
	status, _, db, e := get("GET", i.String()+"/.well-known/private-token-issuer-directory", nil, nil)
	if e != nil {
		return e
	}
	if status != 200 {
		return errors.New("directory status")
	}
	var d struct {
		URI  string         `json:"issuer-request-uri"`
		Keys []directoryKey `json:"token-keys"`
	}
	if json.Unmarshal(db, &d) != nil {
		return errors.New("directory identity")
	}
	originHeaders := map[string]string{"Freebird-Scope": scope}
	challengeHeader := func() (string, error) {
		status, headers, _, e := get("GET", origin, nil, originHeaders)
		if e != nil {
			return "", e
		}
		values := headers.Values("WWW-Authenticate")
		if status != 401 || len(values) != 1 {
			return "", errors.New("origin challenge status")
		}
		return values[0], nil
	}
	header, e := challengeHeader()
	if e != nil {
		return e
	}
	challenge, spki, extensions, e := parseMetadataHeader(header)
	if e != nil {
		return e
	}
	issuerName, originInfo, redemption, e := metadataChallenge(challenge)
	if e != nil {
		return e
	}
	if originInfo != "origin.test" || len(redemption) != 32 {
		return errors.New("challenge identity")
	}
	if d.URI != "https://"+issuerName+"/private-token/issue" {
		return errors.New("directory identity")
	}
	if e := usableMetadataKey(d.Keys, base64.URLEncoding.EncodeToString(spki), time.Now().Unix()); e != nil {
		return e
	}
	p, e := key(spki)
	if e != nil {
		return e
	}
	if e := scopeOnly(extensions, scope); e != nil {
		return e
	}
	if fixed {
		again, e := challengeHeader()
		if e != nil {
			return e
		}
		if again != header {
			return errors.New("fixed challenge changed")
		}
		fmt.Println("Go public metadata: fixed challenge ok")
		extensions = encodeExtensions([]extension{expirationEntry(expires), {kind: scopeExtension, value: []byte(scope)}})
	}
	nonce := make([]byte, 32)
	if _, e := rand.Read(nonce); e != nil {
		return errors.New("randomness failed")
	}
	challengeDigest := sha256.Sum256(challenge)
	keyID := sha256.Sum256(spki)
	input := append([]byte{0xda, 0x7a}, nonce...)
	input = append(input, challengeDigest[:]...)
	input = append(input, keyID[:]...)
	// RSAPBSSA-SHA384-PSS-Deterministic from draft-irtf-cfrg-partially-blind-rsa-02.
	verifier := partiallyblindrsa.NewVerifier(p, crypto.SHA384)
	blinded, state, e := verifier.Blind(rand.Reader, input, extensions)
	if e != nil || len(blinded) != 256 {
		return errors.New("blinding")
	}
	request := append([]byte{0xda, 0x7a, keyID[31]}, blinded...)
	request = append(request, extensions...)
	status, _, response, e := get("POST", i.String()+"/private-token/issue", request, map[string]string{"Freebird-Admission": string(code), "Content-Type": "application/private-token-request"})
	if e != nil {
		return e
	}
	if status != 200 || len(response) != 256 {
		return errors.New("issuance response")
	}
	// The Verifier interface names Verify's parameters (message, signature, metadata), but the
	// implementation takes (message, metadata, signature), so the metadata comes second here.
	signature, e := state.Finalize(response)
	if e != nil || verifier.Verify(input, extensions, signature) != nil {
		return errors.New("finalization")
	}
	fmt.Println("Go public metadata: issuance 200; finalization ok")
	wire := append(append([]byte{}, input...), signature...)
	if len(wire) != 354 {
		return errors.New("token length")
	}
	auth := map[string]string{"Freebird-Scope": scope, "Authorization": `PrivateToken token="` + base64.URLEncoding.EncodeToString(wire) + `", extensions="` + base64.URLEncoding.EncodeToString(extensions) + `"`}
	status, _, _, e = get("GET", origin, nil, auth)
	if e != nil {
		return e
	}
	if status != 200 {
		return errors.New("redemption failed")
	}
	status, _, _, e = get("GET", origin, nil, auth)
	if e != nil {
		return e
	}
	if status != 401 {
		return errors.New("replay accepted")
	}
	fmt.Println("Go public metadata: redemption 200; replay 401")
	return nil
}

func main() {
	var e error
	switch {
	case len(os.Args) == 3 && os.Args[1] == "verify":
		e = verify(os.Args[2])
	case len(os.Args) == 5 && os.Args[1] == "client":
		e = client(os.Args[2], os.Args[3], os.Args[4])
	case (len(os.Args) == 6 || len(os.Args) == 7) && os.Args[1] == "metadata":
		var expires int64
		fixed := len(os.Args) == 7
		if fixed {
			expires, e = strconv.ParseInt(os.Args[6], 10, 64)
			if e != nil || strconv.FormatInt(expires, 10) != os.Args[6] {
				e = errors.New("expiry")
			}
		}
		if e == nil {
			e = metadataIssue(os.Args[2], os.Args[3], os.Args[4], os.Args[5], expires, fixed)
		}
	default:
		e = errors.New("usage: verify OUTPUT_DIR | client ISSUER_HTTP_BASE ORIGIN_HTTP_BASE INVITATION_FILE | metadata ISSUER_HTTP_BASE ORIGIN_URL CODE_FILE SCOPE [EXPIRES]")
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
