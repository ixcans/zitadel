package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/zitadel/zitadel/internal/api/authz"
	"github.com/zitadel/zitadel/internal/cache/connector/noop"
	"github.com/zitadel/zitadel/internal/domain"
)

const openRegistrationTestIssuer = "https://auth.example.com"

func openRegistrationTestContext(enabled, unauthenticated bool, opts ...authz.MockContextInstanceOpts) context.Context {
	opts = append(opts, authz.WithMockDynamicClientRegistration(enabled, unauthenticated))
	return op.ContextWithIssuer(authz.NewMockContext("instance", "org", "", opts...), openRegistrationTestIssuer)
}

func registerOpen(t *testing.T, ctx context.Context, body string) (int, *clientRegistrationResponse, *registrationError) {
	t.Helper()
	rec := httptest.NewRecorder()
	// The server has no command or query side, so storing anything would panic.
	new(Server).dynamicClientRegistration(rec, httptest.NewRequest(http.MethodPost, "/oauth/v2/register", strings.NewReader(body)).WithContext(ctx))
	if rec.Code == http.StatusCreated {
		resp := new(clientRegistrationResponse)
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), resp))
		return rec.Code, resp, nil
	}
	regErr := new(registrationError)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), regErr), rec.Body.String())
	return rec.Code, nil, regErr
}

func openRegistrationTestResolver() *clientIDMetadataResolver {
	// Nothing is allowed as a document, and any fetch would fail the resolution.
	return newClientIDMetadataResolver(&http.Client{Transport: failingTransport{}}, clientIDMetadataAllowlist{},
		noop.NewCache[clientIDMetadataCacheIndex, string, *clientIDMetadataCacheEntry](), 12*time.Hour, 12*time.Hour, nil)
}

type failingTransport struct{}

func (failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	panic("a registered client must not be fetched")
}

func TestOpenClientRegistration(t *testing.T) {
	ctx := openRegistrationTestContext(true, true)
	status, resp, _ := registerOpen(t, ctx, `{
		"client_name": "Example\u202e App",
		"client_uri": "https://app.example.com",
		"redirect_uris": ["http://127.0.0.1:18789/oauth/callback", "https://gateway.example.org/oauth/callback", "myapp://callback", "javascript:alert(1)", "http://app.example.org/callback"],
		"grant_types": ["authorization_code", "refresh_token", "implicit"],
		"response_types": ["code"],
		"token_endpoint_auth_method": "client_secret_basic"
	}`)
	require.Equal(t, http.StatusCreated, status)
	assert.True(t, strings.HasPrefix(resp.ClientID, openRegistrationTestIssuer+openRegistrationPath), resp.ClientID)
	assert.Equal(t, "Example App", resp.ClientName)
	assert.Equal(t, []string{"http://127.0.0.1:18789/oauth/callback", "https://gateway.example.org/oauth/callback"}, resp.RedirectURIs)
	assert.Equal(t, []string{"authorization_code", "refresh_token"}, resp.GrantTypes)
	assert.Equal(t, "none", resp.TokenEndpointAuthMethod)
	assert.Empty(t, resp.ClientSecret)
	assert.Empty(t, resp.RegistrationAccessToken)

	resolver := openRegistrationTestResolver()
	require.True(t, resolver.Handles(ctx, resp.ClientID))
	client, err := resolver.ResolveClient(ctx, resp.ClientID)
	require.NoError(t, err)
	assert.Equal(t, resp.ClientID, client.ClientID)
	assert.Equal(t, resp.RedirectURIs, client.RedirectURIs)
	assert.Equal(t, domain.OIDCAuthMethodTypeNone, client.AuthMethodType)
	assert.Equal(t, domain.OIDCTokenTypeJWT, client.AccessTokenType)
	assert.Equal(t, clientIDMetadataMaxAccessTokenLifetime, client.Settings.AccessTokenLifetime)
	assert.Empty(t, client.ProjectID)
	assert.False(t, client.IsDevMode)
	assert.NotContains(t, client.GrantTypes, domain.OIDCGrantTypeImplicit)
}

func TestOpenClientRegistration_Refused(t *testing.T) {
	ctx := openRegistrationTestContext(true, true)
	for name, tt := range map[string]struct{ body, want string }{
		"no redirect uri":                {`{}`, registrationErrorInvalidRedirectURI},
		"only unsupported redirect uris": {`{"redirect_uris":["javascript:alert(1)","data:text/html,x","http://evil.example.com/cb","myapp://cb","https://user@evil.example.com/cb","https://evil.example.com/cb#x","https:evil"]}`, registrationErrorInvalidRedirectURI},
		"no public host name":            {`{"redirect_uris":["https://localhost/cb","https://a.localhost/cb","https://127.0.0.1/cb","https://2130706433/cb","https://0x7f.1/cb","https://[::1]/cb","https://intranet/cb","https://a.example./cb","https://b\u00fccher.example/cb"]}`, registrationErrorInvalidRedirectURI},
		"the issuer's own host":          {`{"redirect_uris":["https://a.example/cb","https://AUTH.example.com/oauth/v2/authorize?client_id=x"]}`, registrationErrorInvalidRedirectURI},
		"too many redirect uris":         {`{"redirect_uris":["https://a.example/1","https://a.example/2","https://a.example/3","https://a.example/4","https://a.example/5","https://a.example/6"]}`, registrationErrorInvalidRedirectURI},
		"too long":                       {`{"redirect_uris":["https://a.example/` + strings.Repeat("a", 1000) + `"]}`, registrationErrorInvalidClientMetadata},
		"no authorization code grant":    {`{"redirect_uris":["https://a.example/"],"grant_types":["client_credentials"]}`, registrationErrorInvalidClientMetadata},
		"no code response type":          {`{"redirect_uris":["https://a.example/"],"response_types":["id_token"]}`, registrationErrorInvalidClientMetadata},
		"keys":                           {`{"redirect_uris":["https://a.example/"],"jwks_uri":"https://a.example/keys"}`, registrationErrorInvalidClientMetadata},
	} {
		t.Run(name, func(t *testing.T) {
			status, _, regErr := registerOpen(t, ctx, tt.body)
			assert.Equal(t, http.StatusBadRequest, status)
			require.NotNil(t, regErr)
			assert.Equal(t, tt.want, regErr.ErrorType)
		})
	}
}

// Turning off open registration stops new clients and the ones that exist.
func TestOpenClientRegistration_Disabled(t *testing.T) {
	const body = `{"redirect_uris":["https://a.example/cb"]}`
	_, resp, _ := registerOpen(t, openRegistrationTestContext(true, true), body)
	resolver := openRegistrationTestResolver()

	tokenOnly := openRegistrationTestContext(true, false)
	status, _, regErr := registerOpen(t, tokenOnly, body)
	assert.Equal(t, http.StatusUnauthorized, status)
	assert.Equal(t, "invalid_token", regErr.ErrorType)

	for name, ctx := range map[string]context.Context{
		"token only":                tokenOnly,
		"off":                       openRegistrationTestContext(false, true),
		"off, any document allowed": openRegistrationTestContext(false, false, authz.WithMockClientIDMetadataDocument(true), authz.WithMockClientIDMetadataDocumentAllowAnyURL(true)),
	} {
		t.Run(name, func(t *testing.T) {
			assert.False(t, resolver.Handles(ctx, resp.ClientID))
			_, err := resolver.ResolveClient(ctx, resp.ClientID)
			require.ErrorIs(t, err, oidc.ErrInvalidClient())
		})
	}
}

// Denying a host stops new clients that use it and the ones that exist.
func TestOpenClientRegistration_DeniedHosts(t *testing.T) {
	ctx := openRegistrationTestContext(true, true)
	_, resp, _ := registerOpen(t, ctx, `{"redirect_uris":["https://login.bad.example/cb"]}`)
	resolver := openRegistrationTestResolver()
	_, err := resolver.ResolveClient(ctx, resp.ClientID)
	require.NoError(t, err)

	for _, entry := range []string{"https://bad.example", "*.bad.example", "bad.example:443", "bad.example/cb", "bücher.example", "localhost"} {
		_, err := openRegistrationDeniedHosts(OpenClientRegistrationConfig{DeniedRedirectHosts: []string{entry}})
		require.Error(t, err, entry)
	}
	resolver.deniedRedirectHosts, err = openRegistrationDeniedHosts(OpenClientRegistrationConfig{DeniedRedirectHosts: []string{" Bad.Example. ", ""}})
	require.NoError(t, err)
	assert.Equal(t, []string{"bad.example"}, resolver.deniedRedirectHosts)
	_, err = resolver.ResolveClient(ctx, resp.ClientID)
	require.ErrorIs(t, err, oidc.ErrInvalidClient())
	for uri, denied := range map[string]bool{
		"https://bad.example/cb":    true,
		"https://notbad.example/cb": false,
		"http://127.0.0.1/cb":       false,
	} {
		assert.Equal(t, denied, resolver.openRegistrationDenied(ctx, &openRegistration{RedirectURIs: []string{uri}}), uri)
	}
}

// Nothing is sent to the address such a client registered before the person answered.
func TestOpenRegistrationClient_NoRedirectBeforeConsent(t *testing.T) {
	ctx := openRegistrationTestContext(true, true)
	_, resp, _ := registerOpen(t, ctx, `{"redirect_uris":["https://a.example/cb"]}`)
	resolved, err := openRegistrationTestResolver().ResolveClient(ctx, resp.ClientID)
	require.NoError(t, err)
	client := ClientFromBusiness(resolved, "", "")
	for name, change := range map[string]func(*oidc.AuthRequest){
		"no PKCE":     func(r *oidc.AuthRequest) { r.CodeChallenge = "" },
		"prompt none": func(r *oidc.AuthRequest) { r.Prompt = oidc.SpaceDelimitedArray{oidc.PromptNone} },
		"fragment":    func(r *oidc.AuthRequest) { r.ResponseMode = oidc.ResponseModeFragment },
		"form post":   func(r *oidc.AuthRequest) { r.ResponseMode = oidc.ResponseModeFormPost },
	} {
		t.Run(name, func(t *testing.T) {
			request := &oidc.AuthRequest{
				ClientID: resp.ClientID, RedirectURI: "https://a.example/cb", ResponseType: oidc.ResponseTypeCode, Scopes: oidc.SpaceDelimitedArray{"openid"},
				CodeChallenge: "challenge", CodeChallengeMethod: oidc.CodeChallengeMethodS256,
			}
			change(request)
			redirect, err := new(Server).Authorize(ctx, &op.ClientRequest[oidc.AuthRequest]{
				Request: &op.Request[oidc.AuthRequest]{Data: request},
				Client:  client,
			})
			assert.Nil(t, redirect)
			require.ErrorIs(t, err, oidc.ErrInvalidRequest())
		})
	}
}

func TestClientIDMetadataDocumentResponseMode(t *testing.T) {
	const document = "https://app.example.com/client"
	assert.NoError(t, checkClientIDMetadataDocumentResponseMode(document, ""))
	assert.NoError(t, checkClientIDMetadataDocumentResponseMode(document, oidc.ResponseModeQuery))
	assert.Error(t, checkClientIDMetadataDocumentResponseMode(document, oidc.ResponseModeFragment))
	assert.Error(t, checkClientIDMetadataDocumentResponseMode(document, oidc.ResponseModeFormPost))
	assert.NoError(t, checkClientIDMetadataDocumentResponseMode("123456", oidc.ResponseModeFragment), "a registered application")
}

func TestIsPublicHostName(t *testing.T) {
	for host, want := range map[string]bool{
		"app.example.com":       true,
		"xn--bcher-kva.example": true,
		"XN--BCHER-KVA.example": true,
		"xn--example-.com":      false,
		"Xn--example-.com":      false,
		"a.example.":            false,
		"example":               false,
		"127.0.0.1":             false,
	} {
		assert.Equal(t, want, isPublicHostName(host), host)
	}
	for _, uri := range []string{"https://a.example/a%20b", "https://a.example/cb?x=a+b", "http://127.0.0.1/a%2Fb"} {
		assert.False(t, openRegistrationRedirectURISupported(uri), uri)
	}
}

func TestParseOpenRegistration(t *testing.T) {
	ctx := openRegistrationTestContext(true, true)
	prefix := openRegistrationTestIssuer + openRegistrationPath
	encode := func(payload string) string { return prefix + base64.RawURLEncoding.EncodeToString([]byte(payload)) }

	_, ok := parseOpenRegistration(ctx, encode(`{"n":"App","r":["https://a.example/cb"],"t":true}`))
	assert.True(t, ok)

	for name, clientID := range map[string]string{
		"not encoded":             prefix + "???",
		"empty":                   prefix,
		"not json":                encode(`x`),
		"no redirect uri":         encode(`{"r":[]}`),
		"script redirect uri":     encode(`{"r":["javascript:alert(1)"]}`),
		"plain http redirect uri": encode(`{"r":["http://evil.example.com/cb"]}`),
		"one bad among good":      encode(`{"r":["https://a.example/cb","myapp://cb"]}`),
		"disguised name":          encode(`{"n":"App\u202e","r":["https://a.example/cb"]}`),
		"another spelling":        encode(`{ "r":["https://a.example/cb"]}`),
		"unknown member":          encode(`{"r":["https://a.example/cb"],"x":1}`),
		"another issuer":          strings.Replace(encode(`{"r":["https://a.example/cb"]}`), "auth.example.com", "evil.example.com", 1),
		"path below":              encode(`{"r":["https://a.example/cb"]}`) + "/x",
		"query":                   encode(`{"r":["https://a.example/cb"]}`) + "?x=1",
	} {
		t.Run(name, func(t *testing.T) {
			_, ok := parseOpenRegistration(ctx, clientID)
			assert.False(t, ok)
		})
	}
}

// The rules that bound a client nobody vouches for apply to a registered one as to a document's.
func TestOpenRegistrationClient_Bounds(t *testing.T) {
	ctx := openRegistrationTestContext(true, true, authz.WithMockProjectID("zitadel-project"), authz.WithMockClientIDMetadataDocumentAllowedAudiences("opted-in"))
	_, resp, _ := registerOpen(t, ctx, `{"redirect_uris":["https://a.example/cb","http://localhost/cb"],"grant_types":["authorization_code","refresh_token"]}`)
	clientID := resp.ClientID

	t.Run("no management audience, no project that is not opted in", func(t *testing.T) {
		storage := &OPStorage{clientIDMetadataResolver: openRegistrationTestResolver()}
		for _, project := range []string{"zitadel", "zitadel-project", "other"} {
			_, _, _, err := storage.createAuthRequestScopeAndAudience(ctx, clientID, []string{"openid", "urn:zitadel:iam:org:project:id:" + project + ":aud"})
			require.ErrorIs(t, err, oidc.ErrInvalidScope(), project)
		}
		_, audience, _, err := storage.createAuthRequestScopeAndAudience(ctx, clientID, []string{"openid", "urn:zitadel:iam:org:project:id:opted-in:aud"})
		require.NoError(t, err)
		assert.Equal(t, []string{"opted-in"}, audience)
	})
	t.Run("PKCE with S256 is required", func(t *testing.T) {
		assert.NotEmpty(t, cimdPKCEViolation(clientID, "", ""))
		assert.NotEmpty(t, cimdPKCEViolation(clientID, "challenge", oidc.CodeChallengeMethodPlain))
		assert.Empty(t, cimdPKCEViolation(clientID, "challenge", oidc.CodeChallengeMethodS256))
	})
	t.Run("only registered redirect uris", func(t *testing.T) {
		resolved, err := openRegistrationTestResolver().ResolveClient(ctx, clientID)
		require.NoError(t, err)
		client := ClientFromBusiness(resolved, "", "")
		for uri, allowed := range map[string]bool{
			"https://a.example/cb":         true,
			"http://localhost:5555/cb":     true,
			"https://a.example/cb2":        false,
			"https://a.example.evil/cb":    false,
			"https://a.example:444/cb":     false,
			"http://127.0.0.1/cb":          false,
			"https://evil.example.com/cb":  false,
			"https%3A%2F%2Fa.example%2Fcb": false,
		} {
			assert.Equal(t, allowed, verifyClientIDMetadataRedirectURI(client, uri) == nil, uri)
		}
	})
}
