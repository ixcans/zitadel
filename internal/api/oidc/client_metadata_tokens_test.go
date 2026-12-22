package oidc

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/zitadel/zitadel/internal/api/authz"
	"github.com/zitadel/zitadel/internal/cache/connector/noop"
	"github.com/zitadel/zitadel/internal/command"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/query"
)

func TestCIMDGrantTypes(t *testing.T) {
	const (
		code     = "authorization_code"
		refresh  = "refresh_token"
		device   = "urn:ietf:params:oauth:grant-type:device_code"
		exchange = "urn:ietf:params:oauth:grant-type:token-exchange"
		bearer   = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	)
	codeOnly := []domain.OIDCGrantType{domain.OIDCGrantTypeAuthorizationCode}
	codeAndRefresh := []domain.OIDCGrantType{domain.OIDCGrantTypeAuthorizationCode, domain.OIDCGrantTypeRefreshToken}
	tests := []struct {
		name     string
		declared []string
		want     []domain.OIDCGrantType
		wantOK   bool
	}{
		{"none declared", nil, codeOnly, true},
		{"authorization code", []string{code}, codeOnly, true},
		{"authorization code and refresh token", []string{code, refresh}, codeAndRefresh, true},
		{"device code is ignored", []string{code, refresh, device}, codeAndRefresh, true},
		{"jwt bearer is ignored", []string{code, refresh, bearer}, codeAndRefresh, true},
		{"token exchange and implicit are ignored", []string{exchange, "implicit", code}, codeOnly, true},
		{"unknown value is ignored", []string{code, "urn:example:unknown"}, codeOnly, true},
		{"repeated values are kept once", []string{code, code}, codeOnly, true},
		{"refresh token alone", []string{refresh}, []domain.OIDCGrantType{domain.OIDCGrantTypeRefreshToken}, false},
		{"only ignored grants", []string{"implicit", device, exchange, bearer}, []domain.OIDCGrantType{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := cimdGrantTypes(tt.declared)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.wantOK, ok)
		})
	}
}

func TestCIMDTokenSettings(t *testing.T) {
	tests := []struct {
		name                    string
		accessToken, idToken    time.Duration
		wantAccess, wantIDToken time.Duration
	}{
		{"longer configured lifetimes are capped", 12 * time.Hour, 12 * time.Hour, time.Hour, 5 * time.Minute},
		{"shorter configured lifetimes stay", 30 * time.Minute, 2 * time.Minute, 30 * time.Minute, 2 * time.Minute},
		{"lifetimes equal to the caps stay", time.Hour, 5 * time.Minute, time.Hour, 5 * time.Minute},
		{"unset lifetimes fall back to the caps", 0, 0, time.Hour, 5 * time.Minute},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			settings := cimdTokenSettings(tt.accessToken, tt.idToken)
			assert.Equal(t, tt.wantAccess, settings.AccessTokenLifetime)
			assert.Equal(t, tt.wantIDToken, settings.IdTokenLifetime)
		})
	}
}

// TestClientIDMetadataResolver_TokenRules resolves a document on a system whose configured token
// lifetimes are far longer than the caps, and checks what the resolved client is issued and which
// grants the token and device authorization endpoints admit for it (both check the client's grant
// types through op.ValidateGrantType before the request reaches ZITADEL).
func TestClientIDMetadataResolver_TokenRules(t *testing.T) {
	ctx := testResolverContext()
	server := newMetadataServer(t, http.StatusOK, "", func(clientID string) clientRegistrationRequest {
		return clientRegistrationRequest{
			RedirectURIs: []string{clientID + "/callback"},
			// The grants beyond the first two are declared for other authorization servers and are
			// refused below.
			GrantTypes: []string{
				"authorization_code",
				"refresh_token",
				"implicit",
				"urn:ietf:params:oauth:grant-type:device_code",
				"urn:ietf:params:oauth:grant-type:token-exchange",
				"urn:ietf:params:oauth:grant-type:jwt-bearer",
				"client_credentials",
			},
			ResponseTypes:           []string{"code"},
			TokenEndpointAuthMethod: "none",
		}
	})
	resolver := newClientIDMetadataResolver(server.Client(), clientIDMetadataAllowlist{urls: []string{server.URL + "/"}},
		noop.NewCache[clientIDMetadataCacheIndex, string, *clientIDMetadataCacheEntry](), 12*time.Hour, 12*time.Hour, nil)

	resolved, err := resolver.ResolveClient(ctx, server.URL+testClientIDPath)
	require.NoError(t, err)
	client := ClientFromBusiness(resolved, "", "").(*Client)

	t.Run("signed access tokens", func(t *testing.T) {
		assert.Equal(t, domain.OIDCTokenTypeJWT, resolved.AccessTokenType)
		assert.Equal(t, op.AccessTokenTypeJWT, client.AccessTokenType())
	})
	t.Run("access token lifetime capped at one hour", func(t *testing.T) {
		assert.Equal(t, time.Hour, client.AccessTokenLifetime())
	})
	t.Run("ID token lifetime capped at five minutes", func(t *testing.T) {
		assert.Equal(t, 5*time.Minute, client.IDTokenLifetime())
	})
	t.Run("no role assertion", func(t *testing.T) {
		assert.False(t, resolved.AccessTokenRoleAssertion)
		assert.False(t, resolved.IDTokenRoleAssertion)
		assert.False(t, resolved.ProjectRoleAssertion)
	})
	t.Run("authorization code and refresh token grants work", func(t *testing.T) {
		assert.True(t, op.ValidateGrantType(client, oidc.GrantTypeCode))
		assert.True(t, op.ValidateGrantType(client, oidc.GrantTypeRefreshToken))
	})
	for _, grantType := range []oidc.GrantType{
		oidc.GrantTypeImplicit,
		oidc.GrantTypeDeviceCode,
		oidc.GrantTypeTokenExchange,
		oidc.GrantTypeClientCredentials,
		oidc.GrantTypeBearer,
	} {
		t.Run("grant "+string(grantType)+" is refused", func(t *testing.T) {
			assert.False(t, op.ValidateGrantType(client, grantType))
		})
	}
	t.Run("implicit response types are refused at the authorization endpoint", func(t *testing.T) {
		assert.Error(t, op.ValidateAuthReqResponseType(client, oidc.ResponseTypeIDTokenOnly))
		assert.Error(t, op.ValidateAuthReqResponseType(client, oidc.ResponseTypeIDToken))
		assert.NoError(t, op.ValidateAuthReqResponseType(client, oidc.ResponseTypeCode))
	})
}

// TestClientIDMetadataResolver_RefusedGrants pins that a document without the authorization code
// grant, or with a response type that needs a grant the client does not get, does not resolve.
func TestClientIDMetadataResolver_RefusedGrants(t *testing.T) {
	ctx := testResolverContext()
	for name, document := range map[string]clientRegistrationRequest{
		"implicit": {
			GrantTypes:    []string{"implicit"},
			ResponseTypes: []string{"id_token"},
		},
		"implicit response type next to authorization code": {
			GrantTypes:    []string{"authorization_code", "implicit"},
			ResponseTypes: []string{"code", "id_token token"},
		},
		"device code": {
			GrantTypes: []string{"urn:ietf:params:oauth:grant-type:device_code"},
		},
		"token exchange": {
			GrantTypes: []string{"refresh_token", "urn:ietf:params:oauth:grant-type:token-exchange"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			server := newMetadataServer(t, http.StatusOK, "", func(clientID string) clientRegistrationRequest {
				document.RedirectURIs = []string{clientID + "/callback"}
				document.TokenEndpointAuthMethod = "none"
				return document
			})
			resolver := newTestResolver(server.URL, server.Client(), noop.NewCache[clientIDMetadataCacheIndex, string, *clientIDMetadataCacheEntry]())

			_, err := resolver.ResolveClient(ctx, server.URL+testClientIDPath)
			assertInvalidClient(t, err)
		})
	}
}

func TestOIDCSessionOptions(t *testing.T) {
	tests := []struct {
		name     string
		clientID string
		want     int
	}{
		{"client resolved from a document is capped", "https://app.example.com/client", 1},
		{"registered client is unchanged", "312909075212468632", 0},
		{"registered client with project suffix is unchanged", "312909075212468632@project", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &Client{client: &query.OIDCClient{ClientID: tt.clientID}}
			assert.Len(t, oidcSessionOptions(client), tt.want)
		})
	}
}

// TestCreateJWT_clientIDMetadataDocument builds the access token of a client resolved from a
// document the way the token endpoint does (createJWT with the client's own role assertion and a
// user info built like Server.userInfo), for a user who holds roles in the audience project, and
// checks the claims a resource server verifies.
func TestCreateJWT_clientIDMetadataDocument(t *testing.T) {
	const issuer = "https://issuer.example.com"
	clientID := "https://app.example.com/client"
	resolved := &query.OIDCClient{
		ClientID:        clientID,
		AccessTokenType: domain.OIDCTokenTypeJWT,
		Settings:        cimdTokenSettings(12*time.Hour, 12*time.Hour),
	}
	client := ClientFromBusiness(resolved, "", "").(*Client)
	user := &query.OIDCUserInfo{
		User: &query.User{ID: "user"},
		Org:  &query.UserInfoOrg{ID: "400000000000000004", Name: "acme", PrimaryDomain: "acme.example.com"},
		UserGrants: []query.UserGrant{
			{ProjectID: cimdTestListedProject, Roles: []string{"admin"}, ResourceOwner: "400000000000000004", OrgPrimaryDomain: "acme.example.com"},
		},
	}
	instanceCtx := op.ContextWithIssuer(authz.NewMockContext("instance", "org", "", authz.WithMockProjectID(cimdTestInstanceProject)), issuer)

	tests := []struct {
		name         string
		requested    []string
		wantAudience []string
	}{
		{
			name:         "listed audience",
			requested:    []string{oidc.ScopeOpenID, ScopeProjectsRoles, ScopeProjectRolePrefix + "admin", cimdTestAudienceScope(cimdTestListedProject), oidc.ScopeOfflineAccess},
			wantAudience: []string{cimdTestListedProject},
		},
		{
			name:         "identity only",
			requested:    []string{oidc.ScopeOpenID, ScopeProjectsRoles},
			wantAudience: []string{clientID},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scope, audience, err := cimdScopeAndAudience(tt.requested, cimdTestInstanceProject, cimdTestListed)
			require.NoError(t, err)
			expiration := time.Now().Add(client.AccessTokenLifetime())
			session := &command.OIDCSession{
				TokenID:    "V2_oidcSessionID-at_accessTokenID",
				ClientID:   clientID,
				UserID:     "user",
				Audience:   audience,
				Expiration: expiration,
				Scope:      scope,
			}
			// Mirrors Server.userInfo for this client: no project, no project role assertion.
			getUserInfo := func(ctx context.Context, roleAssertion bool, _ domain.TriggerType, _ *domain.TokenActor) (*oidc.UserInfo, error) {
				roleAudience, requestedRoles := prepareRoles(ctx, scope, resolved.ProjectID, resolved.ProjectRoleAssertion, false)
				info := userInfoToOIDC(user, resolved.IDTokenUserinfoAssertion, scope, "")
				assertRoles(resolved.ProjectID, user, roleAudience, requestedRoles, roleAssertion, info)
				return info, nil
			}
			getSigner := func(context.Context) (jose.Signer, jose.SignatureAlgorithm, error) {
				return signer, jose.RS256, nil
			}

			token, err := (&Server{}).createJWT(instanceCtx, client, session, getUserInfo, resolved.AccessTokenRoleAssertion, getSigner)
			require.NoError(t, err)

			signed, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256})
			require.NoError(t, err)
			payload, err := signed.Verify(&privKey.PublicKey)
			require.NoError(t, err)
			claims := new(oidc.AccessTokenClaims)
			require.NoError(t, json.Unmarshal(payload, claims))

			assert.Equal(t, issuer, claims.Issuer)
			assert.Equal(t, "user", claims.Subject)
			assert.Equal(t, tt.wantAudience, []string(claims.Audience))
			assert.Equal(t, clientID, claims.ClientID)
			assert.Equal(t, session.TokenID, claims.JWTID)
			assert.WithinDuration(t, expiration, claims.Expiration.AsTime(), time.Second)
			assert.LessOrEqual(t, claims.Expiration.AsTime().Sub(claims.IssuedAt.AsTime()), time.Hour+time.Second)
			for claim := range claims.Claims {
				assert.NotContains(t, claim, ":roles", "role claim %s", claim)
				assert.NotEqual(t, ClaimUserMetaData, claim)
			}
		})
	}
}
