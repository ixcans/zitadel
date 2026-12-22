package oidc

import (
	"slices"
	"time"

	"github.com/zitadel/zitadel/internal/command"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/query"
)

// Token rules for clients resolved from a Client ID Metadata Document. Such a client is described
// by a document anyone can publish, so what it is issued is bounded more tightly than for a
// registered client:
//
//   - Its access tokens are signed JWTs, so a resource server verifies them by signature alone,
//     without an introspection credential.
//   - A signed token cannot be revoked before it expires, so its access tokens live at most
//     clientIDMetadataMaxAccessTokenLifetime and its ID tokens at most
//     clientIDMetadataMaxIDTokenLifetime, whatever the instance or the system configures. A
//     shorter configured lifetime still applies.
//   - It may use only the authorization code and refresh token grants. One document serves every
//     authorization server the client talks to, so it may declare grants this one does not offer
//     to it; they are left out of the resolved client and refused wherever a grant is checked. A
//     document that does not declare the authorization code grant does not resolve.
//
// Registered and dynamically registered clients are not affected: their client IDs are generated
// and never an https URL, which only a client resolved from a document can have.
const (
	clientIDMetadataMaxAccessTokenLifetime = time.Hour
	clientIDMetadataMaxIDTokenLifetime     = 5 * time.Minute
)

// clientIDMetadataGrantTypes are the only grant types a client resolved from a document may use.
var clientIDMetadataGrantTypes = []domain.OIDCGrantType{
	domain.OIDCGrantTypeAuthorizationCode,
	domain.OIDCGrantTypeRefreshToken,
}

// cimdGrantTypes returns the grant types a client resolved from a document gets: those of
// clientIDMetadataGrantTypes the document declares. Any other value, known or not, is ignored. It
// reports false when the authorization code grant is not among them, as such a client could not
// sign anyone in. A document that declares none gets the default of RFC 7591 section 2, the
// authorization code grant.
func cimdGrantTypes(declared []string) ([]domain.OIDCGrantType, bool) {
	if len(declared) == 0 {
		return []domain.OIDCGrantType{domain.OIDCGrantTypeAuthorizationCode}, true
	}
	grantTypes := make([]domain.OIDCGrantType, 0, len(clientIDMetadataGrantTypes))
	for _, grantType := range clientIDMetadataGrantTypes {
		if slices.Contains(declared, string(grantTypeToOIDC(grantType))) {
			grantTypes = append(grantTypes, grantType)
		}
	}
	return grantTypes, slices.Contains(grantTypes, domain.OIDCGrantTypeAuthorizationCode)
}

// cimdTokenSettings returns the token lifetimes of a client resolved from a document, given the
// configured ones: each is capped, and a configured lifetime that is not positive falls back to
// the cap instead of issuing tokens that are already expired.
func cimdTokenSettings(accessTokenLifetime, idTokenLifetime time.Duration) *query.OIDCSettings {
	return &query.OIDCSettings{
		AccessTokenLifetime: capLifetime(accessTokenLifetime, clientIDMetadataMaxAccessTokenLifetime),
		IdTokenLifetime:     capLifetime(idTokenLifetime, clientIDMetadataMaxIDTokenLifetime),
	}
}

func capLifetime(configured, limit time.Duration) time.Duration {
	if configured <= 0 || configured > limit {
		return limit
	}
	return configured
}

// oidcSessionOptions returns the options an OIDC session for client is created or refreshed with.
// The access token lifetime of a session is read from the instance settings when the session is
// created or refreshed, not from the client, so the cap of a client resolved from a document is
// passed along here. Any other client gets no option and is issued tokens as before.
func oidcSessionOptions(client *Client) []command.OIDCSessionOption {
	if !isClientIDMetadataDocumentClient(client.client.ClientID) {
		return nil
	}
	options := []command.OIDCSessionOption{command.WithMaxAccessTokenLifetime(clientIDMetadataMaxAccessTokenLifetime)}
	// Recorded with the session, so that the person's connected apps can be named without
	// fetching a document again.
	if client.client.ClientName != "" {
		options = append(options, command.WithClientName(client.client.ClientName))
	}
	return options
}

// isClientIDMetadataDocumentClient reports whether clientID belongs to a client resolved from a
// document. The client of a token request has already been resolved, and only the resolver can
// produce a client whose ID is an https URL: registered applications get generated IDs.
func isClientIDMetadataDocumentClient(clientID string) bool {
	return domain.IsClientIDMetadataDocumentURL(clientID)
}
