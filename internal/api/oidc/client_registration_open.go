package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/zitadel/oidc/v3/pkg/op"
	"golang.org/x/net/idna"

	"github.com/zitadel/zitadel/internal/api/authz"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/query"
	"github.com/zitadel/zitadel/internal/zerrors"
)

// Open dynamic client registration: a client that registers without a token.
//
// Anyone can call the endpoint, so such a registration proves nothing about the client and is not
// stored. The client_id returned is an https URL under the issuer's registration endpoint whose
// last path segment is the registered metadata itself, encoded. Resolving the client decodes it.
// So there is no row an anonymous caller could create, and nothing to expire or clean up.
//
// The client_id needs no signature: whoever builds one by hand gets exactly what the endpoint would
// have returned for the same metadata, because both go through the same checks.
//
// Because the client_id is an https URL, the client is a Client ID Metadata Document client to every
// rule that asks: the scope and audience policy, PKCE with S256, token format and lifetimes, token
// ownership, and the consent a login UI asks for. It differs in one point. A document is served from
// an origin and may only redirect there; a registration has no origin, so any https redirect URI is
// accepted, next to loopback ones. A login UI must therefore show where the result goes, and must not
// show the issuer's host as the client's own.
//
// A person's answer on the consent page is the only thing between such a client and a code, and all it
// can go by is where the result goes. So the address shown must be the address reached, and nothing may
// happen before the answer:
//
//   - the result is only ever returned in the query (client_metadata_response.go): a fragment survives
//     further redirects, so a registered address that redirects would hand it to another site;
//   - a redirect URI on the issuer's own host, which redirects to other clients, or on a host the system
//     configuration denies is refused;
//   - an https redirect URI names a public host by its ASCII name, never an IP address or localhost;
//   - an authorization request that fails, or asks for no interaction, is answered here and not
//     redirected (RFC 9700 section 4.11.2).
//
// It works only while the instance enables dynamic client registration and allows it without
// authentication. Turning either off, or denying a host, stops new sign-ins and refreshes of the clients
// concerned. An access token issued before stays valid until it expires, at most
// clientIDMetadataMaxAccessTokenLifetime.

const (
	// openRegistrationPath is the path below the issuer all these client_ids share. A login UI
	// recognises them by it.
	openRegistrationPath = "/oauth/v2/register/c1/"
	// The client_id travels in every authorization request and access token, so it is kept short.
	openRegistrationMaxClientIDLength = 1024
	openRegistrationMaxNameLength     = 80
	openRegistrationMaxRedirectURIs   = 5
)

// OpenClientRegistrationConfig is the system configuration of clients that register without a token.
type OpenClientRegistrationConfig struct {
	// DeniedRedirectHosts lists hosts no such client may send a result to. An entry covers the host and
	// every host below it.
	DeniedRedirectHosts []string
}

// openRegistrationDeniedHosts returns the configured hosts as they are compared. An entry that is not a
// host name, such as a URL or a wildcard, would never match, so it is an error instead of being ignored.
func openRegistrationDeniedHosts(config OpenClientRegistrationConfig) ([]string, error) {
	hosts := make([]string, 0, len(config.DeniedRedirectHosts))
	for _, entry := range config.DeniedRedirectHosts {
		host := comparableHost(entry)
		if host == "" {
			continue
		}
		if !isPublicHostName(host) {
			return nil, zerrors.ThrowInvalidArgumentf(nil, "OIDC-dE3ny", "invalid open client registration denied redirect host %q", entry)
		}
		hosts = append(hosts, host)
	}
	return hosts, nil
}

func comparableHost(host string) string {
	return strings.ToLower(strings.Trim(strings.TrimSpace(host), "."))
}

// openRegistrationDenied reports whether a redirect URI of registration is on the issuer's host or on a
// denied one.
func (r *clientIDMetadataResolver) openRegistrationDenied(ctx context.Context, registration *openRegistration) bool {
	denied := []string{}
	if issuer, err := url.Parse(op.IssuerFromContext(ctx)); err == nil {
		denied = append(denied, comparableHost(issuer.Hostname()))
	}
	if r != nil {
		denied = append(denied, r.deniedRedirectHosts...)
	}
	return slices.ContainsFunc(registration.RedirectURIs, func(uri string) bool {
		u, err := url.Parse(uri)
		if err != nil {
			return true
		}
		host := comparableHost(u.Hostname())
		return slices.ContainsFunc(denied, func(entry string) bool {
			return entry != "" && (host == entry || strings.HasSuffix(host, "."+entry))
		})
	})
}

// openRegistration is the metadata a client_id carries.
type openRegistration struct {
	Name         string   `json:"n,omitempty"`
	RedirectURIs []string `json:"r"`
	Refresh      bool     `json:"t,omitempty"`
}

// openRegistrationEnabled reports whether the instance in ctx lets a client register without a token.
func openRegistrationEnabled(ctx context.Context) bool {
	instance := authz.GetInstance(ctx)
	return instance.EnableDynamicClientRegistration() && instance.AllowUnauthenticatedDynamicClientRegistration()
}

// openRegistrationPrefix returns what every client_id of the issuer in ctx starts with, or "" when
// the issuer is not served over https, as a client_id is an https URL.
func openRegistrationPrefix(ctx context.Context) string {
	issuer, err := url.Parse(op.IssuerFromContext(ctx))
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" {
		return ""
	}
	return "https://" + issuer.Host + openRegistrationPath
}

// isOpenRegistrationClientID reports whether clientID is one of the issuer in ctx, whatever it carries.
func isOpenRegistrationClientID(ctx context.Context, clientID string) bool {
	prefix := openRegistrationPrefix(ctx)
	return prefix != "" && strings.HasPrefix(clientID, prefix)
}

// newOpenRegistration checks the metadata of a registration request and keeps what is supported. As
// RFC 7591 section 2 allows, the rest is left out and the response says what was registered:
// redirect URIs that are neither https nor loopback, grant types other than the authorization code and
// refresh token, and any client authentication method, as the client is public.
func newOpenRegistration(req *clientRegistrationRequest) (*openRegistration, *registrationError) {
	if req.JWKsURI != "" || len(req.JWKs) > 0 {
		return nil, newRegistrationError(registrationErrorInvalidClientMetadata, "jwks and jwks_uri are not supported")
	}
	grantTypes, ok := cimdGrantTypes(req.GrantTypes)
	if !ok {
		return nil, newRegistrationError(registrationErrorInvalidClientMetadata, "the authorization_code grant type is required")
	}
	if len(req.ResponseTypes) > 0 && !slices.ContainsFunc(req.ResponseTypes, func(t string) bool { return normalizeResponseType(t) == "code" }) {
		return nil, newRegistrationError(registrationErrorInvalidClientMetadata, "the code response type is required")
	}
	registration := &openRegistration{
		Name:         openRegistrationName(req.ClientName),
		RedirectURIs: openRegistrationRedirectURIs(req.RedirectURIs),
		Refresh:      slices.Contains(grantTypes, domain.OIDCGrantTypeRefreshToken),
	}
	if regErr := registration.check(); regErr != nil {
		return nil, regErr
	}
	return registration, nil
}

// check applies the rules a registration must satisfy whether it comes from a request or a client_id.
func (r *openRegistration) check() *registrationError {
	if len(r.RedirectURIs) == 0 {
		return newRegistrationError(registrationErrorInvalidRedirectURI, "at least one https or loopback redirect_uri is required")
	}
	if len(r.RedirectURIs) > openRegistrationMaxRedirectURIs {
		return newRegistrationError(registrationErrorInvalidRedirectURI, "too many redirect_uris")
	}
	if !slices.Equal(r.RedirectURIs, openRegistrationRedirectURIs(r.RedirectURIs)) {
		return newRegistrationError(registrationErrorInvalidRedirectURI, "a redirect_uri is not supported")
	}
	if r.Name != openRegistrationName(r.Name) {
		return newRegistrationError(registrationErrorInvalidClientMetadata, "the client_name is not supported")
	}
	return nil
}

// openRegistrationName returns name without characters that do not print, which could disguise it on a
// consent page, cut to openRegistrationMaxNameLength.
func openRegistrationName(name string) string {
	name = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	if runes := []rune(name); len(runes) > openRegistrationMaxNameLength {
		name = strings.TrimSpace(string(runes[:openRegistrationMaxNameLength]))
	}
	return name
}

// openRegistrationRedirectURIs returns the distinct https and loopback URIs of uris, in order.
func openRegistrationRedirectURIs(uris []string) []string {
	kept := make([]string, 0, len(uris))
	for _, raw := range trimSpaceSlice(uris) {
		if openRegistrationRedirectURISupported(raw) && !slices.Contains(kept, raw) {
			kept = append(kept, raw)
		}
	}
	return kept
}

func openRegistrationRedirectURISupported(raw string) bool {
	// Only what every browser reads the same way: printable ASCII without a backslash or a fragment. An
	// authorization request is compared unescaped as well as raw, so an address with an escape could be
	// registered but never used.
	if strings.ContainsAny(raw, "#\\%+") || strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return false
	}
	if _, ok := parseLoopbackRedirectURI(raw); ok {
		return true
	}
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Opaque == "" && u.User == nil && isPublicHostName(u.Hostname())
}

// isPublicHostName reports whether host is a name of more than one label whose last label starts with a
// letter. That leaves out localhost, IPv6 addresses and every spelling of an IPv4 address a browser
// accepts, such as 2130706433 or 0x7f.1. An encoded international name must be the encoding of the name
// it stands for, so it cannot be read as another host.
func isPublicHostName(host string) bool {
	labels := strings.Split(strings.ToLower(host), ".")
	last := labels[len(labels)-1]
	if len(labels) < 2 || last == "" || last == localhost || last[0] < 'a' || last[0] > 'z' {
		return false
	}
	if strings.Contains(host, "xn--") || strings.Contains(host, "XN--") {
		unicodeHost, err := idna.Lookup.ToUnicode(host)
		if err != nil {
			return false
		}
		if ascii, err := idna.Lookup.ToASCII(unicodeHost); err != nil || ascii != strings.ToLower(host) {
			return false
		}
	}
	return !slices.ContainsFunc(labels, func(label string) bool {
		return label == "" || strings.ContainsFunc(label, func(r rune) bool {
			return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_'
		})
	})
}

func (r *openRegistration) grantTypes() []domain.OIDCGrantType {
	if r.Refresh {
		return []domain.OIDCGrantType{domain.OIDCGrantTypeAuthorizationCode, domain.OIDCGrantTypeRefreshToken}
	}
	return []domain.OIDCGrantType{domain.OIDCGrantTypeAuthorizationCode}
}

func (r *openRegistration) applicationType() domain.OIDCApplicationType {
	if cimdHasLoopbackRedirectURI(r.RedirectURIs) {
		return domain.OIDCApplicationTypeNative
	}
	return domain.OIDCApplicationTypeWeb
}

// clientID returns the client_id that carries r, or "" when it cannot be one.
func (r *openRegistration) clientID(ctx context.Context) string {
	prefix := openRegistrationPrefix(ctx)
	payload, err := json.Marshal(r)
	if prefix == "" || err != nil {
		return ""
	}
	clientID := prefix + base64.RawURLEncoding.EncodeToString(payload)
	if len(clientID) > openRegistrationMaxClientIDLength || !domain.IsClientIDMetadataDocumentURL(clientID) {
		return ""
	}
	return clientID
}

// parseOpenRegistration returns the registration clientID carries. Only the exact client_id the
// endpoint returns for a registration is accepted, so a registration has one client_id.
func parseOpenRegistration(ctx context.Context, clientID string) (*openRegistration, bool) {
	if len(clientID) > openRegistrationMaxClientIDLength || !isOpenRegistrationClientID(ctx, clientID) {
		return nil, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(clientID, openRegistrationPrefix(ctx)))
	if err != nil {
		return nil, false
	}
	registration := new(openRegistration)
	if err := json.Unmarshal(payload, registration); err != nil {
		return nil, false
	}
	if registration.check() != nil || registration.clientID(ctx) != clientID {
		return nil, false
	}
	return registration, true
}

// client returns the public client r describes, with the settings of a client resolved from a
// document.
func (r *openRegistration) client(ctx context.Context, clientID string, accessTokenLifetime, idTokenLifetime time.Duration) *query.OIDCClient {
	return &query.OIDCClient{
		InstanceID:      authz.GetInstance(ctx).InstanceID(),
		ClientID:        clientID,
		State:           domain.AppStateActive,
		RedirectURIs:    r.RedirectURIs,
		ResponseTypes:   []domain.OIDCResponseType{domain.OIDCResponseTypeCode},
		GrantTypes:      r.grantTypes(),
		ApplicationType: r.applicationType(),
		AuthMethodType:  domain.OIDCAuthMethodTypeNone,
		AccessTokenType: domain.OIDCTokenTypeJWT,
		Settings:        cimdTokenSettings(accessTokenLifetime, idTokenLifetime),
		LoginVersion:    domain.LoginVersion2,
	}
}

// openClientRegistration answers a registration request without a token.
func (s *Server) openClientRegistration(ctx context.Context, w http.ResponseWriter, req *clientRegistrationRequest) {
	registration, regErr := newOpenRegistration(req)
	if regErr != nil {
		s.writeRegistrationError(ctx, w, regErr)
		return
	}
	if s.clientIDMetadataResolver.openRegistrationDenied(ctx, registration) {
		s.writeRegistrationError(ctx, w, newRegistrationError(registrationErrorInvalidRedirectURI, "a redirect_uri is on a host that is not allowed"))
		return
	}
	clientID := registration.clientID(ctx)
	if clientID == "" {
		s.writeRegistrationError(ctx, w, newRegistrationError(registrationErrorInvalidClientMetadata, "the client metadata is too long"))
		return
	}
	s.writeRegistrationJSON(ctx, w, http.StatusCreated, &clientRegistrationResponse{
		ClientID:                clientID,
		ClientIDIssuedAt:        time.Now().Unix(),
		RedirectURIs:            registration.RedirectURIs,
		ResponseTypes:           []string{"code"},
		GrantTypes:              grantTypesToRegistration(registration.grantTypes()),
		ApplicationType:         applicationTypeToRegistration(registration.applicationType()),
		ClientName:              registration.Name,
		TokenEndpointAuthMethod: "none",
	})
}
