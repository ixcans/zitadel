package oidc

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/net/idna"
)

// ConnectedAppIdentity returns what a client_id which is an https URL says about its client,
// without fetching anything. issuerHosts are the hosts this instance is served under.
//
// A client which registered itself carries its name and redirect URIs in its client_id, below the
// registration endpoint of one of those hosts: the hosts are the ones it sends results to, never
// the issuer's. Any other client_id is the URL of a metadata document, and its host is the one
// which vouches for the client. The name of such a client is not part of its client_id.
func ConnectedAppIdentity(clientID string, issuerHosts []string) (selfRegistered bool, name string, hosts []string) {
	u, err := url.Parse(clientID)
	if err != nil || u.Hostname() == "" {
		return false, "", nil
	}
	payload, ok := strings.CutPrefix(clientID, "https://"+u.Host+openRegistrationPath)
	ok = ok && slices.ContainsFunc(issuerHosts, func(issuerHost string) bool {
		return comparableHost(issuerHost) == comparableHost(u.Hostname())
	})
	if !ok {
		return false, "", []string{asciiHost(u.Hostname())}
	}

	registration := new(openRegistration)
	data, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil || json.Unmarshal(data, registration) != nil {
		return true, "", nil
	}
	for _, redirectURI := range registration.RedirectURIs {
		redirect, err := url.Parse(redirectURI)
		if err != nil || redirect.Hostname() == "" {
			continue
		}
		if host := asciiHost(redirect.Hostname()); !slices.Contains(hosts, host) {
			hosts = append(hosts, host)
		}
	}
	return true, openRegistrationName(registration.Name), hosts
}

// asciiHost returns host as it is shown: in ASCII, so that a name of another script cannot pass for
// a familiar one.
func asciiHost(host string) string {
	host = comparableHost(host)
	if ascii, err := idna.Lookup.ToASCII(host); err == nil {
		return ascii
	}
	return host
}
