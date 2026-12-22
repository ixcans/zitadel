package oidc

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/zitadel/zitadel/internal/query"
)

func TestConnectedAppIdentity(t *testing.T) {
	registration := base64.RawURLEncoding.EncodeToString([]byte(
		`{"n":"Example\u202e App","r":["https://App.example.com/callback","https://app.example.com/other","http://127.0.0.1/callback"],"t":true}`))
	issuerHosts := []string{"", "issuer.example.com"}

	tests := []struct {
		name               string
		clientID           string
		wantSelfRegistered bool
		wantName           string
		wantHosts          []string
	}{
		{
			name:      "metadata document",
			clientID:  "https://App.Example.com/oauth/client.json",
			wantHosts: []string{"app.example.com"},
		},
		{
			name:      "metadata document on a host of another script",
			clientID:  "https://bücher.example/client.json",
			wantHosts: []string{"xn--bcher-kva.example"},
		},
		{
			name:               "self-registered",
			clientID:           "https://issuer.example.com/oauth/v2/register/c1/" + registration,
			wantSelfRegistered: true,
			wantName:           "Example App",
			wantHosts:          []string{"app.example.com", "127.0.0.1"},
		},
		{
			name:      "registration path on a host which is not the issuer's is a document",
			clientID:  "https://other.example.com/oauth/v2/register/c1/" + registration,
			wantHosts: []string{"other.example.com"},
		},
		{
			name:               "self-registered which cannot be read shows no host",
			clientID:           "https://issuer.example.com/oauth/v2/register/c1/!",
			wantSelfRegistered: true,
		},
		{
			name:     "not a URL",
			clientID: "312909075212468632",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			selfRegistered, name, hosts := ConnectedAppIdentity(tt.clientID, issuerHosts)
			assert.Equal(t, tt.wantSelfRegistered, selfRegistered)
			assert.Equal(t, tt.wantName, name)
			assert.Equal(t, tt.wantHosts, hosts)
		})
	}
}

// The name of a client resolved from a document is passed on to be recorded with its session.
func TestOIDCSessionOptions_clientName(t *testing.T) {
	client := &Client{client: &query.OIDCClient{ClientID: "https://app.example.com/client", ClientName: "App"}}
	assert.Len(t, oidcSessionOptions(client), 2)
}
