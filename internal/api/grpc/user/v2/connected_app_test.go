package user

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/zitadel/zitadel/internal/query"
	"github.com/zitadel/zitadel/pkg/grpc/user/v2"
)

func Test_connectedAppsToPb(t *testing.T) {
	connected := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	used := connected.Add(time.Hour)
	selfRegistered := "https://issuer.example.com/oauth/v2/register/c1/" + base64.RawURLEncoding.EncodeToString(
		[]byte(`{"n":"Tool","r":["https://tool.example.com/callback"]}`))

	got := connectedAppsToPb([]*query.ConnectedApp{
		{ClientID: "https://app.example.com/client", ClientName: "App", ConnectedAt: connected, LastUsedAt: used},
		{ClientID: selfRegistered, ClientName: "ignored", ConnectedAt: connected, LastUsedAt: used},
	}, []string{"issuer.example.com"})

	assert.Equal(t, []*user.ConnectedApp{
		{
			ClientId:    "https://app.example.com/client",
			ClientName:  "App",
			Hosts:       []string{"app.example.com"},
			ConnectedAt: timestamppb.New(connected),
			LastUsedAt:  timestamppb.New(used),
		},
		{
			ClientId:       selfRegistered,
			ClientName:     "Tool",
			SelfRegistered: true,
			Hosts:          []string{"tool.example.com"},
			ConnectedAt:    timestamppb.New(connected),
			LastUsedAt:     timestamppb.New(used),
		},
	}, got)
}
