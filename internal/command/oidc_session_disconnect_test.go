package command

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/language"

	"github.com/zitadel/zitadel/internal/api/authz"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/repository/oidcsession"
	"github.com/zitadel/zitadel/internal/repository/user"
	"github.com/zitadel/zitadel/internal/zerrors"
)

func TestCommands_DisconnectOIDCClient(t *testing.T) {
	const clientID = "https://app.example.com/client"
	ctx := authz.NewMockContext("instanceID", "org1", "userID")
	otherCtx := authz.NewMockContext("instanceID", "org1", "admin")

	aggregate := func(id string) *eventstore.Aggregate {
		return &oidcsession.NewAggregate(id, "org1").Aggregate
	}
	added := func(id, userID, client string) eventstore.Event {
		return eventFromEventPusher(oidcsession.NewAddedEvent(context.Background(), aggregate(id),
			userID, "org1", "sessionID", client, []string{"project"}, []string{"openid", "offline_access"},
			[]domain.UserAuthMethodType{domain.UserAuthMethodTypePassword}, testNow, "nonce", &language.Afrikaans, nil,
		))
	}
	accessToken := func(id string) eventstore.Event {
		return eventFromEventPusherWithCreationDateNow(oidcsession.NewAccessTokenAddedEvent(context.Background(), aggregate(id),
			"at_1", []string{"openid"}, time.Hour, domain.TokenReasonAuthRequest, nil))
	}
	refreshToken := func(id string) eventstore.Event {
		return eventFromEventPusherWithCreationDateNow(oidcsession.NewRefreshTokenAddedEvent(context.Background(), aggregate(id),
			"rt_1", 7*24*time.Hour, 24*time.Hour))
	}
	renewed := func(id string) eventstore.Event {
		return eventFromEventPusherWithCreationDateNow(oidcsession.NewRefreshTokenRenewedEvent(context.Background(), aggregate(id),
			"rt_2", 24*time.Hour))
	}
	refreshRevoked := func(id string) eventstore.Event {
		return eventFromEventPusherWithCreationDateNow(oidcsession.NewRefreshTokenRevokedEvent(context.Background(), aggregate(id)))
	}

	tests := []struct {
		name            string
		ctx             context.Context
		eventstore      func(*testing.T) *eventstore.Eventstore
		checkPermission domain.PermissionCheck
		clientID        string
		sessionIDs      []string
		lookupErr       error
		wantLookup      bool
		wantErr         func(error) bool
	}{
		{
			name:       "no client id",
			ctx:        ctx,
			eventstore: expectEventstore(),
			wantErr:    zerrors.IsErrorInvalidArgument,
		},
		{
			name:       "client id of a registered application",
			ctx:        ctx,
			eventstore: expectEventstore(),
			clientID:   "312909075212468632",
			wantErr:    zerrors.IsErrorInvalidArgument,
		},
		{
			name: "another user without permission",
			ctx:  otherCtx,
			eventstore: expectEventstore(
				expectFilter(eventFromEventPusher(user.NewMachineAddedEvent(context.Background(),
					&user.NewAggregate("userID", "org1").Aggregate, "username", "name", "", true, domain.OIDCTokenTypeBearer))),
			),
			checkPermission: newMockPermissionCheckNotAllowed(),
			clientID:        clientID,
			wantErr:         zerrors.IsPermissionDenied,
		},
		{
			name: "another user with permission",
			ctx:  otherCtx,
			eventstore: expectEventstore(
				expectFilter(eventFromEventPusher(user.NewMachineAddedEvent(context.Background(),
					&user.NewAggregate("userID", "org1").Aggregate, "username", "name", "", true, domain.OIDCTokenTypeBearer))),
				expectFilter(added("V2_1", "userID", clientID), accessToken("V2_1"), refreshToken("V2_1")),
				expectPush(oidcsession.NewRefreshTokenRevokedEvent(otherCtx, aggregate("V2_1"))),
			),
			checkPermission: newMockPermissionCheckAllowed(),
			clientID:        clientID,
			sessionIDs:      []string{"V2_1"},
			wantLookup:      true,
		},
		{
			name:       "no session is a success",
			ctx:        ctx,
			eventstore: expectEventstore(),
			clientID:   clientID,
			wantLookup: true,
		},
		{
			name:       "failed lookup fails the request",
			ctx:        ctx,
			eventstore: expectEventstore(),
			clientID:   clientID,
			lookupErr:  zerrors.ThrowInternal(nil, "id", "lookup"),
			wantLookup: true,
			wantErr:    zerrors.IsInternal,
		},
		{
			name: "session of another user or client is left alone",
			ctx:  ctx,
			eventstore: expectEventstore(
				expectFilter(added("V2_1", "otherUser", clientID), refreshToken("V2_1")),
				expectFilter(added("V2_2", "userID", "https://other.example.com/client"), refreshToken("V2_2")),
			),
			clientID:   clientID,
			sessionIDs: []string{"V2_1", "V2_2"},
			wantLookup: true,
		},
		{
			name: "every live session is revoked",
			ctx:  ctx,
			eventstore: expectEventstore(
				expectFilter(added("V2_1", "userID", clientID), accessToken("V2_1"), refreshToken("V2_1")),
				// only an access token
				expectFilter(added("V2_2", "userID", clientID), accessToken("V2_2")),
				// expired: the events carry no creation date
				expectFilter(added("V2_3", "userID", clientID), eventFromEventPusher(oidcsession.NewRefreshTokenAddedEvent(
					context.Background(), aggregate("V2_3"), "rt_1", time.Hour, time.Hour))),
				expectPush(
					oidcsession.NewRefreshTokenRevokedEvent(ctx, aggregate("V2_1")),
					oidcsession.NewAccessTokenRevokedEvent(ctx, aggregate("V2_2")),
				),
			),
			clientID:   clientID,
			sessionIDs: []string{"V2_1", "V2_2", "V2_3"},
			wantLookup: true,
		},
		{
			name: "already revoked, also when a racing refresh was stored afterwards",
			ctx:  ctx,
			eventstore: expectEventstore(
				expectFilter(added("V2_1", "userID", clientID), accessToken("V2_1"), refreshToken("V2_1"),
					refreshRevoked("V2_1"), accessToken("V2_1"), renewed("V2_1")),
			),
			clientID:   clientID,
			sessionIDs: []string{"V2_1"},
			wantLookup: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Commands{
				eventstore:      tt.eventstore(t),
				checkPermission: tt.checkPermission,
			}
			looked := false
			got, err := c.DisconnectOIDCClient(tt.ctx, "userID", tt.clientID, func(_ context.Context, userID, clientID string) ([]string, error) {
				looked = true
				assert.Equal(t, "userID", userID)
				assert.Equal(t, tt.clientID, clientID)
				return tt.sessionIDs, tt.lookupErr
			})
			// nothing is looked up for a request which is refused
			assert.Equal(t, tt.wantLookup, looked)
			if tt.wantErr != nil {
				assert.True(t, tt.wantErr(err), "got %v", err)
				return
			}
			require.NoError(t, err)
			assert.NotNil(t, got)
		})
	}
}

func TestOIDCSessionWriteModel_revocationIsFinal(t *testing.T) {
	aggregate := &oidcsession.NewAggregate("V2_1", "org1").Aggregate
	ctx := context.Background()
	wm := NewOIDCSessionWriteModel("V2_1", "org1")
	wm.State = domain.OIDCSessionStateActive
	wm.reduceRefreshTokenRevoked(oidcsession.NewRefreshTokenRevokedEvent(ctx, aggregate))
	// the events of an exchange which raced the revocation
	wm.reduceAccessTokenAdded(oidcsession.NewAccessTokenAddedEvent(ctx, aggregate, "at_2", nil, time.Hour, domain.TokenReasonRefresh, nil))
	wm.reduceRefreshTokenRenewed(oidcsession.NewRefreshTokenRenewedEvent(ctx, aggregate, "rt_2", time.Hour))

	assert.Empty(t, wm.AccessTokenID)
	assert.Empty(t, wm.RefreshTokenID)
	assert.Error(t, wm.CheckRefreshToken("rt_2"))
	assert.Error(t, wm.CheckAccessToken("at_2"))
}

func TestOIDCSessionEvents_recordsClientName(t *testing.T) {
	ctx := context.Background()
	cmd := &OIDCSessionEvents{oidcSessionWriteModel: NewOIDCSessionWriteModel("V2_1", "org1")}
	cmd.applyOptions(ctx, []OIDCSessionOption{WithClientName("App")})
	cmd.AddSession(ctx, "userID", "org1", "sessionID", "https://app.example.com/client", nil, nil, nil, testNow, "", nil, nil)

	require.Len(t, cmd.events, 1)
	added, ok := cmd.events[0].(*oidcsession.AddedEvent)
	require.True(t, ok)
	assert.Equal(t, "App", added.ClientName)
}
