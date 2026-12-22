package command

import (
	"context"
	"time"

	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/repository/oidcsession"
	"github.com/zitadel/zitadel/internal/telemetry/tracing"
	"github.com/zitadel/zitadel/internal/zerrors"
)

// DisconnectOIDCClient revokes every live refresh token and access token of the user's OIDC
// sessions with the client. It succeeds when there is none. Users other than the caller need the
// permission to write the user.
//
// The sessions are read from the eventstore and not from a projection, so none which is stored is
// missed. A token exchange which runs at the same time may still answer with tokens, but the
// revocation is final: the server does not accept them ([OIDCSessionWriteModel]).
func (c *Commands) DisconnectOIDCClient(ctx context.Context, userID, clientID string) (_ *domain.ObjectDetails, err error) {
	ctx, span := tracing.NewSpan(ctx)
	defer func() { span.EndWithError(err) }()

	if userID == "" || clientID == "" {
		return nil, zerrors.ThrowInvalidArgument(nil, "COMMAND-Dc1id", "Errors.IDMissing")
	}
	if err = c.NewPermissionCheckUserWrite(ctx, true)("", userID); err != nil {
		return nil, err
	}

	sessions := &userClientOIDCSessions{userID: userID, clientID: clientID}
	if err = c.eventstore.FilterToQueryReducer(ctx, sessions); err != nil {
		return nil, err
	}

	now := time.Now()
	revocations := make([]eventstore.Command, 0, len(sessions.ids))
	for _, id := range sessions.ids {
		writeModel := NewOIDCSessionWriteModel(id, "")
		if err = c.eventstore.FilterToQueryReducer(ctx, writeModel); err != nil {
			return nil, err
		}
		if writeModel.UserID != userID || writeModel.ClientID != clientID {
			continue
		}
		if revocation := writeModel.revocation(ctx, now); revocation != nil {
			revocations = append(revocations, revocation)
		}
	}
	if len(revocations) == 0 {
		return &domain.ObjectDetails{EventDate: now}, nil
	}
	events, err := c.eventstore.Push(ctx, revocations...)
	if err != nil {
		return nil, err
	}
	return &domain.ObjectDetails{EventDate: events[len(events)-1].CreatedAt()}, nil
}

// revocation returns the event which ends what is still live of the session, nil when nothing is.
// Revoking the refresh token ends the access token too.
func (wm *OIDCSessionWriteModel) revocation(ctx context.Context, now time.Time) eventstore.Command {
	if wm.State != domain.OIDCSessionStateActive {
		return nil
	}
	refreshTokenLive := wm.RefreshTokenID != "" && wm.RefreshTokenExpiration.After(now) && wm.RefreshTokenIdleExpiration.After(now)
	accessTokenLive := wm.AccessTokenID != "" && wm.AccessTokenExpiration.After(now)
	switch {
	case refreshTokenLive, accessTokenLive && wm.RefreshTokenID != "":
		return oidcsession.NewRefreshTokenRevokedEvent(ctx, wm.aggregate)
	case accessTokenLive:
		return oidcsession.NewAccessTokenRevokedEvent(ctx, wm.aggregate)
	default:
		return nil
	}
}

// userClientOIDCSessions collects the IDs of the OIDC sessions the user ever had with the client.
type userClientOIDCSessions struct {
	userID   string
	clientID string

	ids []string
}

// AppendEvents implements [eventstore.QueryReducer].
func (s *userClientOIDCSessions) AppendEvents(events ...eventstore.Event) {
	for _, event := range events {
		if added, ok := event.(*oidcsession.AddedEvent); ok {
			s.ids = append(s.ids, added.Aggregate().ID)
		}
	}
}

// Reduce implements [eventstore.QueryReducer].
func (*userClientOIDCSessions) Reduce() error {
	return nil
}

// Query implements [eventstore.QueryReducer].
func (s *userClientOIDCSessions) Query() *eventstore.SearchQueryBuilder {
	return eventstore.NewSearchQueryBuilder(eventstore.ColumnsEvent).
		AddQuery().
		AggregateTypes(oidcsession.AggregateType).
		EventTypes(oidcsession.AddedType).
		EventData(map[string]interface{}{
			"userID":   s.userID,
			"clientID": s.clientID,
		}).
		Builder()
}
