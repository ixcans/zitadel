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

// LiveOIDCSessionLookup returns the IDs of the user's OIDC sessions with the client which may hold
// a live access or refresh token. It must not miss a session stored before the call.
type LiveOIDCSessionLookup func(ctx context.Context, userID, clientID string) (sessionIDs []string, err error)

// DisconnectOIDCClient revokes every live refresh token and access token of the user's OIDC
// sessions with the client. It succeeds when there is none. Users other than the caller need the
// permission to write the user.
//
// Only a client with an https client_id can be disconnected. liveSessions names the candidate
// sessions, so that the eventstore is not searched for them; each one is loaded from the eventstore
// and its user and client are checked again. A token exchange which runs at the same time may still
// answer with tokens, but the revocation is final: the server does not accept them
// ([OIDCSessionWriteModel]).
func (c *Commands) DisconnectOIDCClient(ctx context.Context, userID, clientID string, liveSessions LiveOIDCSessionLookup) (_ *domain.ObjectDetails, err error) {
	ctx, span := tracing.NewSpan(ctx)
	defer func() { span.EndWithError(err) }()

	if userID == "" {
		return nil, zerrors.ThrowInvalidArgument(nil, "COMMAND-Dc1id", "Errors.IDMissing")
	}
	if !domain.IsClientIDMetadataDocumentURL(clientID) {
		return nil, zerrors.ThrowInvalidArgument(nil, "COMMAND-Dc2url", "Errors.Invalid.Argument")
	}
	if err = c.NewPermissionCheckUserWrite(ctx, true)("", userID); err != nil {
		return nil, err
	}
	sessionIDs, err := liveSessions(ctx, userID, clientID)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	revocations := make([]eventstore.Command, 0, len(sessionIDs))
	for _, id := range sessionIDs {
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
