package query

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"time"

	sq "github.com/Masterminds/squirrel"

	"github.com/zitadel/zitadel/internal/api/authz"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore/handler/v2"
	"github.com/zitadel/zitadel/internal/query/projection"
	"github.com/zitadel/zitadel/internal/telemetry/tracing"
	"github.com/zitadel/zitadel/internal/zerrors"
)

var (
	oidcClientSessionTable = table{
		name:          projection.OIDCClientSessionTable,
		instanceIDCol: projection.OIDCClientSessionInstanceIDCol,
	}
	OIDCClientSessionColumnInstanceID = Column{
		name:  projection.OIDCClientSessionInstanceIDCol,
		table: oidcClientSessionTable,
	}
	OIDCClientSessionColumnUserID = Column{
		name:  projection.OIDCClientSessionUserIDCol,
		table: oidcClientSessionTable,
	}
	OIDCClientSessionColumnClientID = Column{
		name:  projection.OIDCClientSessionClientIDCol,
		table: oidcClientSessionTable,
	}
	OIDCClientSessionColumnClientName = Column{
		name:  projection.OIDCClientSessionClientNameCol,
		table: oidcClientSessionTable,
	}
	OIDCClientSessionColumnCreationDate = Column{
		name:  projection.OIDCClientSessionCreationDateCol,
		table: oidcClientSessionTable,
	}
	OIDCClientSessionColumnLastUsedDate = Column{
		name:  projection.OIDCClientSessionLastUsedDateCol,
		table: oidcClientSessionTable,
	}
	OIDCClientSessionColumnRefreshTokenExpiration = Column{
		name:  projection.OIDCClientSessionRefreshTokenExpirationCol,
		table: oidcClientSessionTable,
	}
	OIDCClientSessionColumnRefreshTokenIdleExpiration = Column{
		name:  projection.OIDCClientSessionRefreshTokenIdleExpirationCol,
		table: oidcClientSessionTable,
	}
)

// ConnectedApp is a client with an https client_id which holds a live refresh token of a user.
type ConnectedApp struct {
	ClientID string
	// ClientName is the name recorded with a sign-in, empty when none was.
	ClientName string
	// ConnectedAt is the time of the oldest live sign-in.
	ConnectedAt time.Time
	// LastUsedAt is the time a token was last issued or renewed.
	LastUsedAt time.Time
}

type connectedAppSession struct {
	clientID     string
	clientName   sql.NullString
	creationDate time.Time
	lastUsedDate time.Time
}

// ListConnectedApps returns the apps holding a live refresh token of the user, last used first.
// Users other than the caller need the permission to read the user.
func (q *Queries) ListConnectedApps(ctx context.Context, userID string, permissionCheck domain.PermissionCheck) (apps []*ConnectedApp, err error) {
	ctx, span := tracing.NewSpan(ctx)
	defer func() { span.EndWithError(err) }()

	if _, err = q.GetUserByIDWithPermission(ctx, false, userID, permissionCheck); err != nil {
		return nil, err
	}
	// A sign-in made a moment ago must be listed, so a failed trigger fails the request.
	ctx, err = projection.OIDCClientSessionProjection.Trigger(ctx, handler.WithAwaitRunning())
	if err != nil {
		return nil, zerrors.ThrowInternal(err, "QUERY-Oc1trg", "Errors.Internal")
	}

	query, scan := prepareConnectedAppSessionsQuery()
	now := time.Now()
	stmt, args, err := query.
		Where(sq.Eq{
			OIDCClientSessionColumnInstanceID.identifier(): authz.GetInstance(ctx).InstanceID(),
			OIDCClientSessionColumnUserID.identifier():     userID,
		}).
		Where(sq.Gt{OIDCClientSessionColumnRefreshTokenExpiration.identifier(): now}).
		Where(sq.Gt{OIDCClientSessionColumnRefreshTokenIdleExpiration.identifier(): now}).
		ToSql()
	if err != nil {
		return nil, zerrors.ThrowInvalidArgument(err, "QUERY-Oc2sql", "Errors.Query.InvalidRequest")
	}
	var sessions []*connectedAppSession
	err = q.client.QueryContext(ctx, func(rows *sql.Rows) error {
		sessions, err = scan(rows)
		return err
	}, stmt, args...)
	if err != nil {
		return nil, zerrors.ThrowInternal(err, "QUERY-Oc3sql", "Errors.Internal")
	}
	return connectedApps(sessions), nil
}

// connectedApps returns one app per client_id of the sessions, last used first. The name is the one
// of the app's most recently used session which recorded one.
func connectedApps(sessions []*connectedAppSession) []*ConnectedApp {
	slices.SortStableFunc(sessions, func(a, b *connectedAppSession) int {
		return cmp.Or(b.lastUsedDate.Compare(a.lastUsedDate), cmp.Compare(a.clientID, b.clientID))
	})
	apps := make([]*ConnectedApp, 0, len(sessions))
	byClientID := make(map[string]*ConnectedApp, len(sessions))
	for _, session := range sessions {
		app, ok := byClientID[session.clientID]
		if !ok {
			app = &ConnectedApp{
				ClientID:    session.clientID,
				ConnectedAt: session.creationDate,
				LastUsedAt:  session.lastUsedDate,
			}
			byClientID[session.clientID] = app
			apps = append(apps, app)
		}
		if session.creationDate.Before(app.ConnectedAt) {
			app.ConnectedAt = session.creationDate
		}
		if app.ClientName == "" {
			app.ClientName = session.clientName.String
		}
	}
	return apps
}

func prepareConnectedAppSessionsQuery() (sq.SelectBuilder, func(*sql.Rows) ([]*connectedAppSession, error)) {
	return sq.Select(
			OIDCClientSessionColumnClientID.identifier(),
			OIDCClientSessionColumnClientName.identifier(),
			OIDCClientSessionColumnCreationDate.identifier(),
			OIDCClientSessionColumnLastUsedDate.identifier(),
		).From(oidcClientSessionTable.identifier()).
			PlaceholderFormat(sq.Dollar),
		func(rows *sql.Rows) ([]*connectedAppSession, error) {
			sessions := make([]*connectedAppSession, 0)
			for rows.Next() {
				session := new(connectedAppSession)
				err := rows.Scan(
					&session.clientID,
					&session.clientName,
					&session.creationDate,
					&session.lastUsedDate,
				)
				if err != nil {
					return nil, err
				}
				sessions = append(sessions, session)
			}
			if err := rows.Close(); err != nil {
				return nil, zerrors.ThrowInternal(err, "QUERY-Oc4cls", "Errors.Query.CloseRows")
			}
			return sessions, nil
		}
}
