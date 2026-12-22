package projection

import (
	"context"

	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore"
	old_handler "github.com/zitadel/zitadel/internal/eventstore/handler"
	"github.com/zitadel/zitadel/internal/eventstore/handler/v2"
	"github.com/zitadel/zitadel/internal/repository/instance"
	"github.com/zitadel/zitadel/internal/repository/oidcsession"
	"github.com/zitadel/zitadel/internal/repository/org"
	"github.com/zitadel/zitadel/internal/repository/user"
	"github.com/zitadel/zitadel/internal/zerrors"
)

// The OIDC sessions of clients whose client_id is an https URL (fork-only), from which the apps a
// person has connected are listed. Sessions of registered applications are not stored. A session is
// removed when its refresh token is revoked; an expired one stays and is left out by the query.
const (
	OIDCClientSessionTable                         = "projections.oidc_client_sessions_fork"
	OIDCClientSessionIDCol                         = "id"
	OIDCClientSessionCreationDateCol               = "creation_date"
	OIDCClientSessionChangeDateCol                 = "change_date"
	OIDCClientSessionSequenceCol                   = "sequence"
	OIDCClientSessionResourceOwnerCol              = "resource_owner"
	OIDCClientSessionInstanceIDCol                 = "instance_id"
	OIDCClientSessionUserIDCol                     = "user_id"
	OIDCClientSessionClientIDCol                   = "client_id"
	OIDCClientSessionClientNameCol                 = "client_name"
	OIDCClientSessionLastUsedDateCol               = "last_used_date"
	OIDCClientSessionAccessTokenExpirationCol      = "access_token_expiration"
	OIDCClientSessionRefreshTokenExpirationCol     = "refresh_token_expiration"
	OIDCClientSessionRefreshTokenIdleExpirationCol = "refresh_token_idle_expiration"
)

type oidcClientSessionProjection struct{}

func newOIDCClientSessionProjection(ctx context.Context, config handler.Config) *handler.Handler {
	return handler.NewHandler(ctx, &config, new(oidcClientSessionProjection))
}

func (*oidcClientSessionProjection) Name() string {
	return OIDCClientSessionTable
}

func (*oidcClientSessionProjection) Init() *old_handler.Check {
	return handler.NewTableCheck(
		handler.NewTable([]*handler.InitColumn{
			handler.NewColumn(OIDCClientSessionIDCol, handler.ColumnTypeText),
			handler.NewColumn(OIDCClientSessionCreationDateCol, handler.ColumnTypeTimestamp),
			handler.NewColumn(OIDCClientSessionChangeDateCol, handler.ColumnTypeTimestamp),
			handler.NewColumn(OIDCClientSessionSequenceCol, handler.ColumnTypeInt64),
			handler.NewColumn(OIDCClientSessionResourceOwnerCol, handler.ColumnTypeText),
			handler.NewColumn(OIDCClientSessionInstanceIDCol, handler.ColumnTypeText),
			handler.NewColumn(OIDCClientSessionUserIDCol, handler.ColumnTypeText),
			handler.NewColumn(OIDCClientSessionClientIDCol, handler.ColumnTypeText),
			handler.NewColumn(OIDCClientSessionClientNameCol, handler.ColumnTypeText, handler.Nullable()),
			handler.NewColumn(OIDCClientSessionLastUsedDateCol, handler.ColumnTypeTimestamp),
			handler.NewColumn(OIDCClientSessionAccessTokenExpirationCol, handler.ColumnTypeTimestamp, handler.Nullable()),
			handler.NewColumn(OIDCClientSessionRefreshTokenExpirationCol, handler.ColumnTypeTimestamp, handler.Nullable()),
			handler.NewColumn(OIDCClientSessionRefreshTokenIdleExpirationCol, handler.ColumnTypeTimestamp, handler.Nullable()),
		},
			handler.NewPrimaryKey(OIDCClientSessionInstanceIDCol, OIDCClientSessionIDCol),
			handler.WithIndex(handler.NewIndex("user_id", []string{OIDCClientSessionUserIDCol})),
			handler.WithIndex(handler.NewIndex("resource_owner", []string{OIDCClientSessionResourceOwnerCol})),
		),
	)
}

func (p *oidcClientSessionProjection) Reducers() []handler.AggregateReducer {
	return []handler.AggregateReducer{
		{
			Aggregate: oidcsession.AggregateType,
			EventReducers: []handler.EventReducer{
				{
					Event:  oidcsession.AddedType,
					Reduce: p.reduceAdded,
				},
				{
					Event:  oidcsession.AccessTokenAddedType,
					Reduce: p.reduceAccessTokenAdded,
				},
				{
					Event:  oidcsession.AccessTokenRevokedType,
					Reduce: p.reduceAccessTokenRevoked,
				},
				{
					Event:  oidcsession.RefreshTokenAddedType,
					Reduce: p.reduceRefreshTokenAdded,
				},
				{
					Event:  oidcsession.RefreshTokenRenewedType,
					Reduce: p.reduceRefreshTokenRenewed,
				},
				{
					Event:  oidcsession.RefreshTokenRevokedType,
					Reduce: p.reduceRefreshTokenRevoked,
				},
			},
		},
		{
			Aggregate: user.AggregateType,
			EventReducers: []handler.EventReducer{
				{
					Event:  user.UserRemovedType,
					Reduce: p.reduceUserRemoved,
				},
			},
		},
		{
			Aggregate: org.AggregateType,
			EventReducers: []handler.EventReducer{
				{
					Event:  org.OrgRemovedEventType,
					Reduce: p.reduceOwnerRemoved,
				},
			},
		},
		{
			Aggregate: instance.AggregateType,
			EventReducers: []handler.EventReducer{
				{
					Event:  instance.InstanceRemovedEventType,
					Reduce: reduceInstanceRemovedHelper(OIDCClientSessionInstanceIDCol),
				},
			},
		},
	}
}

func (p *oidcClientSessionProjection) reduceAdded(event eventstore.Event) (*handler.Statement, error) {
	e, err := assertEvent[*oidcsession.AddedEvent](event)
	if err != nil {
		return nil, err
	}
	if !domain.IsClientIDMetadataDocumentURL(e.ClientID) {
		return handler.NewNoOpStatement(e), nil
	}
	columns := []handler.Column{
		handler.NewCol(OIDCClientSessionIDCol, e.Aggregate().ID),
		handler.NewCol(OIDCClientSessionCreationDateCol, e.CreationDate()),
		handler.NewCol(OIDCClientSessionChangeDateCol, e.CreationDate()),
		handler.NewCol(OIDCClientSessionSequenceCol, e.Sequence()),
		handler.NewCol(OIDCClientSessionResourceOwnerCol, e.UserResourceOwner),
		handler.NewCol(OIDCClientSessionInstanceIDCol, e.Aggregate().InstanceID),
		handler.NewCol(OIDCClientSessionUserIDCol, e.UserID),
		handler.NewCol(OIDCClientSessionClientIDCol, e.ClientID),
		handler.NewCol(OIDCClientSessionLastUsedDateCol, e.CreationDate()),
	}
	if e.ClientName != "" {
		columns = append(columns, handler.NewCol(OIDCClientSessionClientNameCol, e.ClientName))
	}
	return handler.NewCreateStatement(e, columns), nil
}

func (p *oidcClientSessionProjection) reduceAccessTokenAdded(event eventstore.Event) (*handler.Statement, error) {
	e, err := assertEvent[*oidcsession.AccessTokenAddedEvent](event)
	if err != nil {
		return nil, err
	}
	return oidcClientSessionUpdate(e,
		handler.NewCol(OIDCClientSessionLastUsedDateCol, e.CreationDate()),
		handler.NewCol(OIDCClientSessionAccessTokenExpirationCol, e.CreationDate().Add(e.Lifetime)),
	), nil
}

func (p *oidcClientSessionProjection) reduceAccessTokenRevoked(event eventstore.Event) (*handler.Statement, error) {
	e, err := assertEvent[*oidcsession.AccessTokenRevokedEvent](event)
	if err != nil {
		return nil, err
	}
	return oidcClientSessionUpdate(e,
		handler.NewCol(OIDCClientSessionAccessTokenExpirationCol, e.CreationDate()),
	), nil
}

func (p *oidcClientSessionProjection) reduceRefreshTokenAdded(event eventstore.Event) (*handler.Statement, error) {
	e, err := assertEvent[*oidcsession.RefreshTokenAddedEvent](event)
	if err != nil {
		return nil, err
	}
	return oidcClientSessionUpdate(e,
		handler.NewCol(OIDCClientSessionLastUsedDateCol, e.CreationDate()),
		handler.NewCol(OIDCClientSessionRefreshTokenExpirationCol, e.CreationDate().Add(e.Lifetime)),
		handler.NewCol(OIDCClientSessionRefreshTokenIdleExpirationCol, e.CreationDate().Add(e.IdleLifetime)),
	), nil
}

func (p *oidcClientSessionProjection) reduceRefreshTokenRenewed(event eventstore.Event) (*handler.Statement, error) {
	e, err := assertEvent[*oidcsession.RefreshTokenRenewedEvent](event)
	if err != nil {
		return nil, err
	}
	columns := []handler.Column{
		handler.NewCol(OIDCClientSessionLastUsedDateCol, e.CreationDate()),
		handler.NewCol(OIDCClientSessionRefreshTokenIdleExpirationCol, e.CreationDate().Add(e.IdleLifetime)),
	}
	if e.ClientName != "" {
		columns = append(columns, handler.NewCol(OIDCClientSessionClientNameCol, e.ClientName))
	}
	return oidcClientSessionUpdate(e, columns...), nil
}

// reduceRefreshTokenRevoked removes the session, so that the events of an exchange which raced the
// revocation find nothing to update.
func (p *oidcClientSessionProjection) reduceRefreshTokenRevoked(event eventstore.Event) (*handler.Statement, error) {
	e, err := assertEvent[*oidcsession.RefreshTokenRevokedEvent](event)
	if err != nil {
		return nil, err
	}
	return handler.NewDeleteStatement(
		e,
		[]handler.Condition{
			handler.NewCond(OIDCClientSessionInstanceIDCol, e.Aggregate().InstanceID),
			handler.NewCond(OIDCClientSessionIDCol, e.Aggregate().ID),
		},
	), nil
}

func (p *oidcClientSessionProjection) reduceUserRemoved(event eventstore.Event) (*handler.Statement, error) {
	e, err := assertEvent[*user.UserRemovedEvent](event)
	if err != nil {
		return nil, err
	}
	return handler.NewDeleteStatement(
		e,
		[]handler.Condition{
			handler.NewCond(OIDCClientSessionInstanceIDCol, e.Aggregate().InstanceID),
			handler.NewCond(OIDCClientSessionUserIDCol, e.Aggregate().ID),
		},
	), nil
}

func (p *oidcClientSessionProjection) reduceOwnerRemoved(event eventstore.Event) (*handler.Statement, error) {
	e, ok := event.(*org.OrgRemovedEvent)
	if !ok {
		return nil, zerrors.ThrowInvalidArgumentf(nil, "PROJE-Oc1own", "reduce.wrong.event.type %s", org.OrgRemovedEventType)
	}
	return handler.NewDeleteStatement(
		e,
		[]handler.Condition{
			handler.NewCond(OIDCClientSessionInstanceIDCol, e.Aggregate().InstanceID),
			handler.NewCond(OIDCClientSessionResourceOwnerCol, e.Aggregate().ID),
		},
	), nil
}

// oidcClientSessionUpdate updates the row of the event's session. A session which is not stored, of
// a registered application or revoked, has no row and nothing changes.
func oidcClientSessionUpdate(event eventstore.Event, columns ...handler.Column) *handler.Statement {
	return handler.NewUpdateStatement(
		event,
		append([]handler.Column{
			handler.NewCol(OIDCClientSessionChangeDateCol, event.CreatedAt()),
			handler.NewCol(OIDCClientSessionSequenceCol, event.Sequence()),
		}, columns...),
		[]handler.Condition{
			handler.NewCond(OIDCClientSessionInstanceIDCol, event.Aggregate().InstanceID),
			handler.NewCond(OIDCClientSessionIDCol, event.Aggregate().ID),
		},
	)
}
