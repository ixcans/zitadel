package projection

import (
	"testing"

	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/eventstore/handler/v2"
	"github.com/zitadel/zitadel/internal/repository/instance"
	"github.com/zitadel/zitadel/internal/repository/oidcsession"
	"github.com/zitadel/zitadel/internal/repository/org"
	"github.com/zitadel/zitadel/internal/repository/user"
	"github.com/zitadel/zitadel/internal/zerrors"
)

func TestOIDCClientSessionProjection_reduces(t *testing.T) {
	p := &oidcClientSessionProjection{}
	const update = "UPDATE projections.oidc_client_sessions_fork SET "
	sessionEvent := func(typ eventstore.EventType, data string, mapper func(eventstore.Event) (eventstore.Event, error)) func(t *testing.T) eventstore.Event {
		return getEvent(testEvent(typ, oidcsession.AggregateType, []byte(data)), mapper)
	}
	tests := []struct {
		name          string
		event         func(t *testing.T) eventstore.Event
		reduce        func(event eventstore.Event) (*handler.Statement, error)
		aggregateType eventstore.AggregateType
		stmt          string
		args          []interface{}
	}{
		{
			name: "added, client with an https client_id",
			event: sessionEvent(oidcsession.AddedType,
				`{"userID":"user-id","userResourceOwner":"org-id","clientID":"https://app.example.com/client","clientName_fork":"App"}`,
				eventstore.GenericEventMapper[oidcsession.AddedEvent]),
			reduce:        p.reduceAdded,
			aggregateType: oidcsession.AggregateType,
			stmt: "INSERT INTO projections.oidc_client_sessions_fork (id, creation_date, change_date, sequence, resource_owner, instance_id, user_id, client_id, last_used_date, client_name)" +
				" VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
			args: []interface{}{"agg-id", anyArg{}, anyArg{}, uint64(15), "org-id", "instance-id", "user-id", "https://app.example.com/client", anyArg{}, "App"},
		},
		{
			name: "added, registered application is not stored",
			event: sessionEvent(oidcsession.AddedType,
				`{"userID":"user-id","userResourceOwner":"org-id","clientID":"312909075212468632"}`,
				eventstore.GenericEventMapper[oidcsession.AddedEvent]),
			reduce:        p.reduceAdded,
			aggregateType: oidcsession.AggregateType,
		},
		{
			name: "access token added",
			event: sessionEvent(oidcsession.AccessTokenAddedType, `{"id":"at_1","lifetime":3600000000000}`,
				eventstore.GenericEventMapper[oidcsession.AccessTokenAddedEvent]),
			reduce:        p.reduceAccessTokenAdded,
			aggregateType: oidcsession.AggregateType,
			stmt:          update + "(change_date, sequence, last_used_date, access_token_expiration) = ($1, $2, $3, $4) WHERE (instance_id = $5) AND (id = $6)",
			args:          []interface{}{anyArg{}, uint64(15), anyArg{}, anyArg{}, "instance-id", "agg-id"},
		},
		{
			name: "access token revoked",
			event: sessionEvent(oidcsession.AccessTokenRevokedType, `{}`,
				eventstore.GenericEventMapper[oidcsession.AccessTokenRevokedEvent]),
			reduce:        p.reduceAccessTokenRevoked,
			aggregateType: oidcsession.AggregateType,
			stmt:          update + "(change_date, sequence, access_token_expiration) = ($1, $2, $3) WHERE (instance_id = $4) AND (id = $5)",
			args:          []interface{}{anyArg{}, uint64(15), anyArg{}, "instance-id", "agg-id"},
		},
		{
			name: "refresh token added",
			event: sessionEvent(oidcsession.RefreshTokenAddedType, `{"id":"rt_1","lifetime":7200000000000,"idleLifetime":3600000000000}`,
				eventstore.GenericEventMapper[oidcsession.RefreshTokenAddedEvent]),
			reduce:        p.reduceRefreshTokenAdded,
			aggregateType: oidcsession.AggregateType,
			stmt:          update + "(change_date, sequence, last_used_date, refresh_token_expiration, refresh_token_idle_expiration) = ($1, $2, $3, $4, $5) WHERE (instance_id = $6) AND (id = $7)",
			args:          []interface{}{anyArg{}, uint64(15), anyArg{}, anyArg{}, anyArg{}, "instance-id", "agg-id"},
		},
		{
			name: "refresh token renewed",
			event: sessionEvent(oidcsession.RefreshTokenRenewedType, `{"id":"rt_2","idleLifetime":3600000000000}`,
				eventstore.GenericEventMapper[oidcsession.RefreshTokenRenewedEvent]),
			reduce:        p.reduceRefreshTokenRenewed,
			aggregateType: oidcsession.AggregateType,
			stmt:          update + "(change_date, sequence, last_used_date, refresh_token_idle_expiration) = ($1, $2, $3, $4) WHERE (instance_id = $5) AND (id = $6)",
			args:          []interface{}{anyArg{}, uint64(15), anyArg{}, anyArg{}, "instance-id", "agg-id"},
		},
		{
			name: "refresh token renewed with a client name",
			event: sessionEvent(oidcsession.RefreshTokenRenewedType, `{"id":"rt_2","idleLifetime":3600000000000,"clientName_fork":"App"}`,
				eventstore.GenericEventMapper[oidcsession.RefreshTokenRenewedEvent]),
			reduce:        p.reduceRefreshTokenRenewed,
			aggregateType: oidcsession.AggregateType,
			stmt:          update + "(change_date, sequence, last_used_date, refresh_token_idle_expiration, client_name) = ($1, $2, $3, $4, $5) WHERE (instance_id = $6) AND (id = $7)",
			args:          []interface{}{anyArg{}, uint64(15), anyArg{}, anyArg{}, "App", "instance-id", "agg-id"},
		},
		{
			name: "refresh token revoked",
			event: sessionEvent(oidcsession.RefreshTokenRevokedType, `{}`,
				eventstore.GenericEventMapper[oidcsession.RefreshTokenRevokedEvent]),
			reduce:        p.reduceRefreshTokenRevoked,
			aggregateType: oidcsession.AggregateType,
			stmt:          "DELETE FROM projections.oidc_client_sessions_fork WHERE (instance_id = $1) AND (id = $2)",
			args:          []interface{}{"instance-id", "agg-id"},
		},
		{
			name:          "user removed",
			event:         getEvent(testEvent(user.UserRemovedType, user.AggregateType, nil), user.UserRemovedEventMapper),
			reduce:        p.reduceUserRemoved,
			aggregateType: user.AggregateType,
			stmt:          "DELETE FROM projections.oidc_client_sessions_fork WHERE (instance_id = $1) AND (user_id = $2)",
			args:          []interface{}{"instance-id", "agg-id"},
		},
		{
			name:          "org removed",
			event:         getEvent(testEvent(org.OrgRemovedEventType, org.AggregateType, nil), org.OrgRemovedEventMapper),
			reduce:        p.reduceOwnerRemoved,
			aggregateType: org.AggregateType,
			stmt:          "DELETE FROM projections.oidc_client_sessions_fork WHERE (instance_id = $1) AND (resource_owner = $2)",
			args:          []interface{}{"instance-id", "agg-id"},
		},
		{
			name:          "instance removed",
			event:         getEvent(testEvent(instance.InstanceRemovedEventType, instance.AggregateType, nil), instance.InstanceRemovedEventMapper),
			reduce:        reduceInstanceRemovedHelper(OIDCClientSessionInstanceIDCol),
			aggregateType: instance.AggregateType,
			stmt:          "DELETE FROM projections.oidc_client_sessions_fork WHERE (instance_id = $1)",
			args:          []interface{}{"agg-id"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event := baseEvent(t)
			got, err := tt.reduce(event)
			if !zerrors.IsErrorInvalidArgument(err) {
				t.Errorf("no wrong event mapping: %v, got: %v", err, got)
			}

			executer := &testExecuter{}
			if tt.stmt != "" {
				executer.executions = []execution{{expectedStmt: tt.stmt, expectedArgs: tt.args}}
			}
			event = tt.event(t)
			got, err = tt.reduce(event)
			assertReduce(t, got, err, OIDCClientSessionTable, wantReduce{
				aggregateType: tt.aggregateType,
				sequence:      15,
				executer:      executer,
			})
		})
	}
}
