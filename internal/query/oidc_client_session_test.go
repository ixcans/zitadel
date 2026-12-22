package query

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/repository/oidcsession"
)

var (
	prepareConnectedAppSessionsStmt = `SELECT projections.oidc_client_sessions_fork.client_id,` +
		` projections.oidc_client_sessions_fork.client_name,` +
		` projections.oidc_client_sessions_fork.creation_date,` +
		` projections.oidc_client_sessions_fork.last_used_date` +
		` FROM projections.oidc_client_sessions_fork`
	prepareConnectedAppSessionsCols = []string{
		"client_id",
		"client_name",
		"creation_date",
		"last_used_date",
	}
)

func Test_ConnectedAppSessionPrepares(t *testing.T) {
	type want struct {
		sqlExpectations sqlExpectation
		err             checkErr
	}
	tests := []struct {
		name    string
		prepare interface{}
		want    want
		object  interface{}
	}{
		{
			name:    "no result",
			prepare: prepareConnectedAppSessionsQuery,
			want: want{
				sqlExpectations: mockQueries(
					regexp.QuoteMeta(prepareConnectedAppSessionsStmt),
					nil,
					nil,
				),
			},
			object: []*connectedAppSession{},
		},
		{
			name:    "one result",
			prepare: prepareConnectedAppSessionsQuery,
			want: want{
				sqlExpectations: mockQueries(
					regexp.QuoteMeta(prepareConnectedAppSessionsStmt),
					prepareConnectedAppSessionsCols,
					[][]driver.Value{{"https://app.example.com/client", "App", testNow, testNow}},
				),
			},
			object: []*connectedAppSession{{
				clientID:     "https://app.example.com/client",
				clientName:   sql.NullString{String: "App", Valid: true},
				creationDate: testNow,
				lastUsedDate: testNow,
			}},
		},
		{
			name:    "sql err",
			prepare: prepareConnectedAppSessionsQuery,
			want: want{
				sqlExpectations: mockQueryErr(
					regexp.QuoteMeta(prepareConnectedAppSessionsStmt),
					sql.ErrConnDone,
				),
				err: func(err error) (error, bool) {
					if !errors.Is(err, sql.ErrConnDone) {
						return fmt.Errorf("err should be sql.ErrConnDone got: %w", err), false
					}
					return nil, true
				},
			},
			object: ([]*connectedAppSession)(nil),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertPrepare(t, tt.prepare, tt.object, tt.want.sqlExpectations, tt.want.err)
		})
	}
}

func Test_OIDCClientSessionIDsPrepare(t *testing.T) {
	stmt := `SELECT projections.oidc_client_sessions_fork.id FROM projections.oidc_client_sessions_fork`
	assertPrepare(t, prepareOIDCClientSessionIDsQuery, []string{"V2_1", "V2_2"},
		mockQueries(regexp.QuoteMeta(stmt), []string{"id"}, [][]driver.Value{{"V2_1"}, {"V2_2"}}),
		nil,
	)
}

func Test_liveOIDCClientSessionCondition(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	stmt, args, err := liveOIDCClientSessionCondition(now).ToSql()
	require.NoError(t, err)
	assert.Equal(t, "(projections.oidc_client_sessions_fork.access_token_expiration > ?"+
		" OR (projections.oidc_client_sessions_fork.refresh_token_expiration > ?"+
		" AND projections.oidc_client_sessions_fork.refresh_token_idle_expiration > ?))", stmt)
	assert.Equal(t, []interface{}{now, now, now}, args)
}

func Test_connectedApps(t *testing.T) {
	var (
		now  = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
		ago  = func(d time.Duration) time.Time { return now.Add(-d) }
		name = func(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }
	)
	got := connectedApps([]*connectedAppSession{
		{clientID: "https://a.example.com/c", clientName: name("Old name"), creationDate: ago(48 * time.Hour), lastUsedDate: ago(24 * time.Hour)},
		{clientID: "https://b.example.com/c", creationDate: ago(time.Hour), lastUsedDate: ago(time.Minute)},
		{clientID: "https://a.example.com/c", clientName: name("New name"), creationDate: ago(3 * time.Hour), lastUsedDate: ago(2 * time.Hour)},
		// the most recently used sign-in of this app recorded no name
		{clientID: "https://a.example.com/c", creationDate: ago(2 * time.Hour), lastUsedDate: ago(time.Hour)},
	})
	assert.Equal(t, []*ConnectedApp{
		{ClientID: "https://b.example.com/c", ConnectedAt: ago(time.Hour), LastUsedAt: ago(time.Minute)},
		{ClientID: "https://a.example.com/c", ClientName: "New name", ConnectedAt: ago(48 * time.Hour), LastUsedAt: ago(time.Hour)},
	}, got)
}

func TestOIDCSessionAccessTokenReadModel_revocationIsFinal(t *testing.T) {
	ctx := context.Background()
	aggregate := &oidcsession.NewAggregate("V2_1", "org1").Aggregate
	model := newOIDCSessionAccessTokenReadModel("V2_1")
	model.AppendEvents(
		oidcsession.NewAccessTokenAddedEvent(ctx, aggregate, "at_1", nil, time.Hour, domain.TokenReasonAuthRequest, nil),
		oidcsession.NewRefreshTokenRevokedEvent(ctx, aggregate),
		// the access token of an exchange which raced the revocation
		oidcsession.NewAccessTokenAddedEvent(ctx, aggregate, "at_2", nil, time.Hour, domain.TokenReasonRefresh, nil),
	)
	assert.NoError(t, model.Reduce())
	assert.Empty(t, model.AccessTokenID)
}
