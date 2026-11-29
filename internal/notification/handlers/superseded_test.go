package handlers

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/zitadel/zitadel/internal/eventstore"
	es_repo_mock "github.com/zitadel/zitadel/internal/eventstore/repository/mock"
	"github.com/zitadel/zitadel/internal/repository/session"
	"github.com/zitadel/zitadel/internal/repository/user"
)

func TestNotificationQueries_IsSuperseded_queriesNoSentEvents(t *testing.T) {
	for _, eventType := range []eventstore.EventType{
		user.UserV1InitialCodeAddedType,
		user.HumanInitialCodeAddedType,
		user.UserV1EmailCodeAddedType,
		user.HumanEmailCodeAddedType,
		user.UserV1PasswordCodeAddedType,
		user.HumanPasswordCodeAddedType,
		user.UserV1PhoneCodeAddedType,
		user.HumanPhoneCodeAddedType,
		user.HumanInviteCodeAddedType,
		user.HumanOTPSMSCodeAddedType,
		user.HumanOTPEmailCodeAddedType,
		session.OTPSMSChallengedType,
		session.OTPEmailChallengedType,
	} {
		t.Run(string(eventType), func(t *testing.T) {
			var queried []eventstore.EventType
			querier := es_repo_mock.NewMockQuerier(gomock.NewController(t))
			querier.EXPECT().FilterToReducer(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
				func(_ context.Context, builder *eventstore.SearchQueryBuilder, _ eventstore.Reducer) error {
					for _, query := range builder.GetQueries() {
						queried = append(queried, query.GetEventTypes()...)
					}
					return nil
				})
			queries := &NotificationQueries{es: eventstore.NewEventstore(&eventstore.Config{Querier: querier})}

			superseded, err := queries.IsSuperseded(context.Background(), &eventstore.Aggregate{InstanceID: instanceID, ID: userID}, eventType, time.Now())
			require.NoError(t, err)
			assert.False(t, superseded)
			assert.Contains(t, queried, eventType)
			for _, queriedType := range queried {
				assert.False(t, strings.HasSuffix(string(queriedType), ".sent"), "queried %s", queriedType)
			}
		})
	}
}
