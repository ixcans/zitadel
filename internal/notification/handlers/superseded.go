package handlers

import (
	"context"
	"slices"
	"time"

	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/repository/session"
	"github.com/zitadel/zitadel/internal/repository/user"
)

// supersedingEventTypes groups, per kind of code, the events which add a new code.
// Sent events are left out: the late sent event of an older code would otherwise
// cancel the newest one. Notifications without such a group are never superseded.
var supersedingEventTypes = [][]eventstore.EventType{
	{user.UserV1InitialCodeAddedType, user.HumanInitialCodeAddedType},
	{user.UserV1EmailCodeAddedType, user.HumanEmailCodeAddedType},
	{user.UserV1PasswordCodeAddedType, user.HumanPasswordCodeAddedType},
	{user.UserV1PhoneCodeAddedType, user.HumanPhoneCodeAddedType},
	{user.HumanInviteCodeAddedType},
	{user.HumanOTPSMSCodeAddedType},
	{user.HumanOTPEmailCodeAddedType},
	{session.OTPSMSChallengedType},
	{session.OTPEmailChallengedType},
}

type laterEvents struct {
	query *eventstore.SearchQueryBuilder
	found bool
}

func (l *laterEvents) Reduce() error {
	return nil
}

func (l *laterEvents) AppendEvents(events ...eventstore.Event) {
	if len(events) > 0 {
		l.found = true
	}
}

func (l *laterEvents) Query() *eventstore.SearchQueryBuilder {
	return l.query
}

// IsSuperseded reports whether a newer code was added to the aggregate
// since the notification of the event type was queued.
func (n *NotificationQueries) IsSuperseded(ctx context.Context, aggregate *eventstore.Aggregate, eventType eventstore.EventType, queuedAt time.Time) (bool, error) {
	for _, eventTypes := range supersedingEventTypes {
		if !slices.Contains(eventTypes, eventType) {
			continue
		}
		later := &laterEvents{
			query: eventstore.NewSearchQueryBuilder(eventstore.ColumnsEvent).
				InstanceID(aggregate.InstanceID).
				CreationDateAfter(queuedAt).
				AddQuery().
				AggregateTypes(aggregate.Type).
				AggregateIDs(aggregate.ID).
				EventTypes(eventTypes...).
				Builder(),
		}
		if err := n.es.FilterToQueryReducer(ctx, later); err != nil {
			return false, err
		}
		return later.found, nil
	}
	return false, nil
}
