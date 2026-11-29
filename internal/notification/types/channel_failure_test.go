package types

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	zchannels "github.com/zitadel/zitadel/internal/notification/channels"
	"github.com/zitadel/zitadel/internal/notification/channels/email"
	"github.com/zitadel/zitadel/internal/notification/channels/sms"
	"github.com/zitadel/zitadel/internal/notification/senders"
	"github.com/zitadel/zitadel/internal/notification/templates"
	"github.com/zitadel/zitadel/internal/query"
	"github.com/zitadel/zitadel/internal/zerrors"
)

type failingChannels struct {
	ChannelChains
	err error
}

func (c failingChannels) Email(context.Context) (*senders.Chain, *email.Config, error) {
	return nil, nil, c.err
}

func (c failingChannels) SMS(context.Context) (*senders.Chain, *sms.Config, error) {
	return nil, nil, c.err
}

func TestChannelFailureCancelsOnlyWithoutProvider(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantCancel bool
	}{
		{
			name: "connection failure is retried",
			err:  zerrors.ThrowInternal(errors.New("EOF"), "EMAIL-guvsQ", "Errors.SMTP.CouldNotStartTLS"),
		},
		{
			name:       "missing provider cancels",
			err:        zerrors.ThrowNotFound(nil, "QUERY-fwofw", "Errors.SMTPConfig.NotFound"),
			wantCancel: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			channels := failingChannels{err: tt.err}
			emailErr := generateEmail(context.Background(), channels, &query.NotifyUser{}, "", templates.TemplateData{}, nil, false, "")
			smsErr := generateSms(context.Background(), channels, &query.NotifyUser{}, templates.TemplateData{}, nil, false, "", "", "", nil)
			for _, err := range []error{emailErr, smsErr} {
				assert.Error(t, err)
				assert.Equal(t, tt.wantCancel, errors.Is(err, &zchannels.CancelError{}))
				if !tt.wantCancel {
					assert.ErrorIs(t, err, tt.err)
				}
			}
		})
	}
}
