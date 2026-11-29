package types

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	zchannels "github.com/zitadel/zitadel/internal/notification/channels"
	"github.com/zitadel/zitadel/internal/notification/channels/email"
	"github.com/zitadel/zitadel/internal/notification/channels/sms"
	"github.com/zitadel/zitadel/internal/notification/channels/smtp"
	"github.com/zitadel/zitadel/internal/notification/senders"
	"github.com/zitadel/zitadel/internal/notification/templates"
	"github.com/zitadel/zitadel/internal/query"
	"github.com/zitadel/zitadel/internal/zerrors"
)

// failingChannels fails the read of the email provider (configErr),
// or the creation of its channels and of the SMS channels (err).
type failingChannels struct {
	ChannelChains
	configErr error
	err       error
}

func (c failingChannels) EmailConfig(context.Context) (*email.Config, error) {
	if c.configErr != nil {
		return nil, c.configErr
	}
	return &email.Config{}, nil
}

func (c failingChannels) Email(context.Context, *email.Config) (*senders.Chain, error) {
	return nil, c.err
}

func (c failingChannels) SMS(context.Context) (*senders.Chain, *sms.Config, error) {
	return nil, nil, c.err
}

// sendEmail returns the error of sending an email, as the worker sees it:
// the provider is read before anything is rendered.
func sendEmail(channels ChannelChains) error {
	notify := SendEmail(context.Background(), channels, "", nil, &query.NotifyUser{}, nil, "", nil)
	return notify("", nil, "", false)
}

func TestChannelFailureCancelsOnlyWithoutProvider(t *testing.T) {
	missing := zerrors.ThrowNotFound(nil, "QUERY-fwofw", "Errors.SMTPConfig.NotFound")
	unreadable := zerrors.ThrowInternal(errors.New("decrypt failed"), "QUERY-KyY2o", "Errors.Internal")
	connection := zerrors.ThrowInternal(errors.New("EOF"), "EMAIL-guvsQ", "Errors.SMTP.CouldNotStartTLS")

	t.Run("provider cannot be read", func(t *testing.T) {
		tests := []struct {
			name       string
			err        error
			wantCancel bool
		}{
			{name: "missing provider cancels", err: missing, wantCancel: true},
			{name: "unreadable provider is retried", err: unreadable},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				err := sendEmail(failingChannels{configErr: tt.err})
				assert.Error(t, err)
				assert.Equal(t, tt.wantCancel, errors.Is(err, &zchannels.CancelError{}))
				if !tt.wantCancel {
					assert.ErrorIs(t, err, tt.err)
				}
			})
		}
	})

	t.Run("channels cannot be created", func(t *testing.T) {
		tests := []struct {
			name       string
			err        error
			wantCancel bool
		}{
			{name: "missing provider cancels", err: missing, wantCancel: true},
			{name: "connection failure is retried", err: connection},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				channels := failingChannels{err: tt.err}
				emailErr := generateEmail(context.Background(), channels, &email.Config{}, smtp.Rule{}, &query.NotifyUser{}, "", templates.TemplateData{}, nil, false, "", nil)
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
	})
}
