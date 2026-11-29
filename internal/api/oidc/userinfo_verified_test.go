package oidc

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/query"
)

func Test_userInfoToOIDC_verificationClaims(t *testing.T) {
	human := func(email string, emailVerified bool, phone string, phoneVerified bool) *query.OIDCUserInfo {
		return &query.OIDCUserInfo{
			User: &query.User{
				ID:   "human1",
				Type: domain.UserTypeHuman,
				Human: &query.Human{
					Email:           domain.EmailAddress(email),
					IsEmailVerified: emailVerified,
					Phone:           domain.PhoneNumber(phone),
					IsPhoneVerified: phoneVerified,
				},
			},
		}
	}
	scope := []string{oidc.ScopeOpenID, oidc.ScopeEmail, oidc.ScopePhone}
	tests := []struct {
		name string
		user *query.OIDCUserInfo
		want map[string]any
	}{
		{
			name: "unverified email and phone are stated false",
			user: human("new@example.com", false, "+31123456789", false),
			want: map[string]any{
				"sub":                   "human1",
				"email":                 "new@example.com",
				"email_verified":        false,
				"phone_number":          "+31123456789",
				"phone_number_verified": false,
			},
		},
		{
			name: "verified email and phone are stated true",
			user: human("old@example.com", true, "+31123456789", true),
			want: map[string]any{
				"sub":                   "human1",
				"email":                 "old@example.com",
				"email_verified":        true,
				"phone_number":          "+31123456789",
				"phone_number_verified": true,
			},
		},
		{
			name: "no phone states no phone claims",
			user: human("new@example.com", false, "", false),
			want: map[string]any{
				"sub":            "human1",
				"email":          "new@example.com",
				"email_verified": false,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := userInfoToOIDC(tt.user, true, scope, "https://foo.com/assets")

			assert.Equal(t, tt.want, marshalToMap(t, info), "userinfo")

			idToken := oidc.NewIDTokenClaims("issuer", "human1", []string{"client"}, time.Time{}, time.Time{}, "", "", nil, "client", 0)
			idToken.SetUserInfo(info)
			got := marshalToMap(t, idToken)
			for k, v := range tt.want {
				assert.Equal(t, v, got[k], "id token claim %s", k)
			}
			for _, k := range []string{"email_verified", "phone_number_verified"} {
				if _, ok := tt.want[k]; !ok {
					assert.NotContains(t, got, k, "id token")
				}
			}

			introspection := new(oidc.IntrospectionResponse)
			introspection.SetUserInfo(info)
			got = marshalToMap(t, introspection)
			for k, v := range tt.want {
				assert.Equal(t, v, got[k], "introspection claim %s", k)
			}
		})
	}
}

func marshalToMap(t *testing.T, v any) map[string]any {
	t.Helper()
	data, err := json.Marshal(v)
	require.NoError(t, err)
	out := make(map[string]any)
	require.NoError(t, json.Unmarshal(data, &out))
	return out
}
