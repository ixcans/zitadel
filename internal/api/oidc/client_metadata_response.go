package oidc

import (
	"context"
	"net/http"
	"slices"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// How the result of an authorization request reaches a client nobody registered: one resolved from a
// Client ID Metadata Document or one that registered itself without a token.

// checkClientIDMetadataDocumentResponseMode refuses every response mode but query, the default of the
// code flow. A browser carries a fragment over further redirects, so with response_mode=fragment an open
// redirector at a redirect URI would pass the code to a site the person never saw. The error is not
// redirected, as that would use the refused mode.
func checkClientIDMetadataDocumentResponseMode(clientID string, mode oidc.ResponseMode) error {
	if !isClientIDMetadataDocumentClient(clientID) || mode == "" || mode == oidc.ResponseModeQuery {
		return nil
	}
	return op.AsStatusError(oidc.ErrInvalidRequest().WithDescription("only response_mode query is supported for this client"), http.StatusBadRequest)
}

// authorizeError answers a failed authorization request. It is redirected to the client as usual,
// except for a client that registered itself: anyone can register any address, so redirecting there
// before the person saw a page would make the issuer an open redirector.
func (s *Server) authorizeError(ctx context.Context, r *op.ClientRequest[oidc.AuthRequest], err error) (*op.Redirect, error) {
	if isOpenRegistrationClientID(ctx, r.Client.GetID()) {
		return nil, op.AsStatusError(err, http.StatusBadRequest)
	}
	return op.TryErrorRedirect(ctx, r.Data, err, s.Provider().Encoder(), s.Provider().Logger())
}

// checkOpenRegistrationPrompt refuses prompt=none for a client that registered itself. Such a request
// can only fail, as the client needs the person's consent every time, and the failure would be a
// redirect without any interaction that also tells whether the person is signed in.
func checkOpenRegistrationPrompt(ctx context.Context, clientID string, prompt oidc.SpaceDelimitedArray) error {
	if isOpenRegistrationClientID(ctx, clientID) && slices.Contains(prompt, oidc.PromptNone) {
		return oidc.ErrInvalidRequest().WithDescription("prompt none is not supported for this client")
	}
	return nil
}
