package user

import (
	"context"
	"net/url"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/zitadel/zitadel/internal/api/http"
	z_oidc "github.com/zitadel/zitadel/internal/api/oidc"
	"github.com/zitadel/zitadel/internal/query"
	"github.com/zitadel/zitadel/pkg/grpc/user/v2"
)

func (s *Server) ListConnectedApps(ctx context.Context, req *connect.Request[user.ListConnectedAppsRequest]) (*connect.Response[user.ListConnectedAppsResponse], error) {
	apps, err := s.query.ListConnectedApps(ctx, req.Msg.GetUserId(), s.checkPermission)
	if err != nil {
		return nil, err
	}
	issuerHosts, err := s.issuerHosts(ctx)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&user.ListConnectedAppsResponse{
		Apps: connectedAppsToPb(apps, issuerHosts),
	}), nil
}

func (s *Server) DisconnectApp(ctx context.Context, req *connect.Request[user.DisconnectAppRequest]) (*connect.Response[user.DisconnectAppResponse], error) {
	details, err := s.command.DisconnectOIDCClient(ctx, req.Msg.GetUserId(), req.Msg.GetClientId(), s.query.LiveOIDCClientSessionIDs)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&user.DisconnectAppResponse{
		DisconnectedAt: timestamppb.New(details.EventDate),
	}), nil
}

// issuerHosts returns the hosts this instance is served under, any of which an app may have
// registered itself with.
func (s *Server) issuerHosts(ctx context.Context) ([]string, error) {
	domainCtx := http.DomainContext(ctx)
	hosts := []string{hostname(domainCtx.InstanceHost), hostname(domainCtx.PublicHost)}

	domains, err := s.query.SearchInstanceDomains(ctx, &query.InstanceDomainSearchQueries{})
	if err != nil {
		return nil, err
	}
	for _, domain := range domains.Domains {
		hosts = append(hosts, domain.Domain)
	}
	trusted, err := s.query.SearchInstanceTrustedDomains(ctx, &query.InstanceTrustedDomainSearchQueries{})
	if err != nil {
		return nil, err
	}
	for _, domain := range trusted.Domains {
		hosts = append(hosts, domain.Domain)
	}
	return hosts, nil
}

// hostname returns host without its port.
func hostname(host string) string {
	return (&url.URL{Host: host}).Hostname()
}

func connectedAppsToPb(apps []*query.ConnectedApp, issuerHosts []string) []*user.ConnectedApp {
	result := make([]*user.ConnectedApp, len(apps))
	for i, app := range apps {
		selfRegistered, name, hosts := z_oidc.ConnectedAppIdentity(app.ClientID, issuerHosts)
		// The name of a self-registered client is part of its client_id, the name of any other one
		// was recorded when the person signed in.
		if !selfRegistered {
			name = app.ClientName
		}
		result[i] = &user.ConnectedApp{
			ClientId:       app.ClientID,
			ClientName:     name,
			SelfRegistered: selfRegistered,
			Hosts:          hosts,
			ConnectedAt:    timestamppb.New(app.ConnectedAt),
			LastUsedAt:     timestamppb.New(app.LastUsedAt),
		}
	}
	return result
}
