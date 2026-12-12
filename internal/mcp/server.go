package mcp

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/corytron/truenas-remote-mcp/internal/oauth"
	"github.com/modelcontextprotocol/go-sdk/auth"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// RequiredScope is the scope /mcp demands (a token with only offline_access
// is refused with 403 insufficient_scope).
const RequiredScope = "truenas:read"

// Options configures Handler.
type Options struct {
	Source  Source
	Journal Journal
	// Verify checks an access token (oauth.Server.Verify).
	Verify func(token string) (oauth.TokenInfo, error)
	// Resource is the exact MCP URL, e.g. https://mcp.example.net/mcp. A token
	// whose audience differs is refused here as well as in Verify.
	Resource string
	// MetadataURL is the RFC 9728 document named in the 401 challenge.
	// Empty means derive it from Resource (design §3.1).
	MetadataURL string
	Version     string
	PageSize    int // default DefaultPageSize
	Log         *slog.Logger
}

// MetadataURLFor derives the protected-resource metadata URL for resource:
// https://host/.well-known/oauth-protected-resource/<path> (RFC 9728 §3.1).
func MetadataURLFor(resource string) (string, error) {
	u, err := url.Parse(resource)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", errors.New("mcp: resource must be an https URL")
	}
	return u.Scheme + "://" + u.Host + "/.well-known/oauth-protected-resource" + u.Path, nil
}

// Handler returns the /mcp handler: streamable HTTP behind RequireBearerToken,
// with cross-origin protection on. Mount it at the path of Options.Resource.
func Handler(o Options) (http.Handler, error) {
	if o.Source == nil || o.Journal == nil || o.Verify == nil {
		return nil, errors.New("mcp: Source, Journal and Verify are required")
	}
	if o.MetadataURL == "" {
		m, err := MetadataURLFor(o.Resource)
		if err != nil {
			return nil, err
		}
		o.MetadataURL = m
	}
	if o.PageSize <= 0 {
		o.PageSize = DefaultPageSize
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	srv := NewServer(o)
	h := sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return srv }, &sdk.StreamableHTTPOptions{
		Stateless:    true,
		JSONResponse: true,
		// The only input is a cursor.
		MaxRequestBodyBytes: 64 << 10,
		Logger:              o.Log,
	})
	verifier := func(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		ti, err := o.Verify(token)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", auth.ErrInvalidToken, err)
		}
		if subtle.ConstantTimeCompare([]byte(ti.Audience), []byte(o.Resource)) != 1 {
			return nil, fmt.Errorf("%w: wrong audience", auth.ErrInvalidToken)
		}
		return &auth.TokenInfo{Scopes: ti.Scopes, Expiration: ti.Expiration, UserID: ti.UserID}, nil
	}
	protected := auth.RequireBearerToken(verifier, &auth.RequireBearerTokenOptions{ResourceMetadataURL: o.MetadataURL, Scopes: []string{RequiredScope}})(h)
	return http.NewCrossOriginProtection().Handler(protected), nil
}

// NewServer builds the SDK server with the three tools registered.
func NewServer(o Options) *sdk.Server {
	if o.PageSize <= 0 {
		o.PageSize = DefaultPageSize
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	t := &tools{src: o.Source, j: o.Journal, log: o.Log, pageSize: o.PageSize}
	s := sdk.NewServer(&sdk.Implementation{Name: "truenas-remote-mcp", Version: o.Version}, &sdk.ServerOptions{
		Instructions: "Read-only view of one TrueNAS SCALE system. " + untrustedNote,
	})
	ro := func(title string) *sdk.ToolAnnotations {
		f := false
		return &sdk.ToolAnnotations{Title: title, ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: &f}
	}
	sdk.AddTool(s, &sdk.Tool{
		Name:  "list_alerts",
		Title: "List TrueNAS alerts",
		Description: "Every current, non-dismissed TrueNAS alert, most severe first, including TrueNAS's combined AppUpdate alert. " +
			"Each alert has level, level_rank (1-7) and level_meaning; judge importance by rank:\n" + levelTable() +
			"If reachable is false the NAS link is down and the list is empty because nothing current is known. " + untrustedNote,
		Annotations: ro("List TrueNAS alerts"),
	}, t.listAlerts)
	sdk.AddTool(s, &sdk.Tool{
		Name:  "list_app_updates",
		Title: "List app updates",
		Description: "Installed TrueNAS apps with an update available, with installed and latest versions. " +
			"update_kind is 'version' (a new catalog version) or 'image' (same app version, newer container image); " +
			"an app with both appears twice. If reachable is false the NAS link is down and the list is empty. " + untrustedNote,
		Annotations: ro("List app updates"),
	}, t.listAppUpdates)
	sdk.AddTool(s, &sdk.Tool{
		Name:  "get_changes",
		Title: "Get changes since last call",
		Description: "What changed (alerts appearing, clearing or changing level; app updates appearing or being applied; NAS unreachable/reachable) since the cursor. " +
			"With no cursor it returns the current state as a baseline plus a cursor. Store the returned cursor and pass it next time; " +
			"if has_more is true call again at once with the new cursor. reset=true means the cursor was too old and the baseline replaces what you held. " +
			"Alert level scale (level_rank):\n" + levelTable() + untrustedNote,
		Annotations: ro("Get changes"),
	}, t.getChanges)
	return s
}
