package pricing

import (
	"context"

	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

// orgHandle is the caller's token for one request. An anonymous handle (no
// credential at all) has no token and cannot refresh.
type orgHandle struct {
	current func() string
	renew   func() string
}

func (h *orgHandle) jwt() string {
	if h == nil || h.current == nil {
		return ""
	}
	return h.current()
}

func (h *orgHandle) refresh() string {
	if h == nil || h.renew == nil {
		return ""
	}
	return h.renew()
}

// credential returns the caller's token handle. No authentication context at all
// means an anonymous caller (the public price list). A context that exists but
// cannot produce a token is an error: the caller asked as someone, and answering as
// nobody would be a wrong answer.
func credential(ctx context.Context) (*orgHandle, error) {
	if _, err := auth.FromContext(ctx); err != nil {
		return &orgHandle{}, nil
	}
	org, err := tools.GetOrganization(ctx)
	if err != nil {
		return nil, err
	}
	if org.GetCurrentJWT() == "" {
		org.RefreshJWT(0)
	}
	return &orgHandle{current: org.GetCurrentJWT, renew: func() string { return org.RefreshJWT(0) }}, nil
}
