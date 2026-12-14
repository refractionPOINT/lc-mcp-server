package tools

import (
	"context"

	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
)

// FilterFleetByAIAgentPermission drops fleet rows for orgs whose ai_agent.operate
// permission the caller lacks, mutating resp in place.
//
// The fleet boards (cloudsec_get_fleet_overview, deception_get_fleet_summary) are
// org-data-bearing reads with no {oid} in their path, so the dispatcher, which keys
// its ai_agent.operate check off the effective OID, never covers them. An org that revoked ai_agent.operate did so to keep agents
// out of exactly this data, so the check is applied per row here instead.
//
// One WhoAmI backs every row: PermissionCache caches it against the caller's
// credential, so N orgs cost one round trip. If the check cannot run (enforcement
// off, no cache wired, WhoAmI failure) the payload is left untouched — this is a
// policy filter, not the tenant boundary, which the gateway owns.
func FilterFleetByAIAgentPermission(ctx context.Context, org *lc.Organization, resp map[string]interface{}) {
	if !auth.IsPermissionEnforcementEnabled(ctx) {
		return
	}
	permCache := auth.GetPermissionCache(ctx)
	if permCache == nil {
		return
	}

	denied := 0
	// orgs holds the board's rows; pending_failed (Deception) holds per-org rows too.
	for _, key := range []string{"orgs", "pending_failed"} {
		rows, ok := resp[key].([]interface{})
		if !ok || len(rows) == 0 {
			continue
		}
		kept := make([]interface{}, 0, len(rows))
		for _, row := range rows {
			oid := ""
			if m, ok := row.(map[string]interface{}); ok {
				oid, _ = m["oid"].(string)
			}
			if oid == "" {
				// Cannot attribute the row to an org: keep it rather than silently
				// dropping data on a shape we do not recognize.
				kept = append(kept, row)
				continue
			}
			allowed, err := permCache.CheckPermission(ctx, org, oid, "ai_agent.operate")
			if err != nil {
				// Fail open on an infrastructure error, as above.
				kept = append(kept, row)
				continue
			}
			if !allowed {
				denied++
				continue
			}
			kept = append(kept, row)
		}
		resp[key] = kept
	}

	if denied == 0 {
		return
	}

	// The rollups are computed gateway-side across the unfiltered set, so once a
	// row is withheld they describe a population that includes it. Drop them
	// rather than reporting aggregates over data this caller may not see.
	delete(resp, "rollups")
	skipped, ok := resp["skipped"].(map[string]interface{})
	if !ok {
		skipped = map[string]interface{}{}
		resp["skipped"] = skipped
	}
	skipped["ai_agent_operate_denied"] = denied
	resp["rollups_withheld"] = true
}
