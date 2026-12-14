package tools

import (
	"context"

	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
)

const fleetAIAgentPermission = "ai_agent.operate"

// fleetAggregateKeys are the board answer's numbers over the whole scope (every page): rollups, counts and
// per-site counts. They count organizations a filtered page no longer names, so they are dropped whenever an
// organization the caller can see has not granted ai_agent.operate, whatever page that organization is on.
var fleetAggregateKeys = []string{"rollups", "rollups_partial", "total_orgs", "matched", "sites"}

// FilterFleetByAIAgentPermission withholds, from a cross-tenant board answer (cloudsec_get_fleet_overview,
// deception_get_fleet_summary), the organizations whose ai_agent.operate permission the caller lacks. It
// mutates resp in place.
//
// The boards are org-data-bearing reads with no {oid} in their path, so the dispatcher, which keys its
// ai_agent.operate check off the effective OID, never covers them. An org that revoked ai_agent.operate did so
// to keep agents out of exactly this data, so the check is applied here:
//   - rows (orgs, pending_failed) of such organizations are dropped;
//   - their ids are dropped from the id lists (pending, not_subscribed, order, unavailable_sites[].oids);
//   - when any organization the caller can see lacks the permission, the scope-wide numbers are dropped too
//     (rollups_withheld), since they may include organizations on other pages.
//
// One WhoAmI backs every check: PermissionCache caches it against the caller's credential. If the check cannot
// run (enforcement off, no cache wired, WhoAmI failure) the payload is left untouched: this is a policy
// filter, not the tenant boundary, which the gateway owns.
func FilterFleetByAIAgentPermission(ctx context.Context, org *lc.Organization, resp map[string]interface{}) {
	if !auth.IsPermissionEnforcementEnabled(ctx) {
		return
	}
	permCache := auth.GetPermissionCache(ctx)
	if permCache == nil {
		return
	}
	who, err := permCache.WhoAmI(ctx, org)
	if err != nil {
		return
	}
	allowed := func(oid string) bool { return who.HasPermissionForOrg(oid, fleetAIAgentPermission) }
	if !anyVisibleOrgDenied(who) {
		return
	}

	denied := map[string]bool{}
	for _, key := range []string{"orgs", "pending_failed"} {
		rows, ok := resp[key].([]interface{})
		if !ok {
			continue
		}
		kept := make([]interface{}, 0, len(rows))
		for _, row := range rows {
			oid := ""
			if m, ok := row.(map[string]interface{}); ok {
				oid, _ = m["oid"].(string)
			}
			// A row that cannot be attributed to an org is kept rather than silently dropped on a shape we do
			// not recognize.
			if oid != "" && !allowed(oid) {
				denied[oid] = true
				continue
			}
			kept = append(kept, row)
		}
		resp[key] = kept
	}
	filterIDs := func(v interface{}) ([]interface{}, bool) {
		ids, ok := v.([]interface{})
		if !ok {
			return nil, false
		}
		kept := make([]interface{}, 0, len(ids))
		for _, id := range ids {
			if oid, ok := id.(string); ok && oid != "" && !allowed(oid) {
				denied[oid] = true
				continue
			}
			kept = append(kept, id)
		}
		return kept, true
	}
	for _, key := range []string{"pending", "not_subscribed", "order"} {
		if kept, ok := filterIDs(resp[key]); ok {
			resp[key] = kept
		}
	}
	if sites, ok := resp["unavailable_sites"].([]interface{}); ok {
		for _, site := range sites {
			m, ok := site.(map[string]interface{})
			if !ok {
				continue
			}
			if kept, ok := filterIDs(m["oids"]); ok {
				m["oids"] = kept
				m["org_count"] = len(kept)
			}
		}
	}

	for _, key := range fleetAggregateKeys {
		delete(resp, key)
	}
	resp["rollups_withheld"] = true
	skipped, ok := resp["skipped"].(map[string]interface{})
	if !ok {
		skipped = map[string]interface{}{}
		resp["skipped"] = skipped
	}
	skipped["ai_agent_operate_denied"] = len(denied)
}

// anyVisibleOrgDenied reports whether an organization the credential can see lacks ai_agent.operate.
func anyVisibleOrgDenied(who lc.WhoAmIJsonResponse) bool {
	if who.UserPermissions != nil {
		for oid := range *who.UserPermissions {
			if !who.HasPermissionForOrg(oid, fleetAIAgentPermission) {
				return true
			}
		}
	}
	if who.Organizations != nil {
		for _, oid := range *who.Organizations {
			if !who.HasPermissionForOrg(oid, fleetAIAgentPermission) {
				return true
			}
		}
	}
	return false
}
