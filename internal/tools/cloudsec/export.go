package cloudsec

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

const (
	// defaultCSVBytes bounds how much CSV text is handed back by default. The
	// gateway caps an export at 100k rows, which is far more than belongs in a
	// model's context; the response is cut at a row boundary with a trailing
	// comment row when it does not fit, mirroring the gateway's own truncation
	// convention.
	defaultCSVBytes = tools.DefaultExportBytes // 1 MiB
	maxCSVBytes     = tools.MaxExportBytes     // 8 MiB
)

// registerExport registers the single CSV export tool covering the four exportable
// datasets, which share one mechanism and differ only in dataset + selectors.
func registerExport() {
	params := []mcp.ToolOption{
		mcp.WithString("dataset",
			mcp.Required(),
			mcp.Description("Which dataset to export: 'findings' | 'inventory' | 'compliance' | 'query'. The selectors for that dataset are the same ones its list tool takes")),
		mcp.WithNumber("max_rows", mcp.Description("findings/inventory only: 1..100000 rows per resumable chunk; actual chunk rounds up to whole 1000-row pages. Next token is the trailing # next_cursor= comment.")),
		mcp.WithString("cursor", mcp.Description("findings/inventory only: prior chunk next_cursor; requires max_rows.")),
		mcp.WithNumber("max_bytes",
			mcp.Description(fmt.Sprintf("Maximum CSV bytes to return (default %d, max %d). A longer export is cut at a row boundary with a trailing '#' comment row", defaultCSVBytes, maxCSVBytes))),
	}
	// findings selectors; resumable chunk paging is declared separately above
	params = append(params, findingSelectorParams(false)...)
	// inventory selectors, minus 'account': the findings dataset declares it as a
	// repeatable array above, and one name cannot be two JSON types in one schema.
	// The inventory branch reads it with argScalar, which accepts either form.
	params = append(params,
		mcp.WithString("type",
			mcp.Description("dataset=inventory: filter to one resource_type (e.g. compute_instance | Identity | ThirdPartyAsset)")),
		mcp.WithString("provider",
			mcp.Description("dataset=inventory: producing-sweep filter (gcp | okta | …). Single-valued; use the repeatable 'source' selector with type=Identity")),
		mcp.WithString("region",
			mcp.Description("dataset=inventory: region filter. Single-valued")),
		mcp.WithBoolean("account_empty", mcp.Description("Select only resources whose cloud account is empty; omit account selectors to span the estate")),
		mcp.WithBoolean("account_unscoped",
			mcp.Description("dataset=inventory: deprecated alias of account_empty (only resources with empty cloud account)")),
	)
	params = append(params, identitySelectorParams()...)
	// compliance selectors
	params = append(params,
		mcp.WithString("framework",
			mcp.Description("dataset=compliance: framework id to assess (defaults to cis-gcp); ignored when 'assignment' is set")),
		mcp.WithString("assignment",
			mcp.Description("dataset=compliance: name of a scoped assignment to evaluate instead of the whole estate")),
	)
	// query selectors
	params = append(params,
		mcp.WithString("named",
			mcp.Description("dataset=query: a query-pack name; see cloudsec_list_queries")),
		mcp.WithString("text",
			mcp.Description("dataset=query: a text query")),
		mcp.WithObject("query",
			mcp.Description("dataset=query: a raw query DSL object")),
		mcp.WithString("project",
			mcp.Description("dataset=query: set to 'graph' to also project a subgraph; the only accepted value")),
	)
	// Overrides, declared last so they win over the dataset-specific descriptions
	// above for the names more than one dataset shares.
	params = append(params,
		mcp.WithArray("source", mcp.WithStringItems(), mcp.Description("findings: exactly one producer (hosted, ingest, other, none, both). inventory type=Identity: repeatable producing sweeps. Other inventory resource types do not support source; use provider.")),
		mcp.WithArray("account", mcp.WithStringItems(),
			mcp.Description("Account/project filter. Repeatable for dataset=findings; single-valued for dataset=inventory, where only the first value is used")),
		mcp.WithString("q",
			mcp.Description("Free-text filter: over the findings for dataset=findings, over the resource's identifying fields for dataset=inventory")),
		mcp.WithString("sort",
			mcp.Description("Page order. dataset=findings: 'lc_risk' (default) | 'severity' | 'first_seen' | 'due_at'. dataset=inventory: 'urn' (default) | 'risk' with type=Identity | 'last_seen' with type=ThirdPartyAsset")),
		mcp.WithArray("repo", mcp.WithStringItems(),
			mcp.Description("dataset=findings ONLY: source-repository filter, keyed '<owner>/<name>' as the 'repo' facet of cloudsec_get_finding_facets returns it. "+
				"LOWER-CASED here before it is sent, since the stored key is the repository urn's case-folded owner/name and the backend matches it exactly. "+
				"Supplying it on any other dataset is REJECTED rather than ignored — those rows have no repository, so dropping it would export the whole estate. "+
				"Repeatable; at most 100 values are honored")),
	)

	register(toolDef{
		name: "cloudsec_export_csv",
		description: "Export a cloud-security dataset as CSV text. Without max_rows the server walks the full filtered set, capped at 100k rows. findings/inventory support bounded resumable chunks: pass max_rows, then reuse the trailing # next_cursor= token as cursor with identical filters. A byte-truncated chunk is refused (raise max_bytes or lower max_rows), so a missing cursor never looks like completion. " +
			"Datasets and their selectors: 'findings' (the cloudsec_list_findings filters), 'inventory' (the cloudsec_list_inventory filters, including 'sort'), " +
			"'compliance' ('framework' or 'assignment'), 'query' (exactly one of 'named' / 'text' / 'query'). " +
			"Returns the CSV document itself, not JSON — use the list tools when you want structured rows.",
		readOnly: true,
		params:   params,
		handler:  handleExportCSV,
	})
}

func handleExportCSV(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	dataset := strings.ToLower(strings.TrimSpace(argString(args, "dataset")))
	if dataset == "" {
		return tools.ErrorResult("dataset parameter is required ('findings', 'inventory', 'compliance' or 'query')"), nil
	}

	if _, present := args["iac_attribution"]; present && dataset != "findings" {
		return tools.ErrorResult("iac_attribution applies only to dataset=findings"), nil
	}
	if _, present := args["has_iac_origin"]; present && dataset != "findings" && dataset != "inventory" {
		return tools.ErrorResult("has_iac_origin applies only to dataset=findings or inventory"), nil
	}

	limitBytes := defaultCSVBytes
	if n, ok := argInt(args, "max_bytes"); ok && n > 0 {
		if n > maxCSVBytes {
			n = maxCSVBytes
		}
		limitBytes = n
	}

	if _, present := args["max_rows"]; present {
		if dataset != "findings" && dataset != "inventory" {
			return tools.ErrorResult("max_rows applies only to findings/inventory"), nil
		}
		if _, e := strictPositiveInt(args, "max_rows", 100000); e != nil {
			return tools.ErrorResult(e.Error()), nil
		}
	}
	if raw, present := args["cursor"]; present {
		v, ok := raw.(string)
		if !ok || v == "" || len(v) > 4096 || strings.ContainsAny(v, "\r\n\x00") {
			return tools.ErrorResult("cursor must be a nonempty bounded token"), nil
		}
		if _, bounded := args["max_rows"]; !bounded {
			return tools.ErrorResult("cursor requires max_rows; an unbounded export cannot resume"), nil
		}
	}
	for _, key := range []string{"sla", "image_urn", "fix_state", "exploit_band", "grain", "resource_type", "cause"} {
		if _, present := args[key]; present && dataset != "findings" {
			return tools.ErrorResultf("%s applies only to dataset=findings", key), nil
		}
	}

	// `repo` reaches this tool's schema through the findings selector, so it is
	// declarable on any dataset — but only the findings walk has the column. Refused
	// rather than dropped for the reason findingRepoValues refuses: an ignored `repo`
	// does not export a narrower set, it exports the whole estate under a filter the
	// caller believes it applied. The other shared findings selectors predate this and
	// are still dropped; this is the one whose whole point is that it must not be.
	if _, scoped := args["repo"]; scoped && dataset != "findings" {
		return tools.ErrorResultf(
			"the 'repo' filter applies only to dataset=findings — a %s row has no repository, "+
				"so exporting one under a repository filter would return the whole estate. "+
				"Drop 'repo', or export dataset=findings.", dataset), nil
	}

	var (
		suffix string
		method = http.MethodGet
		query  = lc.Dict{}
		body   []byte
	)

	switch dataset {
	case "findings":
		suffix = "findings"
		if errResult := addFindingSelector(query, args, false); errResult != nil {
			return errResult, nil
		}
	case "inventory":
		suffix = "inventory"
		if errResult := addInventorySelector(query, args); errResult != nil {
			return errResult, nil
		}
		addScalars(query, args, "sort")
		addIdentitySelector(query, args)
	case "compliance":
		suffix = "compliance"
		addScalars(query, args, "framework", "assignment")
	case "query":
		suffix = "query"
		method = http.MethodPost
		qBody, errResult := queryBody(args)
		if errResult != nil {
			return errResult, nil
		}
		encoded, err := json.Marshal(qBody)
		if err != nil {
			return tools.ErrorResultf("could not encode query body: %v", err), nil
		}
		body = encoded
	default:
		return tools.ErrorResultf("unknown dataset %q: expected 'findings', 'inventory', 'compliance' or 'query'", dataset), nil
	}

	// Resolved AFTER the selectors, so every local refusal above — an unknown dataset,
	// an ambiguous query body, a malformed `repo` — is reported as the thing that is
	// actually wrong rather than as whatever the credential lookup happens to say. It is
	// needed from here on and not before.
	org, err := tools.GetOrganization(ctx)
	if err != nil {
		return tools.ErrorResultf("failed to get organization: %v", err), nil
	}

	values := queryValues(query)
	// format rides the query string on every dataset, including the POST one
	// (endpoint_cloudsec.go:892-895).
	values.Set("format", "csv")
	if _, present := args["max_rows"]; present {
		n, _ := strictPositiveInt(args, "max_rows", 100000)
		values.Set("max_rows", fmt.Sprint(n))
		if cursor := argString(args, "cursor"); cursor != "" {
			values.Set("cursor", cursor)
		}
	}

	path := orgPath(org, suffix)
	// Read one byte past the budget: enough to know the export was longer without
	// pulling a multi-megabyte document into memory to then throw most of it away.
	raw, err := rawRequest(ctx, org, method, path, values, body, csvTimeout, int64(limitBytes))
	if err != nil {
		return tools.ErrorResultf("cloudsec CSV export of %s failed: %s", dataset, describeErr(err)), nil
	}

	if _, bounded := args["max_rows"]; bounded && len(raw) > limitBytes {
		tools.LogExportRefused(ctx, limitBytes)
		return tools.ErrorResult("CSV chunk exceeded max_bytes; no resumable CSV was returned. Raise max_bytes or lower max_rows (minimum effective page is 1000 rows), or use structured list tools."), nil
	}
	checked, err := checkIaCCSVReceipt(query, string(raw))
	if err != nil {
		return tools.ErrorResult(err.Error()), nil
	}
	_, bounded := args["max_rows"]
	if err := checkCSVOutcome(checked, bounded, len(raw) <= limitBytes); err != nil {
		return tools.ErrorResult(err.Error()), nil
	}
	// The transport budget includes the receipt removed above. Keep that offset
	// when cutting CSV: a shortened body can still end inside a row at the byte
	// limit, even though its length now fits the original budget.
	csvBudget := limitBytes - (len(raw) - len(checked))
	if csvBudget <= 0 {
		tools.LogExportRefused(ctx, limitBytes)
		return tools.ErrorResult("CSV byte budget was exhausted by the selector receipt; raise max_bytes"), nil
	}
	kept, rows, cut := truncateCSV(checked, csvBudget)
	if cut {
		tools.LogExportCut(ctx, limitBytes, rows, len(kept))
	}
	return mcp.NewToolResultText(kept), nil
}

// A streamed gateway failure arrives as HTTP 200 with a one-cell control record.
// Parse records so marker-like text inside quoted evidence is not mistaken for a
// gateway failure. A byte-limited full export can end inside a record; truncateCSV
// handles that case, while an otherwise complete malformed body is refused.
func checkCSVOutcome(document string, bounded, complete bool) error {
	reader := csvReader(document)
	for {
		record, err := reader.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			if complete {
				return fmt.Errorf("gateway returned malformed CSV; no complete export was confirmed")
			}
			return nil
		}
		if len(record) != 1 {
			continue
		}
		if strings.HasPrefix(record[0], "# export aborted:") {
			return fmt.Errorf("gateway returned an incomplete CSV export: %s", record[0])
		}
		if bounded && strings.HasPrefix(record[0], "# truncated at ") {
			return fmt.Errorf("gateway truncated a bounded CSV export without a resume cursor; no complete chunk was confirmed")
		}
	}
}

// truncateCSV cuts a CSV document at the last complete row that fits in limit bytes
// and appends a comment row saying so, so a caller never sees a half row and never
// mistakes a cut export for a complete one. The gateway uses the same '#' comment
// convention for its own 100k-row cap.
//
// The document is only ever read one byte past the budget, so the note cannot report
// the export's real total size — it says how much was kept, not what was dropped.
//
// rows is how many rows a cut document keeps after its header.
func truncateCSV(csv string, limit int) (kept string, rows int, isCut bool) {
	if limit <= 0 || len(csv) <= limit {
		return csv, 0, false
	}
	reader := csvReader(csv)
	cut, records := 0, 0
	for {
		_, err := reader.Read()
		if err != nil {
			break
		}
		end := int(reader.InputOffset())
		if end > limit {
			break
		}
		cut = end
		records++
	}
	return csv[:cut] + fmt.Sprintf("# truncated by lc-mcp-server after %d bytes; the export was longer — narrow the filters or raise max_bytes\n", cut),
		max(records-1, 0), true
}

func csvReader(document string) *csv.Reader {
	reader := csv.NewReader(strings.NewReader(document))
	reader.FieldsPerRecord = -1
	return reader
}

// queryValues encodes a cloudsec query dict as URL values, matching how the SDK's
// own getStringKV encodes the same dict for the JSON reads: a []string becomes
// REPEATED keys and scalars are stringified with %v (so a bool travels as
// true/false, which the gateway's strconv.ParseBool accepts).
//
// Empty string elements are preserved: owner="" selects the unassigned findings
// bucket and an empty posture_* value selects assets no source reported that fact
// for, so dropping them would silently widen the export.
func queryValues(d lc.Dict) url.Values {
	values := url.Values{}
	for k, v := range d {
		switch typed := v.(type) {
		case []string:
			for _, e := range typed {
				values.Add(k, e)
			}
		case []interface{}:
			for _, e := range typed {
				values.Add(k, fmt.Sprintf("%v", e))
			}
		default:
			values.Set(k, fmt.Sprintf("%v", typed))
		}
	}
	return values
}
