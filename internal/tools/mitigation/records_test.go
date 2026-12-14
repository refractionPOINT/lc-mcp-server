package mitigation

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/exttest"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/hive"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	catalogTag = "lc:catalog-sha256:0123456789abcdef0123456789abcdef"
	oldTag     = "lc:catalog-sha256:ffffffffffffffffffffffffffffffff"
)

func run(t *testing.T, name string, args map[string]interface{}) (*mcp.CallToolResult, map[string]interface{}, string) {
	t.Helper()
	ctx := fakeAPI.Context(t, auth.AuthModeUIDOAuth, exttest.OID)
	res, err := tools.CallTool(ctx, name, args)
	require.NoError(t, err)
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	var body map[string]interface{}
	_ = json.Unmarshal([]byte(b.String()), &body)
	return res, body, b.String()
}

// catalogGateway answers the catalog with one entry for "cve-1" and its state.
func catalogGateway(t *testing.T, state string) *testutil.ProductGateway {
	g := testutil.NewProductGateway(t, fakeAPI, exttest.OID)
	g.Reply("catalog", http.StatusOK, map[string]interface{}{"data": []interface{}{
		map[string]interface{}{"id": "cve-1", "tag": catalogTag, "data": map[string]interface{}{"title": "Block it", "status": "active", "action": map[string]interface{}{"kind": "x"}}},
	}})
	g.Reply("catalog_status", http.StatusOK, map[string]interface{}{"data": []interface{}{
		map[string]interface{}{"id": "cve-1", "state": state},
	}})
	return g
}

func TestInstallCatalogRecordCreatesADraftCreateOnly(t *testing.T) {
	g := catalogGateway(t, "new")
	res, body, text := run(t, "mitigation_install_catalog_record", map[string]interface{}{"id": "cve-1"})
	require.False(t, res.IsError, text)
	assert.Equal(t, "installed", body["outcome"])
	_, writes := g.Snapshot()
	require.Len(t, writes, 1)
	w := writes[0]
	assert.Equal(t, recordHive, w.Hive)
	assert.Equal(t, "cve-1", w.Key)
	assert.Equal(t, hive.CreateOnlyEtag, w.Etag, "a new record is written create-only")
	assert.Equal(t, "draft", w.Data["status"], "a catalog record is always installed as a draft")
	assert.Equal(t, "Block it", w.Data["title"])
	assert.Equal(t, true, w.UsrMtd["enabled"])
	assert.Equal(t, []interface{}{catalogTag}, w.UsrMtd["tags"])
	calls, _ := g.Snapshot()
	for _, c := range calls {
		assert.True(t, c.Impersonated, "catalog reads run with the caller's permissions")
	}
}

func TestInstallCatalogRecordLeavesARecordThatAppearedMeanwhile(t *testing.T) {
	g := catalogGateway(t, "new")
	g.Seed(recordHive, "cve-1", map[string]interface{}{"title": "mine", "status": "active"}, nil, "e1")
	res, body, text := run(t, "mitigation_install_catalog_record", map[string]interface{}{"id": "cve-1"})
	require.False(t, res.IsError, text)
	assert.Equal(t, "exists", body["outcome"])
	assert.Equal(t, "mine", g.Record(recordHive, "cve-1")["data"].(map[string]interface{})["title"])
}

func TestInstallCatalogRecordUpdateKeepsStatusAndMetadata(t *testing.T) {
	g := catalogGateway(t, "update_available")
	g.Seed(recordHive, "cve-1", map[string]interface{}{"title": "old", "status": "active"},
		map[string]interface{}{"enabled": false, "tags": []interface{}{"team-a", oldTag}, "comment": "keep", "expiry": float64(0)}, "e1")
	res, body, text := run(t, "mitigation_install_catalog_record", map[string]interface{}{"id": "cve-1"})
	require.False(t, res.IsError, text)
	assert.Equal(t, "updated", body["outcome"])
	_, writes := g.Snapshot()
	require.Len(t, writes, 1)
	w := writes[0]
	assert.Equal(t, "e1", w.Etag, "the update is conditional on the record read")
	assert.Equal(t, "active", w.Data["status"], "an active record stays active")
	assert.Equal(t, "Block it", w.Data["title"])
	assert.Equal(t, false, w.UsrMtd["enabled"])
	assert.Equal(t, "keep", w.UsrMtd["comment"])
	assert.Equal(t, []interface{}{"team-a", catalogTag}, w.UsrMtd["tags"], "the old catalog tag is replaced, other tags kept")
}

func TestInstallCatalogRecordUpdateOfADraftStaysDraft(t *testing.T) {
	g := catalogGateway(t, "update_available")
	g.Seed(recordHive, "cve-1", map[string]interface{}{"title": "old", "status": "draft"}, nil, "e1")
	res, _, text := run(t, "mitigation_install_catalog_record", map[string]interface{}{"id": "cve-1"})
	require.False(t, res.IsError, text)
	_, writes := g.Snapshot()
	require.Len(t, writes, 1)
	assert.Equal(t, "draft", writes[0].Data["status"], "the catalog's own status never activates a record")
}

func TestInstallCatalogRecordRefusesToDiscardEditsUnlessAsked(t *testing.T) {
	g := catalogGateway(t, "edited")
	g.Seed(recordHive, "cve-1", map[string]interface{}{"title": "edited", "status": "draft"}, nil, "e1")
	res, _, text := run(t, "mitigation_install_catalog_record", map[string]interface{}{"id": "cve-1"})
	require.True(t, res.IsError)
	assert.Contains(t, text, "replace_edited")
	_, writes := g.Snapshot()
	assert.Empty(t, writes)

	res, body, text := run(t, "mitigation_install_catalog_record", map[string]interface{}{"id": "cve-1", "replace_edited": true})
	require.False(t, res.IsError, text)
	assert.Equal(t, "updated", body["outcome"])
}

func TestInstallCatalogRecordCurrentWritesNothing(t *testing.T) {
	g := catalogGateway(t, "current")
	res, body, text := run(t, "mitigation_install_catalog_record", map[string]interface{}{"id": "cve-1"})
	require.False(t, res.IsError, text)
	assert.Equal(t, "current", body["outcome"])
	_, writes := g.Snapshot()
	assert.Empty(t, writes)
}

func TestInstallCatalogRecordReportsARecordThatChanged(t *testing.T) {
	// The record vanished between the catalog status and the read.
	g := catalogGateway(t, "update_available")
	res, body, text := run(t, "mitigation_install_catalog_record", map[string]interface{}{"id": "cve-1"})
	require.False(t, res.IsError, text)
	assert.Equal(t, "changed", body["outcome"])
	_, writes := g.Snapshot()
	assert.Empty(t, writes)
}

// The catalog state moved between the first look and the re-check after the record was read: nothing is written.
func TestInstallCatalogRecordReportsAStateThatChanged(t *testing.T) {
	g := catalogGateway(t, "update_available")
	g.Seed(recordHive, "cve-1", map[string]interface{}{"title": "old", "status": "draft"}, nil, "e1")
	calls := 0
	g.ReplyFunc("catalog_status", func(map[string]interface{}) (int, interface{}) {
		calls++
		state := "update_available"
		if calls > 1 {
			state = "edited"
		}
		return http.StatusOK, map[string]interface{}{"data": []interface{}{map[string]interface{}{"id": "cve-1", "state": state}}}
	})
	res, body, text := run(t, "mitigation_install_catalog_record", map[string]interface{}{"id": "cve-1"})
	require.False(t, res.IsError, text)
	assert.Equal(t, "changed", body["outcome"])
	assert.Equal(t, 2, calls)
	_, writes := g.Snapshot()
	assert.Empty(t, writes)
}

// Someone wrote the record between the read and the update: the hive refuses the write over the etag read.
func TestInstallCatalogRecordReportsARecordWrittenMeanwhile(t *testing.T) {
	g := catalogGateway(t, "update_available")
	g.Seed(recordHive, "cve-1", map[string]interface{}{"title": "old", "status": "draft"}, nil, "e1")
	calls := 0
	g.ReplyFunc("catalog_status", func(map[string]interface{}) (int, interface{}) {
		calls++
		if calls > 1 {
			g.SetEtagLocked(recordHive, "cve-1", "e2")
		}
		return http.StatusOK, map[string]interface{}{"data": []interface{}{map[string]interface{}{"id": "cve-1", "state": "update_available"}}}
	})
	res, body, text := run(t, "mitigation_install_catalog_record", map[string]interface{}{"id": "cve-1"})
	require.False(t, res.IsError, text)
	assert.Equal(t, "changed", body["outcome"])
	_, writes := g.Snapshot()
	require.Len(t, writes, 1, "the write was attempted over the etag read")
	assert.Equal(t, "e1", writes[0].Etag)
	assert.Equal(t, "old", g.Record(recordHive, "cve-1")["data"].(map[string]interface{})["title"], "the record is untouched")
}

// The first create-only write landed but its answer was lost and the SDK resent it: the resend fails against
// the record it created. The record holds exactly what was sent, so the outcome is installed, not exists.
func TestInstallCatalogRecordRecognisesItsOwnResentWrite(t *testing.T) {
	g := catalogGateway(t, "new")
	g.Seed(recordHive, "cve-1", map[string]interface{}{"title": "Block it", "status": "draft", "action": map[string]interface{}{"kind": "x"}}, nil, "e1")
	res, body, text := run(t, "mitigation_install_catalog_record", map[string]interface{}{"id": "cve-1"})
	require.False(t, res.IsError, text)
	assert.Equal(t, "installed", body["outcome"])
}

func TestSetRecordStatusRefusesARecordChangedMeanwhile(t *testing.T) {
	g := testutil.NewProductGateway(t, fakeAPI, exttest.OID)
	g.Seed(recordHive, "cve-1", map[string]interface{}{"title": "t", "status": "draft"}, nil, "e1")
	g.BeforeWriteLocked = func(testutil.HiveWrite) { g.SetEtagLocked(recordHive, "cve-1", "e2") }
	res, _, text := run(t, "mitigation_set_record_status", map[string]interface{}{"id": "cve-1", "status": "active"})
	require.True(t, res.IsError)
	assert.Contains(t, text, "changed since it was read")
	assert.Equal(t, "draft", g.Record(recordHive, "cve-1")["data"].(map[string]interface{})["status"])
}

// The hive checks an etag only against a stored record (outside the Workflows hives): a record deleted between
// the read and the write is created again. The tool says so in its description; this pins the behaviour.
func TestSetRecordStatusOverADeletedRecordCreatesIt(t *testing.T) {
	g := testutil.NewProductGateway(t, fakeAPI, exttest.OID)
	g.Seed(recordHive, "cve-1", map[string]interface{}{"title": "t", "status": "draft"}, nil, "e1")
	g.BeforeWriteLocked = func(testutil.HiveWrite) { g.DeleteLocked(recordHive, "cve-1") }
	res, _, text := run(t, "mitigation_set_record_status", map[string]interface{}{"id": "cve-1", "status": "active"})
	require.False(t, res.IsError, text)
	assert.Equal(t, "active", g.Record(recordHive, "cve-1")["data"].(map[string]interface{})["status"])
	reg, ok := tools.GetTool("mitigation_set_record_status")
	require.True(t, ok)
	assert.Contains(t, reg.ToolSchema().Description, "a record deleted meanwhile would be created again")
}

// The hive checks an etag only against a stored record (outside the Workflows hives): a record deleted between
// the read and the update is created again. The description says so; this pins the behaviour.
func TestInstallCatalogRecordUpdateOverADeletedRecordCreatesIt(t *testing.T) {
	g := catalogGateway(t, "update_available")
	g.Seed(recordHive, "cve-1", map[string]interface{}{"title": "old", "status": "active"}, nil, "e1")
	g.BeforeWriteLocked = func(testutil.HiveWrite) { g.DeleteLocked(recordHive, "cve-1") }
	res, body, text := run(t, "mitigation_install_catalog_record", map[string]interface{}{"id": "cve-1"})
	require.False(t, res.IsError, text)
	assert.Equal(t, "updated", body["outcome"])
	assert.Equal(t, "active", g.Record(recordHive, "cve-1")["data"].(map[string]interface{})["status"])
	reg, ok := tools.GetTool("mitigation_install_catalog_record")
	require.True(t, ok)
	assert.Contains(t, reg.ToolSchema().Description, "a record deleted between the read and the write is created again")
}

func TestInstallCatalogRecordRefusesAnUnknownID(t *testing.T) {
	g := catalogGateway(t, "new")
	res, _, text := run(t, "mitigation_install_catalog_record", map[string]interface{}{"id": "cve-2"})
	require.True(t, res.IsError)
	assert.Contains(t, text, "no record")
	_, writes := g.Snapshot()
	assert.Empty(t, writes)
}

func TestSetRecordStatusChangesOnlyTheStatusConditionally(t *testing.T) {
	g := testutil.NewProductGateway(t, fakeAPI, exttest.OID)
	g.Seed(recordHive, "cve-1", map[string]interface{}{"title": "t", "status": "draft"}, map[string]interface{}{"enabled": false}, "e1")
	res, body, text := run(t, "mitigation_set_record_status", map[string]interface{}{"id": "cve-1", "status": "active"})
	require.False(t, res.IsError, text)
	assert.Equal(t, "changed", body["outcome"])
	assert.Contains(t, body["warning"], "disabled")
	_, writes := g.Snapshot()
	require.Len(t, writes, 1)
	assert.Equal(t, "e1", writes[0].Etag)
	assert.Equal(t, map[string]interface{}{"title": "t", "status": "active"}, writes[0].Data)
	assert.Nil(t, writes[0].UsrMtd, "the metadata is left to the hive as stored")

	res, body, text = run(t, "mitigation_set_record_status", map[string]interface{}{"id": "cve-1", "status": "active"})
	require.False(t, res.IsError, text)
	assert.Equal(t, "unchanged", body["outcome"])
	_, writes = g.Snapshot()
	assert.Len(t, writes, 1)
}

func TestSetRecordStatusRefusesBadStatus(t *testing.T) {
	g := testutil.NewProductGateway(t, fakeAPI, exttest.OID)
	res, _, text := run(t, "mitigation_set_record_status", map[string]interface{}{"id": "cve-1", "status": "enabled"})
	require.True(t, res.IsError)
	assert.Contains(t, text, "active or draft")
	assert.Empty(t, g.HiveCalls)
}

func TestMitigationRecordToolsUseTheMitigationHive(t *testing.T) {
	g := testutil.NewProductGateway(t, fakeAPI, exttest.OID)
	g.Seed(recordHive, "cve-1", map[string]interface{}{"title": "t", "status": "draft"}, nil, "e1")

	res, body, text := run(t, "mitigation_get_record", map[string]interface{}{"name": "cve-1"})
	require.False(t, res.IsError, text)
	assert.Equal(t, "e1", body["etag"])

	res, _, text = run(t, "mitigation_list_records", map[string]interface{}{})
	require.False(t, res.IsError, text)
	assert.Contains(t, text, "cve-1")

	// A write with a stale etag is refused by the hive.
	res, _, _ = run(t, "mitigation_set_record", map[string]interface{}{"name": "cve-1", "data": map[string]interface{}{"title": "u"}, "etag": "stale"})
	require.True(t, res.IsError)

	// Without data only the metadata changes.
	res, body, text = run(t, "mitigation_set_record", map[string]interface{}{"name": "cve-1", "enabled": false, "tags": []interface{}{"x"}})
	require.False(t, res.IsError, text)
	assert.Equal(t, true, body["metadata_only"])
	_, writes := g.Snapshot()
	last := writes[len(writes)-1]
	assert.Equal(t, "mtd", last.Kind)
	assert.Equal(t, false, last.UsrMtd["enabled"])
	assert.Equal(t, []interface{}{"x"}, last.UsrMtd["tags"])
	assert.Equal(t, "t", g.Record(recordHive, "cve-1")["data"].(map[string]interface{})["title"], "the data is untouched")

	// Neither data nor metadata: nothing to write.
	res, _, text = run(t, "mitigation_set_record", map[string]interface{}{"name": "cve-1"})
	require.True(t, res.IsError)
	assert.Contains(t, text, "give data")

	res, _, text = run(t, "mitigation_delete_record", map[string]interface{}{"name": "cve-1"})
	require.False(t, res.IsError, text)
	assert.Nil(t, g.Record(recordHive, "cve-1"))
	for _, c := range g.HiveCalls {
		assert.True(t, strings.HasPrefix(c, http.MethodGet+" "+recordHive+"/") || strings.HasPrefix(c, http.MethodPost+" "+recordHive+"/") || strings.HasPrefix(c, http.MethodDelete+" "+recordHive+"/"), c)
	}
}

func TestMetadataOnlyWriteHonoursTheEtag(t *testing.T) {
	g := testutil.NewProductGateway(t, fakeAPI, exttest.OID)
	g.Seed(recordHive, "cve-1", map[string]interface{}{"status": "draft"}, nil, "e1")
	res, _, text := run(t, "mitigation_set_record", map[string]interface{}{"name": "cve-1", "enabled": false, "etag": "stale"})
	require.True(t, res.IsError)
	assert.Contains(t, text, "ETAG_MISMATCH")
	_, writes := g.Snapshot()
	assert.Empty(t, writes)
}

func TestMitigationConfigIsTheExtensionConfigRecord(t *testing.T) {
	g := testutil.NewProductGateway(t, fakeAPI, exttest.OID)
	g.Seed("extension_config", extension, map[string]interface{}{"mode": "audit"}, nil, "c1")
	res, body, text := run(t, "mitigation_get_config", map[string]interface{}{})
	require.False(t, res.IsError, text)
	assert.Equal(t, map[string]interface{}{"mode": "audit"}, body["data"])

	res, _, text = run(t, "mitigation_set_config", map[string]interface{}{"data": map[string]interface{}{"mode": "approve"}, "etag": "c1"})
	require.False(t, res.IsError, text)
	_, writes := g.Snapshot()
	require.Len(t, writes, 1)
	assert.Equal(t, "extension_config", writes[0].Hive)
	assert.Equal(t, extension, writes[0].Key)
	assert.Equal(t, "c1", writes[0].Etag)
	assert.Equal(t, map[string]interface{}{"mode": "approve"}, writes[0].Data)
}
