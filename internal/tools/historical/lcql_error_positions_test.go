package historical

import (
	"testing"

	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRelocateLCQLErrorToCallerQuery(t *testing.T) {
	const added = "-720h | "
	cases := []struct {
		name      string
		query     string
		validated string
		msg       string
		want      string
	}{
		{
			name:      "default range added",
			query:     `* | NEW_PROCESS | event/COMMAND_LINE contians "x"`,
			validated: added + `* | NEW_PROCESS | event/COMMAND_LINE contians "x"`,
			msg:       lcqlParseErrorPrefix + "1:46 (45): no match found",
			want:      lcqlParseErrorPrefix + "1:38 (37): no match found",
		},
		{
			name:      "later line keeps its column",
			query:     "* | NEW_PROCESS\n| event/COMMAND_LINE contians \"x\"",
			validated: added + "* | NEW_PROCESS\n| event/COMMAND_LINE contians \"x\"",
			msg:       lcqlParseErrorPrefix + "2:22 (45): no match found",
			want:      lcqlParseErrorPrefix + "2:22 (37): no match found",
		},
		{
			name:      "multi-byte text and every error line",
			query:     "* | * | event/X == \"日本\" contians",
			validated: added + "* | * | event/X == \"日本\" contians",
			msg:       lcqlParseErrorPrefix + "1:33 (36): no match found\n1:41 (44): rule Filter: no match found",
			want:      lcqlParseErrorPrefix + "1:25 (28): no match found\n1:33 (36): rule Filter: no match found",
		},
		{
			name:      "end of input",
			query:     "* | * | event/X ==  ",
			validated: added + "* | * | event/X ==  ",
			msg:       lcqlParseErrorPrefix + "1:29 (28): no match found",
			want:      lcqlParseErrorPrefix + "1:21 (20): no match found",
		},
		{
			name:      "the caller's own range: nothing added, nothing moved",
			query:     `-24h | * | NEW_PROCESS | event/COMMAND_LINE contians "x"`,
			validated: `-24h | * | NEW_PROCESS | event/COMMAND_LINE contians "x"`,
			msg:       lcqlParseErrorPrefix + "1:45 (44): no match found",
			want:      lcqlParseErrorPrefix + "1:45 (44): no match found",
		},
		{
			name:      "an error that is not the parser's",
			query:     "* | * | *",
			validated: added + "* | * | *",
			msg:       "validation error: 1:46 (45) is not a parser error",
			want:      "validation error: 1:46 (45) is not a parser error",
		},
		{
			name:      "a position in the added range is left as it is",
			query:     "* | * | *",
			validated: added + "* | * | *",
			msg:       lcqlParseErrorPrefix + "1:3 (2): no match found",
			want:      lcqlParseErrorPrefix + "1:3 (2): no match found",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			require.Equal(t, c.want, relocateLCQLErrorToCallerQuery(c.msg, c.query, c.validated))
		})
	}
}

// TestRunLCQLQueryFreeReportsPositionsInCallersQuery drives run_lcql_query_free
// through the real SDK. A query with no time range gets the default one added
// before it is validated; the parse error must still point into the query the
// caller wrote.
func TestRunLCQLQueryFreeReportsPositionsInCallersQuery(t *testing.T) {
	cases := []struct {
		name  string
		query string
		// sent is the query the SDK sends the Search API, and sentErr the
		// error the Search API reports for it, with positions in that text.
		sent    string
		sentErr string
		want    string
	}{
		{
			name:    "no time range",
			query:   `* | NEW_PROCESS | event/COMMAND_LINE contians "x"`,
			sent:    `* | NEW_PROCESS | event/COMMAND_LINE contians "x"`,
			sentErr: lcqlParseErrorPrefix + "1:38 (37): no match found",
			want:    "invalid LCQL query: " + lcqlParseErrorPrefix + "1:38 (37): no match found",
		},
		{
			name:    "no time range, multi-line",
			query:   "* | NEW_PROCESS\n| event/COMMAND_LINE contians \"x\"",
			sent:    "* | NEW_PROCESS\n| event/COMMAND_LINE contians \"x\"",
			sentErr: lcqlParseErrorPrefix + "2:22 (37): no match found",
			want:    "invalid LCQL query: " + lcqlParseErrorPrefix + "2:22 (37): no match found",
		},
		{
			name:    "the caller's own time range",
			query:   `-24h | * | NEW_PROCESS | event/COMMAND_LINE contians "x"`,
			sent:    `* | NEW_PROCESS | event/COMMAND_LINE contians "x"`,
			sentErr: lcqlParseErrorPrefix + "1:38 (37): no match found",
			want:    "invalid LCQL query: " + lcqlParseErrorPrefix + "1:45 (44): no match found",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			api := &lcqlSearchAPI{validateError: c.sentErr}
			fakeAPI.Handle(t, api.handler(t))

			ctx := fakeAPI.Context(t, auth.AuthModeUIDOAuth, queryTestOID)
			res, err := tools.CallTool(ctx, "run_lcql_query_free", map[string]interface{}{"query": c.query})
			require.NoError(t, err)
			require.True(t, res.IsError)
			assert.Equal(t, c.want, lcqlResultText(res))
			assert.Equal(t, []string{c.sent}, api.validated)
			assert.Zero(t, api.pageGets.Load(), "an invalid query is not run")
		})
	}
}
