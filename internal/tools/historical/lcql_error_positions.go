package historical

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// lcqlParseErrorPrefix starts every LCQL validation error that comes from the
// LCQL parser. The parser's own text follows it.
const lcqlParseErrorPrefix = "failed to transcode query: "

// lcqlParseErrorPosition matches the position the LCQL parser starts each of
// its error lines with: "<line>:<column> (<byte offset>)". Several errors are
// joined with newlines, each starting with its own position.
var lcqlParseErrorPosition = regexp.MustCompile(`(?m)^(\d+):(\d+) \((\d+)\)`)

// relocateLCQLErrorToCallerQuery moves the positions in an LCQL validation
// error for validated back into query, when validated is query with text added
// in front of it (run_lcql_query_free adds a default time range to a query that
// has none). The SDK reports positions in the string it was given, so without
// this every position would be past the caller's text by the added length.
//
// Only an LCQL parser error carries positions, and only its positions change:
// the line and column are worked out again from the byte offset, in query, the
// way the parser counts them. Any other error, an error for a query sent as the
// caller wrote it, and a position that does not fall in the caller's text come
// back as they are.
//
// Parameters:
//   - msg: the validation error returned for validated.
//   - query: the query as the caller wrote it.
//   - validated: the query that was validated.
//
// Returns: msg, with its parser positions moved into query.
func relocateLCQLErrorToCallerQuery(msg, query, validated string) string {
	added, ok := strings.CutSuffix(validated, query)
	if !ok || added == "" {
		return msg
	}
	parserText, ok := strings.CutPrefix(msg, lcqlParseErrorPrefix)
	if !ok {
		return msg
	}
	parserText = lcqlParseErrorPosition.ReplaceAllStringFunc(parserText, func(m string) string {
		sub := lcqlParseErrorPosition.FindStringSubmatch(m)
		offset, err := strconv.Atoi(sub[3])
		if err != nil || offset < len(added) || offset > len(validated) {
			return m
		}
		o := offset - len(added)
		line, col := lcqlPositionAt(query, o)
		return fmt.Sprintf("%d:%d (%d)", line, col, o)
	})
	return lcqlParseErrorPrefix + parserText
}

// lcqlPositionAt returns the line and column the LCQL parser reports for a byte
// offset in s: lines from 1, columns in runes from 1, and a newline itself at
// column 0 of the line it starts. An offset at the end of s is the column after
// the last rune, where the parser reports an unexpected end of input.
func lcqlPositionAt(s string, offset int) (line, col int) {
	line = 1
	i := 0
	for {
		r, w := utf8.DecodeRuneInString(s[i:])
		col++
		if r == '\n' {
			line++
			col = 0
		}
		if i >= offset || w == 0 {
			return line, col
		}
		i += w
	}
}
