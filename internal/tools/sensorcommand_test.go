package tools

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
)

// A refusal code quoted inside an error the tasking service sets only after sealing the task does not make it
// "not sent".
func TestRefusalCodeInsideAFailedDelivery(t *testing.T) {
	for _, body := range []string{
		`{"error":"lc_error_code:TASK_SENDING_FAILED - lc_error_code:TASKS_RATE_LIMIT"}`,
		`{"error":"lc_error_code:TASK_DELIVERY_IN_PROGRESS - TASK_PARSING_FAILED"}`,
	} {
		err := taskRefusal(http.StatusBadRequest, []byte(body))
		assert.True(t, errors.Is(err, errTaskOutcomeUnknown), body)
		assert.NotContains(t, err.Error(), "not sent")
	}
	// The offline refusal arrives wrapped the same way and keeps its own message.
	err := taskRefusal(http.StatusBadRequest, []byte(`{"error":"lc_error_code:TASK_SENDING_FAILED - lc_error_code:SENSOR_NOT_CONNECTED"}`))
	assert.Equal(t, errSensorOffline, err)
}

// A front end's HTML error page is named, not quoted, and a long answer is cut on a character boundary.
func TestTaskErrorText(t *testing.T) {
	page := "<!DOCTYPE html>\n<html><body>" + strings.Repeat("x", 1500) + "</body></html>"
	err := taskRefusal(http.StatusBadGateway, []byte(page))
	assert.True(t, errors.Is(err, errTaskOutcomeUnknown))
	assert.Contains(t, err.Error(), "an error page: Bad Gateway")
	assert.NotContains(t, err.Error(), "<html>")

	long := strings.Repeat("é", maxTaskErrorBytes) // two bytes each
	text := taskErrorText(http.StatusInternalServerError, []byte("a"+long))
	assert.True(t, utf8.ValidString(text))
	assert.LessOrEqual(t, len(text), maxTaskErrorBytes+len("…"))
	assert.True(t, strings.HasSuffix(text, "…"))
}
