package har

import (
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/types"
)

// requestOf parses one HAR document and returns the built request's body and the
// Content-Length header it carries.
func requestOf(t *testing.T, harJSON string) (contentLength string, body string) {
	t.Helper()
	require.NoError(t, New().Parse(strings.NewReader(harJSON), func(rr *types.RequestResponse) bool {
		req, err := rr.BuildRequest()
		require.NoError(t, err)
		if req.Body != nil {
			data, err := io.ReadAll(req.Body)
			require.NoError(t, err)
			body = string(data)
		}
		contentLength = req.Header.Get("Content-Length")
		return false
	}, "test.har"))
	return contentLength, body
}

func TestHARDoesNotCarryTheCapturedLengthOfAnotherBody(t *testing.T) {
	// The captured Content-Length belongs to the body the browser sent. A form
	// recorded as params is rebuilt here and escaped differently, so the
	// captured number would cut the rebuilt body: "x=*" becomes "x=%2A" and a
	// length of 3 would leave "x=%". The framing is left to the client, which
	// derives it from the body it sends.
	t.Run("a rebuilt form is not cut by the captured length", func(t *testing.T) {
		length, body := requestOf(t, `{"log":{"entries":[{"request":{"method":"POST","url":"https://a.test/s",
			"headers":[{"name":"Content-Type","value":"application/x-www-form-urlencoded"},{"name":"Content-Length","value":"3"}],
			"postData":{"mimeType":"application/x-www-form-urlencoded","params":[{"name":"x","value":"*"}]}},
			"response":{"status":200}}]}}`)
		require.Equal(t, "x=%2A", body)
		require.Empty(t, length, "the captured length describes a body that is not sent")
	})

	t.Run("a chunked capture drops its transfer encoding", func(t *testing.T) {
		length, body := requestOf(t, `{"log":{"entries":[{"request":{"method":"POST","url":"https://a.test/s",
			"headers":[{"name":"Transfer-Encoding","value":"chunked"}],
			"postData":{"mimeType":"application/json","text":"{\"a\":1}"}},
			"response":{"status":200}}]}}`)
		require.Equal(t, `{"a":1}`, body)
		require.Empty(t, length)
	})
}
