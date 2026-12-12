package dnsclientpool

import (
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// A client's first query starts at the first resolver of the list: the queries
// of a client share a counter and take turns across the resolvers, so the first
// query of a fresh client goes to the resolver listed first, and a template that
// sets retries: 1 still uses it.
func TestDohResolverListStartsWithTheFirstResolver(t *testing.T) {
	var firstHits, secondHits atomic.Int32
	first := newDohServer(t, &firstHits)
	second := newDohServer(t, &secondHits)
	options := dohOptions(t, nil)

	client, err := Get(options, &Configuration{Retries: 1, Resolvers: []string{
		"doh:" + first.URL + "/dns-query:get",
		"doh:" + second.URL + "/dns-query:get",
	}})
	require.NoError(t, err)

	response, err := client.Do(txtQuery())
	require.NoError(t, err)
	require.NotNil(t, response)
	require.Equal(t, int32(1), firstHits.Load(), "the first resolver of the list was not queried")
	require.Zero(t, secondHits.Load(), "the query went to a later resolver of the list")
}
