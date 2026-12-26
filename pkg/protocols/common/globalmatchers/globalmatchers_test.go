package globalmatchers

import (
	"fmt"
	"sync"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/stretchr/testify/require"
)

func TestReadsSearchesEveryGlobalMatcher(t *testing.T) {
	var unset *Storage
	require.False(t, unset.Reads("raw_body"))

	storage := New()
	storage.AddOperator(&Item{Operators: []*operators.Operators{{Matchers: []*matchers.Matcher{{Part: "body"}}}}})
	require.False(t, storage.Reads("raw_body", "raw_response"))

	storage.AddOperator(&Item{Operators: []*operators.Operators{{Matchers: []*matchers.Matcher{{Part: "raw_body"}}}}})
	require.True(t, storage.Reads("raw_body", "raw_response"))
}

// The loader compiles templates concurrently, and every template with global
// matchers adds itself to this storage from its own goroutine while the others
// add and the scan reads. The storage has to keep every one of them, and the
// race detector has to stay quiet.
func TestStorageKeepsEveryConcurrentlyAddedMatcher(t *testing.T) {
	const writers = 32

	storage := New()
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			storage.AddOperator(&Item{
				TemplateID: fmt.Sprintf("global-%d", i),
				Operators:  []*operators.Operators{{TemplateID: fmt.Sprintf("global-%d", i)}},
			})
			_ = storage.HasMatchers()
			_ = storage.Reads("body")
			_ = storage.NeedsResponse()
		}(i)
	}
	wg.Wait()

	require.Len(t, storage.items(), writers, "every concurrently added global matcher must be kept")
}
