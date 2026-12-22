package byteinput

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFromValue(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value interface{}
		want  []byte
		err   string
	}{
		{name: "nil", value: nil, want: nil},
		{name: "string", value: "hi", want: []byte("hi")},
		{name: "byte slice", value: []byte{1, 2}, want: []byte{1, 2}},
		{name: "empty array", value: []interface{}{}, want: []byte{}},
		{name: "int64 array", value: []interface{}{int64(0), int64(255)}, want: []byte{0, 255}},
		{name: "int array", value: []interface{}{1, 2}, want: []byte{1, 2}},
		{name: "integral float", value: []interface{}{float64(7)}, want: []byte{7}},
		{name: "too large", value: []interface{}{int64(256)}, err: "byte 0 is 256, outside 0-255"},
		{name: "negative", value: []interface{}{int64(-1)}, err: "byte 0 is -1, outside 0-255"},
		{name: "fraction", value: []interface{}{float64(1.5)}, err: "byte 0 is 1.5, not an integer"},
		{name: "fraction over range", value: []interface{}{float64(256.7)}, err: "byte 0 is 256.7, not an integer"},
		{name: "not a number", value: []interface{}{"x"}, err: "byte 0 is string, not a number"},
		{name: "not bytes", value: map[string]interface{}{}, err: "expected an array of bytes or a string"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := FromValue(tc.value)
			if tc.err != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tc.err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}
