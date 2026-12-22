// Package byteinput converts the values JavaScript templates hand to a Go
// method that takes bytes, so an element that cannot be a byte is reported
// instead of being wrapped.
package byteinput

import (
	"fmt"
	"math"
)

// FromValue converts v to bytes.
//
// A JavaScript array reaches a Go method with an []byte parameter through
// goja's conversion, which wraps every element into a byte without an error:
// [256] becomes a single 0x00, [-1] becomes 0xFF, and [1.5] becomes 0x01. A
// template that builds a chunk by arithmetic gets a different value than it
// wrote, and nothing reports it.
//
// Reading the value as an interface{} keeps the elements as they were written,
// so each one is checked here. A string is taken byte for byte, a byte slice or
// a typed array is already a sequence of bytes, and an array is accepted only
// when every element is an integer between 0 and 255.
func FromValue(v interface{}) ([]byte, error) {
	switch value := v.(type) {
	case nil:
		return nil, nil
	case string:
		return []byte(value), nil
	case []byte:
		return value, nil
	case []interface{}:
		out := make([]byte, len(value))
		for i, element := range value {
			b, err := byteAt(element, i)
			if err != nil {
				return nil, err
			}
			out[i] = b
		}
		return out, nil
	default:
		return nil, fmt.Errorf("expected an array of bytes or a string, got %T", v)
	}
}

// byteAt converts one element of an array to a byte.
func byteAt(element interface{}, index int) (byte, error) {
	switch value := element.(type) {
	case int:
		return byteInRange(int64(value), index)
	case int8:
		return byteInRange(int64(value), index)
	case int16:
		return byteInRange(int64(value), index)
	case int32:
		return byteInRange(int64(value), index)
	case int64:
		return byteInRange(value, index)
	case uint:
		return unsignedInRange(uint64(value), index)
	case uint8:
		return value, nil
	case uint16:
		return unsignedInRange(uint64(value), index)
	case uint32:
		return unsignedInRange(uint64(value), index)
	case uint64:
		return unsignedInRange(value, index)
	case float32:
		return floatInRange(float64(value), index)
	case float64:
		return floatInRange(value, index)
	default:
		return 0, fmt.Errorf("byte %d is %T, not a number", index, element)
	}
}

func byteInRange(value int64, index int) (byte, error) {
	if value < 0 || value > math.MaxUint8 {
		return 0, fmt.Errorf("byte %d is %d, outside 0-255", index, value)
	}
	return byte(value), nil
}

func unsignedInRange(value uint64, index int) (byte, error) {
	if value > math.MaxUint8 {
		return 0, fmt.Errorf("byte %d is %d, outside 0-255", index, value)
	}
	return byte(value), nil
}

func floatInRange(value float64, index int) (byte, error) {
	if value != math.Trunc(value) {
		return 0, fmt.Errorf("byte %d is %v, not an integer", index, value)
	}
	if value < 0 || value > math.MaxUint8 {
		return 0, fmt.Errorf("byte %d is %v, outside 0-255", index, value)
	}
	return byte(value), nil
}
