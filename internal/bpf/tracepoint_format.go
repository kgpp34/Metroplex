// Package bpf owns probe assets and their kernel input layouts.
package bpf

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
)

const maxTracepointFormatSize = 64 * 1024

// TracepointField describes the fixed storage slot declared in tracefs.
// For __data_loc fields, Offset points to the location descriptor, not its data.
type TracepointField struct {
	Declaration string
	Offset      uint32
	Size        uint32
	Signed      bool
}

// TracepointFormat contains a tracefs event name and its declared fields.
type TracepointFormat struct {
	Name   string
	Fields map[string]TracepointField
}

// ParseTracepointFormat reads at most 64 KiB of tracefs format text.
// It does not close r or interpret event IDs and print expressions.
func ParseTracepointFormat(r io.Reader) (TracepointFormat, error) {
	if r == nil {
		return TracepointFormat{}, fmt.Errorf("parse tracepoint format: nil reader")
	}
	data, err := io.ReadAll(io.LimitReader(r, maxTracepointFormatSize+1))
	if err != nil {
		return TracepointFormat{}, fmt.Errorf("read tracepoint format: %w", err)
	}
	if len(data) > maxTracepointFormatSize {
		return TracepointFormat{}, fmt.Errorf("tracepoint format exceeds %d bytes", maxTracepointFormatSize)
	}

	format := TracepointFormat{Fields: make(map[string]TracepointField)}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 1024), maxTracepointFormatSize+1)
	var lineNumber int
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())
		switch {
		case strings.HasPrefix(line, "name:"):
			if format.Name != "" {
				return TracepointFormat{}, fmt.Errorf("line %d: duplicate event name", lineNumber)
			}
			format.Name = strings.TrimSpace(strings.TrimPrefix(line, "name:"))
			if len(strings.Fields(format.Name)) != 1 {
				return TracepointFormat{}, fmt.Errorf("line %d: invalid event name", lineNumber)
			}
		case strings.HasPrefix(line, "field"):
			name, field, err := parseTracepointField(line)
			if err != nil {
				return TracepointFormat{}, fmt.Errorf("line %d: %w", lineNumber, err)
			}
			if _, exists := format.Fields[name]; exists {
				return TracepointFormat{}, fmt.Errorf("line %d: duplicate field %q", lineNumber, name)
			}
			format.Fields[name] = field
		}
	}
	if err := scanner.Err(); err != nil {
		return TracepointFormat{}, fmt.Errorf("scan tracepoint format near line %d: %w", lineNumber+1, err)
	}
	if format.Name == "" {
		return TracepointFormat{}, fmt.Errorf("parse tracepoint format: missing event name")
	}
	return format, nil
}

func parseTracepointField(line string) (string, TracepointField, error) {
	parts := strings.Split(strings.TrimSpace(line), ";")
	if len(parts) != 5 || strings.TrimSpace(parts[4]) != "" {
		return "", TracepointField{}, fmt.Errorf("incomplete field line %q", line)
	}
	attributes := make(map[string]string, 4)
	for _, part := range parts[:4] {
		key, value, ok := strings.Cut(part, ":")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if !ok || value == "" {
			return "", TracepointField{}, fmt.Errorf("invalid field attribute %q", part)
		}
		switch key {
		case "field", "offset", "size", "signed":
		default:
			return "", TracepointField{}, fmt.Errorf("unknown field attribute %q", key)
		}
		if _, exists := attributes[key]; exists {
			return "", TracepointField{}, fmt.Errorf("duplicate field attribute %q", key)
		}
		attributes[key] = value
	}
	declaration := attributes["field"]
	tokens := strings.Fields(declaration)
	if len(tokens) < 2 {
		return "", TracepointField{}, fmt.Errorf("unsupported field declaration %q", declaration)
	}
	// Recognize simple tracefs declarations, not arbitrary C declarators.
	for _, char := range declaration {
		isLetter := char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z'
		isDigit := char >= '0' && char <= '9'
		if !isLetter && !isDigit && !strings.ContainsRune("_ *[]\t", char) {
			return "", TracepointField{}, fmt.Errorf("unsupported field declaration %q", declaration)
		}
	}
	nameToken := strings.TrimLeft(tokens[len(tokens)-1], "*")
	name, suffix, hasArray := strings.Cut(nameToken, "[")
	if name == "" {
		return "", TracepointField{}, fmt.Errorf("missing field name in %q", declaration)
	}
	switch name {
	case "void", "char", "short", "int", "long", "signed", "unsigned", "float", "double":
		return "", TracepointField{}, fmt.Errorf("missing field name in %q", declaration)
	}
	for index, char := range name {
		isLetter := char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z'
		isDigit := char >= '0' && char <= '9'
		if !isLetter && char != '_' && !(index > 0 && isDigit) {
			return "", TracepointField{}, fmt.Errorf("invalid field name %q", name)
		}
	}
	if hasArray {
		suffix = "[" + suffix
		for suffix != "" {
			if !strings.HasPrefix(suffix, "[") {
				return "", TracepointField{}, fmt.Errorf("unsupported array field %q", declaration)
			}
			length, rest, ok := strings.Cut(suffix[1:], "]")
			if !ok || length == "" {
				return "", TracepointField{}, fmt.Errorf("unsupported array field %q", declaration)
			}
			if _, err := strconv.ParseUint(length, 10, 32); err != nil {
				return "", TracepointField{}, fmt.Errorf("field %q array length: %w", name, err)
			}
			suffix = rest
		}
	}
	offset, err := strconv.ParseUint(attributes["offset"], 10, 32)
	if err != nil {
		return "", TracepointField{}, fmt.Errorf("field %q offset: %w", name, err)
	}
	size, err := strconv.ParseUint(attributes["size"], 10, 32)
	if err != nil {
		return "", TracepointField{}, fmt.Errorf("field %q size: %w", name, err)
	}
	if size == 0 || offset+size > math.MaxUint32 {
		return "", TracepointField{}, fmt.Errorf("field %q has zero size or overflowing end offset", name)
	}
	if attributes["signed"] != "0" && attributes["signed"] != "1" {
		return "", TracepointField{}, fmt.Errorf("field %q signed must be 0 or 1", name)
	}
	return name, TracepointField{
		Declaration: declaration,
		Offset:      uint32(offset),
		Size:        uint32(size),
		Signed:      attributes["signed"] == "1",
	}, nil
}
