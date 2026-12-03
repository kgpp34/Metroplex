// Package profile resolves kernel and user-space stack addresses into folded
// stacks and standalone SVG flamegraphs.
package profile

import (
	"fmt"
	"hash/fnv"
	"html"
	"sort"
	"strconv"
	"strings"
)

type flameNode struct {
	name     string
	value    uint64
	children map[string]*flameNode
}

// FlameSVG renders one folded stack group as a standalone SVG flamegraph.
// Each unit (CPU samples, blocked ns, runqueue ns) is rendered separately so
// incompatible units are never mixed.
func FlameSVG(unit, folded string) []byte {
	root := &flameNode{name: "all", children: map[string]*flameNode{}}
	depth := 0
	for _, line := range strings.Split(folded, "\n") {
		at := strings.LastIndexByte(line, ' ')
		if at < 1 {
			continue
		}
		value, err := strconv.ParseUint(line[at+1:], 10, 64)
		if err != nil || value == 0 {
			continue
		}
		frames := strings.Split(line[:at], ";")
		if len(frames) > 128 {
			frames = frames[:128]
		}
		depth = max(depth, len(frames))
		root.value += value
		node := root
		for _, name := range frames {
			next := node.children[name]
			if next == nil {
				next = &flameNode{name: name, children: map[string]*flameNode{}}
				node.children[name] = next
			}
			next.value += value
			node = next
		}
	}

	height := (depth+1)*20 + 55
	var out strings.Builder
	fmt.Fprintf(
		&out,
		`<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="%d" viewBox="0 0 1200 %d"><rect width="1200" height="100%%" fill="#fafafa"/><text x="12" y="20" font-family="monospace" font-size="14">Metroplex %s — total %d</text>`,
		height, height, html.EscapeString(unit), root.value,
	)

	var draw func(*flameNode, float64, int)
	draw = func(node *flameNode, x float64, level int) {
		if root.value == 0 {
			return
		}
		w := float64(node.value) / float64(root.value) * 1176
		y := height - 30 - level*20
		hash := fnv.New32a()
		_, _ = hash.Write([]byte(node.name))
		color := hash.Sum32()
		fmt.Fprintf(
			&out,
			`<g><title>%s: %d (%.2f%%)</title><rect x="%.3f" y="%d" width="%.3f" height="19" fill="rgb(%d,%d,%d)" stroke="white" stroke-width="0.5"/>`,
			html.EscapeString(node.name), node.value, float64(node.value)/float64(root.value)*100,
			x, y, w, 210+color%40, 100+(color>>8)%100, 60+(color>>16)%80,
		)
		label := []rune(node.name)
		limit := int(w/7) - 2
		if limit > 0 {
			if len(label) > limit {
				label = label[:limit]
			}
			fmt.Fprintf(
				&out,
				`<text x="%.3f" y="%d" font-family="monospace" font-size="11">%s</text>`,
				x+3, y+14, html.EscapeString(string(label)),
			)
		}
		out.WriteString("</g>")

		keys := make([]string, 0, len(node.children))
		for key := range node.children {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			child := node.children[key]
			draw(child, x, level+1)
			x += float64(child.value) / float64(root.value) * 1176
		}
	}

	draw(root, 12, 0)
	out.WriteString("</svg>\n")
	return []byte(out.String())
}
