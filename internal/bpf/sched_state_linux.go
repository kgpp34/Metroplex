//go:build linux

package bpf

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
)

// schedPreemptMask reads the trace event's own print expression. A preempted
// RUNNING task is encoded as TASK_REPORT_MAX, not zero, on these kernels.
func schedPreemptMask(format string) (uint32, error) {
	marker := "REC->prev_state &"
	at := strings.LastIndex(format, marker)
	if at < 0 {
		return 0, fmt.Errorf("sched_switch preemption encoding unavailable")
	}
	expression, tail, ok := strings.Cut(format[at+len(marker):], "?")
	if !ok || !strings.HasPrefix(strings.TrimSpace(tail), `"+"`) {
		return 0, fmt.Errorf("unsupported sched_switch preemption expression")
	}
	expression = strings.TrimSpace(expression)
	for strings.Count(expression, ")") > strings.Count(expression, "(") && strings.HasSuffix(expression, ")") {
		expression = strings.TrimSpace(strings.TrimSuffix(expression, ")"))
	}
	if len(expression) > 1024 {
		return 0, fmt.Errorf("sched_switch expression exceeds limit")
	}
	tree, e := parser.ParseExpr(expression)
	if e != nil {
		return 0, e
	}
	var evaluate func(ast.Expr, int) (uint64, error)
	evaluate = func(node ast.Expr, depth int) (uint64, error) {
		if depth > 32 {
			return 0, fmt.Errorf("sched_switch expression too deep")
		}
		switch v := node.(type) {
		case *ast.BasicLit:
			if v.Kind == token.INT {
				return strconv.ParseUint(v.Value, 0, 64)
			}
		case *ast.ParenExpr:
			return evaluate(v.X, depth+1)
		case *ast.BinaryExpr:
			left, e := evaluate(v.X, depth+1)
			if e != nil {
				return 0, e
			}
			right, e := evaluate(v.Y, depth+1)
			if e != nil {
				return 0, e
			}
			switch v.Op {
			case token.OR:
				return left | right, nil
			case token.AND:
				return left & right, nil
			case token.ADD:
				if left <= ^uint64(0)-right {
					return left + right, nil
				}
			case token.SUB:
				if left >= right {
					return left - right, nil
				}
			case token.SHL:
				if right < 32 && left <= ^uint64(0)>>right {
					return left << right, nil
				}
			case token.SHR:
				if right < 64 {
					return left >> right, nil
				}
			}
		}
		return 0, fmt.Errorf("unsupported sched_switch integer expression")
	}
	mask, e := evaluate(tree, 0)
	if e != nil {
		return 0, e
	}
	if mask == 0 || mask > 1<<31 || mask&(mask-1) != 0 {
		return 0, fmt.Errorf("invalid sched_switch preemption mask")
	}
	return uint32(mask), nil
}
