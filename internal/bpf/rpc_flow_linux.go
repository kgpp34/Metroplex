//go:build linux

package bpf

import (
	"context"
	"encoding/binary"
	"fmt"
	"sort"
	"time"

	"golang.org/x/sys/unix"
)

// RPCFlowOptions configures the in-flight NFS RPC lifecycle and transport probe.
type RPCFlowOptions struct {
	ObjectPath    string
	TraceFSRoot   string
	BTFPath       string
	ForceKprobe   bool
	MaxPending    int
	BufferPages   int
	SlowThreshold time.Duration
}

// RPCFlowSession owns the RPC request-to-exit and optional transport cache probes.
type RPCFlowSession struct {
	*Stream
	limit              int
	TransportAvailable bool
}

// RPCFlow represents one in-flight or slow completed NFS RPC call.
type RPCFlow struct {
	Task        uint32 `json:"task"`
	Client      uint32 `json:"client"`
	StartNS     uint64 `json:"start_ns"`
	LastNS      uint64 `json:"last_ns"`
	OriginPID   uint32 `json:"origin_pid"`
	OriginTID   uint32 `json:"origin_tid"`
	Sleeps      uint64 `json:"sleeps"`
	Wakeups     uint64 `json:"wakeups"`
	Reentries   uint64 `json:"request_reentries"`
	Version     int32  `json:"version"`
	Status      int32  `json:"status"`
	StatusKnown bool   `json:"status_known"`
	Procedure   string `json:"procedure"`
	AgeNS       uint64 `json:"age_ns"`
}

// RPCFlowSnapshot captures currently in-flight NFS RPCs and observation freshness.
type RPCFlowSnapshot struct {
	Items           []RPCFlow `json:"items"`
	Incomplete      bool      `json:"incomplete"`
	ObservedAtNS    uint64    `json:"observed_at_ns"`
	ProducerStopped bool      `json:"producer_stopped"`
}

// RPCTransport holds one entry from the bounded approximate SUNRPC transport cache.
type RPCTransport struct {
	XID     uint32 `json:"xid"`
	Peer    string `json:"peer"`
	Port    string `json:"port"`
	FirstNS uint64 `json:"first_ns"`
	LastNS  uint64 `json:"last_ns"`
	Sends   uint64 `json:"sends"`
	Timers  uint64 `json:"timer_firings"`
}

// OpenRPCFlow attaches sunrpc:rpc_request plus either sunrpc:rpc_task_end or a
// BTF-backed rpc_exit_task kprobe fallback, along with optional sleep/wake/xprt probes.
func OpenRPCFlow(opts RPCFlowOptions) (*RPCFlowSession, error) {
	if opts.MaxPending == 0 {
		opts.MaxPending = 8192
	}
	if opts.MaxPending < 1 || opts.MaxPending > 65536 {
		return nil, fmt.Errorf("rpc pending capacity must be 1..65536")
	}
	if opts.SlowThreshold <= 0 {
		opts.SlowThreshold = 100 * time.Millisecond
	}
	root := opts.TraceFSRoot
	var err error
	if root == "" {
		root, err = TraceRoot()
		if err != nil {
			return nil, err
		}
	}
	req, err := EventFormat(root, "sunrpc", "rpc_request")
	if err != nil {
		return nil, err
	}
	done, endErr := EventFormat(root, "sunrpc", "rpc_task_end")

	data := make([]byte, 120)
	put := func(index int, f TracepointFormat, name string, size uint32, signed bool) error {
		off, err := RequireField(f, name, size, signed)
		if err != nil {
			return err
		}
		binary.LittleEndian.PutUint32(data[index*4:], off)
		return nil
	}

	reqFields := []struct {
		i    int
		f    TracepointFormat
		n    string
		s    uint32
		sign bool
	}{
		{0, req, "task_id", 4, false},
		{1, req, "client_id", 4, false},
		{2, req, "version", 4, true},
	}
	for _, f := range reqFields {
		if err := put(f.i, f.f, f.n, f.s, f.sign); err != nil {
			return nil, err
		}
	}
	for i, name := range []string{"progname", "procname"} {
		f, ok := req.Fields[name]
		if !ok || f.Size != 4 {
			return nil, fmt.Errorf("rpc request missing %s", name)
		}
		binary.LittleEndian.PutUint32(data[(3+i)*4:], f.Offset)
	}
	var prefix uint32
	for _, f := range req.Fields {
		if f.Offset+f.Size > prefix {
			prefix = f.Offset + f.Size
		}
	}
	binary.LittleEndian.PutUint32(data[20:], prefix)
	binary.LittleEndian.PutUint64(data[88:], uint64(opts.SlowThreshold))

	attach := []Attachment{}
	if endErr == nil && !opts.ForceKprobe {
		for i, f := range []struct {
			name   string
			signed bool
		}{
			{"task_id", false},
			{"client_id", false},
			{"status", true},
		} {
			if err := put(6+i, done, f.name, 4, f.signed); err != nil {
				return nil, err
			}
		}
		attach = append(attach, Attachment{Program: "trace_rpc_done", Group: "sunrpc", Event: "rpc_task_end"})
	} else {
		types, err := LoadKernelTypes(opts.BTFPath)
		if err != nil {
			return nil, fmt.Errorf("RPC exit needs rpc_task_end or matching BTF: %w", err)
		}
		var u unix.Utsname
		if err := unix.Uname(&u); err != nil {
			return nil, err
		}
		switch unix.ByteSliceToString(u.Machine[:]) {
		case "x86_64":
			binary.LittleEndian.PutUint32(data[96:], 112) // di
		case "aarch64":
			// regs[0] is offset 0.
		default:
			return nil, fmt.Errorf("unsupported RPC kprobe architecture")
		}
		btfFields := []struct {
			structure, name string
			size            int
		}{
			{"rpc_task", "tk_client", 8},
			{"rpc_clnt", "cl_clid", 4},
			{"rpc_task", "tk_status", 4},
		}
		for i, f := range btfFields {
			off, err := types.Offset(f.structure, f.name, f.size)
			if err != nil {
				return nil, err
			}
			binary.LittleEndian.PutUint32(data[104+i*4:], off)
		}
		// rpc_task.tk_pid is u16 on older kernels (including 4.19) and u32 on newer kernels.
		idSize := 4
		idOffset, idErr := types.Offset("rpc_task", "tk_pid", idSize)
		if idErr != nil {
			idSize = 2
			idOffset, idErr = types.Offset("rpc_task", "tk_pid", idSize)
		}
		if idErr != nil {
			return nil, idErr
		}
		binary.LittleEndian.PutUint32(data[100:], idOffset)
		binary.LittleEndian.PutUint32(data[116:], uint32(idSize))
		attach = append(attach, Attachment{Program: "trace_rpc_done_kprobe", Symbol: "rpc_exit_task"})
	}

	optionalEvents := []struct {
		event, program string
		slot           int
	}{
		{"rpc_task_sleep", "trace_rpc_sleep", 9},
		{"rpc_task_wakeup", "trace_rpc_wake", 11},
		{"rpc_call_status", "trace_rpc_status", 13},
	}
	for _, item := range optionalEvents {
		f, err := EventFormat(root, "sunrpc", item.event)
		if err != nil {
			continue
		}
		if err := put(item.slot, f, "task_id", 4, false); err != nil {
			continue
		}
		if err := put(item.slot+1, f, "client_id", 4, false); err != nil {
			continue
		}
		if item.slot == 13 {
			if err := put(15, f, "status", 4, true); err != nil {
				continue
			}
		}
		attach = append(attach, Attachment{Program: item.program, Group: "sunrpc", Event: item.event})
	}

	transportAvailable := false
	send, e1 := EventFormat(root, "sunrpc", "xprt_transmit")
	timer, e2 := EventFormat(root, "sunrpc", "xprt_timer")
	if e1 == nil && e2 == nil {
		ok := true
		for i, name := range []string{"xid", "status", "addr", "port"} {
			a, aok := send.Fields[name]
			b, bok := timer.Fields[name]
			if !aok || !bok || a.Size != 4 || b.Size != 4 || a.Offset != b.Offset {
				ok = false
				break
			}
			binary.LittleEndian.PutUint32(data[(16+i)*4:], a.Offset)
		}
		var end uint32
		for _, f := range send.Fields {
			if f.Offset+f.Size > end {
				end = f.Offset + f.Size
			}
		}
		binary.LittleEndian.PutUint32(data[80:], end)
		if ok {
			transportAvailable = true
			attach = append(
				attach,
				Attachment{Program: "trace_transport_send", Group: "sunrpc", Event: "xprt_transmit"},
				Attachment{Program: "trace_transport_timer", Group: "sunrpc", Event: "xprt_timer"},
			)
		}
	}

	// Attach rpc_request last so completions are already wired before starts are recorded.
	attach = append(attach, Attachment{Program: "trace_rpc_start", Group: "sunrpc", Event: "rpc_request"})
	stream, err := OpenStream(
		opts.ObjectPath,
		opts.BufferPages,
		map[string]uint32{"pending": uint32(opts.MaxPending)},
		map[string][]byte{"config": data},
		attach,
	)
	if err != nil {
		return nil, err
	}
	return &RPCFlowSession{
		Stream:             stream,
		limit:              opts.MaxPending,
		TransportAvailable: transportAvailable,
	}, nil
}

func decodeRPCFlow(key, data []byte, now uint64) (RPCFlow, error) {
	if len(key) != 8 || len(data) != 120 {
		return RPCFlow{}, fmt.Errorf("invalid rpc flow ABI")
	}
	o := binary.LittleEndian
	start := o.Uint64(data)
	if start == 0 || now < start {
		return RPCFlow{}, fmt.Errorf("invalid rpc flow timestamp")
	}
	name, err := readCString(data[56:120])
	if err != nil {
		return RPCFlow{}, err
	}
	origin := o.Uint64(data[16:])
	return RPCFlow{
		Task:      o.Uint32(key),
		Client:    o.Uint32(key[4:]),
		StartNS:   start,
		LastNS:    o.Uint64(data[8:]),
		OriginPID: uint32(origin >> 32),
		OriginTID: uint32(origin),
		Sleeps:    o.Uint64(data[24:]),
		Wakeups:   o.Uint64(data[32:]),
		Reentries: o.Uint64(data[40:]),
		Version:   int32(o.Uint32(data[48:])),
		Status:    int32(o.Uint32(data[52:])),
		Procedure: name,
		AgeNS:     now - start,
	}, nil
}

// DecodeRPCFlowEvent decodes one 144-byte slow RPC completion perf sample.
func DecodeRPCFlowEvent(data []byte) (RPCFlow, error) {
	if len(data) < 144 || len(data) > 151 || binary.LittleEndian.Uint64(data)&1 == 0 {
		return RPCFlow{}, fmt.Errorf("invalid rpc flow event")
	}
	event, err := decodeRPCFlow(data[16:24], data[24:144], binary.LittleEndian.Uint64(data[8:]))
	event.StatusKnown = binary.LittleEndian.Uint64(data)&2 != 0
	return event, err
}

// Pending returns a bounded snapshot of currently in-flight NFS RPCs.
func (s *RPCFlowSession) Pending(ctx context.Context) (RPCFlowSnapshot, error) {
	entries, incomplete, err := s.Entries(ctx, "pending", s.limit)
	if err != nil {
		return RPCFlowSnapshot{}, err
	}
	now, err := MonotonicNS()
	if err != nil {
		return RPCFlowSnapshot{}, err
	}
	stop := s.StoppedAtNS()
	if stop != 0 {
		now = stop
	}
	out := RPCFlowSnapshot{
		Items:           []RPCFlow{},
		Incomplete:      incomplete,
		ObservedAtNS:    now,
		ProducerStopped: stop != 0,
	}
	for k, v := range entries {
		f, err := decodeRPCFlow([]byte(k), v, now)
		if err != nil {
			out.Incomplete = true
			continue
		}
		if f.Reentries > 0 {
			out.Incomplete = true
		}
		out.Items = append(out.Items, f)
	}
	sort.Slice(out.Items, func(i, j int) bool { return out.Items[i].StartNS < out.Items[j].StartNS })
	return out, nil
}

// Transports returns the current entries of the bounded SUNRPC transport LRU cache.
func (s *RPCFlowSession) Transports(ctx context.Context) ([]RPCTransport, bool, error) {
	entries, incomplete, err := s.Entries(ctx, "peers", 4096)
	if err != nil {
		return nil, false, err
	}
	out := make([]RPCTransport, 0, len(entries))
	o := binary.LittleEndian
	for key, v := range entries {
		k := []byte(key)
		if len(k) != 84 || len(v) != 32 {
			return nil, false, fmt.Errorf("invalid transport cache ABI")
		}
		peer, err := readCString(k[4:68])
		if err != nil {
			return nil, false, err
		}
		port, err := readCString(k[68:84])
		if err != nil {
			return nil, false, err
		}
		out = append(out, RPCTransport{
			XID:     o.Uint32(k),
			Peer:    peer,
			Port:    port,
			FirstNS: o.Uint64(v),
			LastNS:  o.Uint64(v[8:]),
			Sends:   o.Uint64(v[16:]),
			Timers:  o.Uint64(v[24:]),
		})
	}
	return out, incomplete, nil
}
