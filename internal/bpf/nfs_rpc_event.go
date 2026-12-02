package bpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"unicode/utf8"
)

// NFSRPCEvent is the versioned BPF observation; all latency values remain raw.
// ExecutorTID identifies the executing thread, not the originating application.
type NFSRPCEvent struct {
	TimestampNS        uint64
	ExecutorTID        uint32
	TaskID             uint32
	ClientID           uint32
	XID                uint32
	Version            int32
	BacklogRaw         uint64
	RTTRaw             uint64
	ExecuteRaw         uint64
	Program            string
	Procedure          string
	ProgramTruncated   bool
	ProcedureTruncated bool
}

// DecodeNFSRPCEvent decodes ABI v1 and tolerates up to seven perf padding bytes.
func DecodeNFSRPCEvent(sample []byte) (NFSRPCEvent, error) {
	if len(sample) < 160 || len(sample) > 167 {
		return NFSRPCEvent{}, fmt.Errorf("rpc sample length %d, expected 160..167", len(sample))
	}
	order := binary.LittleEndian
	if order.Uint16(sample[:2]) != 1 || order.Uint16(sample[2:4]) != 160 {
		return NFSRPCEvent{}, fmt.Errorf("unsupported rpc event abi or size")
	}
	flags := order.Uint32(sample[4:8])
	if flags & ^uint32(3) != 0 {
		return NFSRPCEvent{}, fmt.Errorf("unknown rpc flags %#x", flags)
	}
	program, err := decodeCString(sample[64:96], order.Uint16(sample[36:38]))
	if err != nil {
		return NFSRPCEvent{}, fmt.Errorf("rpc program: %w", err)
	}
	procedure, err := decodeCString(sample[96:160], order.Uint16(sample[38:40]))
	if err != nil {
		return NFSRPCEvent{}, fmt.Errorf("rpc procedure: %w", err)
	}
	return NFSRPCEvent{
		TimestampNS: order.Uint64(sample[8:16]), ExecutorTID: order.Uint32(sample[16:20]),
		TaskID: order.Uint32(sample[20:24]), ClientID: order.Uint32(sample[24:28]),
		XID: order.Uint32(sample[28:32]), Version: int32(order.Uint32(sample[32:36])),
		BacklogRaw: order.Uint64(sample[40:48]), RTTRaw: order.Uint64(sample[48:56]),
		ExecuteRaw: order.Uint64(sample[56:64]), Program: program, Procedure: procedure,
		ProgramTruncated: flags&1 != 0, ProcedureTruncated: flags&2 != 0,
	}, nil
}

func decodeCString(data []byte, length uint16) (string, error) {
	if int(length) >= len(data) || data[length] != 0 {
		return "", fmt.Errorf("invalid string length or terminator")
	}
	value := data[:length]
	if bytes.IndexByte(value, 0) >= 0 || !utf8.Valid(value) {
		return "", fmt.Errorf("invalid string content")
	}
	return string(value), nil
}
