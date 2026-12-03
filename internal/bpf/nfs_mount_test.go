package bpf

import (
	"encoding/binary"
	"testing"
)

func TestMountEventABI(t *testing.T) {
	data := make([]byte, 256)
	o := binary.LittleEndian
	o.PutUint16(data, 1)
	o.PutUint16(data[2:], 256)
	o.PutUint32(data[4:], 16)
	o.PutUint64(data[8:], 100)
	o.PutUint64(data[16:], 250)
	o.PutUint64(data[24:], uint64(123)<<32|124)
	o.PutUint64(data[56:], 1)
	copy(data[48:], "nfs")
	copy(data[64:], "nas:/share")
	copy(data[160:], "/mnt/test")
	event, err := DecodeNFSMountEvent(data)
	if err != nil || event.DurationNS != 150 || event.PID != 123 || event.TID != 124 || !event.ResultKnown || event.Source != "nas:/share" {
		t.Fatalf("%+v %v", event, err)
	}
	for n := 0; n <= 7; n++ {
		if _, err := DecodeNFSMountEvent(append(append([]byte{}, data...), make([]byte, n)...)); err != nil {
			t.Fatal(err)
		}
	}
	o.PutUint64(data[16:], 50)
	if _, err := DecodeNFSMountEvent(data); err == nil {
		t.Fatal("accepted backwards clock")
	}
}
func TestMountLayoutRejectsWrongABI(t *testing.T) {
	enter := TracepointFormat{Name: "sys_enter_mount", Fields: map[string]TracepointField{}}
	for name, off := range map[string]uint32{"dev_name": 16, "dir_name": 24, "type": 32, "flags": 40} {
		enter.Fields[name] = TracepointField{Offset: off, Size: 8}
	}
	exit := TracepointFormat{Name: "sys_exit_mount", Fields: map[string]TracepointField{"ret": {Offset: 16, Size: 8, Signed: true}}}
	if _, err := ValidateNFSMountLayout(enter, exit); err != nil {
		t.Fatal(err)
	}
	v := enter.Fields["type"]
	v.Offset = 24
	enter.Fields["type"] = v
	if _, err := ValidateNFSMountLayout(enter, exit); err == nil {
		t.Fatal("accepted overlapping input")
	}
}
