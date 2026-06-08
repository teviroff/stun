#pragma once

#include "vmlinux.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define SOL_SOCKET 1
#define SO_MARK 36

char _license[] SEC("license") = "GPL";
static const __u8 set_dummy = 1;

struct MarkRule {
  __u32 mark;
  __u32 priority;
};

typedef __u32 Pid;

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, Pid);
  __type(value, struct MarkRule);
} proc_mark_map SEC(".maps");

#ifdef LOGGING
enum : __u32 {
  AppliedRuleNone = 1,
  AppliedRuleSetMark = 2,
};
#endif

#ifdef KILLSWITCH
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 1024);
  __type(key, Pid);
  __type(value, __u8);
} fresh_proc_set SEC(".maps");
#endif
