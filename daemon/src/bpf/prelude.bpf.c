#pragma once

#include "vmlinux.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define SOL_SOCKET 1
#define SO_MARK 36

#define READ_ONCE(x) (*(volatile typeof(x) *)&(x))
#define WRITE_ONCE(x, val) (*(volatile typeof(x) *)&(x) = (val))

char _license[] SEC("license") = "GPL";
static const __u8 set_dummy = 1;

typedef __u32 Pid;

static __always_inline Pid get_task_pid() {
  __u64 proc_pid_tgid = bpf_get_current_pid_tgid();
  __u32 pid = proc_pid_tgid & 0xffffffff;
  return pid;
}

struct SetMarkRule {
  __u32 mark;
  __u32 priority;
};

static __always_inline void update_mark_rule(struct SetMarkRule **current,
                                             struct SetMarkRule *candidate) {
  if (*current == NULL ||
      (candidate != NULL && (*current)->priority > candidate->priority)) {
    *current = candidate;
  }
}

#ifndef PROC_RULE_DELAYED
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, Pid);
  __type(value, struct SetMarkRule);
} proc_mark_map SEC(".maps");
#else
enum : __u32 {
  ProcRuleSetMark = 1,
  ProcRuleDelayed = 2,
  ProcRuleTombstone = 3,
};

struct ProcRule {
  struct bpf_spin_lock lock;
  __u32 type;
  union {
    __u8 __placeholder;
    struct SetMarkRule set_mark;
  } rule;
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, Pid);
  __type(value, struct ProcRule);
} proc_rule_map SEC(".maps");
#endif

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
