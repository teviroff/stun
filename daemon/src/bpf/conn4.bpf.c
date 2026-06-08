#pragma once

#include "prelude.bpf.c"
#include <bpf/bpf_helpers.h>

#ifdef LOGGING
#define CONNECT4_EVENT_SIZE_CEIL 32

struct Connect4Event {
  Pid pid;
  __be32 addr;
  __be32 port;
  __u32 applied_rule_type;
  __u32 mark;
};

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 128 * CONNECT4_EVENT_SIZE_CEIL);
} connect4_ring SEC(".maps");
#endif

struct Ipv4MapKey {
  __be32 addr;
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, struct Ipv4MapKey);
  __type(value, struct MarkRule);
} ipv4_mark_map SEC(".maps");

SEC("cgroup/connect4")
int handle_connect4(struct bpf_sock_addr *ctx) {
  __u64 proc_pid_tgid = bpf_get_current_pid_tgid();
  __u32 pid = proc_pid_tgid & 0xffffffff;
  struct MarkRule *proc_rule = bpf_map_lookup_elem(&proc_mark_map, &pid);
  struct MarkRule *applied_rule = proc_rule;
  struct Ipv4MapKey key = {.addr = ctx->user_ip4};
  struct MarkRule *addr_rule = bpf_map_lookup_elem(&ipv4_mark_map, &key);
  if (addr_rule != NULL &&
      (applied_rule == NULL || applied_rule->priority > addr_rule->priority)) {
    applied_rule = addr_rule;
  }
  if (applied_rule != NULL) {
    int res = bpf_setsockopt(ctx, SOL_SOCKET, SO_MARK, &applied_rule->mark,
                             sizeof(__u32));
    if (res != 0) {
      return 0;
    }
  }
#ifdef LOGGING
  struct Connect4Event *event =
      bpf_ringbuf_reserve(&connect4_ring, sizeof(struct Connect4Event), 0);
  if (event == NULL) {
    return 1;
  }
  event->pid = pid;
  event->addr = ctx->user_ip4;
  event->port = ctx->user_port;
  if (applied_rule != NULL) {
    event->applied_rule_type = AppliedRuleSetMark;
    event->mark = applied_rule->mark;
  } else {
    event->applied_rule_type = AppliedRuleNone;
  }
  bpf_ringbuf_submit(event, 0);
#endif
  return 1;
}

#ifdef KILLSWITCH
#ifdef LOGGING
#define KS4_EVENT_SIZE_CEIL 16

struct Ks4Event {
  Pid pid;
  __be32 addr;
  __be32 port;
};

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 128 * KS4_EVENT_SIZE_CEIL);
} ks4_ring SEC(".maps");
#endif

SEC("cgroup/connect4")
int handle_connect4_ks(struct bpf_sock_addr *ctx) {
  __u64 proc_pid_tgid = bpf_get_current_pid_tgid();
  __u32 pid = proc_pid_tgid & 0xffffffff;
  if (bpf_map_lookup_elem(&fresh_proc_set, &pid) != NULL) {
#ifdef LOGGING
    struct Ks4Event *event =
        bpf_ringbuf_reserve(&ks4_ring, sizeof(struct Ks4Event), 0);
    if (event == NULL) {
      return 0;
    }
    event->pid = pid;
    event->addr = ctx->user_ip4;
    event->port = ctx->user_port;
    bpf_ringbuf_submit(event, 0);
#endif
    return 0;
  }
  struct MarkRule *proc_rule = bpf_map_lookup_elem(&proc_mark_map, &pid);
  struct MarkRule *applied_rule = proc_rule;
  struct Ipv4MapKey key = {.addr = ctx->user_ip4};
  struct MarkRule *addr_rule = bpf_map_lookup_elem(&ipv4_mark_map, &key);
  if (addr_rule != NULL &&
      (applied_rule == NULL || applied_rule->priority > addr_rule->priority)) {
    applied_rule = addr_rule;
  }
  if (applied_rule != NULL) {
    int res = bpf_setsockopt(ctx, SOL_SOCKET, SO_MARK, &applied_rule->mark,
                             sizeof(__u32));
    if (res != 0) {
      return 0;
    }
  }
#ifdef LOGGING
  struct Connect4Event *event =
      bpf_ringbuf_reserve(&connect4_ring, sizeof(struct Connect4Event), 0);
  if (event == NULL) {
    return 1;
  }
  event->pid = pid;
  event->addr = ctx->user_ip4;
  event->port = ctx->user_port;
  if (applied_rule != NULL) {
    event->applied_rule_type = AppliedRuleSetMark;
    event->mark = applied_rule->mark;
  } else {
    event->applied_rule_type = AppliedRuleNone;
  }
  bpf_ringbuf_submit(event, 0);
#endif
  return 1;
}
#endif
