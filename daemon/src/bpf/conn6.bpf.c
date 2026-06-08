#pragma once

#include "prelude.bpf.c"

#ifdef LOGGING
#define CONNECT6_EVENT_SIZE_CEIL 32

struct Connect6Event {
  Pid pid;
  __be32 addr[4];
  __be32 port;
  __u32 applied_rule_type;
  __u32 mark;
};

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 128 * CONNECT6_EVENT_SIZE_CEIL);
} connect6_ring SEC(".maps");
#endif

struct Ipv6MapKey {
  __be32 addr[4];
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, struct Ipv6MapKey);
  __type(value, struct MarkRule);
} ipv6_mark_map SEC(".maps");

SEC("cgroup/connect6")
int handle_connect6(struct bpf_sock_addr *ctx) {
  __u64 proc_pid_tgid = bpf_get_current_pid_tgid();
  __u32 pid = proc_pid_tgid & 0xffffffff;
  struct MarkRule *proc_rule = bpf_map_lookup_elem(&proc_mark_map, &pid);
  struct MarkRule *applied_rule = proc_rule;
  struct Ipv6MapKey key = {.addr = {ctx->user_ip6[0], ctx->user_ip6[1],
                                    ctx->user_ip6[2], ctx->user_ip6[3]}};
  struct MarkRule *addr_rule = bpf_map_lookup_elem(&ipv6_mark_map, &key);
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
  struct Connect6Event *event =
      bpf_ringbuf_reserve(&connect6_ring, sizeof(struct Connect6Event), 0);
  if (event == 0) {
    return 1;
  }
  event->pid = pid;
  event->addr[0] = ctx->user_ip6[0];
  event->addr[1] = ctx->user_ip6[1];
  event->addr[2] = ctx->user_ip6[2];
  event->addr[3] = ctx->user_ip6[3];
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
#define KS6_EVENT_SIZE_CEIL 32

struct Ks6Event {
  Pid pid;
  __be32 addr[4];
  __be32 port;
};

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 128 * KS6_EVENT_SIZE_CEIL);
} ks6_ring SEC(".maps");
#endif

SEC("cgroup/connect6")
int handle_connect6_ks(struct bpf_sock_addr *ctx) {
  __u64 proc_pid_tgid = bpf_get_current_pid_tgid();
  __u32 pid = proc_pid_tgid & 0xffffffff;
  if (bpf_map_lookup_elem(&fresh_proc_set, &pid) != NULL) {
#ifdef LOGGING
    struct Ks6Event *event =
        bpf_ringbuf_reserve(&ks6_ring, sizeof(struct Ks6Event), 0);
    if (event == NULL) {
      return 0;
    }
    event->pid = pid;
    event->addr[0] = ctx->user_ip6[0];
    event->addr[1] = ctx->user_ip6[1];
    event->addr[2] = ctx->user_ip6[2];
    event->addr[3] = ctx->user_ip6[3];
    event->port = ctx->user_port;
    bpf_ringbuf_submit(event, 0);
#endif
    return 0;
  }
  struct MarkRule *proc_rule = bpf_map_lookup_elem(&proc_mark_map, &pid);
  struct MarkRule *applied_rule = proc_rule;
  struct Ipv6MapKey key = {.addr = {ctx->user_ip6[0], ctx->user_ip6[1],
                                    ctx->user_ip6[2], ctx->user_ip6[3]}};
  struct MarkRule *addr_rule = bpf_map_lookup_elem(&ipv6_mark_map, &key);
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
  struct Connect6Event *event =
      bpf_ringbuf_reserve(&connect6_ring, sizeof(struct Connect6Event), 0);
  if (event == 0) {
    return 1;
  }
  event->pid = pid;
  event->addr[0] = ctx->user_ip6[0];
  event->addr[1] = ctx->user_ip6[1];
  event->addr[2] = ctx->user_ip6[2];
  event->addr[3] = ctx->user_ip6[3];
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
