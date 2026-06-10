#pragma once

#include "prelude.bpf.c"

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

static __always_inline int apply_rule4(struct bpf_sock_addr *ctx, Pid pid,
                                       struct SetMarkRule *rule) {
  if (rule != NULL) {
    int res =
        bpf_setsockopt(ctx, SOL_SOCKET, SO_MARK, &rule->mark, sizeof(__u32));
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
  if (rule != NULL) {
    event->applied_rule_type = AppliedRuleSetMark;
    event->mark = rule->mark;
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

static __always_inline int check_killswitch4(struct bpf_sock_addr *ctx,
                                             Pid pid) {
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
  return 1;
}
#endif

#ifndef PROC_RULE_DELAYED
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, struct Ipv4MapKey);
  __type(value, struct SetMarkRule);
} ipv4_mark_map SEC(".maps");

static __always_inline int handle_connect4_generic(struct bpf_sock_addr *ctx,
                                                   Pid pid) {
  struct SetMarkRule *proc_rule = bpf_map_lookup_elem(&proc_mark_map, &pid);
  struct SetMarkRule *applied_rule = proc_rule;
  struct Ipv4MapKey key = {.addr = ctx->user_ip4};
  struct SetMarkRule *addr_rule = bpf_map_lookup_elem(&ipv4_mark_map, &key);
  update_mark_rule(&applied_rule, addr_rule);
  return apply_rule4(ctx, pid, applied_rule);
}
#else
enum : __u32 {
  Ipv4RuleSetMark = 1,
  Ipv4RuleSkip = 2,
};

struct Ipv4Rule {
  __u32 type;
  union {
    __u8 __placeholder;
    struct SetMarkRule set_mark;
  } rule;
};

static __always_inline struct SetMarkRule *
flatten_ipv4_rule(struct Ipv4Rule *rule) {
  return rule != NULL && rule->type != Ipv4RuleSkip ? &rule->rule.set_mark
                                                    : NULL;
}

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, struct Ipv4MapKey);
  __type(value, struct Ipv4Rule);
} ipv4_rule_map SEC(".maps");

static __always_inline void
try_resolve_proc_rule4(struct ProcRule *proc_rule, struct Ipv4Rule *addr_rule,
                       struct SetMarkRule **applied_rule) {
  if (proc_rule->type == ProcRuleTombstone) {
    *applied_rule = flatten_ipv4_rule(addr_rule);
    return;
  }
  if (proc_rule->type == ProcRuleSetMark) {
    *applied_rule = &proc_rule->rule.set_mark;
    struct SetMarkRule *addr_mark = flatten_ipv4_rule(addr_rule);
    update_mark_rule(applied_rule, addr_mark);
    return;
  }
  if (addr_rule == NULL) {
    WRITE_ONCE(proc_rule->type, ProcRuleTombstone);
    return;
  } else if (addr_rule->type == Ipv4RuleSkip) {
    return;
  }
  proc_rule->rule.set_mark = addr_rule->rule.set_mark;
  *applied_rule = &addr_rule->rule.set_mark;
  WRITE_ONCE(proc_rule->type, ProcRuleSetMark);
}

static __always_inline int handle_connect4_generic(struct bpf_sock_addr *ctx,
                                                   Pid pid) {
  struct ProcRule *proc_rule = bpf_map_lookup_elem(&proc_rule_map, &pid);
  struct Ipv4MapKey key = {.addr = ctx->user_ip4};
  struct Ipv4Rule *addr_rule = bpf_map_lookup_elem(&ipv4_rule_map, &key);
  if (proc_rule == NULL) {
    return apply_rule4(ctx, pid, flatten_ipv4_rule(addr_rule));
  }
  __u32 proc_rule_ty = READ_ONCE(proc_rule->type);
  struct SetMarkRule *applied_rule = NULL;
  if (proc_rule_ty == ProcRuleDelayed) {
    bpf_spin_lock(&proc_rule->lock);
    try_resolve_proc_rule4(proc_rule, addr_rule, &applied_rule);
    bpf_spin_unlock(&proc_rule->lock);
  } else {
    try_resolve_proc_rule4(proc_rule, addr_rule, &applied_rule);
  }
  return apply_rule4(ctx, pid, applied_rule);
}
#endif

SEC("cgroup/connect4")
int handle_connect4(struct bpf_sock_addr *ctx) {
  Pid pid = get_task_pid();
  return handle_connect4_generic(ctx, pid);
}

#ifdef KILLSWITCH
SEC("cgroup/connect4")
int handle_connect4_ks(struct bpf_sock_addr *ctx) {
  Pid pid = get_task_pid();
  if (check_killswitch4(ctx, pid) == 0) {
    return 0;
  }
  return handle_connect4_generic(ctx, pid);
}
#endif
