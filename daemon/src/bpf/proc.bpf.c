#pragma once

#include "prelude.bpf.c"

#define PROC_EVENT_SIZE_CEIL 8

enum : __u32 {
  ProcEventSpawn = 1,
  ProcEventExec = 2,
  ProcEventExit = 3,
};

struct ProcEvent {
  __u32 type;
  Pid pid;
};

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 128 * PROC_EVENT_SIZE_CEIL);
} process_ring SEC(".maps");

SEC("tracepoint/sched/sched_process_fork")
int trace_fork(struct trace_event_raw_sched_process_fork *ctx) {
  struct ProcEvent *event =
      bpf_ringbuf_reserve(&process_ring, sizeof(struct ProcEvent), 0);
  if (event == NULL) {
    return 0;
  }
  event->pid = ctx->child_pid;
  event->type = ProcEventSpawn;
  bpf_ringbuf_submit(event, BPF_RB_FORCE_WAKEUP);
  return 0;
}

#ifdef KILLSWITCH
SEC("tracepoint/sched/sched_process_fork")
int trace_fork_ks(struct trace_event_raw_sched_process_fork *ctx) {
  pid_t pid = ctx->child_pid;
  bpf_map_update_elem(&fresh_proc_set, &pid, &set_dummy, BPF_ANY);
  struct ProcEvent *event =
      bpf_ringbuf_reserve(&process_ring, sizeof(struct ProcEvent), 0);
  if (event == NULL) {
    return 0;
  }
  event->pid = pid;
  event->type = ProcEventSpawn;
  bpf_ringbuf_submit(event, BPF_RB_FORCE_WAKEUP);
  return 0;
}
#endif

SEC("tracepoint/sched/sched_process_exec")
int trace_exec(struct trace_event_raw_sched_process_exec *ctx) {
  struct ProcEvent *event =
      bpf_ringbuf_reserve(&process_ring, sizeof(struct ProcEvent), 0);
  if (event == NULL) {
    return 0;
  }
  event->pid = ctx->pid;
  event->type = ProcEventExec;
  bpf_ringbuf_submit(event, BPF_RB_FORCE_WAKEUP);
  return 0;
}

#ifdef KILLSWITCH
SEC("tracepoint/sched/sched_process_exec")
int trace_exec_ks(struct trace_event_raw_sched_process_exec *ctx) {
  pid_t pid = ctx->pid;
  bpf_map_update_elem(&fresh_proc_set, &pid, &set_dummy, BPF_ANY);
  struct ProcEvent *event =
      bpf_ringbuf_reserve(&process_ring, sizeof(struct ProcEvent), 0);
  if (event == NULL) {
    return 0;
  }
  event->pid = pid;
  event->type = ProcEventExec;
  bpf_ringbuf_submit(event, BPF_RB_FORCE_WAKEUP);
  return 0;
}
#endif

SEC("tracepoint/sched/sched_process_exit")
int trace_exit(struct trace_event_raw_sched_process_exit *ctx) {
  struct ProcEvent *event =
      bpf_ringbuf_reserve(&process_ring, sizeof(struct ProcEvent), 0);
  if (event == NULL) {
    return 0;
  }
  event->pid = ctx->pid;
  event->type = ProcEventExit;
  bpf_ringbuf_submit(event, 0);
  return 0;
}
