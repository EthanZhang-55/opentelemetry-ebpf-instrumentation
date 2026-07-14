// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_core_read.h>

#include <common/common.h>
#include <common/event_defs.h>
#include <common/ringbuf.h>
#include <common/trace_context.h>
#include <common/trace_helpers.h>

#include <pid/pid.h>

#include <logger/bpf_dbg.h>

// Runtime toggle: userspace sets via Constants rewriting (same pattern as inject_flags).
volatile const u32 g_bpf_os_spans_enabled = 0;

static __always_inline void emit_tcp_os_span(struct sock *sk, u8 kind, u32 rtt_us) {
    if (!g_bpf_os_spans_enabled || !sk) {
        return;
    }

    // bpf_get_socket_cookie accepts sock_common* / sock* depending on helper overload.
    const u64 cookie = bpf_get_socket_cookie((struct sock_common *)sk);
    if (!cookie) {
        return;
    }

    tp_info_cookie_t *ctx = trace_context_lookup(cookie);
    if (!ctx || !ctx->valid || !valid_trace(ctx->tp.trace_id)) {
        return;
    }

    tcp_os_event_t *evt = bpf_ringbuf_reserve(&events, sizeof(tcp_os_event_t), 0);
    if (!evt) {
        return;
    }

    __builtin_memset(evt, 0, sizeof(*evt));
    evt->flags = EVENT_TCP_OS;
    evt->kind = kind;
    evt->socket_cookie = cookie;
    evt->ts_ns = bpf_ktime_get_ns();
    evt->rtt_us = rtt_us;
    __builtin_memcpy(&evt->tp, &ctx->tp, sizeof(evt->tp));
    task_pid(&evt->pid);

    bpf_ringbuf_submit(evt, get_flags());
}
