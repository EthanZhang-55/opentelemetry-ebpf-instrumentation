// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/connection_info.h>
#include <common/tp_info.h>
#include <common/trace_helpers.h>
#include <logger/bpf_dbg.h>
#include <maps/trace_context_map.h>

static __always_inline void
trace_context_touch(tp_info_cookie_t *entry, u64 cookie, u64 now_ns) {
    entry->socket_cookie = cookie;
    entry->last_seen_ns = now_ns;
    entry->valid = 1;
}

// Store / update connection-scoped context. Does not delete on Option write.
static __always_inline void trace_context_upsert(u64 cookie,
                                                 const tp_info_t *tp,
                                                 u32 pid,
                                                 u8 role,
                                                 u8 flags_or) {
    if (!cookie || !tp) {
        return;
    }

    tp_info_cookie_t *existing = bpf_map_lookup_elem(&trace_context_map, &cookie);
    tp_info_cookie_t entry = {};

    if (existing) {
        entry = *existing;
    }

    __builtin_memcpy(&entry.tp, tp, sizeof(entry.tp));
    entry.pid = pid;
    entry.flags |= flags_or;
    if (role != TC_ROLE_UNKNOWN) {
        entry.role = role;
    }
    trace_context_touch(&entry, cookie, bpf_ktime_get_ns());

    bpf_map_update_elem(&trace_context_map, &cookie, &entry, BPF_ANY);
}

// Merge rule 2a: if Option already set a valid trace_id, do not overwrite it
// from HTTP Traceparent; only refresh span/parent/flags when IDs match.
static __always_inline void trace_context_merge_from_header(u64 cookie,
                                                            const tp_info_t *header_tp,
                                                            u32 pid) {
    if (!cookie || !header_tp) {
        return;
    }

    tp_info_cookie_t *existing = bpf_map_lookup_elem(&trace_context_map, &cookie);
    if (existing && existing->valid && (existing->flags & TC_FLAG_FROM_OPTION) &&
        valid_trace(existing->tp.trace_id)) {
        // Same trace: allow span refresh; conflicting trace_id: keep L4, mark missing.
        u8 same = 1;
        for (int i = 0; i < TRACE_ID_SIZE_BYTES; i++) {
            if (existing->tp.trace_id[i] != header_tp->trace_id[i]) {
                same = 0;
                break;
            }
        }
        if (!same) {
            existing->flags |= TC_FLAG_CP_MISSING;
            existing->last_seen_ns = bpf_ktime_get_ns();
            bpf_dbg_printk("trace_context: header/option trace_id conflict, keeping L4");
            return;
        }
        __builtin_memcpy(existing->tp.span_id, header_tp->span_id, sizeof(existing->tp.span_id));
        __builtin_memcpy(
            existing->tp.parent_id, header_tp->parent_id, sizeof(existing->tp.parent_id));
        existing->tp.flags = header_tp->flags;
        existing->flags |= TC_FLAG_FROM_HEADER;
        existing->last_seen_ns = bpf_ktime_get_ns();
        return;
    }

    trace_context_upsert(cookie, header_tp, pid, TC_ROLE_UNKNOWN, TC_FLAG_FROM_HEADER);
}

static __always_inline void
trace_context_bind_connection(const connection_info_t *conn, u64 cookie) {
    if (!conn || !cookie) {
        return;
    }
    connection_info_t key = *conn;
    sort_connection_info(&key);
    bpf_map_update_elem(&connection_cookie_map, &key, &cookie, BPF_ANY);
}

static __always_inline u64 trace_context_cookie_for_conn(const connection_info_t *conn) {
    if (!conn) {
        return 0;
    }
    connection_info_t key = *conn;
    sort_connection_info(&key);
    const u64 *cookie = bpf_map_lookup_elem(&connection_cookie_map, &key);
    return cookie ? *cookie : 0;
}

static __always_inline tp_info_cookie_t *trace_context_lookup(u64 cookie) {
    if (!cookie) {
        return NULL;
    }
    return bpf_map_lookup_elem(&trace_context_map, &cookie);
}

static __always_inline void trace_context_delete(u64 cookie) {
    if (!cookie) {
        return;
    }
    bpf_map_delete_elem(&trace_context_map, &cookie);
}
