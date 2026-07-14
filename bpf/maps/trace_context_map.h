// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/connection_info.h>
#include <common/map_sizing.h>
#include <common/pin_internal.h>
#include <common/tp_info.h>

// Connection-scoped trace context keyed by socket_cookie.
// Pinned by name so OS telemetry programs can look up TraceID read-only.
// See devdocs/l4-tcp-option-cookie-trace.md

enum tc_role : u8 {
    TC_ROLE_UNKNOWN = 0,
    TC_ROLE_CLIENT = 1,
    TC_ROLE_SERVER = 2,
};

enum tc_flags : u8 {
    TC_FLAG_SAMPLED = 1 << 0,
    TC_FLAG_FROM_OPTION = 1 << 1,
    TC_FLAG_FROM_HEADER = 1 << 2,
    TC_FLAG_LOCAL_ROOT = 1 << 3,
    TC_FLAG_INJECTED = 1 << 4,
    TC_FLAG_CP_MISSING = 1 << 5,
};

typedef struct tp_info_cookie {
    tp_info_t tp;
    u32 pid;
    u32 _pad0;
    u64 socket_cookie;
    u64 last_seen_ns;
    u8 role;
    u8 flags;
    u8 valid;
    u8 _pad1;
} tp_info_cookie_t;

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64); // socket_cookie
    __type(value, tp_info_cookie_t);
    __uint(max_entries, 65535);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} trace_context_map SEC(".maps");

// Reverse index: sorted connection_info -> cookie, for kprobe paths that lack sock*.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, connection_info_t);
    __type(value, u64); // socket_cookie
    __uint(max_entries, 65535);
    __uint(pinning, OBI_PIN_INTERNAL);
} connection_cookie_map SEC(".maps");
