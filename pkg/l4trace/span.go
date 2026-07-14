// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package l4trace builds L4 connection-level spans without depending on
// bpf2go-generated types (so unit tests can run before `make generate`).
package l4trace // import "go.opentelemetry.io/obi/pkg/l4trace"

import (
	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
)

// TPFlagCPMissing mirrors bpf/common/tp_info.h k_flag_cp_missing.
const TPFlagCPMissing uint8 = 2

// SpanInput is a portable view of fields needed for an L4 connection span.
type SpanInput struct {
	IsServer     bool
	ReqLen       int64
	RespLen      int64
	StartNs      int64
	EndNs        int64
	SocketCookie uint64
	TraceID      [16]byte
	SpanID       [8]byte
	ParentID     [8]byte
	TraceFlags   uint8
	HostPID      uint32
	UserPID      uint32
	Namespace    uint32
	Peer         string
	Host         string
	PeerPort     int
	HostPort     int
}

// ConnectionSpan builds a connection-level TCP CLIENT/SERVER span.
func ConnectionSpan(in SpanInput) request.Span {
	spanType := request.EventTypeTCPClient
	if in.IsServer {
		spanType = request.EventTypeTCPServer
	}

	return request.Span{
		Type:           spanType,
		Method:         "TCP",
		Path:           "connection",
		Peer:           in.Peer,
		PeerPort:       in.PeerPort,
		Host:           in.Host,
		HostPort:       in.HostPort,
		ContentLength:  in.ReqLen,
		ResponseLength: in.RespLen,
		RequestStart:   in.StartNs,
		Start:          in.StartNs,
		End:            in.EndNs,
		TraceID:        in.TraceID,
		SpanID:         in.SpanID,
		ParentSpanID:   in.ParentID,
		TraceFlags:     in.TraceFlags,
		SocketCookie:   in.SocketCookie,
		Pid: request.PidInfo{
			HostPID:   app.PID(in.HostPID),
			UserPID:   app.PID(in.UserPID),
			Namespace: in.Namespace,
		},
		Statement: "l4",
	}
}

// MaybeConnectionSpan returns a span when l4Enabled is true; otherwise ignore=true.
func MaybeConnectionSpan(l4Enabled bool, in SpanInput) (request.Span, bool) {
	if !l4Enabled {
		return request.Span{}, true
	}
	return ConnectionSpan(in), false
}
