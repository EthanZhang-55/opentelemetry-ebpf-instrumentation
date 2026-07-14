// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"fmt"
	"strconv"

	"go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/l4trace"
)

// TCPToL4ConnectionSpan builds a connection-level TCP span when L7 classification fails.
func TCPToL4ConnectionSpan(trace *TCPRequestInfo) request.Span {
	var peer, hostname string
	var peerPort, hostPort int

	if trace.ConnInfo.S_port != 0 || trace.ConnInfo.D_port != 0 {
		peer, hostname = (*BPFConnInfo)(&trace.ConnInfo).reqHostInfo()
		peerPort = int(trace.ConnInfo.S_port)
		hostPort = int(trace.ConnInfo.D_port)
	}

	return l4trace.ConnectionSpan(l4trace.SpanInput{
		IsServer:     trace.IsServer,
		ReqLen:       int64(trace.ReqLen),
		RespLen:      int64(trace.RespLen),
		StartNs:      int64(trace.StartMonotimeNs),
		EndNs:        int64(trace.EndMonotimeNs),
		SocketCookie: trace.SocketCookie,
		TraceID:      trace.Tp.TraceId,
		SpanID:       trace.Tp.SpanId,
		ParentID:     trace.Tp.ParentId,
		TraceFlags:   trace.Tp.Flags,
		HostPID:      trace.Pid.HostPid,
		UserPID:      trace.Pid.UserPid,
		Namespace:    trace.Pid.Ns,
		Peer:         peer,
		Host:         hostname,
		PeerPort:     peerPort,
		HostPort:     hostPort,
	})
}

// maybeL4ConnectionSpan returns an L4 span when enabled and L7 did not match.
func maybeL4ConnectionSpan(cfg *config.EBPFTracer, event *TCPRequestInfo) (request.Span, bool, error) {
	if cfg == nil || !cfg.L4ConnectionSpans {
		return request.Span{}, true, nil // ignore
	}
	return TCPToL4ConnectionSpan(event), false, nil
}

// ReadTCPOSEventIntoSpan converts EVENT_TCP_OS ringbuf records into OS child spans.
func ReadTCPOSEventIntoSpan(record *ringbuf.Record, filter ServiceFilter) (request.Span, bool, error) {
	event, err := ReinterpretCast[TCPOSEvent](record.RawSample)
	if err != nil {
		return request.Span{}, true, err
	}

	if !filter.ValidPID(app.PID(event.Pid.UserPid), event.Pid.Ns, PIDTypeKProbes) {
		return request.Span{}, true, nil
	}

	name := "tcp.retransmit"
	subtype := int(TCPOSKindRetransmit)
	switch event.Kind {
	case TCPOSKindRTT:
		name = "tcp.rtt"
		subtype = int(TCPOSKindRTT)
	case TCPOSKindRetransmit:
		name = "tcp.retransmit"
		subtype = int(TCPOSKindRetransmit)
	default:
		name = fmt.Sprintf("tcp.os.%d", event.Kind)
	}

	end := int64(event.TsNs)
	start := end
	if event.Kind == TCPOSKindRTT && event.RttUs > 0 {
		start = end - int64(event.RttUs)*1000
	}

	return request.Span{
		Type:         request.EventTypeTCPOS,
		Method:       name,
		Path:         strconv.FormatUint(event.SocketCookie, 10),
		RequestStart: start,
		Start:        start,
		End:          end,
		TraceID:      event.Tp.TraceId,
		SpanID:       trace.SpanID{},
		ParentSpanID: event.Tp.SpanId,
		TraceFlags:   event.Tp.Flags,
		SocketCookie: event.SocketCookie,
		SubType:      subtype,
		Status:       int(event.RttUs),
		Statement:    "os",
		Pid: request.PidInfo{
			HostPID:   app.PID(event.Pid.HostPid),
			UserPID:   app.PID(event.Pid.UserPid),
			Namespace: event.Pid.Ns,
		},
	}, false, nil
}
