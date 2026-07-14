// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package l4trace

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
)

func TestConnectionSpan_Client(t *testing.T) {
	in := SpanInput{
		IsServer:     false,
		ReqLen:       100,
		RespLen:      50,
		StartNs:      1000,
		EndNs:        2000,
		SocketCookie: 0xabcdef,
		TraceFlags:   TPFlagCPMissing,
		TraceID:      [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		SpanID:       [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
		ParentID:     [8]byte{8, 7, 6, 5, 4, 3, 2, 1},
		Peer:         "1.2.3.4",
		Host:         "5.6.7.8",
		PeerPort:     40000,
		HostPort:     8080,
	}

	span := ConnectionSpan(in)

	assert.Equal(t, request.EventTypeTCPClient, span.Type)
	assert.Equal(t, "TCP", span.Method)
	assert.Equal(t, "connection", span.Path)
	assert.Equal(t, "l4", span.Statement)
	assert.Equal(t, uint64(0xabcdef), span.SocketCookie)
	assert.Equal(t, int64(1000), span.Start)
	assert.Equal(t, int64(2000), span.End)
	assert.Equal(t, "TCP connection", span.TraceName())
	assert.True(t, span.TraceFlags&TPFlagCPMissing != 0)
	assert.True(t, span.IsClientSpan())
}

func TestConnectionSpan_Server(t *testing.T) {
	span := ConnectionSpan(SpanInput{IsServer: true})
	assert.Equal(t, request.EventTypeTCPServer, span.Type)
	assert.False(t, span.IsClientSpan())
}

func TestMaybeConnectionSpan(t *testing.T) {
	in := SpanInput{IsServer: true}

	span, ignore := MaybeConnectionSpan(false, in)
	assert.True(t, ignore)
	assert.Equal(t, request.EventType(0), span.Type)

	span, ignore = MaybeConnectionSpan(true, in)
	assert.False(t, ignore)
	assert.Equal(t, request.EventTypeTCPServer, span.Type)
}

func TestInstrumentationTCPEnabled(t *testing.T) {
	sel := instrumentations.NewInstrumentationSelection([]instrumentations.Instrumentation{
		instrumentations.InstrumentationTCP,
	})
	assert.True(t, sel.TCPEnabled())
	assert.False(t, sel.HTTPEnabled())

	all := instrumentations.NewInstrumentationSelection([]instrumentations.Instrumentation{
		instrumentations.InstrumentationALL,
	})
	assert.True(t, all.TCPEnabled())
}

func TestEventTypeTCPStrings(t *testing.T) {
	assert.Equal(t, "TCPClient", request.EventTypeTCPClient.String())
	assert.Equal(t, "TCPServer", request.EventTypeTCPServer.String())
	assert.Equal(t, "TCPOS", request.EventTypeTCPOS.String())
}
