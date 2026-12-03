package sdk

import (
	"fmt"
	"github.com/xquantumtrust/core/packages/protocol"
	"io"
)

// ReadAgentMessage validates the version and payload before the caller persists an acknowledgement.
func ReadAgentMessage(r io.Reader) (protocol.AgentMessage, error) {
	const limit = 96 << 10
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return protocol.AgentMessage{}, err
	}
	if len(data) > limit {
		return protocol.AgentMessage{}, fmt.Errorf("agent envelope exceeds %d bytes", limit)
	}
	return protocol.DecodeAgentMessage(data)
}
