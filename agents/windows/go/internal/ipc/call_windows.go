package ipc

import (
	"bufio"
	"encoding/json"
	"errors"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/printedwicked/pw-sentinel/agents/windows/go/internal/paths"
)

// Call sends one request to the service and waits for its reply.
func Call(req Request, timeout time.Duration) (*Reply, error) {
	c, err := winio.DialPipe(paths.PipeName, &timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return nil, err
	}
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return nil, err
	}
	var r Reply
	if err := json.Unmarshal(line, &r); err != nil {
		return nil, errors.New("bad reply from service")
	}
	return &r, nil
}
