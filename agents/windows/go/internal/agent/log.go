package agent

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/printedwicked/pw-sentinel/agents/windows/go/internal/paths"
)

// Logger: ProgramData\PWSentinel\agent.log, rotated at 1 MB (one .1 kept) — the same
// file and format the 1.x agent used, so "pwsentinel log" and old habits still work.
type Logger struct {
	mu   sync.Mutex
	echo bool
}

func (l *Logger) Printf(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	line := time.Now().Format("2006-01-02 15:04:05") + " " + msg
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.echo {
		fmt.Println(msg)
	}
	f := paths.LogFile()
	if st, err := os.Stat(f); err == nil && st.Size() > 1<<20 {
		_ = os.Remove(f + ".1")
		_ = os.Rename(f, f+".1")
	}
	fh, err := os.OpenFile(f, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	_, _ = fh.WriteString(line + "\r\n")
	_ = fh.Close()
}

// Tail returns the last n lines of the log.
func Tail(n int) []string {
	b, err := os.ReadFile(paths.LogFile())
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimRight(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}
