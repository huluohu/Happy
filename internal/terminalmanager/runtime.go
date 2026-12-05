package terminalmanager

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"sync"
	"time"
)

var ErrInvalid = errors.New("terminal_invalid")
var ErrUnavailable = errors.New("terminal_unavailable")
var ErrClosed = errors.New("terminal_closed")
var ErrLimit = errors.New("terminal_limit")

type Profile struct {
	Name, Executable, Directory string
	Args                        []string
}
type Descriptor struct {
	Name          string `json:"name"`
	ProgramSHA256 string `json:"programSHA256"`
	Binding       string `json:"binding"`
}
type preparedProfile struct {
	Profile
	executable, directory *os.File
	descriptor            Descriptor
}
type Limits struct {
	Duration                time.Duration
	OutputBytes, InputBytes int
}
type Manager struct {
	mu       sync.Mutex
	profiles map[string]preparedProfile
	limits   Limits
	sessions map[*Session]bool
	closed   bool
	done     chan struct{}
}
type Session struct {
	mu            sync.Mutex
	file          *os.File
	fd            int
	cmd           *exec.Cmd
	cancel        context.CancelFunc
	done          chan struct{}
	pumpDone      chan struct{}
	output        chan []byte
	inputBytes    int
	limits        Limits
	closed        bool
	ended         bool
	revoked       bool
	release       func()
	releaseOnce   sync.Once
	transportStop func()
	transportDone <-chan struct{}
	code          string
}
