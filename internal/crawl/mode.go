package crawl

import "fmt"

// Mode selects crawl intensity at start time.
type Mode string

const (
	ModeMild         Mode = "mild"
	ModeIntermediate Mode = "intermediate"
	ModeMax          Mode = "max"
)

// Limits for a mode. MaxDepth/MaxURLsPerHost of 0 means unlimited.
type Limits struct {
	MaxDepth       int
	MaxURLsPerHost int
}

func ParseMode(s string) (Mode, error) {
	switch Mode(s) {
	case ModeMild, ModeIntermediate, ModeMax:
		return Mode(s), nil
	default:
		return "", fmt.Errorf("mode must be mild, intermediate, or max")
	}
}

func (m Mode) Limits() Limits {
	switch m {
	case ModeMild:
		return Limits{MaxDepth: 1, MaxURLsPerHost: 50}
	case ModeIntermediate:
		// Deep enough for JS bundled several directories down, which is where the
		// interesting constants live. Mild stays light by design; Max is uncapped.
		return Limits{MaxDepth: 4, MaxURLsPerHost: 800}
	case ModeMax:
		return Limits{MaxDepth: 0, MaxURLsPerHost: 0}
	default:
		return Limits{MaxDepth: 1, MaxURLsPerHost: 50}
	}
}
