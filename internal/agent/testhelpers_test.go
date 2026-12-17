package agent

import (
	"path/filepath"

	"github.com/ostup17/mansur-agent/internal/audit"
)

func auditPath(dir string) { audit.Path = filepath.Join(dir, "audit.log") }
