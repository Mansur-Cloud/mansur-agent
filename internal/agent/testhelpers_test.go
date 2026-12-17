package agent

import (
	"path/filepath"

	"github.com/Mansur-Cloud/mansur-agent/internal/audit"
)

func auditPath(dir string) { audit.Path = filepath.Join(dir, "audit.log") }
