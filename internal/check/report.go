package check

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/internal/docker"
	"github.com/Mansur-Cloud/mansur-agent/internal/sys"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

var randRead = rand.Read

type Report struct {
	Score    int                `json:"score"`
	OS       string             `json:"os"`
	Findings []protocol.Finding `json:"findings"`
	Duration time.Duration      `json:"duration_ns"`
}

// Run executes all checks. Read-only.
func Run(ctx context.Context) Report {
	start := time.Now()
	env := &Env{Ctx: ctx, Now: time.Now()}
	if docker.Available(ctx) {
		env.HasDocker = true
		env.Containers, _ = docker.List(ctx)
	}
	var findings []protocol.Finding
	for _, c := range All() {
		func() {
			defer func() { _ = recover() }() // one broken check must not kill the report
			findings = append(findings, c.Run(env)...)
		}()
	}
	pretty, _, _ := sys.OSRelease()
	return Report{Score: Score(findings), OS: pretty, Findings: findings, Duration: time.Since(start)}
}

// Score: 100 minus penalties; crit -20, warn -8, info -2.
func Score(fs []protocol.Finding) int {
	s := 100
	for _, f := range fs {
		switch f.Severity {
		case protocol.SevCrit:
			s -= 20
		case protocol.SevWarn:
			s -= 8
		case protocol.SevInfo:
			s -= 2
		}
	}
	if s < 0 {
		s = 0
	}
	return s
}

func (r Report) AutoFixable() int {
	n := 0
	for _, f := range r.Findings {
		if f.AutoFixable {
			n++
		}
	}
	return n
}

// ---------------------------------------------------------------------------
// Rendering

type palette struct{ red, yellow, green, gray, bold, reset string }

func colors(on bool) palette {
	if !on {
		return palette{}
	}
	return palette{"\033[31m", "\033[33m", "\033[32m", "\033[90m", "\033[1m", "\033[0m"}
}

func Render(w io.Writer, r Report, color bool, botURL string) {
	c := colors(color)
	scoreColor := c.green
	switch {
	case r.Score < 50:
		scoreColor = c.red
	case r.Score < 80:
		scoreColor = c.yellow
	}
	fmt.Fprintf(w, "\n%sMansur check%s · %s · %.1f с\n\n", c.bold, c.reset, r.OS, r.Duration.Seconds())
	fmt.Fprintf(w, "Оценка: %s%s%d/100%s\n\n", c.bold, scoreColor, r.Score, c.reset)
	if len(r.Findings) == 0 {
		fmt.Fprintf(w, "%sПроблем не найдено. Отличный сервер!%s\n\n", c.green, c.reset)
		return
	}
	group := ""
	for _, f := range r.Findings {
		if f.Group != group {
			group = f.Group
			fmt.Fprintf(w, "%s%s%s\n", c.bold, group, c.reset)
		}
		icon := c.gray + "•" + c.reset
		switch f.Severity {
		case protocol.SevCrit:
			icon = c.red + "✖" + c.reset
		case protocol.SevWarn:
			icon = c.yellow + "▲" + c.reset
		}
		fmt.Fprintf(w, "  %s %s\n", icon, f.Title)
		if f.Detail != "" {
			fmt.Fprintf(w, "    %s%s%s\n", c.gray, f.Detail, c.reset)
		}
		if f.FixURL != "" {
			fmt.Fprintf(w, "    %sКак исправить: %s%s\n", c.gray, f.FixURL, c.reset)
		}
	}
	if n := r.AutoFixable(); n > 0 {
		fmt.Fprintf(w, "\n%sMansur закроет сам %s, остальное разобрано по ссылкам выше:%s %s\n", c.bold, problems(n), c.reset, botURL)
	} else if botURL != "" {
		fmt.Fprintf(w, "\n%sБэкапы с проверкой восстановления и тревоги в Telegram:%s %s\n", c.bold, c.reset, botURL)
	}
	fmt.Fprintln(w)
}

// problems returns "1 проблему", "3 проблемы", "5 проблем".
func problems(n int) string {
	switch {
	case n%10 == 1 && n%100 != 11:
		return fmt.Sprintf("%d проблему", n)
	case n%10 >= 2 && n%10 <= 4 && (n%100 < 12 || n%100 > 14):
		return fmt.Sprintf("%d проблемы", n)
	}
	return fmt.Sprintf("%d проблем", n)
}

// ---------------------------------------------------------------------------
// Telemetry: opt-in only (ADR-007), DO_NOT_TRACK respected.

func TelemetryDisabled() bool {
	v := os.Getenv("DO_NOT_TRACK")
	return v == "1" || strings.EqualFold(v, "true")
}

// AskConsent asks once on the terminal; default is No.
func AskConsent(in io.Reader, out io.Writer) bool {
	fmt.Fprint(out, "Отправить анонимную статистику (оценка и список типов проблем, без IP и имён)? [y/N] ")
	line, _ := bufio.NewReader(in).ReadString('\n')
	line = strings.ToLower(strings.TrimSpace(line))
	return line == "y" || line == "yes" || line == "д" || line == "да"
}

func Telemetry(r Report, anonID, version string) protocol.CheckTelemetry {
	ids := make([]string, 0, len(r.Findings))
	for _, f := range r.Findings {
		ids = append(ids, f.ID)
	}
	return protocol.CheckTelemetry{
		AnonID: anonID, Score: r.Score, OS: r.OS, Arch: runtime.GOARCH, FindingIDs: ids, AgentVersion: version,
		UTMSource: os.Getenv("MANSUR_UTM_SOURCE"), UTMMedium: os.Getenv("MANSUR_UTM_MEDIUM"), UTMCampaign: os.Getenv("MANSUR_UTM_CAMPAIGN"),
		DurationMS: r.Duration.Milliseconds(),
	}
}

// ShareableFindings strips details (they may contain container names and paths).
func ShareableFindings(fs []protocol.Finding) []protocol.Finding {
	out := make([]protocol.Finding, 0, len(fs))
	for _, f := range fs {
		f.Detail = ""
		out = append(out, f)
	}
	return out
}

func post(ctx context.Context, url string, body any, out any) error {
	b, _ := json.Marshal(body)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func SendTelemetry(ctx context.Context, api string, t protocol.CheckTelemetry) error {
	return post(ctx, strings.TrimRight(api, "/")+"/v1/check-telemetry", t, nil)
}

func Share(ctx context.Context, api string, t protocol.CheckTelemetry, fs []protocol.Finding) (string, error) {
	var resp protocol.CheckReportResponse
	err := post(ctx, strings.TrimRight(api, "/")+"/v1/check-reports", protocol.CheckReport{CheckTelemetry: t, Findings: ShareableFindings(fs)}, &resp)
	return resp.URL, err
}
