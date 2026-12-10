package app

import (
	"os"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/usebaz/baz/tui/internal/render"
)

// The takeover prompt's buttons, named so the renderer and the click test
// cannot drift apart.
const (
	takeoverOpenLabel = "Open browser ^B"
	takeoverDoneLabel = "Hand back ^G"
)

// takeoverPanel is shown while an agent waits for the operator to pass
// something only a person should (a CAPTCHA, a bot challenge, an SMS code) in
// that agent's browser tab.
func (m Model) takeoverPanel() string {
	t := m.snapshot.Takeover
	if t == nil || m.snapshot.SetupMode {
		return ""
	}
	width := min(64, max(30, m.width-4))
	inner := width - 4
	agent := strings.TrimSpace(t.Agent)
	if agent == "" {
		agent = "An agent"
	}
	title := render.Bold(amber).Render("✋ " + truncate(agent, inner-14) + " needs you")
	lines := []string{render.Col(white).Render(wrapBlock(strings.TrimSpace(t.Reason), inner))}
	if task := strings.TrimSpace(t.Task); task != "" {
		lines = append(lines, render.Dim().Render(wrapBlock("Do: "+task, inner)))
	}
	if url := strings.TrimSpace(t.URL); url != "" {
		lines = append(lines, render.Dim().Render(truncate(url, inner)))
	}
	hint := "Opens a live, clickable view of the agent's tab."
	if t.Status == "open" {
		hint = "Solve it in the browser tab, then hand back."
	}
	if t.Queued > 0 {
		hint += " " + itoa(t.Queued) + " more waiting."
	}
	lines = append(lines, render.Dim().Render(hint))

	open := lipgloss.NewStyle().Bold(true).Background(amber).Foreground(black).Render(" " + takeoverOpenLabel + " ")
	done := lipgloss.NewStyle().Bold(true).Background(green).Foreground(black).Render(" " + takeoverDoneLabel + " ")
	box := lipgloss.NewStyle().Width(inner)
	content := box.Render(title) + "\n" + box.Render(strings.Join(lines, "\n")) + "\n" +
		box.Align(lipgloss.Right).Render(open+" "+done)
	return lipgloss.NewStyle().Width(width-2).Border(lipgloss.RoundedBorder()).
		BorderForeground(amber).Background(black).Padding(0, 1).Render(content)
}

// takeoverBounds is where cornerOverlay draws the takeover panel, for clicks.
func (m Model) takeoverBounds() (left, top int, panel string) {
	panel = m.takeoverPanel()
	if panel == "" {
		return 0, 0, ""
	}
	_, _, chatWidth, _ := m.layout()
	left = max(0, min(chatWidth, m.width)-lipgloss.Width(panel))
	statusH := 0
	if m.statusVisible() {
		statusH = 1
	}
	return left, max(0, m.inputTop()-statusH-lipgloss.Height(panel)), panel
}

func (m Model) takeoverOpen() tea.Cmd {
	if m.snapshot.Takeover == nil {
		return nil
	}
	return send(m.client, "takeover.open", map[string]any{"id": m.snapshot.Takeover.ID})
}

// takeoverDone hands the tab back. Text in the composer, if any, goes to the
// agent as the operator's note (e.g. the code that arrived by SMS).
func (m *Model) takeoverDone() tea.Cmd {
	if m.snapshot.Takeover == nil {
		return nil
	}
	note := strings.TrimSpace(m.input.Value())
	if note != "" {
		m.input.Reset()
	}
	return send(m.client, "takeover.done", map[string]any{"id": m.snapshot.Takeover.ID, "note": note})
}

// takeoverClick handles a press on one of the panel's buttons.
func (m *Model) takeoverClick(x, y int) (tea.Cmd, bool) {
	left, top, panel := m.takeoverBounds()
	if panel == "" {
		return nil, false
	}
	if labelHitAt(panel, takeoverOpenLabel, left, top, x, y) {
		return m.takeoverOpen(), true
	}
	if labelHitAt(panel, takeoverDoneLabel, left, top, x, y) {
		return m.takeoverDone(), true
	}
	return nil, false
}

// noticeTakeover rings the terminal bell once per new request, so an operator
// in another window hears that an agent is waiting.
func (m *Model) noticeTakeover() tea.Cmd {
	t := m.snapshot.Takeover
	if t == nil {
		m.lastTakeoverID = ""
		return nil
	}
	if t.ID == m.lastTakeoverID {
		return nil
	}
	m.lastTakeoverID = t.ID
	return tea.Batch(
		func() tea.Msg {
			_, _ = os.Stdout.WriteString("\a")
			return nil
		},
		m.showToast("An agent needs you in its browser: Ctrl+B to open"),
	)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	digits := []byte{}
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}
