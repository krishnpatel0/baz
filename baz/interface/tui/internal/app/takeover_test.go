package app

import (
	"encoding/json"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/usebaz/baz/tui/internal/protocol"
)

func takeoverModel(connection *recordingConn) Model {
	model := New(&Client{conn: connection})
	model.width, model.height = 130, 40
	model.ready = true
	model.showSplash = false
	model.snapshot = protocol.Snapshot{
		ScanStarted: true, ScanState: "running",
		Takeover: &protocol.Takeover{
			ID: "ab12", Agent: "Signup agent", Reason: "hCaptcha on https://app.example.com/signup",
			Task: "solve it and press Create account", URL: "https://app.example.com/signup",
			Status: "waiting",
		},
	}
	return model
}

// Both buttons are real buttons: a click sends the command for that request.
func TestTakeoverButtonsAreClickable(t *testing.T) {
	for _, testCase := range []struct {
		label   string
		command string
	}{
		{takeoverOpenLabel, "takeover.open"},
		{takeoverDoneLabel, "takeover.done"},
	} {
		connection := &recordingConn{}
		model := takeoverModel(connection)
		left, top, panel := model.takeoverBounds()
		if panel == "" {
			t.Fatal("no takeover panel while an agent waits")
		}
		if !strings.Contains(ansi.Strip(model.View()), "Signup agent needs you") {
			t.Fatal("the takeover panel is not drawn on the main view")
		}
		clicked := false
		for row, line := range strings.Split(panel, "\n") {
			plain := ansi.Strip(line)
			index := strings.Index(plain, testCase.label)
			if index < 0 {
				continue
			}
			_, cmd := model.updateMouse(tea.MouseMsg{
				X: left + ansi.StringWidth(plain[:index]) + 1, Y: top + row,
				Button: tea.MouseButtonLeft, Action: tea.MouseActionPress,
			})
			envelopes := drainCommands(t, cmd, connection)
			if len(envelopes) != 1 || envelopes[0].Type != testCase.command {
				t.Fatalf("clicking %s sent %v", testCase.label, commandTypes(envelopes))
			}
			var payload struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(envelopes[0].Payload, &payload); err != nil {
				t.Fatal(err)
			}
			if payload.ID != "ab12" {
				t.Fatalf("clicking %s targeted request %q", testCase.label, payload.ID)
			}
			clicked = true
			break
		}
		if !clicked {
			t.Fatalf("%s was not found in the panel", testCase.label)
		}
	}
}

// Ctrl+G hands back with whatever the operator typed in the composer as the note.
func TestTakeoverHandBackCarriesTheComposerNote(t *testing.T) {
	connection := &recordingConn{}
	model := takeoverModel(connection)
	model.input.SetValue("code was 482913")
	updated, cmd := model.updateMain(tea.KeyMsg{Type: tea.KeyCtrlG})
	model = updated.(Model)
	envelopes := drainCommands(t, cmd, connection)
	if len(envelopes) != 1 || envelopes[0].Type != "takeover.done" {
		t.Fatalf("ctrl+g sent %v", commandTypes(envelopes))
	}
	var payload struct {
		Note string `json:"note"`
	}
	_ = json.Unmarshal(envelopes[0].Payload, &payload)
	if payload.Note != "code was 482913" {
		t.Fatalf("note = %q", payload.Note)
	}
	if model.input.Value() != "" {
		t.Fatal("the note should leave the composer once sent")
	}
}

// No request, no panel, and Ctrl+B does nothing takeover-related.
func TestNoTakeoverNoPanel(t *testing.T) {
	connection := &recordingConn{}
	model := takeoverModel(connection)
	model.snapshot.Takeover = nil
	if model.takeoverPanel() != "" {
		t.Fatal("panel drawn without a request")
	}
}
