"""Shell completion scripts and candidates for the Baz CLI."""

from __future__ import annotations

import sys
from typing import Any

from baz.interface.terminal_text import sanitize_terminal_text


_ROOT_COMMANDS = ("auth", "view", "knowledge", "completions", "completion")


def run_completions(argv: list[str]) -> int:
    """Print a shell integration script or hidden completion candidates."""
    if argv and argv[0] == "--candidates":
        for candidate in completion_candidates(argv[1:]):
            sys.stdout.write(candidate + "\n")
        return 0
    if not argv or argv[0] in ("-h", "--help", "help"):
        sys.stdout.write(
            "Usage: baz completions <zsh|bash|fish>\n\n"
            "Enable tab completion for the current shell:\n"
            "  zsh:  source <(baz completions zsh)\n"
            "  bash: source <(baz completions bash)\n"
            "  fish: baz completions fish | source\n"
        )
        return 0
    shell = argv[0].lower()
    scripts = {"zsh": _zsh_script, "bash": _bash_script, "fish": _fish_script}
    generator = scripts.get(shell)
    if generator is None:
        sys.stderr.write(
            f"Unknown shell: {sanitize_terminal_text(shell)}. Choose zsh, bash, or fish.\n"
        )
        return 2
    sys.stdout.write(generator())
    return 0


def completion_candidates(words: list[str]) -> list[str]:
    """Return candidates for words after the ``baz`` executable."""
    if len(words) > 1:
        return []
    return _matching(_ROOT_COMMANDS, words[0] if words else "")


def _matching(candidates: Any, prefix: str) -> list[str]:
    return sorted({str(candidate) for candidate in candidates if str(candidate).startswith(prefix)})


def _zsh_script() -> str:
    return r"""#compdef baz
_baz() {
  local -a candidates
  candidates=("${(@f)$($words[1] completions --candidates "${words[@]:2}")}")
  _describe 'baz' candidates
}
compdef _baz baz
"""


def _bash_script() -> str:
    return r"""_baz_completion() {
  local -a candidates
  local candidate
  while IFS= read -r candidate; do
    candidates+=("$candidate")
  done < <(baz completions --candidates "${COMP_WORDS[@]:1:$COMP_CWORD}")
  COMPREPLY=("${candidates[@]}")
  for candidate in "${COMPREPLY[@]}"; do
    if [[ $candidate == */ ]]; then
      if type compopt >/dev/null 2>&1; then
        compopt -o nospace
      fi
      break
    fi
  done
}
complete -F _baz_completion baz
"""


def _fish_script() -> str:
    return r"""function __baz_candidates
  set -l words (commandline -opc)
  set -e words[1]
  command baz completions --candidates $words (commandline -ct)
end
complete -c baz -f -a '(__baz_candidates)'
"""
