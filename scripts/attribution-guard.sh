#!/usr/bin/env bash
# Fail-closed check for AI-tool attribution (co-author trailers that name an AI
# tool, "generated with <tool>" footers, agent session links).
#
#   scripts/attribution-guard.sh files            # every tracked file
#   scripts/attribution-guard.sh commits <range>  # commit messages, e.g. main..HEAD
#   scripts/attribution-guard.sh text < file      # free text, e.g. a PR title and body
#
# Exit 0: clean. Exit 1: attribution found. Exit 2: usage error.
set -euo pipefail

pattern='co-authored-by:.*(claude|copilot|chatgpt|gpt-[0-9]|gemini|anthropic|openai|cursor|codex|devin|windsurf)'
pattern+='|generated (with|by) \[?(claude|copilot|chatgpt|gemini|cursor|codex|devin|windsurf)'
pattern+='|claude\.ai/code|claude-session:|noreply@anthropic\.com'

self="scripts/attribution-guard.sh"

case "${1:-}" in
  files)
    if git grep -nIiE "$pattern" -- . ":(exclude)$self"; then
      echo "attribution-guard: AI attribution found in tracked files (above)" >&2
      exit 1
    fi
    ;;
  commits)
    range="${2:?usage: $0 commits <range>}"
    hits="$(git log --format='%H %s%n%b' "$range" | grep -inE "$pattern" || true)"
    if [ -n "$hits" ]; then
      printf '%s\n' "$hits"
      echo "attribution-guard: AI attribution found in commit messages of $range" >&2
      exit 1
    fi
    ;;
  text)
    if grep -inE "$pattern"; then
      echo "attribution-guard: AI attribution found in the given text" >&2
      exit 1
    fi
    ;;
  *)
    echo "usage: $0 files | commits <range> | text" >&2
    exit 2
    ;;
esac
echo "attribution-guard: clean (${1})"
