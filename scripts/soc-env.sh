# Source this file from Bash or Zsh while inside the SOC-Forge checkout.
if ! SOC_FORGE_ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || [[ -z "$SOC_FORGE_ROOT" ]]; then
  echo "Run 'source scripts/soc-env.sh' from inside the SOC-Forge repository." >&2
  return 1 2>/dev/null || exit 1
fi
export SOC_FORGE_ROOT

alias soc='"$SOC_FORGE_ROOT/scripts/soc"'
