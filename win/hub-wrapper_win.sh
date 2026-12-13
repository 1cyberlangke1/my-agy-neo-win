#!/bin/zsh
# Antigravity wrapper (~/.local/bin/agy -> ~/.local/bin/agy-bin): unified local CLIProxyAPI
# gateway routing and agy-neo.conf policy for all CLI and daemon callers.
#
# Windows 版 = 上游 hub-wrapper.sh 整份 + 2 处本机适配(见下)。上游更新时重新复制,
# 只保留这两处差异, 别让副本漂移(之前漏跟 999468f/0f78ecf/9f6b6ce/c5baf66 的网关重写)。

# Defense-in-depth alongside the in-binary auto-update patch; explicit `agy update` bypasses this
# and updates the binary in place via os.Executable().
export AGY_CLI_DISABLE_AUTO_UPDATE=true

# [Win 适配 1] macOS 是 ~/.local/bin/agy-bin; Windows 安装版在 %LOCALAPPDATA%\agy\bin\agy.exe。
agy_bin=$HOME/.local/bin/agy-bin
[[ -x $agy_bin ]] || agy_bin="${LOCALAPPDATA:-$HOME/AppData/Local}/agy/bin/agy.exe"

# Load policy from agy-neo.conf: native keepalive (AGY_CACHE_MAX_TOUCHES) and
# auto-compaction threshold (AGY_CLI_AUTO_COMPACT_OVERRIDE).
() {
  local neo_conf=${AGY_NEO_CONFIG:-$HOME/.gemini/antigravity-cli/agy-neo.conf}
  local CACHE_KEEPALIVE=on CACHE_TTL=5m CACHE_MAX_TOUCHES=4 AUTO_COMPACT_WINDOW=512K
  [[ -r $neo_conf ]] && source $neo_conf 2>/dev/null
  local gate=${AGY_CACHE_KEEPALIVE:-$CACHE_KEEPALIVE}
  if [[ "${gate:l}" == (0|false|off|no) ]]; then
    export AGY_CACHE_MAX_TOUCHES=0
  else
    export AGY_CACHE_MAX_TOUCHES="${AGY_CACHE_MAX_TOUCHES:-$CACHE_MAX_TOUCHES}"
  fi
  # An empty value activates the binary's 512K fallback. A nonnumeric spec
  # makes the native parser defer to the model's own compaction limit.
  local win=${AGY_CLI_AUTO_COMPACT_OVERRIDE-${AUTO_COMPACT_WINDOW:-}}
  [[ -z "${win//[[:space:]]/}" || "${win:l}" == (0|false|off|no|default) ]] && win=off
  export AGY_CLI_AUTO_COMPACT_OVERRIDE="$win"
}

# [Win 适配 2] 上游是 macOS Keychain/SSH 修复块(launchctl + security + 登录钥匙串)。
# Windows 无 launchctl / security / Keychain(凭据在 DPAPI/Credential Manager), SSH 变量
# 也不参与凭据选择 => 整块删除。升级重新复制上游脚本时同样删除这一段。

# Local gateway settings (CLIProxyAPI). Built-in catalog IDs keep "(Low|Medium|High|XHigh)"
# labels for effort gauges and send base model + thinkingConfig.thinkingLevel on the wire.
# Routing via AGY_LLM_GATEWAY_* keeps sessions on modelapiccpa -> buildGatewayHTTPRequest,
# unifying local gateway sessions with Google's native 4m30s prompt-cache keepalive engine.
use_local_gateway() {
  local gateway_env=$HOME/.gemini/agy-gateway.env
  if [[ -f $gateway_env ]]; then
    source $gateway_env 2>/dev/null
  fi
  export GEMINI_API_KEY="${GEMINI_API_KEY:-${CPA_API_KEY:-}}"
  export GOOGLE_GEMINI_BASE_URL="${GOOGLE_GEMINI_BASE_URL:-http://127.0.0.1:5233}"
  export AGY_LLM_GATEWAY_URL="${AGY_LLM_GATEWAY_URL:-$GOOGLE_GEMINI_BASE_URL}"
  export AGY_LLM_GATEWAY_API_KEY="${AGY_LLM_GATEWAY_API_KEY:-$GEMINI_API_KEY}"
  export AGY_LLM_GATEWAY_WIRE_PROTOCOL="${AGY_LLM_GATEWAY_WIRE_PROTOCOL:-genai}"
  # Respect rich models.list in ~/.gemini/config/config.json (which carries displayName,
  # maxTokens, maxOutputTokens, supportsThinking, and supportsThoughtCirculation for custom
  # gateway models) unless AGY_LLM_GATEWAY_MODELS is explicitly set.
  if [[ -n "${AGY_LLM_GATEWAY_MODELS:-}" ]]; then
    export AGY_LLM_GATEWAY_MODELS
  else
    local jq_bin=""
    jq_bin="$(PATH="/usr/bin:/opt/homebrew/bin:/usr/local/bin:${PATH:-}" command -v jq 2>/dev/null || true)"
    if [[ -z "$jq_bin" ]] || ! "$jq_bin" -e '(.models.list | type == "array") and ([.models.list[] | select((.modelId // "") != "")] | length > 0)' "$HOME/.gemini/config/config.json" >/dev/null 2>&1; then
      export AGY_LLM_GATEWAY_MODELS="gemini-4-neon-low,gemini-4-neon-medium,gemini-4-neon-high,gemini-4-neon-xhigh,gemini-4-carbon-low,gemini-4-carbon-medium,gemini-4-carbon-high,gemini-4-hydrogen-low,gemini-4-hydrogen-medium,gemini-4-hydrogen-high,gemini-4-hydrogen-xhigh"
    fi
  fi
  # Background tiers: titles and command safety checks (flash_lite), subagents (flash, pro).
  export AGY_LLM_GATEWAY_TIER_FLASH_LITE="${AGY_LLM_GATEWAY_TIER_FLASH_LITE:-gemini-4-hydrogen-high}"
  export AGY_LLM_GATEWAY_TIER_FLASH="${AGY_LLM_GATEWAY_TIER_FLASH:-gemini-4-neon-xhigh}"
  export AGY_LLM_GATEWAY_TIER_PRO="${AGY_LLM_GATEWAY_TIER_PRO:-gemini-4-carbon-high}"
}

# Only inline --settings selects the Gemini gateway. Prompt text and file paths
# are opaque, including examples containing --hub or a modelProvider key.
typeset -a args=("$@")
integer gateway=0 explicit_model=0 hub=0 i
inline_model=""
if [[ "${AGY_LOCAL_GATEWAY:l}" == (1|true|on|yes) || ( "${1:-}" == acp && "${AGY_ACP_GATEWAY:-0}" == 1 ) ]]; then
  gateway=1
fi
for (( i=1; i <= ${#args}; ++i )); do
  case "${args[i]}" in
    --) break ;;
    --hub|--hub=true) gateway=1; hub=1; continue ;;
    --model) explicit_model=1; (( ++i )); continue ;;
    --model=*) explicit_model=1; continue ;;
    -p|--print|--prompt|-i|--prompt-interactive) (( ++i )); continue ;;
    --settings) (( ++i <= ${#args} )) || break; prefix="" ;;
    --settings=*) prefix="--settings=" ;;
    *) continue ;;
  esac
  [[ "${AGY_LOCAL_GATEWAY:l}" == (0|false|off|no) ]] && continue
  settings=${args[i]#"$prefix"}
  [[ "$settings" == *'"modelProvider"'* || "$settings" == *'"model"'* ]] || continue
  # Clear only the top-level selector so agy uses modelapiccpa with session affinity.
  if rewritten=$(print -rn -- "$settings" | PATH="/usr/bin:/opt/homebrew/bin:/usr/local/bin:$PATH" jq -ce '
    select(type == "object" and .modelProvider == "gemini") | .modelProvider = ""
  ' 2>/dev/null); then
    args[i]="$prefix$rewritten"
    gateway=1
  fi
  if [[ "$settings" == *'"model"'* ]]; then
    inline_model=$(print -rn -- "$settings" | PATH="/usr/bin:/opt/homebrew/bin:/usr/local/bin:$PATH" jq -r '
      .model | select(type == "string" and length > 0)
    ' 2>/dev/null)
  fi
done
if (( gateway )); then
  use_local_gateway
  # Settings expect display names. --model accepts both names and IDs, avoiding
  # the silent fallback to the first catalog entry for a raw ID in settings.
  if (( !explicit_model && !hub )) && [[ -n "$inline_model" && "${1:-}" != acp ]]; then
    args=("--model=$inline_model" "${args[@]}")
  fi
fi
exec "$agy_bin" "${args[@]}"
