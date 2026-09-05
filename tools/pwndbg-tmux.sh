#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

PWNDBG_BIN="${PWNDBG_BIN:-pwndbg}"
SESSION="${PWNDBG_TMUX_SESSION:-pwndbg}"

start_command=""
driver_entry_break=0
native_mode=0
stop_faults=0
replace_session=0
attach_session=0
provenance_mode=0
show_bytes=0

gdb_args=()

usage() {
    cat <<EOF
Usage:
  $(basename "$0") [options] [pwndbg/gdb-options-and-target]

Execution:
  --start
  --starti
  --driver-entry
  --native
  --faults

Session:
  --session NAME
  --attach
  --replace

Display:
  --provenance
  --bytes

Layout:
                         80%                         20%
        ┌────────────────────────────────────┬──────────────┐
        │              DISASM                │  REGS+FLAGS  │
        ├────────────────────────────────────┼──────────────┤
        │ BACKTRACE / EXPRESSIONS            │    STACK     │
        ├────────────────────────────────────┴──────────────┤
        │               PWNDBG PROMPT                       │
        └───────────────────────────────────────────────────┘

Vertical:
  debugger panes: ~91%
  prompt:         ~9%

Shortcuts:
  Prefix + F6   finish
  Prefix + F7   si
  Prefix + F8   ni
  Prefix + F9   continue
  Prefix + F10  previous context
  Prefix + F11  next context
  Prefix + F12  redraw context
EOF
}

while (($#)); do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --start)
            start_command="start"
            shift
            ;;
        --starti)
            start_command="starti"
            shift
            ;;
        --driver-entry)
            driver_entry_break=1
            shift
            ;;
        --native)
            native_mode=1
            shift
            ;;
        --faults)
            stop_faults=1
            shift
            ;;
        --attach)
            attach_session=1
            shift
            ;;
        --replace)
            replace_session=1
            shift
            ;;
        --provenance)
            provenance_mode=1
            shift
            ;;
        --bytes)
            show_bytes=1
            shift
            ;;
        --session)
            if (($# < 2)); then
                printf 'Erro: --session requer um nome.\n' >&2
                exit 1
            fi
            SESSION="$2"
            shift 2
            ;;
        --session=*)
            SESSION="${1#*=}"
            shift
            ;;
        *)
            gdb_args+=("$1")
            shift
            ;;
    esac
done

for command in tmux "$PWNDBG_BIN"; do
    if ! command -v "$command" >/dev/null 2>&1; then
        printf 'Erro: comando nao encontrado: %s\n' "$command" >&2
        exit 1
    fi
done

target=""
option_value=""

for argument in "${gdb_args[@]}"; do
    if [[ -n "$option_value" ]]; then
        if [[ "$option_value" == "target" ]]; then
            target="$argument"
            break
        fi

        option_value=""
        continue
    fi

    case "$argument" in
        --args|--)
            option_value="target"
            ;;
        -ex|-iex|-x|-ix|-d|-directory|-cd|-tty|-l)
            option_value="value"
            ;;
        -*)
            ;;
        *)
            target="$argument"
            break
            ;;
    esac
done

if [[ -n "$target" ]] && ! (cd -- "$ROOT_DIR" && [[ -e "$target" ]]); then
    printf 'Erro: alvo nao encontrado a partir de "%s": %s\n' \
        "$ROOT_DIR" "$target" >&2
    exit 1
fi

if tmux has-session -t "$SESSION" 2>/dev/null; then
    if ((replace_session)); then
        tmux kill-session -t "$SESSION"
    elif ((attach_session)); then
        exec tmux attach-session -t "$SESSION"
    else
        printf 'Erro: sessao "%s" ja existe. Use --attach ou --replace.\n' \
            "$SESSION" >&2
        exit 1
    fi
fi

if ((native_mode)); then
    address_mode="native"
else
    address_mode="${LWK_ADDRESS_MODE:-default}"
fi

if [[ -n "$target" ]]; then
    target_name="$(basename -- "$target")"
else
    target_name="no-target"
fi

# ---------------------------------------------------------------------------
# Layout
#
# Vertical:
#   debugger area = 91%
#   prompt        = 9%
#
# Inside debugger area:
#   top row       = 78%
#   bottom row    = 22%
#
# Horizontal:
#   left          = 80%
#   right         = 20%
# ---------------------------------------------------------------------------

PROMPT_PANE="$(
    tmux new-session \
        -P \
        -F '#{pane_id}' \
        -d \
        -s "$SESSION" \
        -c "$ROOT_DIR" \
        "bash"
)"

DISASM_PANE="$(
    tmux split-window \
        -P \
        -F '#{pane_id}' \
        -b \
        -v \
        -p 91 \
        -t "$PROMPT_PANE" \
        -c "$ROOT_DIR" \
        "exec cat"
)"

REGS_PANE="$(
    tmux split-window \
        -P \
        -F '#{pane_id}' \
        -h \
        -p 20 \
        -t "$DISASM_PANE" \
        -c "$ROOT_DIR" \
        "exec cat"
)"

BACKTRACE_PANE="$(
    tmux split-window \
        -P \
        -F '#{pane_id}' \
        -v \
        -p 22 \
        -t "$DISASM_PANE" \
        -c "$ROOT_DIR" \
        "exec cat"
)"

STACK_PANE="$(
    tmux split-window \
        -P \
        -F '#{pane_id}' \
        -v \
        -p 22 \
        -t "$REGS_PANE" \
        -c "$ROOT_DIR" \
        "exec cat"
)"

tmux select-pane \
    -t "$DISASM_PANE" \
    -T "disasm | LWK:${address_mode} | ${target_name}"

tmux select-pane \
    -t "$REGS_PANE" \
    -T "regs + flags"

tmux select-pane \
    -t "$STACK_PANE" \
    -T "stack"

if ((provenance_mode)); then
    tmux select-pane \
        -t "$BACKTRACE_PANE" \
        -T "expressions / provenance"
else
    tmux select-pane \
        -t "$BACKTRACE_PANE" \
        -T "backtrace"
fi

tmux select-pane \
    -t "$PROMPT_PANE" \
    -T "pwndbg prompt"

tmux set-option \
    -t "$SESSION:0" \
    pane-border-status top

tmux set-option \
    -t "$SESSION:0" \
    pane-border-format ' #{pane_title} '

tmux set-option \
    -t "$SESSION" \
    history-limit 100000

# ---------------------------------------------------------------------------
# TTYs
# ---------------------------------------------------------------------------

disasm_tty="$(tmux display-message -p -t "$DISASM_PANE" '#{pane_tty}')"
regs_tty="$(tmux display-message -p -t "$REGS_PANE" '#{pane_tty}')"
stack_tty="$(tmux display-message -p -t "$STACK_PANE" '#{pane_tty}')"
backtrace_tty="$(tmux display-message -p -t "$BACKTRACE_PANE" '#{pane_tty}')"

# ---------------------------------------------------------------------------
# Geometry
# ---------------------------------------------------------------------------

disasm_width="$(tmux display-message -p -t "$DISASM_PANE" '#{pane_width}')"
disasm_height="$(tmux display-message -p -t "$DISASM_PANE" '#{pane_height}')"

regs_width="$(tmux display-message -p -t "$REGS_PANE" '#{pane_width}')"
regs_height="$(tmux display-message -p -t "$REGS_PANE" '#{pane_height}')"

stack_width="$(tmux display-message -p -t "$STACK_PANE" '#{pane_width}')"
stack_height="$(tmux display-message -p -t "$STACK_PANE" '#{pane_height}')"

backtrace_width="$(tmux display-message -p -t "$BACKTRACE_PANE" '#{pane_width}')"
backtrace_height="$(tmux display-message -p -t "$BACKTRACE_PANE" '#{pane_height}')"

disasm_context_width=$((disasm_width > 2 ? disasm_width - 1 : disasm_width))
regs_context_width=$((regs_width > 2 ? regs_width - 1 : regs_width))
stack_context_width=$((stack_width > 2 ? stack_width - 1 : stack_width))
backtrace_context_width=$((backtrace_width > 2 ? backtrace_width - 1 : backtrace_width))

disasm_context_height=$((disasm_height > 2 ? disasm_height - 1 : disasm_height))
regs_context_height=$((regs_height > 2 ? regs_height - 1 : regs_height))
stack_context_height=$((stack_height > 2 ? stack_height - 1 : stack_height))
backtrace_context_height=$((backtrace_height > 2 ? backtrace_height - 1 : backtrace_height))

# ---------------------------------------------------------------------------
# Pwndbg config
# ---------------------------------------------------------------------------

config_file="$(
    mktemp "${TMPDIR:-/tmp}/pwndbg-tmux.XXXXXX.gdb"
)"

trap 'rm -f "$config_file"' EXIT

{
    printf 'set pagination off\n'
    printf 'set confirm off\n'
    printf 'set disassembly-flavor intel\n'
    printf 'set print pretty on\n'

    printf 'set context-clear-screen off\n'

    printf 'set show-compact-regs on\n'
    printf 'set show-flags on\n'

    printf 'set context-history-size 100\n'

    # Actually control how much content Pwndbg generates.
    printf 'set context-disasm-lines 26\n'
    printf 'set context-stack-lines 8\n'
    printf 'set context-backtrace-lines 6\n'

    # Needed for continue issued from breakpoint command lists.
    printf 'set gdb-workaround-stop-event disabled-deadlock\n'

    if ((show_bytes)); then
        printf 'set nearpc-num-opcode-bytes 8\n'
    else
        printf 'set nearpc-num-opcode-bytes 0\n'
    fi

    # -----------------------------------------------------------------------
    # Dedicated outputs
    # -----------------------------------------------------------------------

    printf 'contextoutput disasm %s true both %d %d\n' \
        "$disasm_tty" \
        "$disasm_context_width" \
        "$disasm_context_height"

    printf 'contextoutput regs %s true both %d %d\n' \
        "$regs_tty" \
        "$regs_context_width" \
        "$regs_context_height"

    printf 'contextoutput stack %s true both %d %d\n' \
        "$stack_tty" \
        "$stack_context_width" \
        "$stack_context_height"

    if ((provenance_mode)); then
        printf 'contextoutput expressions %s true both %d %d\n' \
            "$backtrace_tty" \
            "$backtrace_context_width" \
            "$backtrace_context_height"

        printf 'set context-sections disasm regs stack expressions\n'
    else
        printf 'contextoutput backtrace %s true both %d %d\n' \
            "$backtrace_tty" \
            "$backtrace_context_width" \
            "$backtrace_context_height"

        printf 'set context-sections disasm regs stack backtrace\n'
    fi

    # -----------------------------------------------------------------------
    # Signals
    # -----------------------------------------------------------------------

    if ((stop_faults)); then
        printf 'handle SIGSEGV stop print pass\n'
        printf 'handle SIGBUS  stop print pass\n'
        printf 'handle SIGILL  stop print pass\n'
    else
        printf 'handle SIGSEGV nostop noprint pass\n'
        printf 'handle SIGBUS  stop print pass\n'
        printf 'handle SIGILL  stop print pass\n'
    fi

    # -----------------------------------------------------------------------
    # Fault helper
    # -----------------------------------------------------------------------

    printf 'define fault\n'
    printf '    printf "\\n========== FAULT ==========\\n"\n'
    printf '    printf "RIP: "\n'
    printf '    p/x $pc\n'
    printf '    x/i $pc\n'
    printf '    printf "\\nSIGINFO:\\n"\n'
    printf '    p $_siginfo\n'
    printf '    printf "\\nREGISTERS:\\n"\n'
    printf '    regs\n'
    printf '    printf "\\n===========================\\n"\n'
    printf 'end\n'

    # -----------------------------------------------------------------------
    # DriverEntry helper
    # -----------------------------------------------------------------------

    printf 'define drentry\n'
    printf '    break driver_context_entry\n'
    printf '    commands\n'
    printf '        silent\n'
    printf '        tbreak *g_driver_entry\n'
    printf '        pi gdb.execute("continue")\n'
    printf '    end\n'
    printf 'end\n'

    if ((native_mode)); then
        printf 'set environment LWK_ADDRESS_MODE native\n'
    fi

    if ((driver_entry_break)); then
        printf 'drentry\n'
    fi

    printf 'shell rm -f %q\n' "$config_file"

} > "$config_file"

# ---------------------------------------------------------------------------
# Build command
# ---------------------------------------------------------------------------

pwndbg_command=""

printf -v quoted '%q' "$PWNDBG_BIN"
pwndbg_command+="$quoted"

printf -v quoted ' %q' -q
pwndbg_command+="$quoted"

printf -v quoted ' %q' -x "$config_file"
pwndbg_command+="$quoted"

if ((${#gdb_args[@]})); then
    printf -v quoted ' %q' "${gdb_args[@]}"
    pwndbg_command+="$quoted"
fi

if [[ -n "$start_command" ]]; then
    printf -v quoted ' %q' -ex "$start_command"
    pwndbg_command+="$quoted"

    if ((driver_entry_break)); then
        printf -v quoted ' %q' -ex continue
        pwndbg_command+="$quoted"
    fi
fi

# ---------------------------------------------------------------------------
# Start debugger
# ---------------------------------------------------------------------------

tmux send-keys \
    -t "$PROMPT_PANE" \
    "$pwndbg_command" \
    C-m

# ---------------------------------------------------------------------------
# Shortcuts
# ---------------------------------------------------------------------------

tmux bind-key -T prefix F6 \
    send-keys -t "$PROMPT_PANE" 'finish' C-m

tmux bind-key -T prefix F7 \
    send-keys -t "$PROMPT_PANE" 'si' C-m

tmux bind-key -T prefix F8 \
    send-keys -t "$PROMPT_PANE" 'ni' C-m

tmux bind-key -T prefix F9 \
    send-keys -t "$PROMPT_PANE" 'continue' C-m

tmux bind-key -T prefix F10 \
    send-keys -t "$PROMPT_PANE" 'contextprev' C-m

tmux bind-key -T prefix F11 \
    send-keys -t "$PROMPT_PANE" 'contextnext' C-m

tmux bind-key -T prefix F12 \
    send-keys -t "$PROMPT_PANE" 'context' C-m

tmux select-pane -t "$PROMPT_PANE"

exec tmux attach-session -t "$SESSION"
