#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
PWNDBG_DIR="${PWNDBG_DIR:-${ROOT_DIR}/pwndbg}"
PWNDBG_GDBINIT="${PWNDBG_GDBINIT:-${PWNDBG_DIR}/gdbinit.py}"
PWNDBG_VENV_PATH="${PWNDBG_VENV_PATH:-${PWNDBG_DIR}/.venv}"
SESSION="${PWNDBG_TMUX_SESSION:-pwndbg}"

usage() {
    cat <<EOF
Usage: $(basename "$0") [--start] [--starti] [--driver-entry] [gdb-options-and-target]

Examples:
  $(basename "$0") ./build/my_program
  $(basename "$0") --args ./build/my_program arg1 arg2
  $(basename "$0") --starti ./build/my_program
  $(basename "$0") --starti --driver-entry ./build/my_program

Layout:
  ┌──────────────────────────────┬──────────────┐
  │ disassembly                  │ registers    │
  │ previous + current + next    │              │
  ├──────────────────────────────┼──────────────┤
  │ stack                        │ backtrace    │
  └──────────────────────────────┴──────────────┘

Shortcuts:
  Prefix + F6  -> finish
  Prefix + F7  -> si
  Prefix + F8  -> ni
  Prefix + F9  -> continue
  Prefix + F10 -> previous code
  Prefix + F11 -> code around RIP
  Prefix + F12 -> breakpoint at RIP

Useful commands:
  fault
  telescope \$rsp
  xinfo \$rax
  p/x \$rax
  p/x \$rsp+0x280

Attach:
  tmux attach -t ${SESSION}
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
fi

start_command=""
driver_entry_break=0
gdb_args=()

for argument in "$@"; do
    case "$argument" in
        --start)
            start_command=start
            ;;
        --starti)
            start_command=starti
            ;;
        --driver-entry)
            driver_entry_break=1
            ;;
        *)
            gdb_args+=("$argument")
            ;;
    esac
done

for command in tmux gdb; do
    if ! command -v "$command" >/dev/null 2>&1; then
        printf 'Erro: comando nao encontrado: %s\n' "$command" >&2
        exit 1
    fi
done

if [[ ! -f "$PWNDBG_GDBINIT" ]]; then
    printf 'Erro: gdbinit do pwndbg nao encontrado: %s\n' "$PWNDBG_GDBINIT" >&2
    exit 1
fi

if [[ ! -d "$PWNDBG_VENV_PATH" ]]; then
    printf 'Erro: ambiente do pwndbg nao encontrado: %s\n' "$PWNDBG_VENV_PATH" >&2
    printf 'Execute (cd "%s" && ./setup.sh) ou defina PWNDBG_VENV_PATH.\n' "$PWNDBG_DIR" >&2
    exit 1
fi

target=""
option_value=""

for argument in "$@"; do
    if [[ -n "$option_value" ]]; then
        if [[ "$option_value" == "target" ]]; then
            target="$argument"
            break
        fi

        option_value=""
        continue
    fi

    case "$argument" in
        --args)
            option_value=target
            ;;
        --)
            option_value=target
            ;;
        -ex|-iex|-x|-ix|-d|-directory|-cd|-tty|-l)
            option_value=value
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
    printf 'Erro: alvo nao encontrado a partir de "%s": %s\n' "$ROOT_DIR" "$target" >&2
    printf 'Nenhuma sessao tmux foi criada.\n' >&2
    exit 1
fi

if tmux has-session -t "$SESSION" 2>/dev/null; then
    printf 'A sessao tmux "%s" ja existe. Anexando.\n' "$SESSION"
    exec tmux attach-session -t "$SESSION"
fi

DISASM_PANE="$(
    tmux new-session \
        -P \
        -F '#{pane_id}' \
        -d \
        -s "$SESSION" \
        -c "$ROOT_DIR" \
        "bash"
)"

REGS_PANE="$(
    tmux split-window \
        -P \
        -F '#{pane_id}' \
        -h \
        -t "$DISASM_PANE" \
        -c "$ROOT_DIR" \
        "cat"
)"

STACK_PANE="$(
    tmux split-window \
        -P \
        -F '#{pane_id}' \
        -v \
        -t "$DISASM_PANE" \
        -c "$ROOT_DIR" \
        "cat"
)"

BACKTRACE_PANE="$(
    tmux split-window \
        -P \
        -F '#{pane_id}' \
        -v \
        -t "$REGS_PANE" \
        -c "$ROOT_DIR" \
        "cat"
)"

tmux select-pane -t "$DISASM_PANE" -T disasm
tmux select-pane -t "$REGS_PANE" -T regs
tmux select-pane -t "$STACK_PANE" -T stack
tmux select-pane -t "$BACKTRACE_PANE" -T backtrace

window_width="$(tmux display-message -p -t "$SESSION:0" '#{window_width}')"
left_width=$((window_width * 70 / 100))

tmux resize-pane -t "$DISASM_PANE" -x "$left_width"
tmux resize-pane -t "$STACK_PANE" -x "$left_width"

tmux set-option -t "$SESSION:0" pane-border-status top
tmux set-option -t "$SESSION:0" pane-border-format ' #{pane_title} '

config_file="$(mktemp "${TMPDIR:-/tmp}/pwndbg-tmux.XXXXXX.gdb")"

main_tty="$(tmux display-message -p -t "$DISASM_PANE" '#{pane_tty}')"
regs_tty="$(tmux display-message -p -t "$REGS_PANE" '#{pane_tty}')"
stack_tty="$(tmux display-message -p -t "$STACK_PANE" '#{pane_tty}')"
backtrace_tty="$(tmux display-message -p -t "$BACKTRACE_PANE" '#{pane_tty}')"

{
    printf 'python\n'
    printf 'import pwndbg.commands.context as ctx\n'

    printf 'ctx.outputs["regs"] = "%s"\n' "$regs_tty"
    printf 'ctx.outputs["stack"] = "%s"\n' "$stack_tty"
    printf 'ctx.outputs["backtrace"] = "%s"\n' "$backtrace_tty"

    printf 'for section in ("regs", "stack", "backtrace"):\n'
    printf '    ctx.output_settings[section] = {\n'
    printf '        "clearing": True,\n'
    printf '        "banner_top": True,\n'
    printf '        "banner_bottom": True,\n'
    printf '        "width": None,\n'
    printf '    }\n'
    printf 'end\n'

    printf '\n'

    #
    # IMPORTANT:
    # Do not clear the main GDB pane, otherwise SIGSEGV messages disappear.
    #
    printf 'set context-clear-screen off\n'
    printf 'set context-sections regs stack backtrace\n'
    printf 'set context-stack-lines 12\n'
    printf 'set context-backtrace-lines 12\n'

    printf '\n'

    #
    # Stop and visibly report important crash signals.
    #
    # Let the harness translate expected guest faults without requiring a
    # manual continue. Set PWNDBG_STOP_SIGSEGV=1 to inspect each fault.
    if [[ "${PWNDBG_STOP_SIGSEGV:-0}" == "1" ]]; then
        printf 'handle SIGSEGV stop print pass\n'
    else
        printf 'handle SIGSEGV nostop noprint pass\n'
    fi
    printf 'handle SIGBUS stop print pass\n'
    printf 'handle SIGILL stop print pass\n'

    printf '\n'

    #
    # Main disassembly view.
    #
    printf 'define disasmview\n'
    printf '    nearpc $pc-0x40 28\n'
    printf 'end\n'

    printf '\n'

    printf 'define prevpc\n'
    printf '    nearpc $pc-0x80 24\n'
    printf 'end\n'

    printf '\n'

    printf 'define aroundpc\n'
    printf '    nearpc $pc-0x40 28\n'
    printf 'end\n'

    printf '\n'

    #
    # Automatic redraw whenever execution stops.
    #
    printf 'define hook-stop\n'
    printf '    disasmview\n'
    printf 'end\n'

    printf '\n'

    #
    # Crash helper.
    #
    printf 'define fault\n'
    printf '    printf "\\n========== FAULT ==========\\n"\n'
    printf '    printf "RIP: "\n'
    printf '    p/x $pc\n'
    printf '    x/i $pc\n'
    printf '    printf "\\nSIGINFO:\\n"\n'
    printf '    p $_siginfo\n'
    printf '    printf "\\nRegisters:\\n"\n'
    printf '    regs\n'
    printf '    printf "\\n===========================\\n"\n'
    printf 'end\n'

    printf '\n'

    #
    # DriverEntry helper.
    #
    printf 'define drentry\n'
    printf '    break driver_context_entry\n'
    printf '    commands\n'
    printf '        silent\n'
    printf '        tbreak *g_driver_entry\n'
    printf '        continue\n'
    printf '    end\n'
    printf 'end\n'

    printf '\n'

    if ((driver_entry_break)); then
        printf 'drentry\n'
    fi

    printf 'shell rm -f %q\n' "$config_file"

} > "$config_file"

gdb_command='gdb -q'

printf -v quoted ' %q' -ex "source ${PWNDBG_GDBINIT}"
gdb_command+="$quoted"

printf -v quoted ' %q' -ex 'set pagination off'
gdb_command+="$quoted"

printf -v quoted ' %q' -ex 'set confirm off'
gdb_command+="$quoted"

printf -v quoted ' %q' -ex 'set disassembly-flavor intel'
gdb_command+="$quoted"

printf -v quoted ' %q' -x "$config_file"
gdb_command+="$quoted"

if ((${#gdb_args[@]})); then
    printf -v quoted ' %q' "${gdb_args[@]}"
    gdb_command+="$quoted"
fi

if [[ -n "$start_command" ]]; then
    printf -v quoted ' %q' -ex "$start_command"
    gdb_command+="$quoted"

    if ((driver_entry_break)); then
        printf -v quoted ' %q' -ex continue
        gdb_command+="$quoted"
    fi
fi

tmux send-keys -t "$DISASM_PANE" "$gdb_command" C-m

tmux bind-key -T prefix F6 \
    send-keys -t "$DISASM_PANE" 'finish' C-m

tmux bind-key -T prefix F7 \
    send-keys -t "$DISASM_PANE" 'si' C-m

tmux bind-key -T prefix F8 \
    send-keys -t "$DISASM_PANE" 'ni' C-m

tmux bind-key -T prefix F9 \
    send-keys -t "$DISASM_PANE" 'continue' C-m

tmux bind-key -T prefix F10 \
    send-keys -t "$DISASM_PANE" 'prevpc' C-m

tmux bind-key -T prefix F11 \
    send-keys -t "$DISASM_PANE" 'aroundpc' C-m

tmux bind-key -T prefix F12 \
    send-keys -t "$DISASM_PANE" 'break *$pc' C-m

tmux select-pane -t "$DISASM_PANE"

exec tmux attach-session -t "$SESSION"
