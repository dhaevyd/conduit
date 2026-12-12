#!/bin/bash
# Run by ttyd: conduit-attach <slot> [fresh]
# The optional second word comes from the browser (ttyd --url-arg); only the
# exact word "fresh" means anything: open a new window, leaving the old one be.
session="tab-$1"
if tmux has-session -t "=$session" 2>/dev/null; then
  [ "${2:-}" = fresh ] && tmux new-window -t "=$session:"
  exec tmux attach-session -t "=$session"
fi
exec tmux new-session -s "$session"
