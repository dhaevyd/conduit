# ~/.bashrc — WezTerm Web container

# If not running interactively, don't do anything
case $- in
    *i*) ;;
      *) return;;
esac

# Welcome screen — show on every new session
[ -x /etc/welcome_active.sh ] && /etc/welcome_active.sh

# Run welcome manually anytime
alias ashley='/etc/welcome_active.sh'

# History
HISTSIZE=10000
HISTFILESIZE=20000
HISTCONTROL=ignoreboth
shopt -s histappend

# Window size check
shopt -s checkwinsize

# Prompt — simple Tokyo Night-friendly style
PS1='\[\e[38;5;111m\]\u\[\e[0m\]@\[\e[38;5;147m\]\h\[\e[0m\]:\[\e[38;5;73m\]\w\[\e[0m\]\$ '

# Color support
alias ls='ls --color=auto'
alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'
alias grep='grep --color=auto'

# Handy aliases
alias ..='cd ..'
alias ...='cd ../..'
alias cls='clear'
alias makealias='nano ~/.bashrc'
alias loadalias='source ~/.bashrc'
alias c='clear'
alias killam='sudo poweroff'
alias nokillam='sudo shutdown -r now'
alias gs='git status'
alias update='sudo apt update && sudo apt full-upgrade -y'
alias gg='docker compose up -d'
alias ggs='docker compose up -d --force-recreate'
alias calmdown='docker compose down'
alias rsync='sudo rsync -ahv --info=progress2'
alias install='sudo apt install'
alias docker-clean='docker system prune -a'

# Enable bash completion
if [ -f /etc/bash_completion ]; then
    . /etc/bash_completion
fi
