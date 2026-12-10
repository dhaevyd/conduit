FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    TERM=xterm-256color \
    COLORTERM=truecolor \
    LANG=en_US.UTF-8 \
    SHELL=/bin/zsh

# ── System packages ───────────────────────────────────────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends \
    zsh curl wget git tmux nginx ca-certificates \
    locales tzdata sudo openssh-client \
    htop ncdu ripgrep fzf bat fd-find jq unzip \
    && locale-gen en_US.UTF-8 \
    && rm -rf /var/lib/apt/lists/*

# ── ttyd ──────────────────────────────────────────────────────────────────────
RUN curl -sL "https://github.com/tsl0922/ttyd/releases/latest/download/ttyd.x86_64" \
    -o /usr/local/bin/ttyd && chmod +x /usr/local/bin/ttyd

# ── oh-my-zsh + plugins ───────────────────────────────────────────────────────
RUN sh -c "$(curl -fsSL https://raw.githubusercontent.com/ohmyzsh/ohmyzsh/master/tools/install.sh)" "" --unattended
RUN git clone --depth=1 https://github.com/zsh-users/zsh-autosuggestions \
      ${ZSH_CUSTOM:-~/.oh-my-zsh/custom}/plugins/zsh-autosuggestions && \
    git clone --depth=1 https://github.com/zsh-users/zsh-syntax-highlighting \
      ${ZSH_CUSTOM:-~/.oh-my-zsh/custom}/plugins/zsh-syntax-highlighting && \
    git clone --depth=1 https://github.com/zsh-users/zsh-history-substring-search \
      ${ZSH_CUSTOM:-~/.oh-my-zsh/custom}/plugins/history-substring-search

# ── Starship prompt ───────────────────────────────────────────────────────────
RUN curl -sS https://starship.rs/install.sh | sh -s -- --yes

# ── Shell config ──────────────────────────────────────────────────────────────
COPY .zshrc  /root/.zshrc
COPY .bashrc /root/.bashrc

# ── nginx static dir ──────────────────────────────────────────────────────────
RUN mkdir -p /var/www/conduit

# ── Entrypoint ────────────────────────────────────────────────────────────────
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 80

ENTRYPOINT ["/entrypoint.sh"]
