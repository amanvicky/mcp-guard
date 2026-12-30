# Installing

Pick one. All of them end with the same check:
`mcp-guard --sample injection-refund` should print a blocked refund
and exit with code 1. That exit code is the tool working, not failing.

## macOS / Linux, one command

    curl -fsSL https://raw.githubusercontent.com/amanvicky/mcp-guard/main/install.sh | sh

Installs to `~/.local/bin`. From a clone, `sh install.sh` does the
same without downloading. Uninstall: `sh uninstall.sh`.

## Windows, one command (PowerShell)

    irm https://raw.githubusercontent.com/amanvicky/mcp-guard/main/install.ps1 | iex

Installs to `%LOCALAPPDATA%\mcp-guard` and adds it to your user
PATH. Open a new terminal afterwards. Uninstall: `.\uninstall.ps1`.
If PowerShell refuses to run scripts, that is execution policy -
the one-liner above works in a normal session; for the uninstall
script use `powershell -ExecutionPolicy Bypass -File uninstall.ps1`.

## pip

    pip install mcp-guard          # once published
    pip install .                  # from a clone, today

Gives you `mcp-guard`, `mcp-guard-proxy` and `mcp-guard-http`.
Remove with `pip uninstall mcp-guard`.

## Docker

    docker compose up --build
    docker run --rm mcp-guard python3 mcpguard.py --sample injection-refund

The compose file binds 127.0.0.1 only and reads the upstream from
`MCPGUARD_UPSTREAM`. Set `MCPGUARD_AUTH_TOKEN` before exposing it
anywhere else.

## First run

    mcp-guard --init        # asks three questions, writes policy.json + config.json
    mcp-guard --init --yes  # same, with defaults

## Updating

    mcp-guard --check-update

Asks GitHub for the latest release tag and tells you if it is newer.
Offline just prints an error field; nothing breaks. To update, re-run
the installer, or `pip install -U mcp-guard`, or pull and rebuild
the Docker image. Your policy and audit files are not touched.

## When the installer errors

- **python3 not found** - install Python 3.10 or newer. On Windows,
  tick "Add python.exe to PATH" in the python.org installer, then
  open a new terminal. `py --version` should answer.
- **curl: (6) Could not resolve host / download failed** - no
  network, or a proxy in the way. Clone the repo on a machine that
  can reach GitHub and run the installer from inside the clone; it
  copies the local files instead of downloading.
- **Permission denied writing to ~/.local/bin** - pass your own
  folder: `sh install.sh ~/bin`. Don't use sudo; nothing here needs it.
- **mcp-guard: command not found** - the install folder is not on
  PATH yet. The installer prints the exact `export PATH=...` line;
  on Windows, close and reopen the terminal.
- **pip: externally-managed-environment** - your distro Python is
  locked down. Use `pipx install .`, a venv, or the shell installer.
- **Docker: port 8765 already in use** - something else has it.
  Change the left side of the ports line in docker-compose.yml.
- **Docker: upstream unreachable** - inside a container,
  127.0.0.1 is the container. Point `MCPGUARD_UPSTREAM` at
  `host.docker.internal` (the compose default) or a real host.
- **Windows: running scripts is disabled** - see the PowerShell
  note above. This is Windows protecting you, not a broken download.
