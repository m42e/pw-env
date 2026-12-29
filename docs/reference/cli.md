# CLI reference

`pw-env` is a command-oriented CLI with a small top-level surface.

## Top-level commands

| Command | Purpose |
| --- | --- |
| `init` | Generate shell hook code for `bash`, `zsh`, `fish`, or `powershell` |
| `shell` | Start an interactive shell with the current project's environment loaded |
| `exec` | Run a command with resolved secrets only in the child process |
| `export` | Print shell exports for the current project |
| `load` | Show a human-readable view of the current resolution state |
| `status` | Show loaded and failed environment keys for the current directory |
| `add` | Store a secret in the effective backend, or a backend chosen by flag, and ensure `.env` contains `KEY=` |
| `migrate` | Move plaintext values into the effective backend, or a backend chosen by flag |
| `commands` | List or add commands that receive secrets transiently for a directory |
| `check` | Verify backend binaries and config discovery |
| `approvals` | Manage local override and secret-fetch approvals |
| `cache` | Clear local metadata caches and the resolved-secret cache index |
| `update` | Replace the current binary with a GitHub release build |
| `config-template` | Print the default config template |
| `config-wizard` | Open an interactive TUI that builds and saves the global config |

## `init`

```console
pw-env [--no-autoload] init <SHELL>
```

Generate shell hook code for automatic loading on directory change. Supported shells are `bash`, `zsh`, `fish`, and
`powershell`.

If the active project config defines `commands`, the generated hook installs transient wrappers for the matching
executable names instead of exporting resolved secrets into the parent shell.

`--no-autoload` suppresses hook generation for this invocation. To disable automatic loading in all shells, set
`autoload = false` under `[defaults]` in the global config file. An already-installed hook also checks this setting on
each directory change.

## `shell`

```console
pw-env shell [--shell <PATH>]
```

Start the shell named by `$SHELL` (or the path passed with `--shell`) in the current directory. The current project's
resolved variables are loaded into the child shell, and its normal interactive startup files run. The pw-env hook is
enabled inside this nested shell even when global autoloading is disabled, so directory changes work as usual there.
Project configs that scope secrets to commands keep them out of the shell environment and install the configured
wrappers through the startup hook.

## `exec`

```console
pw-env exec [--dir <DIR>] -- <COMMAND> [ARGS...]
```

Resolve the current `.env` file, inject the resolved variables only into the child process, and then replace `pw-env`
with the target command. This keeps the parent shell environment clean.

Use this directly when you want explicit transient loading, or let the generated shell hook call it for configured
project commands.

## `export`

```console
pw-env export [--shell <SHELL>] [DIR]
```

Resolve the current `.env` file and print export statements for `bash`, `zsh`, `fish`, or `powershell`. If the directory
and its parents up to the git workspace root have no `.env` file, the command prints nothing.

`cmd.exe` does not expose robust per-directory or per-command hook points, so automatic shell hooks are not supported
there.

This command is still useful for one-off shell exports. Projects that configure `commands` use transient wrappers
through the generated hook instead of directory-wide exports.

## `migrate` command scope

During an interactive migration, after selecting plaintext entries, pw-env asks whether the migrated secrets should be
available only to specific commands. Enter command names separated by spaces or commas, for example `cargo npm`.
pw-env then creates or updates the project-local `.pw-env.toml` with a `commands` list, preserving existing settings and
comments where possible.

Approve the generated or changed override and enable the shell hook as shown in the migration output:

```console
pw-env approvals approve ./path/to/.pw-env.toml
eval "$(pw-env init bash)"
```

After that, the configured commands receive the migrated secrets through `pw-env exec`; the secrets are not exported
into the parent shell. Choosing no command scope keeps the normal migration behavior.

## `commands`

```console
pw-env commands list [--dir <DIR>]
pw-env commands add [--dir <DIR>] <COMMAND>...
```

`list` shows the effective command wrappers for the current directory, or for the directory passed with `--dir`.
`add` creates or updates that directory's project-local `.pw-env.toml` and adds exact command names or executable-name
patterns such as `cargo`, `npm`, or `cargo*`. Adding a command is idempotent, and repeated additions are merged.

The generated or changed project override must be approved before the shell hook will use it. `add` prints the exact
approval command and shell-hook setup commands after writing the file:

```console
pw-env commands add --dir ./api cargo npm
pw-env approvals approve ./api/.pw-env.toml
eval "$(pw-env init bash)"
```

Command-scoped wrappers work best with executable commands. Shell builtins such as `echo`, `cd`, and `pwd` may be
handled directly by the shell, and expressions such as `echo "$API_KEY"` expand the variable before `pw-env exec` can
inject it. To run a builtin with transient secrets, configure the shell executable and pass the command through it,
for example `commands = ["bash"]` followed by `bash -c 'echo "$API_KEY"'`. Use the equivalent executable and command
option for the shell in use.

## `load`

```console
pw-env load [--reveal] [DIR]
```

Print a human-readable summary of how each `.env` entry was classified, then print masked export output that shows only
a short prefix of each resolved value. Pass `--reveal` when you intentionally need the full resolved content. Use this
when you need to debug what pw-env would do without wiring it into a shell.

## `status`

```console
pw-env status [--short]
```

Resolve the active `.env` file for the current directory and list the keys that loaded successfully and the keys that
could not be resolved. Values are never printed. Pass `--short` to print only the counts, for example
`1 loaded, 2 failed`.

## `add`

```console
pw-env add [--dir <DIR>] [--backend <BACKEND>] <KEY> [VALUE]
```

Store a secret in the effective backend for the selected directory, then ensure the active `.env` file contains an empty
entry for that key so future resolution can load it through the default backend. With parent search enabled, pw-env
updates the first `.env` it discovers while walking upward.

Pass `--backend op`, `--backend bw`, or `--backend gpg` to store the secret in a specific backend for this command
without changing the configured default backend for later resolution.

Pass `VALUE` directly when that is acceptable for your shell history and process list. If you omit it, `pw-env` reads
the value from an interactive hidden prompt or from stdin when piped.

If the key already exists in `.env` with a plaintext value or an explicit backend reference, the command stops instead
of silently rewriting that line.

## `migrate`

```console
pw-env migrate [--backend <op|bw|gpg>] [DIR]
```

Scan plaintext values, open an interactive selection prompt, store the chosen entries in the effective backend or a
backend chosen for that invocation, and clear only the entries that were stored and verified.

## `check`

```console
pw-env check
```

Check whether `op`, `bw`, and `gpg` are available on `PATH`, then report the discovered config file and effective
defaults.

## `approvals`

```console
pw-env approvals <SUBCOMMAND>
```

### Project override approvals

| Subcommand | Usage | Purpose |
| --- | --- | --- |
| `list` | `pw-env approvals list` | List approved `.pw-env.toml` hashes |
| `approve` | `pw-env approvals approve <PATH>` | Approve the current contents of a `.pw-env.toml` file or project directory |
| `show` | `pw-env approvals show [PATH]` | Show the current and approved hash for a local override |
| `revoke` | `pw-env approvals revoke <PATH>` | Remove the stored approval for a local override |

### Secret-fetch approvals

| Subcommand | Usage | Purpose |
| --- | --- | --- |
| `list-fetch` | `pw-env approvals list-fetch` | List approved projects and `.env` hashes |
| `approve-fetch` | `pw-env approvals approve-fetch <PATH>` | Approve secret fetching for the current `.env` hash |
| `approve-fetch --project-wide` | `pw-env approvals approve-fetch <PATH> --project-wide` | Approve future `.env` changes in the same project |
| `show-fetch` | `pw-env approvals show-fetch [PATH]` | Show the current approval status for secret fetching |
| `revoke-fetch` | `pw-env approvals revoke-fetch <PATH>` | Remove secret-fetch approvals for a project |

## `cache`

```console
pw-env cache clear
```

Clear persisted Bitwarden folder and sync metadata, remove the resolved-secret cache index under the pw-env state
directory, and best-effort delete the corresponding OS-keyring cache entries. This also forgets entries that were
remembered as nonexistent, so run it after adding a missing entry directly in your password manager.

If the OS keyring is unavailable at clear time, pw-env still removes the local index so future resolutions miss the
cache and fetch directly from the configured backend.

## `update`

```console
pw-env update [--version <VERSION>]
```

Download the release asset that matches the current platform and replace the running executable. Omit `--version` to
install the latest release.

## `config-template`

```console
pw-env config-template
```

Print the default `config.toml` template to stdout.

The template includes `[defaults.cache]`, where `enabled = true` and `ttl_hours = 4` control the resolved-secret
cache.

## `config-wizard`

```console
pw-env config-wizard
```

Open a split-pane terminal UI with configuration questions on the left and a live TOML preview on the right.

The wizard loads the current global config when it is valid, preserves any existing `[[projects]]` entries, and writes
the generated file back to `~/.config/pw-env/config.toml`.

## Help and version

```console
pw-env --help
pw-env --version
```

Use `pw-env help <command>` or `pw-env <command> --help` when you want the built-in usage text for a specific command.
