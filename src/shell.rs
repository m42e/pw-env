/// Generate shell hook code for the given shell.
/// The hook wraps `cd` (or uses chpwd/fish events) to automatically run
/// `pw-env export` when entering a directory with a .env file.
#[cfg(test)]
pub fn generate_hook(shell: &str) -> String {
    generate_hook_with_force(shell, false)
}

pub fn generate_hook_with_force(shell: &str, force_autoload: bool) -> String {
    match shell {
        "bash" => finish_hook(generate_bash_hook(), "bash", force_autoload),
        "zsh" => finish_hook(generate_zsh_hook(), "zsh", force_autoload),
        "fish" => finish_hook(generate_fish_hook(), "fish", force_autoload),
        "powershell" | "pwsh" => {
            finish_hook(generate_powershell_hook(), "powershell", force_autoload)
        }
        other => format!(
            "# Unsupported shell: {other}\n# Supported shells: bash, zsh, fish, powershell\n"
        ),
    }
}

fn finish_hook(mut hook: String, shell: &str, force_autoload: bool) -> String {
    if !force_autoload {
        return hook;
    }

    hook = hook.replace("pw-env hook", "pw-env --force-autoload hook");
    match shell {
        "bash" | "zsh" => hook.push_str("\nunset PW_ENV_SHELL_START\n"),
        "fish" => hook.push_str("\nset -e PW_ENV_SHELL_START\n"),
        "powershell" => {
            hook.push_str("\nRemove-Item Env:PW_ENV_SHELL_START -ErrorAction SilentlyContinue\n")
        }
        _ => {}
    }
    hook
}

fn generate_bash_hook() -> String {
    r#"# pw-env shell hook for bash
# Add to ~/.bashrc: eval "$(pw-env init bash)"

__pw_env_previous_keys=""
__pw_env_previous_commands=""
__pw_env_saved_aliases=""
__pw_env_active_dir=""

__pw_env_is_within_active_dir() {
    local current_dir="${1:-$PWD}"

    if [ -z "$__pw_env_active_dir" ]; then
        return 1
    fi

    case "$current_dir/" in
        "$__pw_env_active_dir"/*) return 0 ;;
        *) return 1 ;;
    esac
}

__pw_env_clear_state() {
    if [ -n "$__pw_env_previous_keys" ]; then
        for key in $__pw_env_previous_keys; do
            unset "$key"
        done
        __pw_env_previous_keys=""
    fi

    if [ -n "$__pw_env_previous_commands" ]; then
        for cmd in $__pw_env_previous_commands; do
            if alias "$cmd" >/dev/null 2>&1; then
                unalias "$cmd"
            fi
        done
        __pw_env_previous_commands=""
    fi

    if [ -n "$__pw_env_saved_aliases" ]; then
        eval "$__pw_env_saved_aliases"
        __pw_env_saved_aliases=""
    fi

    __pw_env_active_dir=""
}

__pw_env_define_command_wrapper() {
    local cmd="$1"
    local existing

    if alias "$cmd" >/dev/null 2>&1; then
        existing="$(alias "$cmd")"
        __pw_env_saved_aliases="${__pw_env_saved_aliases}${existing}
"
    fi

    alias "$cmd"="pw-env exec --dir \"\$PWD\" -- $cmd"
}

__pw_env_hook() {
    local current_dir="$PWD"

    local _pw_env_output
    _pw_env_output="$(pw-env hook "$current_dir" --shell bash)"
    if [ -n "$_pw_env_output" ]; then
        __pw_env_clear_state
        eval "$_pw_env_output"
        return
    fi

    __pw_env_clear_state
}

# Wrap cd to trigger the hook
cd() {
    builtin cd "$@" && __pw_env_hook
}

# Also hook into pushd and popd
pushd() {
    builtin pushd "$@" && __pw_env_hook
}

popd() {
    builtin popd "$@" && __pw_env_hook
}

# Run on shell init for the current directory
__pw_env_hook
"#
    .to_string()
}

fn generate_zsh_hook() -> String {
    r#"# pw-env shell hook for zsh
# Add to ~/.zshrc: eval "$(pw-env init zsh)"

typeset -g __pw_env_previous_keys=""
typeset -g __pw_env_previous_commands=""
typeset -g __pw_env_saved_aliases=""
typeset -g __pw_env_active_dir=""

__pw_env_is_within_active_dir() {
    local current_dir="${1:-$PWD}"

    if [[ -z "$__pw_env_active_dir" ]]; then
        return 1
    fi

    case "$current_dir/" in
        "$__pw_env_active_dir"/*) return 0 ;;
        *) return 1 ;;
    esac
}

__pw_env_clear_state() {
    if [[ -n "$__pw_env_previous_keys" ]]; then
        for key in ${=__pw_env_previous_keys}; do
            unset "$key"
        done
        __pw_env_previous_keys=""
    fi

    if [[ -n "$__pw_env_previous_commands" ]]; then
        for cmd in ${=__pw_env_previous_commands}; do
            if alias "$cmd" >/dev/null 2>&1; then
                unalias "$cmd"
            fi
        done
        __pw_env_previous_commands=""
    fi

    if [[ -n "$__pw_env_saved_aliases" ]]; then
        eval "$__pw_env_saved_aliases"
        __pw_env_saved_aliases=""
    fi

    __pw_env_active_dir=""
}

__pw_env_define_command_wrapper() {
    local cmd="$1"
    local existing

    if alias "$cmd" >/dev/null 2>&1; then
        existing="$(alias "$cmd")"
        __pw_env_saved_aliases="${__pw_env_saved_aliases}${existing}
"
    fi

    alias "$cmd"="pw-env exec --dir \"\$PWD\" -- $cmd"
}

__pw_env_hook() {
    local current_dir="$PWD"

    local _pw_env_output
    _pw_env_output="$(pw-env hook "$current_dir" --shell zsh)"
    if [[ -n "$_pw_env_output" ]]; then
        __pw_env_clear_state
        eval "$_pw_env_output"
        return
    fi

    __pw_env_clear_state
}

# Use zsh's chpwd hook
autoload -U add-zsh-hook
add-zsh-hook chpwd __pw_env_hook

# Run on shell init for the current directory
__pw_env_hook
"#
    .to_string()
}

fn generate_fish_hook() -> String {
    r#"# pw-env shell hook for fish
# Add to ~/.config/fish/config.fish: pw-env init fish | source

set -g __pw_env_previous_keys ""
set -g __pw_env_previous_commands
set -g __pw_env_active_dir ""

function __pw_env_saved_function_name --argument-names cmd
    string replace -ra '[^A-Za-z0-9_]' '_' -- "__pw_env_saved_$cmd"
end

function __pw_env_is_within_active_dir --argument-names current_dir
    if test -z "$__pw_env_active_dir"
        return 1
    end

    set -l active_dir_regex (string escape --style=regex -- $__pw_env_active_dir)
    string match -rq -- "^$active_dir_regex(/|$)" -- $current_dir
end

function __pw_env_clear_state
    if test -n "$__pw_env_previous_keys"
        for key in (string split " " $__pw_env_previous_keys)
            set -e $key
        end
        set -g __pw_env_previous_keys ""
    end

    for cmd in $__pw_env_previous_commands
        if functions -q $cmd
            functions -e $cmd
        end

        set -l saved (__pw_env_saved_function_name $cmd)
        if functions -q $saved
            functions -c $saved $cmd
            functions -e $saved
        end
    end

    set -g __pw_env_previous_commands
    set -g __pw_env_active_dir ""
end

function __pw_env_define_command_wrapper --argument-names cmd
    set -l saved (__pw_env_saved_function_name $cmd)

    if functions -q $saved
        functions -e $saved
    end

    if functions -q $cmd
        functions -c $cmd $saved
    end

    eval "function $cmd --wraps $cmd
    pw-env exec --dir \$PWD -- $cmd \$argv
end"
end

function __pw_env_hook --on-variable PWD
    set -l current_dir $PWD

    set -l _pw_env_output (pw-env hook $current_dir --shell fish | string collect)
    if test -n "$_pw_env_output"
        __pw_env_clear_state
        eval "$_pw_env_output"
        return
    end

    __pw_env_clear_state
end

# Run on shell init for the current directory
__pw_env_hook
"#
    .to_string()
}

fn generate_powershell_hook() -> String {
    r#"# pw-env shell hook for PowerShell
# Add to your PowerShell profile: Invoke-Expression (& pw-env init powershell)

if (-not $global:__pw_env_initialized) {
    $global:__pw_env_initialized = $true
    $global:__pw_env_previous_keys = @()
    $global:__pw_env_previous_commands = @()
    $global:__pw_env_saved_functions = @{}
    $global:__pw_env_active_dir = $null
    $global:__pw_env_last_location = $null
    $global:__pw_env_original_prompt = (Get-Command prompt).ScriptBlock
}

function __pw_env_is_within_active_dir {
    param([string]$currentLocation)

    if ([string]::IsNullOrEmpty($global:__pw_env_active_dir)) {
        return $false
    }

    if ($currentLocation -eq $global:__pw_env_active_dir) {
        return $true
    }

    $prefix = $global:__pw_env_active_dir
    if (-not $prefix.EndsWith([System.IO.Path]::DirectorySeparatorChar) -and -not $prefix.EndsWith([System.IO.Path]::AltDirectorySeparatorChar)) {
        $prefix += [System.IO.Path]::DirectorySeparatorChar
    }

    return $currentLocation.StartsWith($prefix, [System.StringComparison]::Ordinal)
}

function __pw_env_clear_state {
    foreach ($key in $global:__pw_env_previous_keys) {
        Remove-Item -Path ("Env:" + $key) -ErrorAction SilentlyContinue
    }
    $global:__pw_env_previous_keys = @()

    foreach ($cmd in $global:__pw_env_previous_commands) {
        Remove-Item -Path ("Function:" + $cmd) -ErrorAction SilentlyContinue

        if ($global:__pw_env_saved_functions.ContainsKey($cmd)) {
            Set-Item -Path ("Function:" + $cmd) -Value ([ScriptBlock]::Create($global:__pw_env_saved_functions[$cmd]))
            $global:__pw_env_saved_functions.Remove($cmd) | Out-Null
        }
    }

    $global:__pw_env_previous_commands = @()
    $global:__pw_env_active_dir = $null
}

function __pw_env_define_command_wrapper {
    param([string]$cmd)

    if (Test-Path -Path ("Function:" + $cmd)) {
        $global:__pw_env_saved_functions[$cmd] = (Get-Item -Path ("Function:" + $cmd)).ScriptBlock.ToString()
    }

    $wrapper = @"
param([Parameter(ValueFromRemainingArguments=`$true)][string[]]`$args)
pw-env exec --dir `$PWD -- $cmd @args
"@

    Set-Item -Path ("Function:" + $cmd) -Value ([ScriptBlock]::Create($wrapper))
}

function __pw_env_hook {
    $currentLocation = (Get-Location).Path

    $hookOutput = pw-env hook $currentLocation --shell powershell
    if (-not [string]::IsNullOrWhiteSpace($hookOutput)) {
        __pw_env_clear_state
        Invoke-Expression $hookOutput
        return
    }

    __pw_env_clear_state
}

function global:prompt {
    $currentLocation = (Get-Location).Path
    if ($global:__pw_env_last_location -ne $currentLocation) {
        __pw_env_hook
        $global:__pw_env_last_location = $currentLocation
    }

    if ($global:__pw_env_original_prompt) {
        & $global:__pw_env_original_prompt
    } else {
        "PS $currentLocation> "
    }
}

# Run on shell init for the current directory
__pw_env_hook
$global:__pw_env_last_location = (Get-Location).Path
"#
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bash_hook_contains_cd() {
        let hook = generate_hook("bash");
        assert!(hook.contains("cd()"));
        assert!(hook.contains("pw-env hook"));
        assert!(hook.contains("pw-env exec"));
        assert!(hook.contains("__pw_env_hook"));
        assert!(hook.contains("__pw_env_active_dir"));
        assert!(hook.contains("__pw_env_is_within_active_dir"));
    }

    #[test]
    fn test_zsh_hook_contains_chpwd() {
        let hook = generate_hook("zsh");
        assert!(hook.contains("chpwd"));
        assert!(hook.contains("pw-env hook"));
        assert!(hook.contains("pw-env exec"));
        assert!(hook.contains("__pw_env_active_dir"));
    }

    #[test]
    fn hooks_recheck_policy_after_each_directory_change() {
        let hooks = [
            ("bash", "pw-env hook \"$current_dir\" --shell bash"),
            ("zsh", "pw-env hook \"$current_dir\" --shell zsh"),
            (
                "fish",
                "pw-env hook $current_dir --shell fish | string collect",
            ),
            (
                "powershell",
                "pw-env hook $currentLocation --shell powershell",
            ),
        ];

        for (shell, invocation) in hooks {
            let hook = generate_hook(shell);
            assert!(
                hook.contains(invocation),
                "{shell} must recheck the current directory"
            );
            assert!(!hook.contains("&& [ ! -f \".env\" ]"));
            assert!(!hook.contains("&& [[ ! -f \".env\" ]]"));
            assert!(!hook.contains("and not test -f \".env\""));
            assert!(!hook.contains("-and -not (Test-Path -Path \".env\")"));
        }
    }

    #[test]
    fn test_fish_hook_contains_on_variable() {
        let hook = generate_hook("fish");
        assert!(hook.contains("--on-variable PWD"));
        assert!(hook.contains("pw-env hook"));
        assert!(hook.contains("pw-env exec"));
        assert!(hook.contains("__pw_env_is_within_active_dir"));
        assert!(hook.contains("pw-env hook $current_dir --shell fish | string collect"));
        assert!(hook.contains("eval \"$_pw_env_output\""));
    }

    #[test]
    fn forced_hooks_clear_the_shell_start_marker() {
        for (shell, cleanup) in [
            ("bash", "\nunset PW_ENV_SHELL_START\n"),
            ("zsh", "\nunset PW_ENV_SHELL_START\n"),
            ("fish", "\nset -e PW_ENV_SHELL_START\n"),
            (
                "powershell",
                "\nRemove-Item Env:PW_ENV_SHELL_START -ErrorAction SilentlyContinue\n",
            ),
        ] {
            assert!(
                generate_hook_with_force(shell, true).ends_with(cleanup),
                "{shell} must clear the marker once its forced hook is installed"
            );
            assert!(
                !generate_hook(shell).contains("PW_ENV_SHELL_START"),
                "{shell} must not touch the marker without a forced hook"
            );
        }
    }

    #[test]
    fn test_unsupported_shell() {
        let hook = generate_hook("cmd");
        assert!(hook.contains("Unsupported shell"));
    }

    #[test]
    fn test_powershell_hook_contains_prompt() {
        let hook = generate_hook("powershell");
        assert!(hook.contains("function global:prompt"));
        assert!(hook.contains("pw-env hook $currentLocation --shell powershell"));
        assert!(hook.contains("__pw_env_define_command_wrapper"));
        assert!(hook.contains("function __pw_env_is_within_active_dir"));
    }
}
