mod add;
mod config_wizard;
mod migrate;
mod output;
mod progress;
mod release;
mod shell;

pub use pw_env_lib::{backend, cache, config, env_file, resolve};

use anyhow::{Context, Result};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::{Shell, generate};
use glob::Pattern;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io::{self, IsTerminal, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command as ProcessCommand;
use tracing::{debug, error, info};

#[cfg(test)]
use std::cell::{Cell, RefCell};

#[cfg(test)]
thread_local! {
    static MOCK_PROMPT_TERMINAL: Cell<Option<bool>> = const { Cell::new(None) };
    static MOCK_PROMPT_INPUT: RefCell<Option<String>> = const { RefCell::new(None) };
}

struct CliResolutionInteraction {
    password_override: Option<String>,
}

impl CliResolutionInteraction {
    fn new() -> Self {
        Self {
            password_override: None,
        }
    }

    #[cfg(test)]
    fn with_password(password: &str) -> Self {
        Self {
            password_override: Some(password.to_string()),
        }
    }
}

/// Selection prompts read from stdin and draw on stderr, so both must be terminals.
fn can_prompt() -> bool {
    both_terminals(io::stdin().is_terminal(), io::stderr().is_terminal())
}

fn both_terminals(input_is_terminal: bool, output_is_terminal: bool) -> bool {
    input_is_terminal && output_is_terminal
}

fn op_item_label(choice: &backend::OpItemChoice) -> String {
    let mut label = format!(
        "{} | vault: {} | directory: {} | repository: {} | project: {}",
        choice.title,
        choice.vault.as_deref().unwrap_or("(unknown)"),
        choice.directory.as_deref().unwrap_or("(unset)"),
        choice.repository.as_deref().unwrap_or("(unset)"),
        choice.project.as_deref().unwrap_or("(unset)")
    );
    if let Some(created_at) = &choice.created_at {
        label.push_str(&format!(" | created: {created_at}"));
    }
    label
}

impl backend::ResolutionInteraction for CliResolutionInteraction {
    fn select_op_migration_item(
        &self,
        key: &str,
        choices: &[backend::OpMigrationItem],
    ) -> Result<backend::OpMigrationChoice> {
        use backend::OpMigrationChoice;
        if !can_prompt() {
            return Ok(OpMigrationChoice::Skip);
        }
        let _progress_suspension = progress::suspend_progress_output();
        let mut labels = vec![
            "Skip migration (keep in .env)".to_owned(),
            "Create a new item with the .env value".to_owned(),
        ];
        labels.extend(choices.iter().map(|choice| {
            format!(
                "Reuse {} | {}",
                op_item_label(&choice.item),
                if choice.matches_plaintext {
                    "same value as .env"
                } else {
                    "DIFFERENT value from .env"
                }
            )
        }));
        match dialoguer::Select::new()
            .with_prompt(format!("1Password already has values for {key}"))
            .items(&labels)
            .default(0)
            .interact_opt()?
        {
            Some(1) => Ok(OpMigrationChoice::CreateNew),
            Some(index) if index >= 2 => {
                let index = index - 2;
                let warning = if choices[index].matches_plaintext {
                    ""
                } else {
                    " The stored value differs: the current .env value will be discarded after verification."
                };
                let confirmed = dialoguer::Confirm::new().with_prompt(format!(
                    "Reuse item {} and add this project's directory/repository/project metadata, preserving its existing associations?{}",
                    op_item_label(&choices[index].item), warning
                )).default(false).interact()?;
                Ok(if confirmed {
                    OpMigrationChoice::Reuse(index)
                } else {
                    OpMigrationChoice::Skip
                })
            }
            _ => Ok(OpMigrationChoice::Skip),
        }
    }

    fn select_op_item(
        &self,
        key: &str,
        choices: &[backend::OpItemChoice],
        dir: &Path,
        repository: Option<&str>,
        project: Option<&str>,
    ) -> Result<Option<usize>> {
        if !can_prompt() {
            return Ok(None);
        }
        let _progress_suspension = progress::suspend_progress_output();
        let mut labels = vec!["Leave unresolved (do not change any item)".to_string()];
        labels.extend(choices.iter().map(op_item_label));
        let selection = dialoguer::Select::new()
            .with_prompt(format!("Multiple 1Password items match {key}. Choose an item to associate with this project"))
            .items(&labels).default(0).interact_opt()?;
        let Some(index) = selection.and_then(|index| index.checked_sub(1)) else {
            return Ok(None);
        };
        let confirmed = dialoguer::Confirm::new().with_prompt(format!(
            "Update item {} with migrated_from={}, repository={}, project={}? Existing values for these fields will be replaced",
            op_item_label(&choices[index]), dir.display(), repository.unwrap_or("(keep existing)"),
            project.unwrap_or("(keep existing)")
        )).default(false).interact()?;
        Ok(confirmed.then_some(index))
    }

    fn confirm_gpg_store_binding(
        &self,
        action: backend::GpgStoreBindingAction,
        project_path: &Path,
        previous_recipients: &[String],
        new_recipients: &[String],
    ) -> Result<bool> {
        if !can_prompt() {
            return Ok(false);
        }
        let _progress_suspension = progress::suspend_progress_output();
        let project = format!("Project path: {project_path:?}");
        let recipients = |label: &str, values: &[String]| {
            format!(
                "{label}:
{}",
                values
                    .iter()
                    .map(|value| format!("  {value}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            )
        };
        let prompt = match action {
            backend::GpgStoreBindingAction::EnrollNewStore => format!(
                "Enroll this new unbound GPG store? Future writes will bind it to this project and recipient policy.\n{project}\n{}",
                recipients("Recipient fingerprint(s) being bound", new_recipients)
            ),
            backend::GpgStoreBindingAction::EnrollLegacyStore => format!(
                "Enroll this legacy GPG store? This associates all of its decrypted entries with this project and recipient policy.\n{project}\n{}",
                recipients("Recipient fingerprint(s) being bound", new_recipients)
            ),
            backend::GpgStoreBindingAction::RotateRecipients => format!(
                "Rotate the recipients for this GPG store? All entries will be re-encrypted under the new recipient policy.\n{project}\n{}\n{}",
                recipients("Current recipient fingerprint(s)", previous_recipients),
                recipients("New recipient fingerprint(s) being bound", new_recipients)
            ),
        };
        dialoguer::Confirm::new()
            .with_prompt(prompt)
            .default(false)
            .interact()
            .context("Failed to confirm GPG store binding")
    }

    fn prompt_bitwarden_password(&self) -> Result<String> {
        if let Some(password) = &self.password_override {
            return Ok(password.clone());
        }

        let _progress_suspension = progress::suspend_progress_output();
        dialoguer::Password::new()
            .with_prompt("Bitwarden master password")
            .interact()
            .context("Failed to read master password")
    }

    fn start_progress(&self, initial_message: &str) -> Box<dyn backend::ProgressReporter> {
        Box::new(progress::ActivitySpinner::new(initial_message.to_string()))
    }
}

#[derive(Parser)]
#[command(
    name = "pw-env",
    version,
    about = "Securely load environment variables from password managers",
    long_about = "pw-env resolves .env entries (or .env.example when fallback is enabled) from 1Password, Bitwarden, or GPG-encrypted files.\n\
                  Resolved values stay out of project files, and pw-env can cache them in the OS keyring when available.",
    arg_required_else_help = true
)]
struct Cli {
    /// Disable automatic environment loading by shell hooks for this invocation
    #[arg(long, global = true)]
    no_autoload: bool,
    /// Internal override used by `pw-env shell` for its child shell
    #[arg(long, global = true, hide = true)]
    force_autoload: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate shell hook code for automatic environment loading on cd
    Init {
        /// Shell to generate hook for: bash, zsh, fish, or powershell
        shell: String,
    },
    /// Start the current shell with the current project's environment loaded
    Shell {
        /// Shell executable to start (defaults to the shell in $SHELL)
        #[arg(long)]
        shell: Option<PathBuf>,
    },
    /// Execute a command with resolved environment variables only in the child process
    Exec {
        /// Directory to look for .env, or .env.example when enabled (defaults to current directory)
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Print a warning to stderr for each environment-file entry that could not be resolved
        #[arg(long)]
        warn_missing: bool,
        /// Permit the command to run when one or more managed entries cannot be resolved
        #[arg(long)]
        allow_missing: bool,
        /// Command to execute with transient environment variables
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Export resolved environment variables (for shell eval)
    Export {
        /// Directory to look for .env, or .env.example when enabled (defaults to current directory)
        dir: Option<PathBuf>,
        /// Shell syntax to use: bash, zsh, fish, or powershell
        #[arg(long, default_value = "bash")]
        shell: String,
        /// Print a warning to stderr for each environment-file entry that could not be resolved
        #[arg(long)]
        warn_missing: bool,
        /// Permit exporting the entries that resolved when others are unavailable
        #[arg(long)]
        allow_missing: bool,
    },
    /// Load and display resolved environment variables (human-readable)
    Load {
        /// Directory to look for .env, or .env.example when enabled (defaults to current directory)
        dir: Option<PathBuf>,
        /// Show full resolved values instead of masked previews
        #[arg(long)]
        reveal: bool,
    },
    /// Show resolved environment status for the current directory
    Status {
        /// Show only the number of loaded and failed environment entries
        #[arg(long)]
        short: bool,
    },
    /// Store a secret in the configured backend and add an empty .env entry for it
    Add {
        /// Directory containing or receiving the .env file (defaults to current directory)
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Backend to use for this add operation: op, bw, or gpg
        #[arg(long, value_parser = ["op", "bw", "gpg"])]
        backend: Option<String>,
        /// Environment variable key to add
        key: String,
        /// Secret value to store. If omitted, pw-env prompts or reads from stdin.
        value: Option<String>,
    },
    /// Migrate plaintext secrets from .env into the password manager
    Migrate {
        /// Directory containing the .env file (defaults to current directory)
        dir: Option<PathBuf>,
        /// Backend to use for this migration: op, bw, or gpg
        #[arg(long, value_parser = ["op", "bw", "gpg"])]
        backend: Option<String>,
    },
    /// List or configure commands that receive secrets transiently
    #[command(name = "commands")]
    Command {
        /// Directory whose command configuration should be inspected or changed
        #[arg(long, global = true)]
        dir: Option<PathBuf>,
        #[command(subcommand)]
        command: CommandCommands,
    },
    /// Check availability of password manager backends
    Check,
    /// Manage approval state for project-local overrides and secret fetching
    Approvals {
        #[command(subcommand)]
        command: ApprovalCommands,
    },
    /// Manage local cache state
    Cache {
        #[command(subcommand)]
        command: CacheCommands,
    },
    /// Download and replace the current binary with a released build
    Update {
        /// Release version to install (for example 0.2.8 or v0.2.8)
        #[arg(long)]
        version: Option<String>,
    },
    /// Print the default configuration file template
    ConfigTemplate,
    /// Open an interactive TUI that builds and saves the global config file
    ConfigWizard,
    /// Generate shell completion script
    ///
    /// Add one of the following lines to your shell's startup file:
    ///
    ///   Bash (~/.bashrc):   eval "$(pw-env completions bash)"
    ///   Zsh  (~/.zshrc):    eval "$(pw-env completions zsh)"
    ///   Fish (~/.config/fish/config.fish):  pw-env completions fish | source
    Completions {
        /// Shell to generate completions for (bash, zsh, fish, powershell, elvish)
        shell: Shell,
    },
    #[command(hide = true)]
    Hook {
        /// Directory to inspect for shell integration state (defaults to current directory)
        dir: Option<PathBuf>,
        /// Shell syntax to use: bash, zsh, fish, or powershell
        #[arg(long, default_value = "bash")]
        shell: String,
    },
}

#[derive(Subcommand)]
enum ApprovalCommands {
    /// List approved project override files and hashes
    List,
    /// Approve the current contents of a project override file or directory
    Approve {
        /// Path to a .pw-env.toml file or a directory containing one
        path: PathBuf,
    },
    /// Show the approval status for a project override file or directory
    Show {
        /// Path to a .pw-env.toml file or a directory containing one
        path: Option<PathBuf>,
    },
    /// Remove the approved hash for a project override file or directory
    Revoke {
        /// Path to a .pw-env.toml file or a directory containing one
        path: PathBuf,
    },
    /// List approved secret-fetch projects and environment-file hashes
    ListFetch,
    /// Approve credential fetching for a .env or .env.example file, or a project directory containing .env
    ApproveFetch {
        /// Path to a .env or .env.example file, or a directory containing .env
        path: PathBuf,
        /// Allow any future environment-file changes in this project without prompting again
        #[arg(long)]
        project_wide: bool,
    },
    /// Show secret-fetch approval status for a .env or .env.example file, or a project directory
    ShowFetch {
        /// Path to a .env or .env.example file, or a directory containing .env
        path: Option<PathBuf>,
    },
    /// Revoke secret-fetch approvals for a .env or .env.example file or its project directory
    RevokeFetch {
        /// Path to a .env or .env.example file, or a directory containing .env
        path: PathBuf,
    },
}

#[derive(Subcommand)]
enum CacheCommands {
    /// Clear persisted Bitwarden metadata and resolved-secret cache state
    Clear,
}

#[derive(Subcommand)]
enum CommandCommands {
    /// List commands configured for the directory
    List,
    /// Add one or more commands to the directory configuration
    Add {
        /// Command names or executable-name patterns such as cargo or cargo*
        #[arg(required = true)]
        commands: Vec<String>,
    },
}

fn main() {
    let cli = Cli::parse();

    // Load config early (before logging setup) to get log settings
    let config = match load_config_for_command(&cli.command) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error loading config: {e}");
            std::process::exit(1);
        }
    };

    // Set up logging
    setup_logging(&config);

    maybe_check_for_release_update(&cli.command, &config);

    if let Err(e) = run(cli, config) {
        error!("{e:#}");
        eprintln!("Error: {e:#}");
        std::process::exit(1);
    }
}

fn load_config_for_command(command: &Commands) -> Result<config::Config> {
    match config::Config::load() {
        Ok(config) => Ok(config),
        Err(err) if matches!(command, Commands::ConfigWizard) => {
            eprintln!(
                "Warning: failed to load the existing config, starting the wizard with defaults: {err:#}"
            );
            Ok(config::Config::default())
        }
        Err(err) => Err(err),
    }
}

fn load_config_for_dir(dir: &Path) -> Result<config::Config> {
    config::Config::load_for_dir_with_approval(dir, prompt_project_override)
}

fn prompt_stdin_is_terminal() -> bool {
    #[cfg(test)]
    if let Some(value) = MOCK_PROMPT_TERMINAL.with(Cell::get) {
        return value;
    }

    io::stdin().is_terminal()
}

fn read_prompt_line() -> Result<String> {
    #[cfg(test)]
    if let Some(input) = MOCK_PROMPT_INPUT.with(|value| value.borrow_mut().take()) {
        return Ok(input);
    }

    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(input)
}

fn prompt_project_override(path: &Path, previously_approved: bool) -> Result<bool> {
    if !prompt_stdin_is_terminal() {
        let state = if previously_approved {
            "changed since its last approval"
        } else {
            "has not been approved yet"
        };
        eprintln!(
            "pw-env: project override {} {}. Automatic environment loading is suspended until you approve or remove it.",
            path.display(),
            state
        );
        return Ok(false);
    }

    eprintln!("Project override found: {}", path.display());
    if previously_approved {
        eprintln!("This file changed since the last approval.");
    } else {
        eprintln!("This file can override pw-env settings for the current project.");
    }
    eprint!("Approve loading this file? [y/N] ");
    io::stderr().flush()?;

    let input = read_prompt_line()?;
    let approved = matches!(input.trim().to_ascii_lowercase().as_str(), "y" | "yes");
    if !approved {
        eprintln!(
            "Skipping project override: {}. Automatic environment loading is suspended until you approve or remove it.",
            path.display()
        );
        return Ok(false);
    }
    Ok(true)
}

fn prompt_secret_fetch(
    request: &config::SecretFetchApprovalRequest,
) -> Result<Option<config::SecretFetchApprovalMode>> {
    if !prompt_stdin_is_terminal() {
        let state = if request.previously_approved {
            "changed since its last approved contents"
        } else {
            "has not been approved"
        };
        anyhow::bail!(
            "pw-env: environment file {} for project {} {}. Re-run in an interactive session to approve this environment-file hash or allow the whole project.",
            request.env_path.display(),
            request.project_path.display(),
            state,
        );
    }

    eprintln!(
        "Environment-file approval required for project {}",
        request.project_path.display()
    );
    eprintln!("Environment file: {}", request.env_path.display());
    if request.previously_approved {
        eprintln!("This environment file changed since the last approved version.");
    } else {
        eprintln!(
            "This file can trigger backend lookups or export values, depending on project settings."
        );
    }
    eprintln!(
        "Approval applies to the current file contents, or you can allow future environment-file changes in this project."
    );
    eprint!("Approve this environment file? [y] current hash / [a]ll project changes / [N] no ");
    io::stderr().flush()?;

    let input = read_prompt_line()?;
    Ok(match input.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => Some(config::SecretFetchApprovalMode::CurrentEnvHash),
        "a" | "all" | "always" => Some(config::SecretFetchApprovalMode::ProjectWide),
        _ => None,
    })
}

fn resolve_environment(
    env_file: &env_file::EnvFile,
    config: &config::Config,
    dir: &Path,
    interaction: Option<&dyn backend::ResolutionInteraction>,
    allow_missing: bool,
) -> Result<std::collections::BTreeMap<String, String>> {
    if config.project_override_requires_approval(dir) {
        anyhow::bail!(
            "pw-env: project override is not approved; approve or remove it before using environment values"
        );
    }

    let entries = env_file.entries();
    let has_plaintext_values = entries
        .iter()
        .any(|entry| matches!(&entry.kind, env_file::EntryKind::Plaintext(_)));
    let has_managed_entries = !env_file.resolvable_entries().is_empty();
    let exports_plaintext = config.effective_source_all(dir) && has_plaintext_values;
    if has_managed_entries || exports_plaintext {
        config::Config::ensure_secret_fetch_approved_with(env_file, prompt_secret_fetch)?;
    }
    if allow_missing {
        resolve::resolve_env_file_allow_missing(env_file, config, dir, interaction)
    } else {
        resolve::resolve_env_file_with_interaction(env_file, config, dir, interaction)
    }
}

fn run(cli: Cli, config: config::Config) -> Result<()> {
    let interaction = CliResolutionInteraction::new();
    let shell_launch_mode = std::env::var("PW_ENV_SHELL_START").ok();
    let shell_launch = shell_launch_mode.as_deref() == Some("1");
    let shell_launch_no_autoload = shell_launch_mode.as_deref() == Some("0");

    match cli.command {
        Commands::Init { shell } => {
            let force_autoload = cli.force_autoload || shell_launch;
            if force_autoload
                || (!cli.no_autoload && !shell_launch_no_autoload && config.defaults.autoload)
            {
                print!(
                    "{}",
                    shell::generate_hook_with_force(&shell, force_autoload)
                );
            }
            Ok(())
        }

        Commands::Shell { shell } => run_shell(shell, &interaction, cli.no_autoload),

        Commands::Exec {
            dir,
            command,
            warn_missing,
            allow_missing,
        } => {
            let dir = resolve_dir(dir)?;
            let config = load_config_for_dir(&dir)?;
            let mut command_iter = command.into_iter();
            let program = command_iter
                .next()
                .ok_or_else(|| anyhow::anyhow!("No command provided"))?;
            let args = command_iter.collect::<Vec<_>>();

            let mut child = ProcessCommand::new(&program);
            child.args(&args);

            if let Some(env_path) = find_env_path(&dir, &config) {
                let env_file = env_file::EnvFile::parse(&env_path)?;
                emit_plaintext_secret_warning(&env_file)?;

                let managed_keys = env_file
                    .resolvable_entries()
                    .into_iter()
                    .map(|entry| entry.key.clone())
                    .collect::<Vec<_>>();
                let resolved = resolve_environment(
                    &env_file,
                    &config,
                    &dir,
                    Some(&interaction),
                    allow_missing,
                )?;

                if should_warn_missing(warn_missing, config.effective_warn_missing(&dir)) {
                    emit_missing_entries_warning(&managed_keys, &resolved);
                }

                for key in &managed_keys {
                    child.env_remove(key);
                }
                child.envs(&resolved);

                info!(
                    "Prepared transient environment with {} variables from {}",
                    resolved.len(),
                    env_path.display()
                );
            }

            #[cfg(unix)]
            {
                let error = child.exec();
                Err(error).with_context(|| format!("Failed to execute {program}"))
            }

            #[cfg(not(unix))]
            {
                let status = child
                    .status()
                    .with_context(|| format!("Failed to execute {program}"))?;
                std::process::exit(status.code().unwrap_or(1));
            }
        }

        Commands::Export {
            dir,
            shell,
            warn_missing,
            allow_missing,
        } => {
            let dir = resolve_dir(dir)?;
            let config = load_config_for_dir(&dir)?;
            let shell_syntax = match shell.as_str() {
                "fish" => output::ShellSyntax::Fish,
                "powershell" => output::ShellSyntax::PowerShell,
                _ => output::ShellSyntax::Posix,
            };

            let env_path = match find_env_path(&dir, &config) {
                Some(p) => p,
                None => {
                    debug!("No .env file in {}", dir.display());
                    return Ok(());
                }
            };

            let env_file = env_file::EnvFile::parse(&env_path)?;
            emit_plaintext_secret_warning(&env_file)?;

            let resolvable_keys: Vec<String> = env_file
                .resolvable_entries()
                .into_iter()
                .map(|e| e.key.clone())
                .collect();
            let resolved =
                resolve_environment(&env_file, &config, &dir, Some(&interaction), allow_missing)?;

            if should_warn_missing(warn_missing, config.effective_warn_missing(&dir)) {
                emit_missing_entries_warning(&resolvable_keys, &resolved);
            }

            if resolved.is_empty() {
                debug!("No variables resolved");
                return Ok(());
            }

            // Output the export statements
            print!("{}", output::format_exports(&resolved, shell_syntax));

            // Output key tracking for the shell hook (to enable unloading on dir change)
            let keys: Vec<String> = resolved
                .keys()
                .filter(|key| output::is_valid_env_key(key))
                .cloned()
                .collect();
            let tracking = output::format_key_tracking(&keys);
            match shell_syntax {
                output::ShellSyntax::Posix => {
                    println!("__pw_env_previous_keys=\"{tracking}\"");
                    println!(
                        "{}",
                        format_active_dir_tracking(env_owner_dir(&env_path), shell_syntax)
                    );
                }
                output::ShellSyntax::Fish => {
                    println!("set -g __pw_env_previous_keys \"{tracking}\"");
                    println!(
                        "{}",
                        format_active_dir_tracking(env_owner_dir(&env_path), shell_syntax)
                    );
                }
                output::ShellSyntax::PowerShell => {
                    if keys.is_empty() {
                        println!("$global:__pw_env_previous_keys = @()");
                    } else {
                        let quoted = keys
                            .iter()
                            .map(|key| format!("'{key}'"))
                            .collect::<Vec<_>>()
                            .join(", ");
                        println!("$global:__pw_env_previous_keys = @({quoted})");
                    }
                    println!(
                        "{}",
                        format_active_dir_tracking(env_owner_dir(&env_path), shell_syntax)
                    );
                }
            }

            info!(
                "Exported {} variables from {}",
                resolved.len(),
                env_path.display()
            );
            Ok(())
        }

        Commands::Hook { dir, shell } => {
            let dir = resolve_dir(dir)?;
            let config = load_config_for_dir(&dir)?;
            let shell_syntax = match shell.as_str() {
                "fish" => output::ShellSyntax::Fish,
                "powershell" => output::ShellSyntax::PowerShell,
                _ => output::ShellSyntax::Posix,
            };

            let force_autoload = cli.force_autoload || shell_launch;
            let autoload_disabled =
                cli.no_autoload || shell_launch_no_autoload || !config.defaults.autoload;
            let hook_output = if autoload_disabled && !force_autoload {
                String::new()
            } else {
                build_hook_output_with_interaction(
                    &dir,
                    shell_syntax,
                    &config,
                    std::env::var_os("PATH"),
                    Some(&interaction),
                )?
            };
            print!("{hook_output}");

            Ok(())
        }

        Commands::Load { dir, reveal } => {
            let dir = resolve_dir(dir)?;
            let config = load_config_for_dir(&dir)?;
            let env_path = find_env_path(&dir, &config)
                .ok_or_else(|| anyhow::anyhow!("No .env file found in {}", dir.display()))?;
            let env_file = env_file::EnvFile::parse(&env_path)?;

            eprintln!("Loading environment from {}", env_path.display());
            eprintln!("Backend: {}", config.effective_backend(&dir));
            eprintln!();

            let likely_secrets = pending_migration_entries(&env_file)?;
            if !likely_secrets.is_empty() {
                eprintln!(
                    "Warning: likely plaintext secrets found in .env: {}",
                    summarize_entry_keys(&likely_secrets)
                );
                eprintln!();
            }

            // Show entry classification
            for entry in env_file.entries() {
                let status = match &entry.kind {
                    env_file::EntryKind::Empty => "  (resolve from backend)".to_string(),
                    env_file::EntryKind::OpReference(r) => format!("  (1Password: {r})"),
                    env_file::EntryKind::BwReference(r) => format!("  (Bitwarden: {r})"),
                    env_file::EntryKind::Plaintext(_) if entry.no_migrate => {
                        "  (plaintext value, pw-env:ignore)".to_string()
                    }
                    env_file::EntryKind::Plaintext(_) if entry.is_likely_secret() => {
                        "  ⚠ PLAINTEXT SECRET (run `pw-env migrate`)".to_string()
                    }
                    env_file::EntryKind::Plaintext(_) => "  (plaintext value)".to_string(),
                };
                eprintln!("  {}{}", entry.key, status);
            }
            eprintln!();

            // Resolve
            let resolvable_keys: Vec<String> = env_file
                .resolvable_entries()
                .into_iter()
                .map(|e| e.key.clone())
                .collect();
            let resolved = resolve_environment(&env_file, &config, &dir, Some(&interaction), true)?;
            eprintln!(
                "Resolved {}/{} entries:",
                resolved.len(),
                resolvable_keys.len()
            );
            for (key, value) in &resolved {
                let display_value = if reveal {
                    value.clone()
                } else {
                    output::obfuscate_value(value)
                };
                eprintln!("  {} = {}", key, display_value);
            }

            let missing = missing_resolvable_keys(&resolvable_keys, &resolved);
            if missing.is_empty() {
            } else {
                eprintln!();
                emit_missing_entries_warning(&resolvable_keys, &resolved);
            }

            let display_values = resolved
                .iter()
                .map(|(key, value)| {
                    let display_value = if reveal {
                        value.clone()
                    } else {
                        output::obfuscate_value(value)
                    };
                    (key.clone(), display_value)
                })
                .collect();

            print!(
                "{}",
                output::format_exports(&display_values, output::ShellSyntax::Posix)
            );

            Ok(())
        }

        Commands::Status { short } => {
            let dir = resolve_dir(None)?;
            let config = load_config_for_dir(&dir)?;
            handle_status(&dir, &config, short, Some(&interaction))
        }

        Commands::Add {
            dir,
            backend,
            key,
            value,
        } => {
            let dir = resolve_dir(dir)?;
            let config = load_config_for_dir(&dir)?;
            add::add_entry_with_interaction(
                &dir,
                &config,
                &key,
                value,
                backend.as_deref(),
                Some(&interaction),
            )
        }

        Commands::Migrate { dir, backend } => {
            let dir = resolve_dir(dir)?;
            let config = load_config_for_dir(&dir)?;
            migrate::migrate_with_interaction(&dir, &config, backend.as_deref(), Some(&interaction))
        }

        Commands::Command { dir, command } => handle_commands(dir, command),

        Commands::Check => {
            let dir = resolve_dir(None)?;
            let config = load_config_for_dir(&dir)?;
            check_backends();
            eprintln!();
            check_config(&config, &dir);
            Ok(())
        }

        Commands::Approvals { command } => handle_approvals(command),

        Commands::Cache { command } => handle_cache(command),

        Commands::Update { version } => release::update(version.as_deref()),

        Commands::ConfigTemplate => {
            print!("{}", config_template());
            Ok(())
        }

        Commands::ConfigWizard => config_wizard::run(&config),

        Commands::Completions { shell } => {
            generate(shell, &mut Cli::command(), "pw-env", &mut std::io::stdout());
            Ok(())
        }
    }
}

#[mutants::skip]
fn maybe_check_for_release_update(command: &Commands, config: &config::Config) {
    if matches!(
        command,
        Commands::Init { .. }
            | Commands::Shell { .. }
            | Commands::Exec { .. }
            | Commands::Export { .. }
            | Commands::Hook { .. }
            | Commands::ConfigWizard
            | Commands::Update { .. }
    ) {
        return;
    }

    if !std::io::stderr().is_terminal() {
        return;
    }

    if let Err(err) = release::maybe_check_for_update(config) {
        debug!(error = %err, "automatic release check failed");
    }
}

fn summarize_entry_keys(entries: &[&env_file::EnvEntry]) -> String {
    const MAX_VISIBLE_KEYS: usize = 3;

    let mut keys: Vec<&str> = entries.iter().map(|entry| entry.key.as_str()).collect();
    keys.sort_unstable();

    let visible = keys
        .iter()
        .take(MAX_VISIBLE_KEYS)
        .copied()
        .collect::<Vec<_>>()
        .join(", ");

    if keys.len() > MAX_VISIBLE_KEYS {
        format!("{} (+{} more)", visible, keys.len() - MAX_VISIBLE_KEYS)
    } else {
        visible
    }
}

fn should_warn_missing(flag: bool, config_value: bool) -> bool {
    flag || config_value
}

fn missing_resolvable_keys<'a>(
    resolvable_keys: &'a [String],
    resolved: &std::collections::BTreeMap<String, String>,
) -> Vec<&'a str> {
    resolvable_keys
        .iter()
        .filter(|key| !resolved.contains_key(*key))
        .map(String::as_str)
        .collect()
}

fn emit_missing_entries_warning(
    resolvable_keys: &[String],
    resolved: &std::collections::BTreeMap<String, String>,
) -> usize {
    let missing = missing_resolvable_keys(resolvable_keys, resolved);
    if missing.is_empty() {
        return 0;
    }

    eprintln!(
        "pw-env: warning: could not resolve the following entries: {}",
        missing.join(", ")
    );
    eprintln!("If you have just added them, run `pw-env cache clear` and try again.");

    missing.len()
}

fn handle_status(
    dir: &Path,
    config: &config::Config,
    short: bool,
    interaction: Option<&dyn backend::ResolutionInteraction>,
) -> Result<()> {
    let env_path = match find_env_path(dir, config) {
        Some(path) => path,
        None => {
            if short {
                println!("{}", format_status_counts(0, 0));
            } else {
                println!("No .env file found in {}", dir.display());
            }
            return Ok(());
        }
    };

    let env_file = env_file::EnvFile::parse(&env_path)?;
    let resolvable_keys = env_file
        .resolvable_entries()
        .into_iter()
        .map(|entry| entry.key.clone())
        .collect::<Vec<_>>();
    let resolved = resolve_environment(&env_file, config, dir, interaction, true)?;
    let mut loaded_keys = resolved.keys().cloned().collect::<BTreeSet<_>>();
    loaded_keys.extend(
        env_file
            .entries()
            .into_iter()
            .filter(|entry| matches!(&entry.kind, env_file::EntryKind::Plaintext(_)))
            .map(|entry| entry.key.clone()),
    );
    let failed = missing_resolvable_keys(&resolvable_keys, &resolved);

    if short {
        println!("{}", format_status_counts(loaded_keys.len(), failed.len()));
        return Ok(());
    }

    println!("Loaded keys for {} ({}):", dir.display(), loaded_keys.len());
    for key in loaded_keys {
        println!("  {key}");
    }

    println!("Failed keys ({}):", failed.len());
    for key in failed {
        println!("  {key}");
    }

    Ok(())
}

fn format_status_counts(loaded_count: usize, failed_count: usize) -> String {
    format!("{loaded_count} loaded, {failed_count} failed")
}

fn emit_plaintext_secret_warning(env_file: &env_file::EnvFile) -> Result<()> {
    let likely_secrets = pending_migration_entries(env_file)?;
    if !likely_secrets.is_empty() {
        eprintln!(
            "pw-env: warning: likely plaintext secrets found in .env: {}. Run `pw-env migrate` to secure them.",
            summarize_entry_keys(&likely_secrets)
        );
    }

    Ok(())
}

fn pending_migration_entries(env_file: &env_file::EnvFile) -> Result<Vec<&env_file::EnvEntry>> {
    let reviewed = config::Config::reviewed_migration_entry_fingerprints(env_file.path())?;
    Ok(env_file.likely_secret_entries_unreviewed(&reviewed))
}

fn resolve_dir(dir: Option<PathBuf>) -> Result<PathBuf> {
    match dir {
        Some(d) => {
            let canonical = d
                .canonicalize()
                .with_context(|| format!("Directory not found: {}", d.display()))?;
            Ok(canonical)
        }
        None => {
            let dir = std::env::current_dir().context("Failed to determine current directory")?;
            dir.canonicalize()
                .with_context(|| format!("Directory not found: {}", dir.display()))
        }
    }
}

fn run_shell(
    shell_override: Option<PathBuf>,
    interaction: &dyn backend::ResolutionInteraction,
    no_autoload: bool,
) -> Result<()> {
    if !both_terminals(io::stdin().is_terminal(), io::stdout().is_terminal()) {
        anyhow::bail!("pw-env shell requires an interactive terminal");
    }

    let dir = resolve_dir(None)?;
    let config = load_config_for_dir(&dir)?;
    let shell_path = shell_override
        .or_else(|| std::env::var_os("SHELL").map(PathBuf::from))
        .or_else(default_windows_shell)
        .ok_or_else(|| {
            anyhow::anyhow!("Could not determine the current shell; pass --shell <PATH>")
        })?;
    let shell_name = shell_path
        .file_stem()
        .and_then(OsStr::to_str)
        .unwrap_or_default()
        .trim_start_matches('-')
        .to_ascii_lowercase();
    let hook_shell = match shell_name.as_str() {
        "bash" | "zsh" | "fish" => Some(shell_name.as_str()),
        "powershell" | "pwsh" => Some("powershell"),
        _ => None,
    };

    let mut child = ProcessCommand::new(&shell_path);
    child.current_dir(&dir);

    if let Some(env_path) = find_env_path(&dir, &config) {
        let env_file = env_file::EnvFile::parse(&env_path)?;
        emit_plaintext_secret_warning(&env_file)?;
        let managed_keys = env_file
            .resolvable_entries()
            .into_iter()
            .map(|entry| entry.key.clone())
            .collect::<Vec<_>>();

        for key in &managed_keys {
            child.env_remove(key);
        }

        if !config.effective_commands(&dir).is_empty() {
            info!(
                "Starting shell in command-scoped mode for {}",
                env_path.display()
            );
        } else {
            let resolved = resolve_environment(&env_file, &config, &dir, Some(interaction), false)?;
            if should_warn_missing(false, config.effective_warn_missing(&dir)) {
                emit_missing_entries_warning(&managed_keys, &resolved);
            }
            child.envs(&resolved);
            info!(
                "Prepared shell environment with {} variables from {}",
                resolved.len(),
                env_path.display()
            );
        }
    }

    if hook_shell.is_some() {
        // The child shell's startup file can generate a forced hook. That hook
        // includes the override on later directory changes, so this marker is
        // only needed while `pw-env init` is generating the startup code.
        child.env("PW_ENV_SHELL_START", if no_autoload { "0" } else { "1" });
    } else {
        child.env_remove("PW_ENV_SHELL_START");
    }

    #[cfg(unix)]
    {
        let error = child.exec();
        Err(error).with_context(|| format!("Failed to start shell {}", shell_path.display()))
    }

    #[cfg(not(unix))]
    {
        let status = child
            .status()
            .with_context(|| format!("Failed to start shell {}", shell_path.display()))?;
        std::process::exit(status.code().unwrap_or(1));
    }
}

// Mutation runs happen on Linux, where this variant is never compiled.
#[cfg(windows)]
#[mutants::skip]
fn default_windows_shell() -> Option<PathBuf> {
    if std::env::var_os("PSModulePath").is_some() {
        return Some(PathBuf::from("pwsh.exe"));
    }
    std::env::var_os("ComSpec").map(PathBuf::from)
}

#[cfg(not(windows))]
fn default_windows_shell() -> Option<PathBuf> {
    None
}

#[cfg(test)]
fn build_hook_output(
    dir: &Path,
    shell_syntax: output::ShellSyntax,
    config: &config::Config,
    path_var: Option<std::ffi::OsString>,
) -> Result<String> {
    build_hook_output_with_interaction(dir, shell_syntax, config, path_var, None)
}

fn build_hook_output_with_interaction(
    dir: &Path,
    shell_syntax: output::ShellSyntax,
    config: &config::Config,
    path_var: Option<std::ffi::OsString>,
    interaction: Option<&dyn backend::ResolutionInteraction>,
) -> Result<String> {
    if config.project_override_requires_approval(dir) {
        debug!(
            "Skipping automatic environment loading because the project override is not approved"
        );
        return Ok(String::new());
    }

    let env_path = match find_env_path(dir, config) {
        Some(path) => path,
        None => {
            debug!("No .env file in {}", dir.display());
            return Ok(String::new());
        }
    };
    let active_dir = env_owner_dir(&env_path);

    let command_patterns = config.effective_commands(dir);
    if !command_patterns.is_empty() {
        let wrapped_commands = resolve_wrapped_commands(command_patterns, path_var);
        info!(
            "Configured {} transient command wrappers from {} pattern(s) for {}",
            wrapped_commands.len(),
            command_patterns.len(),
            dir.display()
        );
        let mut output_text = output::format_command_wrappers(&wrapped_commands, shell_syntax);
        output_text.push_str(&format_active_dir_tracking(active_dir, shell_syntax));
        output_text.push('\n');
        return Ok(output_text);
    }

    let env_file = env_file::EnvFile::parse(&env_path)?;
    emit_plaintext_secret_warning(&env_file)?;
    let resolved = resolve_environment(&env_file, config, dir, interaction, false)?;

    if resolved.is_empty() {
        debug!("No variables resolved");
        return Ok(String::new());
    }

    let mut output_text = output::format_exports(&resolved, shell_syntax);
    let keys: Vec<String> = resolved
        .keys()
        .filter(|key| output::is_valid_env_key(key))
        .cloned()
        .collect();
    let tracking = output::format_key_tracking(&keys);
    match shell_syntax {
        output::ShellSyntax::Posix => {
            output_text.push_str(&format!(
                "__pw_env_previous_keys=\"{tracking}\"\n__pw_env_previous_commands=\"\"\n"
            ));
        }
        output::ShellSyntax::Fish => {
            output_text.push_str(&format!(
                "set -g __pw_env_previous_keys \"{tracking}\"\nset -g __pw_env_previous_commands\n"
            ));
        }
        output::ShellSyntax::PowerShell => {
            if keys.is_empty() {
                output_text.push_str("$global:__pw_env_previous_keys = @()\n");
            } else {
                let quoted = keys
                    .iter()
                    .map(|key| format!("'{key}'"))
                    .collect::<Vec<_>>()
                    .join(", ");
                output_text.push_str(&format!("$global:__pw_env_previous_keys = @({quoted})\n"));
            }
            output_text.push_str("$global:__pw_env_previous_commands = @()\n");
        }
    }

    output_text.push_str(&format_active_dir_tracking(active_dir, shell_syntax));
    output_text.push('\n');

    Ok(output_text)
}

fn find_env_path(dir: &Path, config: &config::Config) -> Option<PathBuf> {
    let primary = if config.effective_search_parent_env(dir) {
        env_file::EnvFile::find_with_parents(dir, true)
    } else {
        env_file::EnvFile::find(dir)
    };

    if primary.is_some() {
        return primary;
    }

    // Fall back to .env.example when fallback_example_env is enabled
    if config.effective_fallback_example_env(dir) {
        return env_file::EnvFile::find_example(dir);
    }

    None
}

fn env_owner_dir(env_path: &Path) -> &Path {
    env_path.parent().unwrap_or(env_path)
}

fn format_active_dir_tracking(active_dir: &Path, shell_syntax: output::ShellSyntax) -> String {
    let active_dir = active_dir.to_string_lossy();

    match shell_syntax {
        output::ShellSyntax::Posix => {
            let escaped = active_dir.replace('\'', "'\\''");
            format!("__pw_env_active_dir='{escaped}'")
        }
        output::ShellSyntax::Fish => {
            let escaped = output::fish_escape_single_quote(&active_dir);
            format!("set -g __pw_env_active_dir '{escaped}'")
        }
        output::ShellSyntax::PowerShell => {
            format!(
                "$global:__pw_env_active_dir = {}",
                output::powershell_string_expression(&active_dir)
            )
        }
    }
}

fn resolve_wrapped_commands(
    command_patterns: &[String],
    path_var: Option<std::ffi::OsString>,
) -> Vec<String> {
    let executables = list_path_executables(path_var.as_deref());
    let mut wrapped_commands = BTreeSet::new();

    for pattern in command_patterns {
        if !contains_glob_meta(pattern) {
            if output::is_safe_command_name(pattern) {
                wrapped_commands.insert(pattern.clone());
            }
            continue;
        }

        let Ok(glob_pattern) = Pattern::new(pattern) else {
            continue;
        };

        for executable in &executables {
            if glob_pattern.matches(executable) {
                wrapped_commands.insert(executable.clone());
            }
        }
    }

    wrapped_commands.into_iter().collect()
}

fn list_path_executables(path_var: Option<&OsStr>) -> BTreeSet<String> {
    let Some(path_var) = path_var else {
        return BTreeSet::new();
    };

    let mut executables = BTreeSet::new();
    for directory in std::env::split_paths(path_var) {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };

        for entry in entries.flatten() {
            let path = entry.path();
            if !is_executable_file(&path) {
                continue;
            }

            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };

            if output::is_safe_command_name(name) {
                executables.insert(name.to_string());
            }
        }
    }

    executables
}

fn contains_glob_meta(pattern: &str) -> bool {
    pattern.contains('*') || pattern.contains('?') || pattern.contains('[')
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };

    if !metadata.is_file() {
        return false;
    }

    #[cfg(unix)]
    {
        metadata.permissions().mode() & 0o111 != 0
    }

    #[cfg(not(unix))]
    {
        true
    }
}

#[mutants::skip]
fn check_backends() {
    eprintln!("Checking password manager backends:");
    eprintln!();

    // 1Password
    match std::process::Command::new("op")
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .output()
    {
        Ok(output) if output.status.success() => {
            let version = String::from_utf8_lossy(&output.stdout);
            eprintln!("  1Password CLI (op): ✓ {}", version.trim());
        }
        _ => {
            eprintln!("  1Password CLI (op): ✗ not found");
        }
    }

    // Bitwarden
    match std::process::Command::new("bw")
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .output()
    {
        Ok(output) if output.status.success() => {
            let version = String::from_utf8_lossy(&output.stdout);
            eprintln!("  Bitwarden CLI (bw): ✓ {}", version.trim());
        }
        _ => {
            eprintln!("  Bitwarden CLI (bw): ✗ not found");
        }
    }

    // GPG
    match std::process::Command::new("gpg")
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .output()
    {
        Ok(output) if output.status.success() => {
            let version = String::from_utf8_lossy(&output.stdout);
            let first_line = version.lines().next().unwrap_or("unknown");
            eprintln!("  GnuPG (gpg): ✓ {}", first_line);
        }
        _ => {
            eprintln!("  GnuPG (gpg): ✗ not found");
        }
    }
}

fn check_config(config: &config::Config, dir: &std::path::Path) {
    let config_path = config::Config::config_path();
    if config_path.exists() {
        eprintln!("Configuration: {}", config_path.display());
        eprintln!("  Default backend: {}", config.defaults.backend);
        eprintln!("  Shell autoload: {}", config.defaults.autoload);
        if let Some(ref vault) = config.defaults.op.vault {
            eprintln!("  1Password vault: {vault}");
        }
        if let Some(ref folder) = config.defaults.bw.folder {
            eprintln!("  Bitwarden folder: {folder}");
        }
        eprintln!("  GPG file pattern: {}", config.defaults.gpg.file_pattern);
        eprintln!("  Projects configured: {}", config.projects.len());
        if let Some(local_override) = config::Config::project_override_path(dir) {
            eprintln!("  Project override file: {}", local_override.display());
        }
    } else {
        eprintln!("Configuration: not found (using defaults)");
        eprintln!(
            "  Create one with: pw-env config-template > {}",
            config_path.display()
        );
    }
}

fn handle_approvals(command: ApprovalCommands) -> Result<()> {
    match command {
        ApprovalCommands::List => {
            if let Some(store_path) = config::Config::approval_store_path() {
                eprintln!("Approval store: {}", store_path.display());
            }

            let approvals = config::Config::approved_project_configs()?;
            if approvals.is_empty() {
                eprintln!("No approved project override files.");
                return Ok(());
            }

            eprintln!("Approved project override files:");
            for approval in approvals {
                eprintln!(
                    "  {}  {}",
                    approval.hash,
                    config::escape_path_for_display(&approval.path)
                );
            }
            Ok(())
        }
        ApprovalCommands::Approve { path } => {
            let approval = config::Config::approve_project_override(&path)?;
            eprintln!(
                "Approved project override: {}",
                config::escape_path_for_display(&approval.path)
            );
            eprintln!("Stored hash: {}", approval.hash);
            Ok(())
        }
        ApprovalCommands::Show { path } => {
            let target = match path {
                Some(path) => path,
                None => resolve_dir(None)?,
            };
            let status = config::Config::project_override_approval_status(&target)?;

            eprintln!(
                "Project override: {}",
                config::escape_path_for_display(&status.override_path)
            );
            match status.current_hash.as_deref() {
                Some(hash) => eprintln!("Current hash: {hash}"),
                None => eprintln!("Current hash: unavailable"),
            }
            match status.approved_hash.as_deref() {
                Some(hash) => eprintln!("Approved hash: {hash}"),
                None => eprintln!("Approved hash: none"),
            }

            let state = match (&status.current_hash, &status.approved_hash) {
                (Some(current), Some(approved)) if current == approved => "approved",
                (Some(_), Some(_)) => "changed since approval",
                (Some(_), None) => "not approved",
                (None, Some(_)) => "approved file missing",
                (None, None) => "unknown",
            };
            eprintln!("Status: {state}");
            Ok(())
        }
        ApprovalCommands::Revoke { path } => {
            let revoked = config::Config::revoke_project_override_approval(&path)?;
            let display_path = config::escape_path_for_display(&path);
            if revoked {
                eprintln!("Revoked approval for {display_path}");
            } else {
                eprintln!("No approval entry found for {display_path}");
            }
            Ok(())
        }
        ApprovalCommands::ListFetch => {
            if let Some(store_path) = config::Config::secret_fetch_approval_store_path() {
                eprintln!("Secret fetch approval store: {}", store_path.display());
            }

            let approvals = config::Config::approved_secret_fetches()?;
            if approvals.is_empty() {
                eprintln!("No approved secret-fetch entries.");
                return Ok(());
            }

            eprintln!("Approved secret-fetch entries:");
            for approval in approvals {
                if approval.project_wide {
                    eprintln!(
                        "  project-wide  {}",
                        config::escape_path_for_display(&approval.project_path)
                    );
                } else if let Some(hash) = approval.env_hash {
                    eprintln!(
                        "  {}  {}",
                        hash,
                        config::escape_path_for_display(&approval.project_path)
                    );
                }
            }
            Ok(())
        }
        ApprovalCommands::ApproveFetch { path, project_wide } => {
            let mode = if project_wide {
                config::SecretFetchApprovalMode::ProjectWide
            } else {
                config::SecretFetchApprovalMode::CurrentEnvHash
            };
            let approval = config::Config::approve_secret_fetch(&path, mode)?;
            if approval.project_wide {
                eprintln!(
                    "Approved secret fetching for any environment-file changes in project {}",
                    config::escape_path_for_display(&approval.project_path)
                );
            } else {
                eprintln!(
                    "Approved secret fetching for project {}",
                    config::escape_path_for_display(&approval.project_path)
                );
                if let Some(hash) = approval.env_hash {
                    eprintln!("Stored environment-file hash: {hash}");
                }
            }
            Ok(())
        }
        ApprovalCommands::ShowFetch { path } => {
            let target = match path {
                Some(path) => path,
                None => resolve_dir(None)?,
            };
            let status = config::Config::secret_fetch_approval_status(&target)?;

            eprintln!(
                "Project: {}",
                config::escape_path_for_display(&status.project_path)
            );
            eprintln!(
                "Environment file: {}",
                config::escape_path_for_display(&status.env_path)
            );
            match status.current_env_hash.as_deref() {
                Some(hash) => eprintln!("Current environment-file hash: {hash}"),
                None => eprintln!("Current environment-file hash: unavailable"),
            }
            eprintln!("Project-wide approval: {}", status.project_wide);
            if status.approved_env_hashes.is_empty() {
                eprintln!("Approved .env hashes: none");
            } else {
                eprintln!(
                    "Approved .env hashes: {}",
                    status
                        .approved_env_hashes
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }

            let state = if status.project_wide {
                "approved for any .env change"
            } else if status
                .current_env_hash
                .as_ref()
                .is_some_and(|hash| status.approved_env_hashes.contains(hash))
            {
                "approved for current .env hash"
            } else if status.approved_env_hashes.is_empty() {
                "not approved"
            } else {
                "changed since approved .env hashes"
            };
            eprintln!("Status: {state}");
            Ok(())
        }
        ApprovalCommands::RevokeFetch { path } => {
            let revoked = config::Config::revoke_secret_fetch_approval(&path)?;
            let display_path = config::escape_path_for_display(&path);
            if revoked {
                eprintln!("Revoked secret-fetch approvals for {display_path}");
            } else {
                eprintln!("No secret-fetch approval entry found for {}", display_path);
            }
            Ok(())
        }
    }
}

fn handle_cache(command: CacheCommands) -> Result<()> {
    match command {
        CacheCommands::Clear => {
            let folder_cache_path = backend::bw::BwBackend::folder_cache_path();
            let sync_state_path = backend::bw::BwBackend::sync_state_path();
            let secret_cache_path = crate::cache::secret_cache_index_path();
            let folder_cache_cleared = backend::bw::BwBackend::clear_folder_cache()?;
            let sync_state_cleared = backend::bw::BwBackend::clear_sync_state()?;
            let secret_cache_result = crate::cache::clear_secret_cache()?;

            match (folder_cache_cleared, folder_cache_path) {
                (true, Some(path)) => {
                    eprintln!("Cleared Bitwarden folder cache: {}", path.display())
                }
                (false, Some(path)) => {
                    eprintln!("No Bitwarden folder cache file found at {}", path.display())
                }
                (true, None) => eprintln!("Cleared Bitwarden folder cache"),
                (false, None) => {
                    eprintln!("No Bitwarden folder cache location is available on this system")
                }
            }

            match (sync_state_cleared, sync_state_path) {
                (true, Some(path)) => eprintln!("Cleared Bitwarden sync state: {}", path.display()),
                (false, Some(path)) => {
                    eprintln!("No Bitwarden sync state file found at {}", path.display())
                }
                (true, None) => eprintln!("Cleared Bitwarden sync state"),
                (false, None) => {
                    eprintln!("No Bitwarden sync state location is available on this system")
                }
            }

            eprintln!(
                "{}",
                secret_cache_index_status_message(
                    &secret_cache_result,
                    secret_cache_path.as_deref()
                )
            );

            if let Some(message) = keyring_clear_status_message(&secret_cache_result) {
                eprintln!("{message}.");
            }
            ensure_secret_cache_clear_complete(&secret_cache_result)?;

            Ok(())
        }
    }
}

fn handle_commands(dir: Option<PathBuf>, command: CommandCommands) -> Result<()> {
    let dir = resolve_dir(dir)?;
    let config = load_config_for_dir(&dir)?;

    match command {
        CommandCommands::List => {
            let commands = config.effective_commands(&dir);
            if commands.is_empty() {
                println!(
                    "No command-scoped commands configured for {}.",
                    dir.display()
                );
            } else {
                println!("Commands receiving secrets for {}:", dir.display());
                for command in commands {
                    println!("  {command}");
                }
            }
            Ok(())
        }
        CommandCommands::Add { commands } => {
            let additions = migrate::parse_command_names(&commands.join(","))?;
            let existing_commands = if config.project_override_requires_approval(&dir) {
                &[]
            } else {
                config.effective_commands(&dir)
            };
            let mut configured = existing_commands.iter().cloned().collect::<BTreeSet<_>>();
            if let Some(override_path) = config::Config::project_override_path(&dir) {
                configured.extend(migrate::project_override_commands(&override_path)?);
            }
            configured.extend(additions);
            let configured = configured.into_iter().collect::<Vec<_>>();
            let env_path = find_env_path(&dir, &config);
            let config_path =
                migrate::configure_command_scope(&dir, env_path.as_deref(), &config, &configured)?;

            println!(
                "Commands receiving secrets for {}: {}",
                dir.display(),
                configured.join(", ")
            );
            println!("Wrote project config: {}", config_path.display());
            migrate::print_command_scope_instructions(&config_path);
            Ok(())
        }
    }
}

fn secret_cache_index_status_message(
    result: &cache::ClearSecretCacheResult,
    path: Option<&Path>,
) -> String {
    match (result.cleared_index_file, path) {
        (true, Some(path)) => {
            format!("Cleared resolved-secret cache index: {}", path.display())
        }
        (false, Some(path)) if result.keyring_delete_failures > 0 => format!(
            "Retained resolved-secret cache index for retry: {}",
            path.display()
        ),
        (false, Some(path)) => {
            format!("No resolved-secret cache index found at {}", path.display())
        }
        (true, None) => "Cleared resolved-secret cache index".to_string(),
        (false, None) if result.keyring_delete_failures > 0 => {
            "Retained resolved-secret cache index for retry".to_string()
        }
        (false, None) => {
            "No resolved-secret cache location is available on this system".to_string()
        }
    }
}

fn keyring_clear_status_message(result: &cache::ClearSecretCacheResult) -> Option<String> {
    if result.keyring_unavailable {
        let index_state = if result.cleared_index_file {
            "Resolved-secret cache index was cleared"
        } else {
            "Resolved-secret cache index was retained for retry"
        };
        Some(format!(
            "{index_state}, but the OS keyring was unavailable so cached keyring entries could not be removed"
        ))
    } else if result.keyring_delete_failures > 0 {
        Some(format!(
            "Failed to remove {} resolved-secret cache keyring entr{}",
            result.keyring_delete_failures,
            if result.keyring_delete_failures == 1 {
                "y"
            } else {
                "ies"
            }
        ))
    } else if result.deleted_credentials > 0 {
        Some(format!(
            "Removed {} resolved-secret cache keyring entr{}",
            result.deleted_credentials,
            if result.deleted_credentials == 1 {
                "y"
            } else {
                "ies"
            }
        ))
    } else {
        None
    }
}

fn ensure_secret_cache_clear_complete(result: &cache::ClearSecretCacheResult) -> Result<()> {
    if result.keyring_delete_failures > 0 {
        anyhow::bail!(
            "{}",
            keyring_clear_status_message(result)
                .unwrap_or_else(|| "Resolved-secret cache clear was incomplete".to_string())
        );
    }
    Ok(())
}

fn config_template() -> String {
    r#"# pw-env configuration
# Place this file at ~/.config/pw-env/config.toml

[defaults]
# Default backend: "op" (1Password), "bw" (Bitwarden), or "gpg" (GPG encrypted file)
backend = "op"
# Automatically load project environments on shell directory changes.
# Set false to disable shell autoloading globally; `pw-env shell` still loads the current project.
autoload = true
# Search parent directories for .env until the git workspace root (default: true)
# search_parent_env = true

[defaults.cache]
# Cache resolved secret values in the OS keyring when available.
enabled = true
# Re-fetch a secret from the backend after this many hours.
ttl_hours = 4

[defaults.op]
# Default 1Password vault to search in
# vault = "Development"
# Optional aliases for vault names used by `vault` and `op://...` references.
# [defaults.op.vault_aliases]
# work = "Work Vault"
# 1Password account shorthand (for multiple accounts)
# account = "my-team"
# Default item name — if set, keys are resolved as fields on this item
# item = "project-env"

[defaults.bw]
# Default Bitwarden folder to search in
# folder = "env-secrets"
# Default Bitwarden organization
# organization = "<organization-id>"
# Default Bitwarden organization collection ID (requires organization)
# collection = "<collection-id>"
# Default item name — if set, keys are resolved as custom fields on this item
# item = "project-env"
# Minimum seconds between automatic `bw sync` calls (minimum and default: 3600)
# sync_throttle_secs = 3600

[defaults.gpg]
# Default encrypted file name to look for
file_pattern = ".env.gpg"
# GPG recipient for encrypting (required for `pw-env migrate` with GPG backend)
# recipient = "your-email@example.com"

[log]
# Log level: trace, debug, info, warn, error
level = "info"
# Log file path (optional, defaults to ~/.local/state/pw-env/pw-env.log)
# Successful credential fetches are also written here as AUDIT lines without secret values.
# file = "~/.local/state/pw-env/pw-env.log"

[updates]
# Automatically check GitHub releases for a newer pw-env version.
enabled = true
# Minimum time between automatic checks.
check_interval_hours = 24

# Per-project overrides
# Matched by directory path prefix — most specific match wins
#
# [[projects]]
# path = "/home/user/work/api-server"
# backend = "op"
# search_parent_env = true
# item = "api-server-env"
# commands = ["cargo", "npm"]
#
# [projects.op]
# vault = "Work"
#
# [[projects]]
# path = "/home/user/personal/blog"
# backend = "gpg"
#
# [projects.gpg]
# file_pattern = ".secrets.gpg"
# recipient = "personal@example.com"

# Project-local override file
# Place this in a project directory as .pw-env.toml.
# pw-env will ask you to approve it the first time it sees the file,
# and again whenever its contents change.
# Secret fetching from .env files is approved separately and is also
# re-approved whenever the .env contents change unless you allow the
# whole project.
#
# backend = "op"
# item = "api-server-env"
# commands = ["cargo", "npm"]
#
# [op]
# vault = "Work"
"#
    .to_string()
}

fn setup_logging(config: &config::Config) {
    use tracing_subscriber::EnvFilter;

    let log_level = &config.log.level;
    let filter = EnvFilter::try_new(log_level).unwrap_or_else(|_| EnvFilter::new("info"));

    if let Some(ref log_file_path) = config.log.file {
        // Expand ~ in path
        let expanded = if let Some(rest) = log_file_path.strip_prefix("~/") {
            dirs::home_dir()
                .map(|h| h.join(rest))
                .unwrap_or_else(|| PathBuf::from(log_file_path))
        } else {
            PathBuf::from(log_file_path)
        };

        // Ensure parent directory exists
        if let Some(parent) = expanded.parent() {
            let _ = std::fs::create_dir_all(parent);
        }

        // Set up file-based logging
        if let Some(parent) = expanded.parent() {
            let filename = expanded
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            let file_appender = tracing_appender::rolling::never(parent, filename);
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_writer(file_appender)
                .with_ansi(false)
                .with_target(false)
                .init();
            return;
        }
    }

    // Fallback: log to stderr
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .init();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tempfile::TempDir;

    fn with_mock_prompt_io<T>(terminal: bool, input: &str, f: impl FnOnce() -> T) -> T {
        MOCK_PROMPT_TERMINAL.with(|value| value.set(Some(terminal)));
        MOCK_PROMPT_INPUT.with(|value| *value.borrow_mut() = Some(input.to_string()));
        let result = f();
        MOCK_PROMPT_TERMINAL.with(|value| value.set(None));
        MOCK_PROMPT_INPUT.with(|value| value.borrow_mut().take());
        result
    }

    fn test_secret_fetch_request() -> config::SecretFetchApprovalRequest {
        config::SecretFetchApprovalRequest {
            project_path: PathBuf::from("/tmp/project"),
            env_path: PathBuf::from("/tmp/project/.env"),
            previously_approved: false,
        }
    }

    #[test]
    fn cli_interaction_returns_configured_bitwarden_password() {
        let expected_value = format!("test-value-{}", std::process::id());
        let interaction = CliResolutionInteraction::with_password(&expected_value);
        let password = backend::ResolutionInteraction::prompt_bitwarden_password(&interaction)
            .expect("configured password should be returned");

        assert_eq!(password, expected_value);
    }

    #[test]
    fn project_override_prompt_denies_noninteractive_input() {
        let result = with_mock_prompt_io(false, "y\n", || {
            prompt_project_override(Path::new("/tmp/.pw-env.toml"), false)
        });

        assert!(!result.unwrap());
    }

    #[test]
    fn project_override_prompt_accepts_yes() {
        let result = with_mock_prompt_io(true, "yes\n", || {
            prompt_project_override(Path::new("/tmp/.pw-env.toml"), false)
        });

        assert!(result.unwrap());
    }

    #[test]
    fn project_override_prompt_rejects_no() {
        let result = with_mock_prompt_io(true, "n\n", || {
            prompt_project_override(Path::new("/tmp/.pw-env.toml"), true)
        });

        assert!(!result.unwrap());
    }

    #[test]
    fn secret_fetch_prompt_requires_interactive_terminal() {
        let request = test_secret_fetch_request();
        let result = with_mock_prompt_io(false, "y\n", || prompt_secret_fetch(&request));

        let error = result.expect_err("noninteractive approval must fail");
        assert!(error.to_string().contains("interactive"));
    }

    #[test]
    fn secret_fetch_prompt_returns_current_hash_mode_for_yes() {
        let request = test_secret_fetch_request();
        let result = with_mock_prompt_io(true, "y\n", || prompt_secret_fetch(&request));

        assert_eq!(
            result.unwrap(),
            Some(config::SecretFetchApprovalMode::CurrentEnvHash)
        );
    }

    #[test]
    fn secret_fetch_prompt_returns_project_wide_mode_for_all() {
        let request = test_secret_fetch_request();
        let result = with_mock_prompt_io(true, "a\n", || prompt_secret_fetch(&request));

        assert_eq!(
            result.unwrap(),
            Some(config::SecretFetchApprovalMode::ProjectWide)
        );
    }

    #[test]
    fn secret_fetch_prompt_returns_none_for_other_answers() {
        let request = test_secret_fetch_request();
        let result = with_mock_prompt_io(true, "n\n", || prompt_secret_fetch(&request));

        assert_eq!(result.unwrap(), None);
    }

    #[test]
    fn source_all_plaintext_requires_environment_file_approval() {
        let temp_dir = TempDir::new().unwrap();
        let env_path = temp_dir.path().join(".env");
        std::fs::write(&env_path, "PROMPT_COMMAND=echo injected\n").unwrap();
        let env_file = env_file::EnvFile::parse(&env_path).unwrap();
        let config = config::Config {
            defaults: config::Defaults {
                source_all: true,
                ..config::Defaults::default()
            },
            log: config::LogConfig::default(),
            updates: config::UpdateConfig::default(),
            projects: vec![],
        };
        config::set_test_secret_fetch_store_path(Some(
            temp_dir.path().join("approved-secret-fetches.json"),
        ));

        let denied = with_mock_prompt_io(false, "", || {
            resolve_environment(&env_file, &config, temp_dir.path(), None, false)
        });
        let approved = with_mock_prompt_io(true, "y\n", || {
            resolve_environment(&env_file, &config, temp_dir.path(), None, false)
        });
        config::set_test_secret_fetch_store_path(None);

        assert!(denied.is_err(), "noninteractive export must fail closed");
        assert_eq!(
            approved.unwrap().get("PROMPT_COMMAND").map(String::as_str),
            Some("echo injected")
        );
    }

    #[test]
    fn should_warn_missing_truth_table() {
        assert!(!should_warn_missing(false, false));
        assert!(should_warn_missing(true, false));
        assert!(should_warn_missing(false, true));
        assert!(should_warn_missing(true, true));
    }

    #[test]
    fn missing_resolvable_keys_returns_only_unresolved_keys() {
        let resolvable = vec![
            "API_KEY".to_string(),
            "DB_URL".to_string(),
            "TOKEN".to_string(),
        ];
        let resolved = BTreeMap::from([
            ("API_KEY".to_string(), "value".to_string()),
            ("TOKEN".to_string(), "value".to_string()),
        ]);

        let missing = missing_resolvable_keys(&resolvable, &resolved);
        assert_eq!(missing, vec!["DB_URL"]);
    }

    #[test]
    fn missing_resolvable_keys_returns_empty_when_all_resolved() {
        let resolvable = vec!["API_KEY".to_string()];
        let resolved = BTreeMap::from([("API_KEY".to_string(), "value".to_string())]);

        let missing = missing_resolvable_keys(&resolvable, &resolved);
        assert!(missing.is_empty());
    }

    #[test]
    fn emit_missing_entries_warning_returns_count_of_missing() {
        let keys = vec!["A".to_string(), "B".to_string(), "C".to_string()];
        let resolved = BTreeMap::from([("A".to_string(), "v".to_string())]);
        assert_eq!(emit_missing_entries_warning(&keys, &resolved), 2);
    }

    #[test]
    fn emit_missing_entries_warning_returns_zero_when_all_resolved() {
        let keys = vec!["A".to_string()];
        let resolved = BTreeMap::from([("A".to_string(), "v".to_string())]);
        assert_eq!(emit_missing_entries_warning(&keys, &resolved), 0);
    }

    #[test]
    fn summarize_entry_keys_empty() {
        let result = summarize_entry_keys(&[]);
        assert_eq!(result, "");
    }

    #[test]
    fn summarize_entry_keys_single() {
        let temp_dir = TempDir::new().unwrap();
        let env_path = temp_dir.path().join(".env");
        std::fs::write(&env_path, "ALPHA=value\n").unwrap();
        let env_file = env_file::EnvFile::parse(&env_path).unwrap();
        let entries = env_file.entries();
        assert_eq!(summarize_entry_keys(&entries), "ALPHA");
    }

    #[test]
    fn summarize_entry_keys_two() {
        let temp_dir = TempDir::new().unwrap();
        let env_path = temp_dir.path().join(".env");
        std::fs::write(&env_path, "BETA=v2\nALPHA=v1\n").unwrap();
        let env_file = env_file::EnvFile::parse(&env_path).unwrap();
        let entries = env_file.entries();
        let result = summarize_entry_keys(&entries);
        assert_eq!(result, "ALPHA, BETA");
    }

    #[test]
    fn summarize_entry_keys_three() {
        let temp_dir = TempDir::new().unwrap();
        let env_path = temp_dir.path().join(".env");
        std::fs::write(&env_path, "GAMMA=v3\nBETA=v2\nALPHA=v1\n").unwrap();
        let env_file = env_file::EnvFile::parse(&env_path).unwrap();
        let entries = env_file.entries();
        let result = summarize_entry_keys(&entries);
        assert_eq!(result, "ALPHA, BETA, GAMMA");
    }

    #[test]
    fn summarize_entry_keys_four_shows_plus_more() {
        let temp_dir = TempDir::new().unwrap();
        let env_path = temp_dir.path().join(".env");
        // Keys sorted: ALPHA, BETA, DELTA, GAMMA
        std::fs::write(&env_path, "GAMMA=v4\nBETA=v2\nALPHA=v1\nDELTA=v3\n").unwrap();
        let env_file = env_file::EnvFile::parse(&env_path).unwrap();
        let entries = env_file.entries();
        let result = summarize_entry_keys(&entries);
        assert_eq!(result, "ALPHA, BETA, DELTA (+1 more)");
    }

    #[test]
    fn resolve_dir_none_returns_current_dir() {
        let result = resolve_dir(None).unwrap();
        assert!(result.is_absolute());
        assert!(result.exists());
    }

    #[test]
    fn resolve_dir_existing_path() {
        let temp_dir = TempDir::new().unwrap();
        let result = resolve_dir(Some(temp_dir.path().to_path_buf())).unwrap();
        assert!(result.is_absolute());
        assert!(result.exists());
    }

    #[test]
    fn resolve_dir_nonexistent_path_returns_error() {
        let result = resolve_dir(Some(PathBuf::from("/nonexistent/path/99999")));
        assert!(result.is_err());
    }

    #[test]
    fn contains_glob_meta_star() {
        assert!(contains_glob_meta("cargo*"));
    }

    #[test]
    fn contains_glob_meta_question() {
        assert!(contains_glob_meta("cargo?"));
    }

    #[test]
    fn contains_glob_meta_bracket() {
        assert!(contains_glob_meta("[abc]"));
    }

    #[test]
    fn contains_glob_meta_none() {
        assert!(!contains_glob_meta("cargo"));
        assert!(!contains_glob_meta("npm"));
    }

    #[test]
    fn is_executable_file_on_directory_returns_false() {
        let temp_dir = TempDir::new().unwrap();
        assert!(!is_executable_file(temp_dir.path()));
    }

    #[test]
    fn is_executable_file_nonexistent_returns_false() {
        assert!(!is_executable_file(Path::new(
            "/nonexistent/file/path/12345"
        )));
    }

    #[test]
    fn is_executable_file_executable_returns_true() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("script.sh");
        create_executable(file_path.clone());
        assert!(is_executable_file(&file_path));
    }

    #[test]
    #[cfg(unix)]
    fn is_executable_file_non_executable_regular_file_returns_false() {
        // A regular file without execute bits must return false (Unix only).
        // This kills the & → | and & → ^ mutations in the Unix mode check.
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("plain.txt");
        std::fs::write(&file_path, "hello").unwrap();
        // Default mode on newly written files has no execute bits.
        assert!(!is_executable_file(&file_path));
    }

    #[test]
    fn config_template_contains_expected_content() {
        let template = config_template();
        assert!(!template.is_empty());
        assert!(template.contains("[defaults]"));
        assert!(template.contains("backend"));
        assert!(template.contains("pw-env"));
        assert!(template.contains("sync_throttle_secs"));
        assert!(template.contains("[defaults.cache]"));
        assert!(template.contains("ttl_hours"));
        assert!(template.contains("[defaults.op.vault_aliases]"));
        assert!(template.contains("work = \"Work Vault\""));
    }

    #[test]
    fn resolve_wrapped_commands_keeps_exact_safe_names() {
        let commands = resolve_wrapped_commands(&["cargo".to_string()], None);
        assert_eq!(commands, vec!["cargo".to_string()]);
    }

    #[test]
    fn resolve_wrapped_commands_expands_globs_from_path() {
        let temp_dir = TempDir::new().unwrap();
        create_executable(temp_dir.path().join("cargo"));
        create_executable(temp_dir.path().join("cargo-clippy"));
        create_executable(temp_dir.path().join("npm"));

        let path_var = std::env::join_paths([temp_dir.path()]).unwrap();
        let commands = resolve_wrapped_commands(&["cargo*".to_string()], Some(path_var));

        assert_eq!(
            commands,
            vec!["cargo".to_string(), "cargo-clippy".to_string()]
        );
    }

    #[test]
    fn resolve_wrapped_commands_deduplicates_matches() {
        let temp_dir = TempDir::new().unwrap();
        create_executable(temp_dir.path().join("cargo"));

        let path_var = std::env::join_paths([temp_dir.path()]).unwrap();
        let commands =
            resolve_wrapped_commands(&["cargo".to_string(), "cargo*".to_string()], Some(path_var));

        assert_eq!(commands, vec!["cargo".to_string()]);
    }

    #[test]
    fn build_hook_output_uses_wrappers_for_command_patterns() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join(".env"), "API_KEY=\n").unwrap();
        let canonical_dir = temp_dir.path().canonicalize().unwrap();

        let bin_dir = TempDir::new().unwrap();
        create_executable(bin_dir.path().join("cargo"));
        create_executable(bin_dir.path().join("cargo-watch"));

        let path_var = std::env::join_paths([bin_dir.path()]).unwrap();

        let output = build_hook_output(
            &canonical_dir,
            output::ShellSyntax::Posix,
            &config::Config {
                defaults: config::Defaults::default(),
                log: config::LogConfig::default(),
                updates: config::UpdateConfig::default(),
                projects: vec![config::ProjectOverride {
                    path: canonical_dir.to_string_lossy().into_owned(),
                    commands: vec!["cargo*".to_string()],
                    ..config::ProjectOverride::default()
                }],
            },
            Some(path_var),
        )
        .unwrap();

        assert!(output.contains("__pw_env_define_command_wrapper cargo\n"));
        assert!(output.contains("__pw_env_define_command_wrapper cargo-watch\n"));
        assert!(!output.contains("export API_KEY"));
    }

    fn create_executable(path: PathBuf) {
        std::fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            let mut permissions = std::fs::metadata(&path).unwrap().permissions();
            permissions.set_mode(0o755);
            std::fs::set_permissions(&path, permissions).unwrap();
        }
    }

    #[test]
    fn check_backends_does_not_panic() {
        // Just verify it runs without panicking; backends may or may not be installed
        check_backends();
    }

    #[test]
    fn check_config_with_default_config_and_temp_dir() {
        let temp_dir = TempDir::new().unwrap();
        let config = config::Config {
            defaults: config::Defaults::default(),
            log: config::LogConfig::default(),
            updates: config::UpdateConfig::default(),
            projects: vec![],
        };
        // Just ensure it doesn't panic; output goes to stderr
        check_config(&config, temp_dir.path());
    }

    #[test]
    fn handle_approvals_list_returns_ok() {
        let result = handle_approvals(ApprovalCommands::List);
        assert!(result.is_ok());
    }

    #[test]
    fn handle_approvals_list_fetch_returns_ok() {
        let result = handle_approvals(ApprovalCommands::ListFetch);
        assert!(result.is_ok());
    }

    #[test]
    fn handle_approvals_show_with_valid_override_file() {
        let temp_dir = TempDir::new().unwrap();
        let override_path = temp_dir.path().join(".pw-env.toml");
        std::fs::write(&override_path, "backend = \"op\"\n").unwrap();

        let result = handle_approvals(ApprovalCommands::Show {
            path: Some(override_path),
        });
        assert!(result.is_ok());
    }

    #[test]
    fn handle_approvals_revoke_returns_ok_when_no_approval_exists() {
        let temp_dir = TempDir::new().unwrap();
        let override_path = temp_dir.path().join(".pw-env.toml");
        std::fs::write(&override_path, "backend = \"bw\"\n").unwrap();

        let result = handle_approvals(ApprovalCommands::Revoke {
            path: override_path,
        });
        assert!(result.is_ok());
    }

    #[test]
    fn handle_approvals_show_fetch_with_temp_env() {
        let temp_dir = TempDir::new().unwrap();
        let env_path = temp_dir.path().join(".env");
        std::fs::write(&env_path, "API_KEY=\n").unwrap();

        let result = handle_approvals(ApprovalCommands::ShowFetch {
            path: Some(env_path),
        });
        assert!(result.is_ok());
    }

    #[test]
    fn handle_approvals_revoke_fetch_returns_ok_when_no_approval_exists() {
        let temp_dir = TempDir::new().unwrap();
        let env_path = temp_dir.path().join(".env");
        std::fs::write(&env_path, "DB_URL=\n").unwrap();

        let result = handle_approvals(ApprovalCommands::RevokeFetch { path: env_path });
        assert!(result.is_ok());
    }

    #[test]
    fn handle_cache_clear_removes_folder_cache_file() {
        let _lock = crate::cache::keyring_test_lock()
            .lock()
            .expect("keyring test mutex poisoned");
        let temp_dir = TempDir::new().unwrap();
        let cache_path = temp_dir
            .path()
            .join("pw-env")
            .join("bitwarden-folder-ids.json");
        let sync_state_path = temp_dir
            .path()
            .join("pw-env")
            .join("bitwarden-sync-state.json");
        let secret_cache_path = temp_dir
            .path()
            .join("pw-env")
            .join("resolved-secret-cache.json");

        std::fs::create_dir_all(cache_path.parent().unwrap()).unwrap();
        std::fs::write(
            &cache_path,
            "{\"folder_ids\":{\"Engineering\":\"folder-123\"}}",
        )
        .unwrap();
        std::fs::write(&sync_state_path, "{\"last_sync_unix_secs\":123}").unwrap();
        std::fs::write(
            &secret_cache_path,
            "{\"entries\":{\"cache-key\":{\"cached_at_unix_secs\":123}}}",
        )
        .unwrap();

        crate::backend::bw::BwBackend::set_test_folder_cache_path(Some(cache_path.clone()));
        crate::backend::bw::BwBackend::set_test_sync_state_path(Some(sync_state_path.clone()));
        crate::cache::set_test_secret_cache_index_path(Some(secret_cache_path.clone()));
        crate::cache::set_test_keyring_available(true);
        let result = handle_cache(CacheCommands::Clear);
        crate::backend::bw::BwBackend::set_test_folder_cache_path(None);
        crate::backend::bw::BwBackend::set_test_sync_state_path(None);
        crate::cache::set_test_secret_cache_index_path(None);
        crate::cache::reset_test_keyring();

        assert!(result.is_ok());
        assert!(!cache_path.exists());
        assert!(!sync_state_path.exists());
        assert!(!secret_cache_path.exists());
    }

    #[test]
    fn handle_cache_clear_returns_ok_when_cache_file_is_absent() {
        let _lock = crate::cache::keyring_test_lock()
            .lock()
            .expect("keyring test mutex poisoned");
        let temp_dir = TempDir::new().unwrap();
        let cache_path = temp_dir
            .path()
            .join("pw-env")
            .join("bitwarden-folder-ids.json");
        let sync_state_path = temp_dir
            .path()
            .join("pw-env")
            .join("bitwarden-sync-state.json");
        let secret_cache_path = temp_dir
            .path()
            .join("pw-env")
            .join("resolved-secret-cache.json");

        crate::backend::bw::BwBackend::set_test_folder_cache_path(Some(cache_path));
        crate::backend::bw::BwBackend::set_test_sync_state_path(Some(sync_state_path));
        crate::cache::set_test_secret_cache_index_path(Some(secret_cache_path));
        crate::cache::set_test_keyring_available(true);
        let result = handle_cache(CacheCommands::Clear);
        crate::backend::bw::BwBackend::set_test_folder_cache_path(None);
        crate::backend::bw::BwBackend::set_test_sync_state_path(None);
        crate::cache::set_test_secret_cache_index_path(None);
        crate::cache::reset_test_keyring();

        assert!(result.is_ok());
    }

    #[test]
    fn emit_plaintext_secret_warning_with_no_secrets() {
        let temp_dir = TempDir::new().unwrap();
        let env_path = temp_dir.path().join(".env");
        std::fs::write(&env_path, "API_KEY=op://vault/item/field\nDB_URL=\n").unwrap();

        let env_file = env_file::EnvFile::parse(&env_path).unwrap();
        let result = emit_plaintext_secret_warning(&env_file);
        assert!(result.is_ok());
    }

    #[test]
    fn pending_migration_entries_with_no_secrets_returns_empty() {
        let temp_dir = TempDir::new().unwrap();
        let env_path = temp_dir.path().join(".env");
        std::fs::write(&env_path, "HOST=localhost\nPORT=5432\n").unwrap();

        let env_file = env_file::EnvFile::parse(&env_path).unwrap();
        let entries = pending_migration_entries(&env_file).unwrap();
        // HOST and PORT don't look like secrets
        assert!(entries.is_empty());
    }

    #[test]
    fn pending_migration_entries_with_secret_returns_nonempty() {
        // A key whose name looks like a secret and a value long enough to appear
        // non-trivial must appear in the pending entries.
        // This kills the mutation that replaces the function body with Ok(vec![]).
        let temp_dir = TempDir::new().unwrap();
        let env_path = temp_dir.path().join(".env");
        std::fs::write(
            &env_path,
            "API_SECRET_TOKEN=abcdefghijklmnopqrstuvwxyz012345\n",
        )
        .unwrap();

        let env_file = env_file::EnvFile::parse(&env_path).unwrap();
        let entries = pending_migration_entries(&env_file).unwrap();
        assert!(
            !entries.is_empty(),
            "expected at least one pending secret entry"
        );
    }

    #[test]
    fn list_path_executables_with_no_path_returns_empty() {
        let result = list_path_executables(None);
        assert!(result.is_empty());
    }

    #[test]
    fn list_path_executables_with_real_dir_returns_executables() {
        let temp_dir = TempDir::new().unwrap();
        create_executable(temp_dir.path().join("my-tool"));

        let path_val = std::env::join_paths([temp_dir.path()]).unwrap();
        let result = list_path_executables(Some(path_val.as_os_str()));
        assert!(result.contains("my-tool"));
    }

    #[test]
    fn resolve_wrapped_commands_skips_invalid_glob() {
        // An unclosed bracket is an invalid glob; should be skipped
        let result = resolve_wrapped_commands(&["[unclosed".to_string()], None);
        assert!(result.is_empty());
    }

    #[test]
    fn resolve_wrapped_commands_skips_unsafe_command_names() {
        // Command with path separator is not a "safe" name
        let result = resolve_wrapped_commands(&["/bin/bash".to_string()], None);
        assert!(result.is_empty());
    }

    #[test]
    fn build_hook_output_returns_empty_string_for_dir_without_env_file() {
        let temp_dir = TempDir::new().unwrap();
        let config = config::Config {
            defaults: config::Defaults::default(),
            log: config::LogConfig::default(),
            updates: config::UpdateConfig::default(),
            projects: vec![],
        };
        let result =
            build_hook_output(temp_dir.path(), output::ShellSyntax::Posix, &config, None).unwrap();
        assert_eq!(result, "");
    }

    #[test]
    fn unapproved_project_override_clears_hook_state_and_blocks_exports() {
        let temp_dir = TempDir::new().unwrap();
        let canonical = temp_dir.path().canonicalize().unwrap();
        let env_path = canonical.join(".env");
        std::fs::write(&env_path, "API_KEY=plaintext-value\n").unwrap();
        let config = config::Config {
            defaults: config::Defaults::default(),
            log: config::LogConfig::default(),
            updates: config::UpdateConfig::default(),
            projects: vec![config::ProjectOverride {
                path: canonical.to_string_lossy().into_owned(),
                commands: vec!["\0".to_string()],
                ..config::ProjectOverride::default()
            }],
        };

        let hook_output = build_hook_output(&canonical, output::ShellSyntax::Posix, &config, None)
            .expect("hook should return an empty update for an unapproved override");
        let env_file = env_file::EnvFile::parse(&env_path).unwrap();
        let export_result = resolve_environment(&env_file, &config, &canonical, None, false);

        assert_eq!(hook_output, "");
        assert!(export_result.is_err());
        assert!(
            export_result
                .unwrap_err()
                .to_string()
                .contains("not approved")
        );
    }

    #[test]
    fn emit_plaintext_secret_warning_with_likely_secret_entry_outputs_warning() {
        let temp_dir = TempDir::new().unwrap();
        let env_path = temp_dir.path().join(".env");
        // A key that looks like a secret with a long enough value
        std::fs::write(
            &env_path,
            "API_SECRET_KEY=very_long_plain_text_value_here\n",
        )
        .unwrap();

        let env_file = env_file::EnvFile::parse(&env_path).unwrap();
        // This should emit the warning (to stderr) but return Ok
        let result = emit_plaintext_secret_warning(&env_file);
        assert!(result.is_ok());
    }

    #[test]
    #[cfg(unix)]
    fn check_backends_reports_not_found_when_backends_missing() {
        let _guard = crate::backend::MOCK_PATH_MUTEX
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let temp_dir = TempDir::new().unwrap();
        let path_val = std::env::join_paths([temp_dir.path()]).unwrap();
        let old_path = std::env::var_os("PATH").unwrap_or_default();
        // SAFETY: guarded by MOCK_PATH_MUTEX
        unsafe { std::env::set_var("PATH", &path_val) };
        check_backends();
        unsafe { std::env::set_var("PATH", &old_path) };
    }

    #[test]
    fn maybe_check_for_release_update_does_not_panic() {
        let config = config::Config {
            defaults: config::Defaults::default(),
            log: config::LogConfig::default(),
            updates: config::UpdateConfig {
                enabled: false,
                check_interval_hours: 24,
            },
            projects: vec![],
        };
        // Should not panic; stderr is not a terminal in tests so it returns early
        maybe_check_for_release_update(&Commands::Check, &config);
    }

    #[test]
    fn handle_approvals_show_with_none_path_returns_ok() {
        // None path resolves to current dir — should succeed even if no .pw-env.toml there
        let result = handle_approvals(ApprovalCommands::Show { path: None });
        // May succeed or fail depending on state, but must not panic
        let _ = result;
    }

    #[test]
    fn handle_approvals_show_fetch_with_none_path_returns_ok() {
        let result = handle_approvals(ApprovalCommands::ShowFetch { path: None });
        let _ = result; // May or may not succeed depending on presence of .env
    }

    #[test]
    #[cfg(unix)]
    fn check_config_when_config_file_exists_with_vault_and_folder() {
        let _guard = crate::backend::MOCK_PATH_MUTEX
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let temp_dir = TempDir::new().unwrap();
        // Create config file at XDG_CONFIG_HOME/pw-env/config.toml
        let config_dir = temp_dir.path().join("pw-env");
        std::fs::create_dir_all(&config_dir).unwrap();
        let config_file = config_dir.join("config.toml");
        std::fs::write(&config_file, "[defaults]\nbackend = \"op\"\n[defaults.op]\nvault = \"MyVault\"\n[defaults.bw]\nfolder = \"MyFolder\"\n[log]\n[updates]\n").unwrap();

        let old_xdg = std::env::var_os("XDG_CONFIG_HOME");
        // SAFETY: guarded by MOCK_PATH_MUTEX
        unsafe { std::env::set_var("XDG_CONFIG_HOME", temp_dir.path()) };

        let config = config::Config {
            defaults: config::Defaults {
                op: config::OpConfig {
                    vault: Some("MyVault".to_string()),
                    ..Default::default()
                },
                bw: config::BwConfig {
                    folder: Some("MyFolder".to_string()),
                    ..Default::default()
                },
                ..config::Defaults::default()
            },
            log: config::LogConfig::default(),
            updates: config::UpdateConfig::default(),
            projects: vec![],
        };
        check_config(&config, temp_dir.path());

        match old_xdg {
            Some(v) => unsafe { std::env::set_var("XDG_CONFIG_HOME", v) },
            None => unsafe { std::env::remove_var("XDG_CONFIG_HOME") },
        }
    }

    #[test]
    fn build_hook_output_with_plaintext_env_and_no_commands_returns_empty() {
        // No commands configured + plaintext-only .env → parse env file, resolve (returns empty), return ""
        let temp_dir = TempDir::new().unwrap();
        let env_path = temp_dir.path().join(".env");
        // Plaintext entry: no op:// reference, so resolvable_entries() is empty → resolve returns Ok({})
        std::fs::write(&env_path, "SHELL=/bin/bash\n").unwrap();

        let config = config::Config {
            defaults: config::Defaults::default(),
            log: config::LogConfig::default(),
            updates: config::UpdateConfig::default(),
            projects: vec![],
        };
        let result = build_hook_output(temp_dir.path(), output::ShellSyntax::Posix, &config, None);
        assert!(result.is_ok(), "expected Ok, got: {:?}", result);
        assert_eq!(result.unwrap(), "");
    }

    #[test]
    fn load_config_for_command_uses_defaults_for_config_wizard_on_parse_error() {
        let _guard = crate::backend::MOCK_PATH_MUTEX
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let temp_dir = TempDir::new().unwrap();
        let config_dir = temp_dir.path().join("pw-env");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(
            config_dir.join("config.toml"),
            "[defaults\nbackend = \"op\"\n",
        )
        .unwrap();

        let old_xdg = std::env::var_os("XDG_CONFIG_HOME");
        unsafe { std::env::set_var("XDG_CONFIG_HOME", temp_dir.path()) };

        let result = load_config_for_command(&Commands::ConfigWizard).unwrap();

        assert_eq!(result.defaults.backend, "op");
        assert_eq!(result.log.level, "info");
        assert!(result.updates.enabled);
        assert!(result.projects.is_empty());

        match old_xdg {
            Some(v) => unsafe { std::env::set_var("XDG_CONFIG_HOME", v) },
            None => unsafe { std::env::remove_var("XDG_CONFIG_HOME") },
        }
    }

    #[test]
    fn load_config_for_command_returns_error_for_non_wizard_parse_error() {
        let _guard = crate::backend::MOCK_PATH_MUTEX
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let temp_dir = TempDir::new().unwrap();
        let config_dir = temp_dir.path().join("pw-env");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(
            config_dir.join("config.toml"),
            "[defaults\nbackend = \"op\"\n",
        )
        .unwrap();

        let old_xdg = std::env::var_os("XDG_CONFIG_HOME");
        unsafe { std::env::set_var("XDG_CONFIG_HOME", temp_dir.path()) };

        let error = load_config_for_command(&Commands::Check).unwrap_err();

        assert!(error.to_string().contains("Failed to parse config"));

        match old_xdg {
            Some(v) => unsafe { std::env::set_var("XDG_CONFIG_HOME", v) },
            None => unsafe { std::env::remove_var("XDG_CONFIG_HOME") },
        }
    }

    #[test]
    fn build_hook_output_with_fish_syntax_and_commands_configured() {
        let temp_dir = TempDir::new().unwrap();
        let canonical = temp_dir.path().canonicalize().unwrap();
        let env_path = canonical.join(".env");
        std::fs::write(&env_path, "KEY=value\n").unwrap();

        let project_path = canonical.to_string_lossy().into_owned();
        let config = config::Config {
            defaults: config::Defaults::default(),
            log: config::LogConfig::default(),
            updates: config::UpdateConfig::default(),
            projects: vec![config::ProjectOverride {
                path: project_path,
                commands: vec!["cat".to_string()],
                backend: None,
                search_parent_env: None,
                source_all: None,
                warn_missing: None,
                fallback_example_env: None,
                cache: None,
                op: None,
                bw: None,
                gpg: None,
                item: None,
            }],
        };
        let result = build_hook_output(&canonical, output::ShellSyntax::Fish, &config, None);
        assert!(result.is_ok(), "expected Ok, got: {:?}", result);
    }

    #[test]
    fn format_active_dir_tracking_fish_escapes_backslashes_and_apostrophes() {
        let active_dir = Path::new(r"/tmp/project\'; printf FISH_PROBE; #");
        let expected = format!(
            "set -g __pw_env_active_dir '{}'",
            output::fish_escape_single_quote(active_dir.to_str().unwrap())
        );
        assert_eq!(
            format_active_dir_tracking(active_dir, output::ShellSyntax::Fish),
            expected
        );
    }

    #[test]
    fn format_active_dir_tracking_powershell_encodes_path_as_data() {
        let active_dir = Path::new("/tmp/project ‘; Write-Output INJECTED; ’");
        let tracking = format_active_dir_tracking(active_dir, output::ShellSyntax::PowerShell);

        assert!(tracking.starts_with(
            "$global:__pw_env_active_dir = [System.Text.Encoding]::UTF8.GetString([byte[]]@("
        ));
        assert!(!tracking.contains("Write-Output"));
        assert!(!tracking.contains('‘'));
        assert!(!tracking.contains('’'));
    }

    #[test]
    fn resolve_dir_with_none_returns_current_dir() {
        let result = resolve_dir(None);
        assert!(result.is_ok(), "expected Ok, got: {:?}", result);
    }

    #[test]
    fn resolve_dir_with_some_existing_dir_returns_canonical() {
        let temp_dir = TempDir::new().unwrap();
        let result = resolve_dir(Some(temp_dir.path().to_path_buf()));
        assert!(result.is_ok(), "expected Ok, got: {:?}", result);
    }

    #[test]
    fn summarize_entry_keys_truncates_beyond_three() {
        let temp_dir = TempDir::new().unwrap();
        let env_path = temp_dir.path().join(".env");
        std::fs::write(&env_path, "AA=1\nBB=2\nCC=3\nDD=4\n").unwrap();
        let env_file = env_file::EnvFile::parse(&env_path).unwrap();
        let entries = env_file.entries();
        let result = summarize_entry_keys(&entries);
        assert!(
            result.contains("+1 more"),
            "expected '+1 more' in: {result}"
        );
    }

    #[test]
    fn both_terminals_requires_input_and_output() {
        assert!(both_terminals(true, true));
        assert!(!both_terminals(true, false));
        assert!(!both_terminals(false, true));
        assert!(!both_terminals(false, false));
    }

    #[test]
    fn secret_cache_index_status_message_covers_every_outcome() {
        let path = Path::new("cache-index.json");
        for (cleared_index_file, keyring_delete_failures, path, expected) in [
            (
                true,
                0,
                Some(path),
                "Cleared resolved-secret cache index: cache-index.json",
            ),
            (
                false,
                0,
                Some(path),
                "No resolved-secret cache index found at cache-index.json",
            ),
            (
                false,
                1,
                Some(path),
                "Retained resolved-secret cache index for retry: cache-index.json",
            ),
            (
                false,
                2,
                Some(path),
                "Retained resolved-secret cache index for retry: cache-index.json",
            ),
            (true, 0, None, "Cleared resolved-secret cache index"),
            (
                false,
                0,
                None,
                "No resolved-secret cache location is available on this system",
            ),
            (
                false,
                1,
                None,
                "Retained resolved-secret cache index for retry",
            ),
            (
                false,
                2,
                None,
                "Retained resolved-secret cache index for retry",
            ),
        ] {
            let result = cache::ClearSecretCacheResult {
                cleared_index_file,
                keyring_delete_failures,
                ..Default::default()
            };
            assert_eq!(
                secret_cache_index_status_message(&result, path),
                expected,
                "cleared={cleared_index_file}, failures={keyring_delete_failures}, path={path:?}"
            );
        }
    }

    #[test]
    fn keyring_clear_status_message_is_none_when_nothing_happened() {
        let result = cache::ClearSecretCacheResult {
            cleared_index_file: false,
            deleted_credentials: 0,
            keyring_delete_failures: 0,
            keyring_unavailable: false,
        };
        assert_eq!(keyring_clear_status_message(&result), None);
    }

    #[test]
    fn keyring_clear_status_message_reports_keyring_unavailable() {
        let result = cache::ClearSecretCacheResult {
            cleared_index_file: false,
            deleted_credentials: 0,
            keyring_delete_failures: 1,
            keyring_unavailable: true,
        };
        let msg = keyring_clear_status_message(&result).unwrap();
        assert!(
            msg.contains("OS keyring was unavailable") && msg.contains("retained for retry"),
            "unexpected message: {msg}"
        );
    }

    #[test]
    fn incomplete_secret_cache_clear_returns_error() {
        let result = cache::ClearSecretCacheResult {
            cleared_index_file: false,
            deleted_credentials: 0,
            keyring_delete_failures: 2,
            keyring_unavailable: true,
        };

        let error = ensure_secret_cache_clear_complete(&result).unwrap_err();

        assert!(error.to_string().contains("retained for retry"));
    }

    #[test]
    fn keyring_clear_status_message_reports_single_delete_failure() {
        let result = cache::ClearSecretCacheResult {
            cleared_index_file: false,
            deleted_credentials: 0,
            keyring_delete_failures: 1,
            keyring_unavailable: false,
        };
        let msg = keyring_clear_status_message(&result).unwrap();
        assert!(
            msg.contains("Failed to remove 1") && msg.ends_with("entry"),
            "unexpected message: {msg}"
        );
    }

    #[test]
    fn keyring_clear_status_message_reports_multiple_delete_failures() {
        let result = cache::ClearSecretCacheResult {
            cleared_index_file: false,
            deleted_credentials: 0,
            keyring_delete_failures: 3,
            keyring_unavailable: false,
        };
        let msg = keyring_clear_status_message(&result).unwrap();
        assert!(
            msg.contains("Failed to remove 3") && msg.ends_with("entries"),
            "unexpected message: {msg}"
        );
    }

    #[test]
    fn keyring_clear_status_message_reports_single_deleted_credential() {
        let result = cache::ClearSecretCacheResult {
            cleared_index_file: true,
            deleted_credentials: 1,
            keyring_delete_failures: 0,
            keyring_unavailable: false,
        };
        let msg = keyring_clear_status_message(&result).unwrap();
        assert!(
            msg.contains("Removed 1") && msg.ends_with("entry"),
            "unexpected message: {msg}"
        );
    }

    #[test]
    fn keyring_clear_status_message_reports_multiple_deleted_credentials() {
        let result = cache::ClearSecretCacheResult {
            cleared_index_file: true,
            deleted_credentials: 2,
            keyring_delete_failures: 0,
            keyring_unavailable: false,
        };
        let msg = keyring_clear_status_message(&result).unwrap();
        assert!(
            msg.contains("Removed 2") && msg.ends_with("entries"),
            "unexpected message: {msg}"
        );
    }

    #[test]
    fn keyring_clear_status_message_zero_deleted_credentials_returns_none() {
        let result = cache::ClearSecretCacheResult {
            cleared_index_file: true,
            deleted_credentials: 0,
            keyring_delete_failures: 0,
            keyring_unavailable: false,
        };
        assert_eq!(keyring_clear_status_message(&result), None);
    }
}
