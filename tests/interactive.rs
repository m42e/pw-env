//! Tests for the commands that behave differently on an interactive terminal.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use portable_pty::{CommandBuilder, ExitStatus};
use tempfile::TempDir;

mod common;

const PW_ENV: &str = env!("CARGO_BIN_EXE_pw-env");
const CREATE_NEW: &str = "\x1b[B\r";
const FIRST_ITEM: &str = "\x1b[B\r";
const SECOND_ITEM: &str = "\x1b[B\x1b[B\r";

/// A project with isolated home, configuration, state, and `PATH`.
struct Sandbox {
    root: TempDir,
}

impl Sandbox {
    fn new(config: &str) -> Self {
        let sandbox = Self {
            root: TempDir::new().unwrap(),
        };
        for dir in ["project", "home", "xdg/pw-env", "state", "bin"] {
            fs::create_dir_all(sandbox.path(dir)).unwrap();
        }
        // Keep tests away from the real OS keyring and from the network.
        fs::write(
            sandbox.path("xdg/pw-env/config.toml"),
            format!("{config}\n[defaults.cache]\nenabled = false\n[updates]\nenabled = false\n"),
        )
        .unwrap();
        sandbox
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.path().join(relative)
    }

    fn script(&self, name: &str, body: &str) -> PathBuf {
        let path = self.path("bin").join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn env(&self) -> Vec<(&'static str, String)> {
        let text = |path: PathBuf| path.to_str().unwrap().to_owned();
        vec![
            ("HOME", text(self.path("home"))),
            ("XDG_CONFIG_HOME", text(self.path("xdg"))),
            ("XDG_STATE_HOME", text(self.path("state"))),
            ("PATH", format!("{}:/usr/bin:/bin", text(self.path("bin")))),
        ]
    }

    fn write_env_file(&self, contents: &str) {
        fs::write(self.path("project/.env"), contents).unwrap();
        let output = Command::new(PW_ENV)
            .args(["approvals", "approve-fetch"])
            .arg(self.path("project"))
            .envs(self.env())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "approve-fetch failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// Run a shell command line in the project, with `$PW_ENV` naming the binary.
    fn run(&self, command_line: &str, steps: &[(&str, &str)]) -> (String, ExitStatus) {
        let mut command = CommandBuilder::new("/bin/sh");
        command.args(["-c", command_line]);
        command.cwd(self.path("project"));
        command.env_remove("PW_ENV_SHELL_START");
        command.env("PW_ENV", PW_ENV);
        for (key, value) in self.env() {
            command.env(key, value);
        }
        common::run_in_pty(command, steps)
    }

    /// Run `pw-env shell` with a stand-in shell that reports its environment.
    fn run_shell(&self, shell_name: &str, options: &str) -> String {
        let shell = self.script(
            shell_name,
            r#"echo "start=${PW_ENV_SHELL_START-unset} hello=${HELLO-unset}""#,
        );
        let (output, status) = self.run(
            &format!(
                "PW_ENV_SHELL_START=inherited HELLO=inherited \"$PW_ENV\" {options} shell --shell '{}'",
                shell.display()
            ),
            &[],
        );
        assert!(status.success(), "shell failed: {output}");
        output
    }
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

// ── pw-env shell ──

const OP_WITH_HELLO: &str = r#"case "$2" in
list) echo '[{"id":"hello","title":"HELLO"}]' ;;
*) echo from-backend ;;
esac"#;

#[test]
fn shell_marks_supported_shells_for_forced_autoload() {
    let sandbox = Sandbox::new("");
    for shell in ["bash", "zsh", "fish", "powershell", "pwsh"] {
        let output = sandbox.run_shell(shell, "");
        assert!(output.contains("start=1 "), "{shell}: {output}");
    }
}

#[test]
fn shell_marks_supported_shells_for_disabled_autoload() {
    let output = Sandbox::new("").run_shell("bash", "--no-autoload");
    assert!(output.contains("start=0 "), "{output}");
}

#[test]
fn shell_does_not_mark_unsupported_shells() {
    let output = Sandbox::new("").run_shell("othersh", "");
    assert!(output.contains("start=unset "), "{output}");
}

#[test]
fn shell_loads_the_project_environment() {
    let sandbox = Sandbox::new("");
    sandbox.script("op", OP_WITH_HELLO);
    sandbox.write_env_file("HELLO=\n");

    let output = sandbox.run_shell("bash", "");
    assert!(output.contains("hello=from-backend"), "{output}");
}

#[test]
fn shell_withholds_the_environment_in_command_scoped_mode() {
    let sandbox = Sandbox::new("");
    fs::write(
        sandbox.path("xdg/pw-env/config.toml"),
        format!(
            "[defaults.cache]\nenabled = false\n[[projects]]\npath = {:?}\ncommands = [\"cargo\"]\n",
            sandbox.path("project").canonicalize().unwrap()
        ),
    )
    .unwrap();
    sandbox.script("op", OP_WITH_HELLO);
    sandbox.write_env_file("HELLO=\n");

    let output = sandbox.run_shell("bash", "");
    assert!(output.contains("hello=unset"), "{output}");
}

#[test]
fn shell_requires_a_terminal_for_its_output() {
    let sandbox = Sandbox::new("");
    let shell = sandbox.script("bash", "echo started");
    let (output, status) = sandbox.run(
        &format!("\"$PW_ENV\" shell --shell '{}' >captured", shell.display()),
        &[],
    );

    assert!(!status.success());
    assert!(
        output.contains("pw-env shell requires an interactive terminal"),
        "{output}"
    );
    assert_eq!(read(&sandbox.path("project/captured")), "");
}

#[test]
fn shell_reports_when_no_shell_can_be_determined() {
    let (output, status) = Sandbox::new("").run("unset SHELL; \"$PW_ENV\" shell", &[]);

    assert!(!status.success());
    assert!(
        output.contains("Could not determine the current shell; pass --shell <PATH>"),
        "{output}"
    );
}

// ── choosing between several 1Password items ──

const DUPLICATE_ITEMS_PROMPT: &str = "Multiple 1Password items match API_KEY";

fn sandbox_with_duplicate_op_items() -> Sandbox {
    let sandbox = Sandbox::new("");
    sandbox.script(
        "op",
        r#"case "$2 $3 $4" in
"list "*) echo '[{"id":"first","title":"API_KEY"},{"id":"second","title":"API_KEY"}]' ;;
"get API_KEY "*) echo 'More than one item matches "API_KEY"' >&2; exit 1 ;;
"get "*" --format=json") echo '{"fields":[{"label":"password","type":"CONCEALED","value":"x"}]}' ;;
"get "*) echo "value-of-$3" ;;
"edit "*) cat >/dev/null; echo "$3" >>"$HOME/edited" ;;
esac"#,
    );
    sandbox.write_env_file("API_KEY=\n");
    sandbox
}

#[test]
fn duplicate_op_item_selection_uses_the_confirmed_item() {
    for (keys, chosen) in [(FIRST_ITEM, "first"), (SECOND_ITEM, "second")] {
        let sandbox = sandbox_with_duplicate_op_items();
        let (output, status) = sandbox.run(
            "\"$PW_ENV\" export",
            &[
                (DUPLICATE_ITEMS_PROMPT, keys),
                ("Existing values for these fields will be replaced", "y"),
            ],
        );

        assert!(status.success(), "{output}");
        assert!(output.contains(&format!("value-of-{chosen}")), "{output}");
        assert_eq!(read(&sandbox.path("home/edited")), format!("{chosen}\n"));
    }
}

#[test]
fn duplicate_op_items_stay_untouched_when_left_unresolved_or_declined() {
    let leave_unresolved: &[(&str, &str)] = &[(DUPLICATE_ITEMS_PROMPT, "\r")];
    let decline_update: &[(&str, &str)] = &[
        (DUPLICATE_ITEMS_PROMPT, FIRST_ITEM),
        ("Existing values for these fields will be replaced", "n"),
    ];
    for steps in [leave_unresolved, decline_update] {
        let sandbox = sandbox_with_duplicate_op_items();
        let (output, status) = sandbox.run("\"$PW_ENV\" export", steps);

        assert!(!status.success(), "{output}");
        assert!(!output.contains("value-of-"), "{output}");
        assert_eq!(read(&sandbox.path("home/edited")), "");
    }
}

#[test]
fn duplicate_op_items_are_reported_without_a_prompt_when_stderr_is_redirected() {
    let sandbox = sandbox_with_duplicate_op_items();
    let (output, status) = sandbox.run("\"$PW_ENV\" export 2>errors", &[]);
    let errors = read(&sandbox.path("project/errors"));

    assert!(!status.success(), "{output}");
    assert!(
        errors.contains("Multiple 1Password items found for 'API_KEY'"),
        "{errors}"
    );
}

// ── migrating a key that already exists in 1Password ──

fn migrate_existing_key(steps: &[(&str, &str)]) -> (Sandbox, String) {
    let sandbox = Sandbox::new("");
    sandbox.script(
        "op",
        r#"case "$2 $4" in
"list "*) echo '[{"id":"existing","title":"API_KEY"}]' ;;
"get --format=json") echo '{"fields":[{"label":"password","type":"CONCEALED","value":"stored-value"}]}' ;;
"get "*) echo plaintext-value ;;
"create "*|"edit "*) cat >/dev/null; echo "$2" >>"$HOME/writes" ;;
esac"#,
    );
    fs::write(sandbox.path("project/.env"), "API_KEY=plaintext-value\n").unwrap();
    let mut all_steps = vec![
        ("Select the plaintext entries to store", "\r"),
        ("available only to specific commands?", "n"),
    ];
    all_steps.extend_from_slice(steps);
    let (output, status) = sandbox.run("\"$PW_ENV\" migrate", &all_steps);
    assert!(status.success(), "migration failed: {output}");
    (sandbox, output)
}

#[test]
fn migrate_creates_a_new_item_when_requested() {
    let (sandbox, output) = migrate_existing_key(&[("already has values for API_KEY", CREATE_NEW)]);

    assert_eq!(read(&sandbox.path("home/writes")), "create\n", "{output}");
    assert_eq!(read(&sandbox.path("project/.env")), "API_KEY=\n");
}

#[test]
fn migrate_keeps_the_plaintext_value_when_skipped_or_declined() {
    let skip: &[(&str, &str)] = &[("already has values for API_KEY", "\r")];
    let decline_reuse: &[(&str, &str)] = &[
        ("already has values for API_KEY", SECOND_ITEM),
        ("preserving its existing associations?", "n"),
    ];
    for steps in [skip, decline_reuse] {
        let (sandbox, output) = migrate_existing_key(steps);

        assert!(
            output.contains("Migration skipped for 'API_KEY'; keeping in .env"),
            "{output}"
        );
        assert_eq!(read(&sandbox.path("home/writes")), "");
        assert_eq!(
            read(&sandbox.path("project/.env")),
            "API_KEY=plaintext-value\n"
        );
    }
}

// ── binding a GPG store to a project ──

const GPG_ENROLL_PROMPT: &str = "Enroll this new unbound GPG store?";

/// The stand-in `gpg` stores plaintext, so tests can read the store directly.
fn sandbox_with_gpg() -> Sandbox {
    let sandbox =
        Sandbox::new("[defaults]\nbackend = \"gpg\"\n[defaults.gpg]\nrecipient = \"dev\"\n");
    sandbox.script(
        "gpg",
        r#"case "$*" in
*--list-keys*) printf 'pub:u:2048:1:KEYID::::::scESC::::::\nfpr:::::::::0123456789ABCDEF0123456789ABCDEF01234567:\n' ;;
*) cat ;;
esac"#,
    );
    sandbox
}

#[test]
fn gpg_store_is_created_after_confirmation() {
    let sandbox = sandbox_with_gpg();
    let (output, status) = sandbox.run(
        "\"$PW_ENV\" add API_KEY stored-value",
        &[(GPG_ENROLL_PROMPT, "y")],
    );

    assert!(status.success(), "{output}");
    let store = read(&sandbox.path("project/.env.gpg"));
    assert!(store.contains("API_KEY=\"stored-value\"\n"), "{store}");
}

#[test]
fn gpg_store_is_not_created_when_declined() {
    let sandbox = sandbox_with_gpg();
    let (output, status) = sandbox.run(
        "\"$PW_ENV\" add API_KEY stored-value",
        &[(GPG_ENROLL_PROMPT, "n")],
    );

    assert!(!status.success(), "{output}");
    assert!(
        output.contains("new GPG store enrollment requires explicit interactive confirmation"),
        "{output}"
    );
    assert!(!sandbox.path("project/.env.gpg").exists());
}

#[test]
fn gpg_store_binding_is_denied_without_a_prompt_when_stderr_is_redirected() {
    let sandbox = sandbox_with_gpg();
    let (output, status) = sandbox.run("\"$PW_ENV\" add API_KEY stored-value 2>errors", &[]);
    let errors = read(&sandbox.path("project/errors"));

    assert!(!status.success(), "{output}");
    assert!(
        errors.contains("new GPG store enrollment requires explicit interactive confirmation"),
        "{errors}"
    );
    assert!(!sandbox.path("project/.env.gpg").exists());
}
