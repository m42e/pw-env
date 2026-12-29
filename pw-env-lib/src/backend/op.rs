use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::io::Write;
use std::process::Command;
use tracing::{debug, info, warn};

use super::{
    Backend, CREATED_WITH_FIELD_NAME, MIGRATED_FROM_FIELD_NAME, PROJECT_FIELD_NAME,
    REPOSITORY_FIELD_NAME, ResolveContext, SecretNotFound, StoreContext, error_like,
};

pub struct OpBackend;

#[derive(Debug)]
pub(crate) struct AmbiguousItems(String);

impl std::fmt::Display for AmbiguousItems {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AmbiguousItems {}

impl OpBackend {
    fn item_choice(
        id: &str,
        item: &serde_json::Value,
        key: &str,
        vault: Option<&str>,
    ) -> super::OpItemChoice {
        let metadata = |name: &str| {
            let values: Vec<_> = item
                .get("fields")
                .and_then(|fields| fields.as_array())
                .into_iter()
                .flatten()
                .filter(|field| {
                    field
                        .get("label")
                        .and_then(|label| label.as_str())
                        .is_some_and(|label| label.eq_ignore_ascii_case(name))
                })
                .filter_map(|field| field.get("value").and_then(|value| value.as_str()))
                .collect();
            (!values.is_empty()).then(|| values.join(", "))
        };
        super::OpItemChoice {
            id: id.to_owned(),
            title: item
                .get("title")
                .and_then(|title| title.as_str())
                .unwrap_or(key)
                .to_owned(),
            vault: item
                .get("vault")
                .and_then(|vault| vault.get("name"))
                .and_then(|name| name.as_str())
                .or(vault)
                .map(str::to_owned),
            created_at: item
                .get("created_at")
                .and_then(|date| date.as_str())
                .map(str::to_owned),
            directory: metadata(MIGRATED_FROM_FIELD_NAME),
            repository: metadata(REPOSITORY_FIELD_NAME),
            project: metadata(PROJECT_FIELD_NAME),
        }
    }

    fn is_multiple_items_error(error: &anyhow::Error) -> bool {
        let message = error.to_string().to_lowercase();
        message.contains("more than 1 item") || message.contains("more than one item")
    }

    /// Whether `op` reported that the vault, item, or field does not exist, as
    /// opposed to failing to look it up (for example a dismissed approval prompt).
    fn is_not_found_error(stderr: &str) -> bool {
        [
            "isn't an item",
            "isn't a field in the",
            "isn't a vault in this account",
            "does not have a field",
            "could not find item ",
        ]
        .iter()
        .any(|message| stderr.contains(message))
    }

    #[cfg(test)]
    fn text_field_assignment(field_name: &str, value: &str) -> String {
        format!("{field_name}[text]={value}")
    }

    #[cfg(test)]
    fn migration_field_assignments(ctx: &StoreContext) -> Vec<String> {
        let mut assignments = vec![
            Self::text_field_assignment(MIGRATED_FROM_FIELD_NAME, &ctx.migrated_from()),
            Self::text_field_assignment(CREATED_WITH_FIELD_NAME, &ctx.created_with()),
        ];
        if let Some(project) = ctx.project.as_deref() {
            assignments.push(Self::text_field_assignment(PROJECT_FIELD_NAME, project));
        }
        if let Some(repository) = ctx
            .repository
            .as_deref()
            .and_then(crate::resolve::safe_repository_identifier)
        {
            assignments.push(Self::text_field_assignment(
                REPOSITORY_FIELD_NAME,
                &repository,
            ));
        }
        assignments
    }

    fn migration_fields(ctx: &StoreContext) -> Vec<serde_json::Value> {
        let mut fields = vec![
            serde_json::json!({
                "type": "STRING",
                "label": MIGRATED_FROM_FIELD_NAME,
                "value": ctx.migrated_from()
            }),
            serde_json::json!({
                "type": "STRING",
                "label": CREATED_WITH_FIELD_NAME,
                "value": ctx.created_with()
            }),
        ];
        if let Some(project) = ctx.project.as_deref() {
            fields.push(serde_json::json!({
                "type": "STRING",
                "label": PROJECT_FIELD_NAME,
                "value": project
            }));
        }
        if let Some(repository) = ctx
            .repository
            .as_deref()
            .and_then(crate::resolve::safe_repository_identifier)
        {
            fields.push(serde_json::json!({
                "type": "STRING",
                "label": REPOSITORY_FIELD_NAME,
                "value": repository
            }));
        }
        fields
    }

    fn upsert_json_field(
        item: &mut serde_json::Value,
        label: &str,
        value: &str,
        field_type: &str,
    ) -> Result<()> {
        let object = item
            .as_object_mut()
            .ok_or_else(|| anyhow::anyhow!("1Password item JSON must be an object"))?;
        let fields_value = object
            .entry("fields")
            .or_insert_with(|| serde_json::json!([]));
        let fields = fields_value
            .as_array_mut()
            .ok_or_else(|| anyhow::anyhow!("1Password item fields must be an array"))?;

        if let Some(field) = fields.iter_mut().find(|field| {
            field.get("label").and_then(|value| value.as_str()) == Some(label)
                || field.get("id").and_then(|value| value.as_str()) == Some(label)
        }) {
            field["value"] = serde_json::Value::String(value.to_string());
        } else {
            fields.push(serde_json::json!({
                "type": field_type,
                "label": label,
                "value": value
            }));
        }
        Ok(())
    }

    fn contains_passkey(value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::Object(object) => object.iter().any(|(key, value)| {
                key.eq_ignore_ascii_case("passkey") || Self::contains_passkey(value)
            }),
            serde_json::Value::Array(values) => values.iter().any(Self::contains_passkey),
            serde_json::Value::String(value) => value.eq_ignore_ascii_case("passkey"),
            _ => false,
        }
    }

    /// Run `op` with the given arguments, optionally scoped to an account.
    fn run_op(args: &[&str], account: Option<&str>) -> Result<String> {
        let mut cmd = Command::new("op");
        cmd.args(args);
        if let Some(acct) = account {
            cmd.arg("--account").arg(acct);
        }
        // Ensure no interactive prompts corrupt our stdout
        cmd.stdin(std::process::Stdio::null());
        debug!("Running: op {}", args.join(" "));
        let output = super::run_command_with_timeout(
            cmd,
            "Failed to execute `op` CLI. Is 1Password CLI installed?",
        )?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let message = format!("op command failed: {stderr}");
            if Self::is_not_found_error(&stderr) {
                return Err(SecretNotFound(message).into());
            }
            bail!(message);
        }
        let stdout = String::from_utf8(output.stdout).context("op output was not valid UTF-8")?;
        Ok(stdout.trim().to_string())
    }

    fn run_op_write(
        args: &[&str],
        payload: &serde_json::Value,
        account: Option<&str>,
    ) -> Result<()> {
        let mut cmd = Command::new("op");
        cmd.args(args);
        if let Some(account) = account {
            cmd.arg("--account").arg(account);
        }
        cmd.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());

        debug!("Writing 1Password item JSON");
        let mut child = cmd
            .spawn()
            .context("Failed to start 1Password item write")?;
        {
            let mut stdin = child
                .stdin
                .take()
                .context("Missing 1Password item write stdin")?;
            serde_json::to_writer(&mut stdin, payload)
                .map_err(|_| anyhow::anyhow!("1Password item write failed"))?;
            stdin
                .flush()
                .map_err(|_| anyhow::anyhow!("1Password item write failed"))?;
        }
        let output =
            super::wait_with_output_timeout(child, "Failed to wait for 1Password item write")?;
        if !output.status.success() {
            bail!("1Password item write failed");
        }
        Ok(())
    }

    fn get_item_field(
        item: &str,
        field: &str,
        vault: Option<&str>,
        account: Option<&str>,
    ) -> Result<String> {
        let mut args = vec!["item", "get", item, "--fields", field, "--reveal"];
        let vault_arg;
        if let Some(v) = vault {
            vault_arg = format!("--vault={v}");
            args.push(&vault_arg);
        }
        Self::run_op(&args, account)
    }

    fn get_item_json(
        item: &str,
        vault: Option<&str>,
        account: Option<&str>,
    ) -> Result<serde_json::Value> {
        let mut args = vec!["item", "get", item, "--format=json", "--reveal"];
        let vault_arg;
        if let Some(v) = vault {
            vault_arg = format!("--vault={v}");
            args.push(&vault_arg);
        }
        let item_json = Self::run_op(&args, account)?;
        serde_json::from_str(&item_json).context("Failed to parse 1Password item JSON")
    }

    fn extract_field_from_value(item: &serde_json::Value, field_name: &str) -> Result<String> {
        item.get("fields")
            .and_then(|fields| fields.as_array())
            .and_then(|fields| {
                fields.iter().find(|field| {
                    field.get("label").and_then(|label| label.as_str()) == Some(field_name)
                })
            })
            .and_then(|field| field.get("value").and_then(|value| value.as_str()))
            .map(str::to_owned)
            .ok_or_else(|| {
                SecretNotFound(format!("Field '{field_name}' not found in 1Password item")).into()
            })
    }

    fn list_items(vault: Option<&str>, account: Option<&str>) -> Result<Vec<serde_json::Value>> {
        let mut args = vec!["item", "list", "--format=json"];
        let vault_arg;
        if let Some(v) = vault {
            vault_arg = format!("--vault={v}");
            args.push(&vault_arg);
        }
        let list_json = Self::run_op(&args, account)?;
        serde_json::from_str(&list_json).context("Failed to parse 1Password item list JSON")
    }

    fn item_matches_text_field(item: &serde_json::Value, field_name: &str, expected: &str) -> bool {
        item.get("fields")
            .and_then(|fields| fields.as_array())
            .is_some_and(|fields| {
                fields.iter().any(|field| {
                    let label = field.get("label").and_then(|value| value.as_str());
                    label.is_some_and(|label| label.eq_ignore_ascii_case(field_name))
                        && field
                            .get("value")
                            .and_then(|value| value.as_str())
                            .is_some_and(|value| {
                                if field_name.eq_ignore_ascii_case(REPOSITORY_FIELD_NAME) {
                                    crate::resolve::repository_identifiers_match(value, expected)
                                } else {
                                    value == expected
                                }
                            })
                })
            })
    }

    /// Resolve a key when multiple items share the same name, by checking
    /// metadata custom fields in directory, repository, then project order.
    fn resolve_by_metadata(
        key: &str,
        dir: Option<&std::path::Path>,
        repository: Option<&str>,
        project: Option<&str>,
        vault: Option<&str>,
        account: Option<&str>,
        interaction: Option<&dyn super::ResolutionInteraction>,
    ) -> Result<String> {
        let items = Self::list_items(vault, account)?;
        Self::resolve_by_metadata_from_list(
            key,
            &items,
            dir,
            repository,
            project,
            vault,
            account,
            interaction,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_by_metadata_from_list(
        key: &str,
        items: &[serde_json::Value],
        dir: Option<&std::path::Path>,
        repository: Option<&str>,
        project: Option<&str>,
        vault: Option<&str>,
        account: Option<&str>,
        interaction: Option<&dyn super::ResolutionInteraction>,
    ) -> Result<String> {
        let repository = repository.and_then(crate::resolve::safe_repository_identifier);
        // Filter by items whose title matches the key
        let matching: Vec<&serde_json::Value> = items
            .iter()
            .filter(|item| item.get("title").and_then(|t| t.as_str()) == Some(key))
            .collect();

        if matching.is_empty() {
            return Err(
                SecretNotFound(format!("No 1Password items found with title '{key}'")).into(),
            );
        }

        if matching.len() == 1 {
            let id = matching[0]
                .get("id")
                .and_then(|i| i.as_str())
                .ok_or_else(|| anyhow::anyhow!("1Password item missing id"))?;
            return Self::get_item_field(id, "label=password", vault, account);
        }

        let mut candidates: Vec<(String, serde_json::Value)> = Vec::with_capacity(matching.len());
        for item_summary in matching {
            let id = item_summary
                .get("id")
                .and_then(|i| i.as_str())
                .ok_or_else(|| anyhow::anyhow!("1Password item missing id"))?;
            let full_json = Self::run_op(&["item", "get", id, "--format=json"], account)?;
            let full_item: serde_json::Value =
                serde_json::from_str(&full_json).context("Failed to parse op item get JSON")?;
            candidates.push((id.to_string(), full_item));
        }

        // Prefer the originating directory, including when repository/project names collide.
        if let Some(dir) = dir {
            let directory_matches: Vec<_> = candidates
                .iter()
                .filter(|(_, item)| {
                    item.get("fields")
                        .and_then(|fields| fields.as_array())
                        .is_some_and(|fields| {
                            fields.iter().any(|field| {
                                field
                                    .get("label")
                                    .and_then(|label| label.as_str())
                                    .is_some_and(|label| {
                                        label.eq_ignore_ascii_case(MIGRATED_FROM_FIELD_NAME)
                                    })
                                    && field
                                        .get("value")
                                        .and_then(|value| value.as_str())
                                        .is_some_and(|value| {
                                            let origin = std::path::Path::new(value);
                                            origin == dir
                                                || origin
                                                    .canonicalize()
                                                    .ok()
                                                    .zip(dir.canonicalize().ok())
                                                    .is_some_and(|(origin, current)| {
                                                        origin == current
                                                    })
                                        })
                            })
                        })
                })
                .cloned()
                .collect();
            if !directory_matches.is_empty() {
                candidates = directory_matches;
            }
            if candidates.len() == 1 {
                return Self::get_item_field(&candidates[0].0, "label=password", vault, account);
            }
        }

        if let Some(repository) = repository.as_deref() {
            info!(
                "Found {} items named '{key}', disambiguating by repository '{repository}'",
                candidates.len()
            );
            let repository_filtered: Vec<(String, serde_json::Value)> = candidates
                .iter()
                .filter(|(_, item)| {
                    Self::item_matches_text_field(item, REPOSITORY_FIELD_NAME, repository)
                })
                .cloned()
                .collect();
            if !repository_filtered.is_empty() {
                candidates = repository_filtered;
            }
            if candidates.len() == 1 {
                debug!(
                    "Matched item '{}' by repository field '{repository}'",
                    candidates[0].0
                );
                return Self::get_item_field(&candidates[0].0, "label=password", vault, account);
            }
        }

        if let Some(project) = project {
            info!(
                "Found {} items named '{key}', disambiguating by project '{project}'",
                candidates.len()
            );
            let project_filtered: Vec<(String, serde_json::Value)> = candidates
                .iter()
                .filter(|(_, item)| {
                    Self::item_matches_text_field(item, PROJECT_FIELD_NAME, project)
                })
                .cloned()
                .collect();
            if !project_filtered.is_empty() {
                candidates = project_filtered;
            }
            if candidates.len() == 1 {
                debug!(
                    "Matched item '{}' by project field '{project}'",
                    candidates[0].0
                );
                return Self::get_item_field(&candidates[0].0, "label=password", vault, account);
            }
        }

        if let (Some(interaction), Some(dir)) = (interaction, dir) {
            let choices: Vec<_> = candidates
                .iter()
                .map(|(id, item)| Self::item_choice(id, item, key, vault))
                .collect();
            if let Some(index) =
                interaction.select_op_item(key, &choices, dir, repository.as_deref(), project)?
            {
                let (id, _) = candidates
                    .get(index)
                    .ok_or_else(|| anyhow::anyhow!("Invalid 1Password item selection"))?;
                // Fetch revealed JSON only after selection; preserve all existing fields.
                let mut item = Self::get_item_json(id, vault, account)?;
                if Self::contains_passkey(&item) {
                    bail!(
                        "Cannot update 1Password item '{id}' because JSON templates do not support passkeys"
                    );
                }
                Self::upsert_json_field(
                    &mut item,
                    MIGRATED_FROM_FIELD_NAME,
                    &dir.display().to_string(),
                    "STRING",
                )?;
                if let Some(repository) = repository.as_deref() {
                    Self::upsert_json_field(
                        &mut item,
                        REPOSITORY_FIELD_NAME,
                        repository,
                        "STRING",
                    )?;
                }
                if let Some(project) = project {
                    Self::upsert_json_field(&mut item, PROJECT_FIELD_NAME, project, "STRING")?;
                }
                let mut args = vec!["item", "edit", id.as_str()];
                let vault_arg = vault.map(|vault| format!("--vault={vault}"));
                if let Some(vault_arg) = vault_arg.as_deref() {
                    args.push(vault_arg);
                }
                Self::run_op_write(&args, &item, account)?;
                return Self::get_item_field(id, "label=password", vault, account);
            }
        }

        Err(AmbiguousItems(format!(
            "Multiple 1Password items found for '{key}': directory {}, repository {:?}, project {:?} did not disambiguate the matching item IDs: {}. Resolve the duplicate items in 1Password or correct their migrated_from/project/repository fields, then retry.",
            dir.map(|dir| dir.display().to_string())
                .unwrap_or_else(|| "(unknown)".into()),
            repository,
            project,
            candidates
                .iter()
                .map(|(id, _)| id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )).into())
    }

    /// Resolve multiple key-only lookups while reusing the item data that can be shared.
    ///
    /// A configured item is fetched once and all requested fields are extracted locally. When
    /// keys map to individual items, one list call identifies missing keys before the remaining
    /// matching items are fetched.
    pub fn resolve_batch(keys: &[&str], ctx: &ResolveContext) -> BTreeMap<String, Result<String>> {
        let op_config = ctx.config.effective_op(ctx.dir);
        let vault = op_config.resolved_vault();
        let account = op_config.account.as_deref();
        let mut results = BTreeMap::new();

        if let Some(item) = ctx.config.effective_item(ctx.dir) {
            match Self::get_item_json(item, vault, account) {
                Ok(item_json) => {
                    for key in keys {
                        results.insert(
                            (*key).to_string(),
                            Self::extract_field_from_value(&item_json, key),
                        );
                    }
                }
                Err(error) => {
                    for key in keys {
                        results.insert(
                            (*key).to_string(),
                            Err(error_like(
                                &error,
                                format!("Failed to fetch 1Password item '{item}': {error}"),
                            )),
                        );
                    }
                }
            }
            return results;
        }

        let items = match Self::list_items(vault, account) {
            Ok(items) => items,
            Err(error) => {
                for key in keys {
                    results.insert(
                        (*key).to_string(),
                        Err(error_like(
                            &error,
                            format!("Failed to list 1Password items: {error}"),
                        )),
                    );
                }
                return results;
            }
        };

        for key in keys {
            let matching: Vec<&serde_json::Value> = items
                .iter()
                .filter(|item| item.get("title").and_then(|title| title.as_str()) == Some(key))
                .collect();

            let result = if matching.is_empty() {
                Err(SecretNotFound(format!("No 1Password items found with title '{key}'")).into())
            } else if matching.len() == 1 {
                let item_id = matching[0]
                    .get("id")
                    .and_then(|id| id.as_str())
                    .ok_or_else(|| anyhow::anyhow!("1Password item missing id"));
                match item_id {
                    Ok(item_id) => Self::get_item_field(item_id, "label=password", vault, account),
                    Err(error) => Err(error),
                }
            } else {
                Self::resolve_by_metadata_from_list(
                    key,
                    &items,
                    Some(ctx.dir),
                    ctx.repository.as_deref(),
                    ctx.project.as_deref(),
                    vault,
                    account,
                    ctx.interaction,
                )
            };

            results.insert((*key).to_string(), result);
        }

        results
    }
}

impl Backend for OpBackend {
    fn resolve(&self, key: &str, reference: Option<&str>, ctx: &ResolveContext) -> Result<String> {
        let op_config = ctx.config.effective_op(ctx.dir);
        let account = op_config.account.as_deref();

        if let Some(ref_str) = reference {
            // Direct op:// reference
            if ref_str.starts_with("op://") {
                debug!("Resolving 1Password reference: {ref_str}");
                let resolved_reference = op_config.resolve_reference(ref_str);
                return Self::run_op(&["read", &resolved_reference], account);
            }
        }

        // Key-based lookup: look up as a field on the configured item, or as an item name
        if let Some(item) = ctx.config.effective_item(ctx.dir) {
            debug!("Resolving key '{key}' as field on item '{item}'");
            let label_arg = format!("label={key}");
            Self::get_item_field(
                item,
                label_arg.as_str(),
                op_config.resolved_vault(),
                account,
            )
        } else if let Some(vault) = op_config.resolved_vault() {
            // Search for an item named after the key in the configured vault
            debug!("Resolving key '{key}' as item in vault '{vault}'");
            let result = Self::get_item_field(key, "label=password", Some(vault), account);
            match result {
                Ok(value) => Ok(value),
                Err(e) if Self::is_multiple_items_error(&e) => {
                    debug!(
                        "Multiple items match '{key}', disambiguating by directory/repository/project metadata"
                    );
                    Self::resolve_by_metadata(
                        key,
                        Some(ctx.dir),
                        ctx.repository.as_deref(),
                        ctx.project.as_deref(),
                        Some(vault),
                        account,
                        ctx.interaction,
                    )
                }
                Err(e) => Err(e),
            }
        } else {
            debug!("Resolving key '{key}' as item (no vault configured)");
            let result = Self::get_item_field(key, "label=password", None, account);
            match result {
                Ok(value) => Ok(value),
                Err(e) if Self::is_multiple_items_error(&e) => {
                    debug!(
                        "Multiple items match '{key}', disambiguating by directory/repository/project metadata"
                    );
                    Self::resolve_by_metadata(
                        key,
                        Some(ctx.dir),
                        ctx.repository.as_deref(),
                        ctx.project.as_deref(),
                        None,
                        account,
                        ctx.interaction,
                    )
                }
                Err(e) => Err(e),
            }
        }
    }

    fn store_for_migration(
        &self,
        key: &str,
        value: &str,
        ctx: &StoreContext,
        interaction: Option<&dyn super::ResolutionInteraction>,
    ) -> Result<String> {
        let Some(interaction) = interaction else {
            self.store(key, value, ctx)?;
            return Ok(value.to_owned());
        };
        let config = ctx.config.effective_op(ctx.dir);
        let vault = config.resolved_vault();
        let account = config.account.as_deref();
        let mut existing = Vec::new();
        if let Some(id) = ctx.config.effective_item(ctx.dir) {
            // A configured item stores this key as a field rather than its password.
            let item = Self::get_item_json(id, vault, account)?;
            if let Ok(secret) = Self::extract_field_from_value(&item, key) {
                existing.push((id.to_owned(), item, secret));
            }
        } else {
            for summary in Self::list_items(vault, account)? {
                if summary.get("title").and_then(|title| title.as_str()) != Some(key) {
                    continue;
                }
                let id = summary
                    .get("id")
                    .and_then(|id| id.as_str())
                    .ok_or_else(|| anyhow::anyhow!("1Password item missing id"))?;
                let item = Self::get_item_json(id, vault, account)?;
                let secret = Self::extract_field_from_value(&item, "password")?;
                existing.push((id.to_owned(), item, secret));
            }
        }
        if existing.is_empty() {
            self.store(key, value, ctx)?;
            return Ok(value.to_owned());
        }
        let choices: Vec<_> = existing
            .iter()
            .map(|(id, item, secret)| super::OpMigrationItem {
                item: Self::item_choice(id, item, key, vault),
                matches_plaintext: secret == value,
            })
            .collect();
        match interaction.select_op_migration_item(key, &choices)? {
            super::OpMigrationChoice::CreateNew => {
                if ctx.config.effective_item(ctx.dir).is_some() {
                    bail!(
                        "Cannot create a separate item while a shared 1Password item is configured; change the item configuration first or reuse its value. Keeping in .env."
                    );
                }
                self.store(key, value, ctx)?;
                Ok(value.to_owned())
            }
            super::OpMigrationChoice::Skip => {
                bail!("Migration skipped for '{key}'; keeping in .env")
            }
            super::OpMigrationChoice::Reuse(index) => {
                let (id, item, secret) = existing
                    .get(index)
                    .ok_or_else(|| anyhow::anyhow!("Invalid 1Password item selection"))?;
                let mut item = item.clone();
                if Self::contains_passkey(&item) {
                    bail!(
                        "Cannot update 1Password item '{id}' because JSON templates do not support passkeys"
                    );
                }
                // Retain associations with other projects when sharing this value.
                for (label, metadata) in [
                    (MIGRATED_FROM_FIELD_NAME, Some(ctx.migrated_from())),
                    (
                        REPOSITORY_FIELD_NAME,
                        ctx.repository
                            .as_deref()
                            .and_then(crate::resolve::safe_repository_identifier),
                    ),
                    (PROJECT_FIELD_NAME, ctx.project.clone()),
                ] {
                    if let Some(metadata) = metadata
                        && !Self::item_matches_text_field(&item, label, &metadata)
                    {
                        item["fields"]
                            .as_array_mut()
                            .ok_or_else(|| {
                                anyhow::anyhow!("1Password item fields must be an array")
                            })?
                            .push(
                                serde_json::json!({"label":label,"type":"STRING","value":metadata}),
                            );
                    }
                }
                let mut args = vec!["item", "edit", id.as_str()];
                let vault_arg = vault.map(|vault| format!("--vault={vault}"));
                if let Some(vault_arg) = vault_arg.as_deref() {
                    args.push(vault_arg);
                }
                Self::run_op_write(&args, &item, account)?;
                Ok(secret.clone())
            }
        }
    }

    fn store(&self, key: &str, value: &str, ctx: &StoreContext) -> Result<()> {
        let op_config = ctx.config.effective_op(ctx.dir);
        let account = op_config.account.as_deref();
        let metadata_fields = Self::migration_fields(ctx);
        let vault = op_config.resolved_vault();
        let vault_arg = vault.map(|vault| format!("--vault={vault}"));

        if let Some(item) = ctx.config.effective_item(ctx.dir) {
            // Try to edit the existing item first, preserving its supported fields.
            debug!("Storing key '{key}' as field on item '{item}'");
            if let Ok(mut item_json) = Self::get_item_json(item, vault, account) {
                if Self::contains_passkey(&item_json) {
                    bail!(
                        "Cannot update 1Password item '{item}' because JSON templates do not support passkeys"
                    );
                }

                Self::upsert_json_field(&mut item_json, key, value, "CONCEALED")?;
                for field in &metadata_fields {
                    let label = field
                        .get("label")
                        .and_then(|value| value.as_str())
                        .ok_or_else(|| anyhow::anyhow!("1Password metadata field has no label"))?;
                    let field_value = field
                        .get("value")
                        .and_then(|value| value.as_str())
                        .ok_or_else(|| anyhow::anyhow!("1Password metadata field has no value"))?;
                    Self::upsert_json_field(&mut item_json, label, field_value, "STRING")?;
                }

                let mut args = vec!["item", "edit", item];
                if let Some(vault_arg) = vault_arg.as_deref() {
                    args.push(vault_arg);
                }
                if Self::run_op_write(&args, &item_json, account).is_ok() {
                    return Ok(());
                }
            }
            warn!("Failed to edit item '{item}', trying to create new item");
        }

        // Create a new item with the key as the item name.
        let mut fields = vec![serde_json::json!({
            "id": "password",
            "type": "CONCEALED",
            "purpose": "PASSWORD",
            "label": "password",
            "value": value
        })];
        fields.extend(metadata_fields);
        let payload = serde_json::json!({
            "category": "LOGIN",
            "title": key,
            "fields": fields
        });
        let mut args = vec!["item", "create"];
        if let Some(vault_arg) = vault_arg.as_deref() {
            args.push(vault_arg);
        }
        args.push("-");
        Self::run_op_write(&args, &payload, account)?;
        Ok(())
    }

    fn has(&self, key: &str, ctx: &ResolveContext) -> Result<bool> {
        match self.resolve(key, None, ctx) {
            Ok(_) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    fn reference_url(&self, key: &str, ctx: &StoreContext) -> Option<String> {
        let op_config = ctx.config.effective_op(ctx.dir);
        let vault = op_config.vault.as_deref()?;
        if let Some(item) = ctx.config.effective_item(ctx.dir) {
            Some(format!("op://{vault}/{item}/{key}"))
        } else {
            Some(format!("op://{vault}/{key}/password"))
        }
    }

    fn name(&self) -> &str {
        "1Password"
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::config::{Config, Defaults, LogConfig, UpdateConfig};
    use std::path::Path;

    #[test]
    fn migration_fields_include_required_metadata() {
        let config = Config {
            defaults: Defaults::default(),
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        };
        let ctx = StoreContext {
            dir: Path::new("/work/project"),
            config: &config,
            project: Some("my-project".to_string()),
            repository: Some("my-repository".to_string()),
        };

        let fields = OpBackend::migration_fields(&ctx);

        assert_eq!(fields.len(), 4);
        assert!(fields.iter().any(|field| {
            field["label"] == MIGRATED_FROM_FIELD_NAME && field["value"] == "/work/project"
        }));
        assert!(fields.iter().any(|field| {
            field["label"] == CREATED_WITH_FIELD_NAME
                && field["value"] == format!("pw-env ({})", env!("CARGO_PKG_VERSION"))
        }));
        assert!(fields.iter().any(|field| {
            field["label"] == PROJECT_FIELD_NAME && field["value"] == "my-project"
        }));
        assert!(fields.iter().any(|field| {
            field["label"] == REPOSITORY_FIELD_NAME && field["value"] == "my-repository"
        }));
    }

    #[test]
    fn repository_metadata_is_canonical_and_legacy_credentials_only_match_in_memory() {
        let config = Config::default();
        let ctx = StoreContext {
            dir: Path::new("/work/project"),
            config: &config,
            project: None,
            repository: Some(
                "https://deploy-user:ghp_dummy-secret@github.com/example/repo.git?token=query-secret"
                    .to_string(),
            ),
        };
        let fields = OpBackend::migration_fields(&ctx);
        let repository = fields
            .iter()
            .find(|field| field["label"] == REPOSITORY_FIELD_NAME)
            .unwrap();
        assert_eq!(repository["value"], "github.com/example/repo.git");
        assert!(!repository.to_string().contains("ghp_dummy-secret"));
        assert!(!repository.to_string().contains("query-secret"));

        let legacy_item = serde_json::json!({
            "fields": [{
                "label": REPOSITORY_FIELD_NAME,
                "value": "https://old-user:old-token@github.com/example/repo.git?token=old-query"
            }]
        });
        assert!(OpBackend::item_matches_text_field(
            &legacy_item,
            REPOSITORY_FIELD_NAME,
            "github.com/example/repo.git"
        ));
        assert!(!OpBackend::item_matches_text_field(
            &legacy_item,
            REPOSITORY_FIELD_NAME,
            "github.com/example/other.git"
        ));
    }

    #[test]
    fn upsert_json_field_updates_a_field_matching_by_label_or_id() {
        let mut item = serde_json::json!({
            "fields": [
                {"label": "label-only", "value": "old-label"},
                {"id": "id-only", "value": "old-id"}
            ]
        });

        OpBackend::upsert_json_field(&mut item, "label-only", "new-label", "STRING").unwrap();
        OpBackend::upsert_json_field(&mut item, "id-only", "new-id", "STRING").unwrap();

        assert_eq!(item["fields"].as_array().unwrap().len(), 2);
        assert_eq!(item["fields"][0]["value"], "new-label");
        assert_eq!(item["fields"][1]["value"], "new-id");
    }

    #[test]
    fn contains_passkey_checks_array_and_string_values() {
        assert!(OpBackend::contains_passkey(&serde_json::json!([
            "not-a-passkey",
            "PassKey"
        ])));
        assert!(OpBackend::contains_passkey(&serde_json::json!("passkey")));
        assert!(!OpBackend::contains_passkey(&serde_json::json!("password")));
    }

    #[test]
    fn test_text_field_assignment_format() {
        let result = OpBackend::text_field_assignment("api_key", "myvalue");
        assert_eq!(result, "api_key[text]=myvalue");
    }

    #[test]
    fn test_migration_field_assignments_with_project() {
        let config = Config {
            defaults: Defaults::default(),
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        };
        let ctx = StoreContext {
            dir: Path::new("/work/project"),
            config: &config,
            project: Some("my-project".to_string()),
            repository: None,
        };
        let assignments = OpBackend::migration_field_assignments(&ctx);
        assert!(assignments.contains(&"migrated_from[text]=/work/project".to_string()));
        assert!(assignments.contains(&format!(
            "created-with[text]=pw-env ({})",
            env!("CARGO_PKG_VERSION")
        )));
        assert!(assignments.contains(&"project[text]=my-project".to_string()));
    }

    #[test]
    fn test_migration_field_assignments_without_project() {
        let config = Config {
            defaults: Defaults::default(),
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        };
        let ctx = StoreContext {
            dir: Path::new("/work/project"),
            config: &config,
            project: None,
            repository: None,
        };
        let assignments = OpBackend::migration_field_assignments(&ctx);
        assert!(assignments.contains(&"migrated_from[text]=/work/project".to_string()));
        assert!(assignments.contains(&format!(
            "created-with[text]=pw-env ({})",
            env!("CARGO_PKG_VERSION")
        )));
        assert_eq!(assignments.len(), 2);
    }

    #[test]
    fn test_migration_field_assignments_include_project_and_source_dir() {
        let config = Config {
            defaults: Defaults::default(),
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        };
        let ctx = StoreContext {
            dir: Path::new("/tmp/example/service"),
            config: &config,
            project: Some("example".to_string()),
            repository: Some("git@github.com:example/example.git".to_string()),
        };

        let assignments = OpBackend::migration_field_assignments(&ctx);

        assert!(assignments.contains(&"migrated_from[text]=/tmp/example/service".to_string()));
        assert!(assignments.contains(&format!(
            "created-with[text]=pw-env ({})",
            env!("CARGO_PKG_VERSION")
        )));
        assert!(assignments.contains(&"project[text]=example".to_string()));
        assert!(
            assignments.contains(&"repository[text]=github.com/example/example.git".to_string())
        );
    }

    // ------- Mock-op infrastructure -------

    fn with_mock_op<F: FnOnce()>(script: &str, f: F) {
        let _guard = super::super::MOCK_PATH_MUTEX
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let dir = tempfile::TempDir::new().unwrap();
        let script_path = dir.path().join("op");
        std::fs::write(&script_path, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&script_path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&script_path, perms).unwrap();
        }
        let old_path = std::env::var_os("PATH").unwrap_or_default();
        let new_path = std::env::join_paths(
            std::iter::once(dir.path().to_path_buf()).chain(std::env::split_paths(&old_path)),
        )
        .unwrap();
        // SAFETY: guarded by MOCK_PATH_MUTEX, single-threaded access to PATH
        unsafe { std::env::set_var("PATH", &new_path) };
        f();
        unsafe { std::env::set_var("PATH", &old_path) };
    }

    fn make_op_resolve_context<'a>(
        config: &'a Config,
        dir: &'a Path,
    ) -> super::super::ResolveContext<'a> {
        super::super::ResolveContext {
            dir,
            config,
            project: Some("test-project".to_string()),
            repository: Some("git@github.com:example/test-repo.git".to_string()),
            interaction: None,
        }
    }

    #[test]
    fn backend_store_creates_password_field_for_new_item() {
        with_mock_op(
            "#!/bin/sh\nif [ \"$1\" = \"item\" ] && [ \"$2\" = \"create\" ]; then\n  payload=$(cat)\n  case \"$payload\" in\n    *CONCEALED*super-secret*) exit 0 ;;\n  esac\nfi\necho 'missing concealed password field' >&2\nexit 1\n",
            || {
                let config = Config {
                    defaults: Defaults::default(),
                    log: LogConfig::default(),
                    updates: UpdateConfig::default(),
                    projects: vec![],
                };
                let dir = Path::new("/tmp");
                let ctx = StoreContext {
                    dir,
                    config: &config,
                    project: None,
                    repository: None,
                };
                let backend = OpBackend;
                assert!(backend.store("MY_KEY", "super-secret", &ctx).is_ok());
            },
        );
    }

    #[test]
    fn backend_store_creation_sends_secret_only_in_json_stdin() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let argv_log = temp_dir.path().join("argv.log");
        let stdin_log = temp_dir.path().join("stdin.json");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\ncat > '{}'\nexit 0\n",
            argv_log.display(),
            stdin_log.display()
        );
        let secret = "line one 'quote' \\ path\nfield=value";

        with_mock_op(&script, || {
            let config = Config {
                defaults: Defaults {
                    op: crate::config::OpConfig {
                        vault: Some("WorkVault".to_string()),
                        account: Some("work@example.com".to_string()),
                        ..Default::default()
                    },
                    ..Defaults::default()
                },
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = StoreContext {
                dir: Path::new("/tmp"),
                config: &config,
                project: None,
                repository: None,
            };
            OpBackend.store("API_KEY", secret, &ctx).unwrap();
        });

        let argv = std::fs::read_to_string(&argv_log).unwrap();
        assert!(!argv.contains("line one"));
        assert!(argv.lines().any(|line| line == "--vault=WorkVault"));
        assert!(argv.lines().any(|line| line == "--account"));
        let payload: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&stdin_log).unwrap()).unwrap();
        let password_field = payload["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|field| field["label"] == "password")
            .unwrap();
        assert_eq!(password_field["type"], "CONCEALED");
        assert_eq!(password_field["value"], secret);
    }

    #[test]
    fn backend_store_edit_preserves_existing_fields_and_keeps_secret_out_of_argv() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let argv_log = temp_dir.path().join("argv.log");
        let stdin_log = temp_dir.path().join("stdin.json");
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"item\" ] && [ \"$2\" = \"get\" ]; then\n  printf '%s\\n' '{{\"category\":\"LOGIN\",\"title\":\"Existing\",\"fields\":[{{\"id\":\"username\",\"type\":\"STRING\",\"label\":\"username\",\"value\":\"keep-me\"}}],\"sections\":[{{\"id\":\"custom\",\"title\":\"Keep me\",\"fields\":[]}}]}}'\n  exit 0\nfi\nprintf '%s\\n' \"$@\" > '{}'\ncat > '{}'\nexit 0\n",
            argv_log.display(),
            stdin_log.display()
        );
        let secret = "edit secret with spaces = quotes ' and \\slashes\\";

        let config = Config {
            defaults: Defaults {
                op: crate::config::OpConfig {
                    item: Some("Existing".to_string()),
                    vault: Some("WorkVault".to_string()),
                    ..Default::default()
                },
                ..Defaults::default()
            },
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        };
        let ctx = StoreContext {
            dir: Path::new("/tmp"),
            config: &config,
            project: None,
            repository: None,
        };
        with_mock_op(&script, || {
            OpBackend.store("API_KEY", secret, &ctx).unwrap();
        });

        let argv = std::fs::read_to_string(&argv_log).unwrap();
        assert!(!argv.contains("edit secret"));
        assert!(argv.lines().any(|line| line == "item"));
        let payload: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&stdin_log).unwrap()).unwrap();
        assert_eq!(payload["sections"][0]["title"], "Keep me");
        let api_field = payload["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|field| field["label"] == "API_KEY")
            .unwrap();
        assert_eq!(api_field["value"], secret);
        assert_eq!(payload["fields"][0]["value"], "keep-me");
    }

    #[test]
    fn backend_store_rejects_existing_passkey_items() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let marker = temp_dir.path().join("write-attempted");
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"item\" ] && [ \"$2\" = \"get\" ]; then\n  echo '{{\"category\":\"LOGIN\",\"passkey\":{{\"credentialId\":\"id\"}},\"fields\":[]}}'\n  exit 0\nfi\ntouch '{}'\nexit 0\n",
            marker.display()
        );
        let config = Config {
            defaults: Defaults {
                op: crate::config::OpConfig {
                    item: Some("Passkey item".to_string()),
                    ..Default::default()
                },
                ..Defaults::default()
            },
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        };
        let ctx = StoreContext {
            dir: Path::new("/tmp"),
            config: &config,
            project: None,
            repository: None,
        };
        with_mock_op(&script, || {
            let error = OpBackend
                .store("API_KEY", "secret", &ctx)
                .expect_err("passkey item updates must be rejected");
            assert!(error.to_string().contains("passkeys"));
        });
        assert!(!marker.exists());
    }

    #[test]
    fn backend_store_does_not_return_secret_from_write_stderr() {
        let secret = "stderr synthetic secret";
        let script = format!("#!/bin/sh\necho '{}' >&2\nexit 1\n", secret);
        let config = Config {
            defaults: Defaults::default(),
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        };
        let ctx = StoreContext {
            dir: Path::new("/tmp"),
            config: &config,
            project: None,
            repository: None,
        };
        with_mock_op(&script, || {
            let error = OpBackend
                .store("API_KEY", secret, &ctx)
                .expect_err("a failed OP write must return an error");
            assert!(!error.to_string().contains(secret));
            assert_eq!(error.to_string(), "1Password item write failed");
        });
    }

    #[test]
    fn run_op_returns_stdout_on_success() {
        with_mock_op("#!/bin/sh\necho 'op-value'\n", || {
            let result = OpBackend::run_op(&["any", "arg"], None);
            assert_eq!(result.unwrap(), "op-value");
        });
    }

    #[test]
    fn run_op_returns_err_on_non_zero_exit() {
        with_mock_op("#!/bin/sh\necho 'error' >&2\nexit 1\n", || {
            let result = OpBackend::run_op(&["any", "arg"], None);
            assert!(result.is_err());
        });
    }

    #[test]
    fn backend_resolve_with_op_reference() {
        with_mock_op("#!/bin/sh\necho 'op-secret'\n", || {
            let config = Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let dir = Path::new("/tmp");
            let ctx = make_op_resolve_context(&config, dir);
            let backend = OpBackend;
            let result = backend.resolve("API_KEY", Some("op://vault/item/field"), &ctx);
            assert_eq!(result.unwrap(), "op-secret");
        });
    }

    #[test]
    fn backend_resolve_with_op_reference_applies_vault_alias() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let argv_log = temp_dir.path().join("argv.log");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\necho 'op-alias-secret'\n",
            argv_log.display()
        );

        with_mock_op(&script, || {
            let config = Config {
                defaults: Defaults {
                    op: crate::config::OpConfig {
                        vault_aliases: BTreeMap::from([(
                            "work".to_string(),
                            "Work Vault".to_string(),
                        )]),
                        ..Default::default()
                    },
                    ..Defaults::default()
                },
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = make_op_resolve_context(&config, Path::new("/tmp"));
            let result = OpBackend.resolve("API_KEY", Some("op://work/item/field"), &ctx);

            assert_eq!(result.unwrap(), "op-alias-secret");
        });

        let argv = std::fs::read_to_string(&argv_log).unwrap();
        assert_eq!(
            argv.lines().collect::<Vec<_>>(),
            ["read", "op://Work Vault/item/field"]
        );
    }

    #[test]
    fn backend_has_returns_true_when_resolve_succeeds() {
        with_mock_op("#!/bin/sh\necho 'some-value'\n", || {
            let config = Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let dir = Path::new("/tmp");
            let ctx = make_op_resolve_context(&config, dir);
            let backend = OpBackend;
            assert!(backend.has("MY_KEY", &ctx).unwrap());
        });
    }

    #[test]
    fn backend_has_returns_false_when_resolve_fails() {
        with_mock_op("#!/bin/sh\necho 'error' >&2\nexit 1\n", || {
            let config = Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let dir = Path::new("/tmp");
            let ctx = make_op_resolve_context(&config, dir);
            let backend = OpBackend;
            assert!(!backend.has("MY_KEY", &ctx).unwrap());
        });
    }

    #[test]
    fn backend_name_is_1password() {
        assert_eq!(OpBackend.name(), "1Password");
    }

    #[test]
    fn run_op_with_account_argument() {
        with_mock_op("#!/bin/sh\necho 'acct-value'\n", || {
            let result = OpBackend::run_op(&["item", "get", "test"], Some("my-account"));
            assert_eq!(result.unwrap(), "acct-value");
        });
    }

    #[test]
    fn get_item_field_with_vault_arg() {
        with_mock_op("#!/bin/sh\necho 'vault-secret'\n", || {
            let result =
                OpBackend::get_item_field("my-item", "label=password", Some("MyVault"), None);
            assert_eq!(result.unwrap(), "vault-secret");
        });
    }

    #[test]
    fn backend_resolve_with_item_configured() {
        with_mock_op("#!/bin/sh\necho 'item-field-value'\n", || {
            let config = Config {
                defaults: Defaults {
                    op: crate::config::OpConfig {
                        item: Some("my-op-item".to_string()),
                        ..Default::default()
                    },
                    ..Defaults::default()
                },
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = make_op_resolve_context(&config, Path::new("/tmp"));
            let result = OpBackend.resolve("MY_KEY", None, &ctx);
            assert_eq!(result.unwrap(), "item-field-value");
        });
    }

    #[test]
    fn backend_resolve_with_vault_configured() {
        with_mock_op("#!/bin/sh\necho 'vault-item-value'\n", || {
            let config = Config {
                defaults: Defaults {
                    op: crate::config::OpConfig {
                        vault: Some("MyVault".to_string()),
                        ..Default::default()
                    },
                    ..Defaults::default()
                },
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = make_op_resolve_context(&config, Path::new("/tmp"));
            let result = OpBackend.resolve("MY_KEY", None, &ctx);
            assert_eq!(result.unwrap(), "vault-item-value");
        });
    }

    #[test]
    fn backend_resolve_with_vault_alias_uses_real_vault() {
        let script = "#!/bin/sh\nfor arg in \"$@\"; do\n  if [ \"$arg\" = \"--vault=Work Vault\" ]; then\n    echo 'vault-alias-value'\n    exit 0\n  fi\ndone\necho 'missing resolved vault' >&2\nexit 1\n";

        with_mock_op(script, || {
            let config = Config {
                defaults: Defaults {
                    op: crate::config::OpConfig {
                        vault: Some("work".to_string()),
                        vault_aliases: BTreeMap::from([(
                            "work".to_string(),
                            "Work Vault".to_string(),
                        )]),
                        ..Default::default()
                    },
                    ..Defaults::default()
                },
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = make_op_resolve_context(&config, Path::new("/tmp"));
            let result = OpBackend.resolve("MY_KEY", None, &ctx);

            assert_eq!(result.unwrap(), "vault-alias-value");
        });
    }

    #[test]
    fn backend_resolve_with_vault_disambiguates_by_project_single_match() {
        // First call: op item get MY_KEY --fields ... → "more than 1 item found" (triggers disambiguation)
        // Second call: op item list → single-item list
        // Third call: op item get abc123 --fields ... (by id) → "resolved-value"
        let script = "#!/bin/sh\nif [ \"$2\" = \"get\" ] && [ \"$3\" = \"MY_KEY\" ]; then\necho 'more than 1 item found' >&2\nexit 1\nfi\nif [ \"$2\" = \"list\" ]; then\necho '[{\"id\":\"abc123\",\"title\":\"MY_KEY\"}]'\nexit 0\nfi\necho 'resolved-value'\n";
        with_mock_op(script, || {
            let config = Config {
                defaults: Defaults {
                    op: crate::config::OpConfig {
                        vault: Some("MyVault".to_string()),
                        ..Default::default()
                    },
                    ..Defaults::default()
                },
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = make_op_resolve_context(&config, Path::new("/tmp"));
            let result = OpBackend.resolve("MY_KEY", None, &ctx);
            assert_eq!(result.unwrap(), "resolved-value");
        });
    }

    #[test]
    fn backend_resolve_with_vault_disambiguates_by_repository_before_project() {
        let script = "#!/bin/sh\nif [ \"$2\" = \"get\" ] && [ \"$3\" = \"MY_KEY\" ]; then\necho 'more than 1 item found' >&2\nexit 1\nfi\nif [ \"$2\" = \"list\" ]; then\necho '[{\"id\":\"repo-item\",\"title\":\"MY_KEY\"},{\"id\":\"project-item\",\"title\":\"MY_KEY\"}]'\nexit 0\nfi\nif [ \"$2\" = \"get\" ] && [ \"$3\" = \"repo-item\" ] && [ \"$4\" = \"--format=json\" ]; then\necho '{\"id\":\"repo-item\",\"fields\":[{\"label\":\"repository\",\"value\":\"git@github.com:example/test-repo.git\"},{\"label\":\"project\",\"value\":\"other-project\"}]}'\nexit 0\nfi\nif [ \"$2\" = \"get\" ] && [ \"$3\" = \"project-item\" ] && [ \"$4\" = \"--format=json\" ]; then\necho '{\"id\":\"project-item\",\"fields\":[{\"label\":\"repository\",\"value\":\"git@github.com:example/other-repo.git\"},{\"label\":\"project\",\"value\":\"test-project\"}]}'\nexit 0\nfi\nif [ \"$2\" = \"get\" ] && [ \"$3\" = \"repo-item\" ]; then\necho 'repo-wins'\nexit 0\nfi\nif [ \"$2\" = \"get\" ] && [ \"$3\" = \"project-item\" ]; then\necho 'project-would-win'\nexit 0\nfi\necho 'unexpected command' >&2\nexit 1\n";

        with_mock_op(script, || {
            let config = Config {
                defaults: Defaults {
                    op: crate::config::OpConfig {
                        vault: Some("MyVault".to_string()),
                        ..Default::default()
                    },
                    ..Defaults::default()
                },
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = make_op_resolve_context(&config, Path::new("/tmp"));
            let result = OpBackend.resolve("MY_KEY", None, &ctx);
            assert_eq!(result.unwrap(), "repo-wins");
        });
    }

    #[test]
    fn backend_resolve_no_item_no_vault() {
        with_mock_op("#!/bin/sh\necho 'no-vault-value'\n", || {
            let config = Config {
                defaults: Defaults::default(), // no item, no vault
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = make_op_resolve_context(&config, Path::new("/tmp"));
            let result = OpBackend.resolve("MY_KEY", None, &ctx);
            assert_eq!(result.unwrap(), "no-vault-value");
        });
    }

    #[test]
    fn backend_store_with_item_configured_succeeds() {
        with_mock_op(
            "#!/bin/sh\nif [ \"$1\" = \"item\" ] && [ \"$2\" = \"get\" ]; then\n  echo '{\"category\":\"LOGIN\",\"title\":\"my-op-item\",\"fields\":[]}'\n  exit 0\nfi\nif [ \"$1\" = \"item\" ] && [ \"$2\" = \"edit\" ]; then\n  cat >/dev/null\n  exit 0\nfi\nexit 1\n",
            || {
                let config = Config {
                    defaults: Defaults {
                        op: crate::config::OpConfig {
                            item: Some("my-op-item".to_string()),
                            ..Default::default()
                        },
                        ..Defaults::default()
                    },
                    log: LogConfig::default(),
                    updates: UpdateConfig::default(),
                    projects: vec![],
                };
                let ctx = StoreContext {
                    dir: Path::new("/tmp"),
                    config: &config,
                    project: None,
                    repository: None,
                };
                let result = OpBackend.store("MY_KEY", "my-value", &ctx);
                assert!(result.is_ok(), "expected Ok, got: {:?}", result);
            },
        );
    }

    #[test]
    fn backend_store_with_item_configured_includes_vault_arg() {
        let script = "#!/bin/sh\nif [ \"$1\" = \"item\" ] && [ \"$2\" = \"get\" ]; then\n  echo '{\"category\":\"LOGIN\",\"title\":\"my-op-item\",\"fields\":[]}'\n  exit 0\nfi\nif [ \"$1\" = \"item\" ] && [ \"$2\" = \"edit\" ]; then\n  for arg in \"$@\"; do\n    if [ \"$arg\" = \"--vault=WorkVault\" ]; then\n      cat >/dev/null\n      exit 0\n    fi\n  done\n  echo 'missing vault arg' >&2\n  exit 1\nfi\necho 'unexpected command' >&2\nexit 1\n";

        with_mock_op(script, || {
            let config = Config {
                defaults: Defaults {
                    op: crate::config::OpConfig {
                        item: Some("my-op-item".to_string()),
                        vault: Some("WorkVault".to_string()),
                        ..Default::default()
                    },
                    ..Defaults::default()
                },
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = StoreContext {
                dir: Path::new("/tmp"),
                config: &config,
                project: None,
                repository: None,
            };

            let result = OpBackend.store("MY_KEY", "my-value", &ctx);
            assert!(result.is_ok(), "expected Ok, got: {:?}", result);
        });
    }

    #[test]
    fn backend_store_creates_new_item_when_no_item_config() {
        with_mock_op("#!/bin/sh\ncat >/dev/null\necho 'created'\n", || {
            let config = Config {
                defaults: Defaults::default(), // no item configured
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = StoreContext {
                dir: Path::new("/tmp"),
                config: &config,
                project: None,
                repository: None,
            };
            let result = OpBackend.store("NEW_KEY", "new-value", &ctx);
            assert!(result.is_ok(), "expected Ok, got: {:?}", result);
        });
    }

    #[test]
    fn get_item_field_calls_run_op_with_item_args() {
        with_mock_op("#!/bin/sh\necho 'field-value'\n", || {
            let result = OpBackend::get_item_field("my-item", "label=password", None, None);
            assert_eq!(result.unwrap(), "field-value");
        });
    }

    struct MigrationInteraction {
        action: usize,
    }

    impl super::super::ResolutionInteraction for MigrationInteraction {
        fn select_op_migration_item(
            &self,
            key: &str,
            choices: &[super::super::OpMigrationItem],
        ) -> Result<super::super::OpMigrationChoice> {
            assert_eq!(key, "MY_KEY");
            assert_eq!(choices.len(), 1);
            assert_eq!(choices[0].item.id, "existing");
            assert!(!choices[0].matches_plaintext);
            Ok(match self.action {
                0 => super::super::OpMigrationChoice::Reuse(0),
                1 => super::super::OpMigrationChoice::CreateNew,
                _ => super::super::OpMigrationChoice::Skip,
            })
        }
        fn prompt_bitwarden_password(&self) -> Result<String> {
            bail!("not used by 1Password tests")
        }
        fn start_progress(&self, _: &str) -> Box<dyn super::super::ProgressReporter> {
            unreachable!()
        }
    }

    #[test]
    fn op_test_interactions_keep_unused_bitwarden_prompts_rejected() {
        use super::super::ResolutionInteraction;

        let migration = MigrationInteraction { action: 0 };
        assert!(migration.prompt_bitwarden_password().is_err());
        let selecting = SelectingInteraction {
            selection: None,
            calls: std::cell::Cell::new(0),
        };
        assert!(selecting.prompt_bitwarden_password().is_err());
    }

    #[test]
    fn item_choice_joins_repeated_metadata_and_omits_missing_metadata() {
        let item = serde_json::json!({"fields": [
            {"label": MIGRATED_FROM_FIELD_NAME, "value": "/first"},
            {"label": MIGRATED_FROM_FIELD_NAME, "value": "/second"},
            {"label": PROJECT_FIELD_NAME, "value": "service"},
        ]});

        let choice = OpBackend::item_choice("item-id", &item, "MY_KEY", None);

        assert_eq!(choice.directory.as_deref(), Some("/first, /second"));
        assert_eq!(choice.project.as_deref(), Some("service"));
        assert_eq!(choice.repository, None);
    }

    #[test]
    fn migration_offers_reuse_create_or_skip_before_writing() {
        for action in 0..3 {
            let temp = tempfile::TempDir::new().unwrap();
            let saved = temp.path().join("write.json");
            let operation = temp.path().join("operation");
            let script = format!(
                r#"#!/bin/sh
if [ "$2" = list ]; then
  echo '[{{"id":"existing","title":"MY_KEY"}}]'
elif [ "$2" = get ]; then
  echo '{{"title":"MY_KEY","fields":[{{"label":"password","type":"CONCEALED","value":"existing-value"}},{{"label":"migrated_from","value":"/old/project"}},{{"label":"project","value":"old-project"}},{{"label":"unrelated","value":"keep-me"}}]}}'
else
  echo "$2" > '{}'
  cat > '{}'
fi
"#,
                operation.display(),
                saved.display()
            );
            with_mock_op(&script, || {
                let config = Config {
                    defaults: Defaults::default(),
                    log: LogConfig::default(),
                    updates: UpdateConfig::default(),
                    projects: vec![],
                };
                let ctx = StoreContext {
                    dir: Path::new("/new/project"),
                    config: &config,
                    project: Some("new-project".into()),
                    repository: Some("new-repository".into()),
                };
                let result = OpBackend.store_for_migration(
                    "MY_KEY",
                    "new-value",
                    &ctx,
                    Some(&MigrationInteraction { action }),
                );
                if action == 2 {
                    assert!(result.is_err());
                    assert!(!saved.exists());
                } else {
                    let payload: serde_json::Value =
                        serde_json::from_str(&std::fs::read_to_string(&saved).unwrap()).unwrap();
                    if action == 0 {
                        assert_eq!(result.unwrap(), "existing-value");
                        assert_eq!(std::fs::read_to_string(&operation).unwrap().trim(), "edit");
                        for (label, value) in [
                            (MIGRATED_FROM_FIELD_NAME, "/old/project"),
                            (MIGRATED_FROM_FIELD_NAME, "/new/project"),
                            (PROJECT_FIELD_NAME, "old-project"),
                            (PROJECT_FIELD_NAME, "new-project"),
                            (REPOSITORY_FIELD_NAME, "new-repository"),
                            ("unrelated", "keep-me"),
                            ("password", "existing-value"),
                        ] {
                            assert!(OpBackend::item_matches_text_field(&payload, label, value));
                        }
                    } else {
                        assert_eq!(result.unwrap(), "new-value");
                        assert_eq!(
                            std::fs::read_to_string(&operation).unwrap().trim(),
                            "create"
                        );
                        assert!(OpBackend::item_matches_text_field(
                            &payload,
                            "password",
                            "new-value"
                        ));
                    }
                }
            });
        }
    }

    struct SelectingInteraction {
        selection: Option<usize>,
        calls: std::cell::Cell<usize>,
    }

    impl super::super::ResolutionInteraction for SelectingInteraction {
        fn select_op_item(
            &self,
            key: &str,
            choices: &[super::super::OpItemChoice],
            _dir: &Path,
            _repository: Option<&str>,
            _project: Option<&str>,
        ) -> Result<Option<usize>> {
            assert_eq!(key, "MY_KEY");
            assert_eq!(choices.len(), 2);
            assert_eq!(choices[1].id, "chosen");
            self.calls.set(self.calls.get() + 1);
            Ok(self.selection)
        }
        fn prompt_bitwarden_password(&self) -> Result<String> {
            bail!("not used by 1Password tests")
        }
        fn start_progress(&self, _: &str) -> Box<dyn super::super::ProgressReporter> {
            unreachable!()
        }
    }

    #[test]
    fn interactive_selection_updates_only_chosen_item_and_persists_for_future_loads() {
        for (selection, fail_write) in [
            (Some(1), false),
            (None, false),
            (Some(99), false),
            (Some(1), true),
        ] {
            let temp = tempfile::TempDir::new().unwrap();
            let saved = temp.path().join("edited.json");
            let script = format!(
                r#"#!/bin/sh
if [ "$2" = list ]; then
  echo '[{{"id":"other","title":"MY_KEY"}},{{"id":"chosen","title":"MY_KEY"}}]'
elif [ "$2" = edit ]; then
  [ "{fail_write}" = true ] && exit 1
  [ "$3" = chosen ] || exit 1
  cat > '{}'
elif [ "$3" = MY_KEY ]; then
  echo 'More than one item matches' >&2
  exit 1
elif [ "$4" = --format=json ]; then
  if [ "$3" = chosen ] && [ -f '{}' ]; then
    cat '{}'
  else
    echo '{{"title":"MY_KEY","fields":[{{"id":"password","label":"password","type":"CONCEALED","value":"original-secret"}},{{"label":"unrelated","value":"keep-me"}}]}}'
  fi
else
  [ "$3" = chosen ] || exit 1
  echo original-secret
fi
"#,
                saved.display(),
                saved.display(),
                saved.display()
            );
            with_mock_op(&script, || {
                let config = Config {
                    defaults: Defaults::default(),
                    log: LogConfig::default(),
                    updates: UpdateConfig::default(),
                    projects: vec![],
                };
                let interaction = SelectingInteraction {
                    selection,
                    calls: std::cell::Cell::new(0),
                };
                let mut ctx =
                    make_op_resolve_context(&config, Path::new("/tmp/interactive-project"));
                ctx.repository = Some("test-repository".into());
                ctx.project = Some("test-project".into());
                ctx.interaction = Some(&interaction);
                let result = OpBackend::resolve_batch(&["MY_KEY"], &ctx)
                    .remove("MY_KEY")
                    .unwrap();
                assert_eq!(interaction.calls.get(), 1);
                if selection == Some(1) && !fail_write {
                    assert_eq!(result.unwrap(), "original-secret");
                    let item: serde_json::Value =
                        serde_json::from_str(&std::fs::read_to_string(&saved).unwrap()).unwrap();
                    for (label, value) in [
                        (MIGRATED_FROM_FIELD_NAME, "/tmp/interactive-project"),
                        (REPOSITORY_FIELD_NAME, "test-repository"),
                        (PROJECT_FIELD_NAME, "test-project"),
                        ("unrelated", "keep-me"),
                        ("password", "original-secret"),
                    ] {
                        assert!(OpBackend::item_matches_text_field(&item, label, value));
                    }
                    ctx.interaction = None;
                    assert_eq!(
                        OpBackend.resolve("MY_KEY", None, &ctx).unwrap(),
                        "original-secret"
                    );
                } else {
                    assert!(result.is_err());
                    assert!(!saved.exists());
                }
            });
        }
    }

    #[test]
    fn duplicate_items_resolve_by_directory_through_a_symlink() {
        let temp = tempfile::TempDir::new().unwrap();
        let [project, other, link] =
            ["project", "other", "link"].map(|name| temp.path().join(name));
        std::fs::create_dir(&project).unwrap();
        std::fs::create_dir(&other).unwrap();
        std::os::unix::fs::symlink(&project, &link).unwrap();
        // The item was migrated from the symlinked path of the current project.
        let script = format!(
            r#"#!/bin/sh
case "$3 $4" in
"current --format=json") echo '{{"fields":[{{"label":"migrated_from","value":"{}"}}]}}' ;;
"other --format=json") echo '{{"fields":[{{"label":"migrated_from","value":"{}"}}]}}' ;;
*) echo "secret-of-$3" ;;
esac
"#,
            link.display(),
            other.display()
        );
        let items = ["other", "current"].map(|id| serde_json::json!({"id": id, "title": "MY_KEY"}));

        with_mock_op(&script, || {
            let secret = OpBackend::resolve_by_metadata_from_list(
                "MY_KEY",
                &items,
                Some(&project),
                None,
                None,
                None,
                None,
                None,
            );
            assert_eq!(secret.unwrap(), "secret-of-current");
        });
    }

    #[test]
    fn duplicate_items_resolve_by_directory_in_single_and_batch_lookups() {
        let script = r#"#!/bin/sh
if [ "$2" = list ]; then
  echo '[{"id":"other","title":"MY_KEY"},{"id":"current","title":"MY_KEY"}]'
elif [ "$3" = MY_KEY ]; then
  echo 'More than one item matches' >&2
  exit 1
elif [ "$4" = --format=json ]; then
  if [ "$3" = current ]; then
    echo '{"fields":[{"label":"migrated_from","value":"/tmp/current"}]}'
  else
    echo '{"fields":[{"label":"migrated_from","value":"/tmp/other"}]}'
  fi
elif [ "$3" = current ]; then
  echo correct-secret
else
  echo 'wrong item selected' >&2
  exit 1
fi
"#;
        with_mock_op(script, || {
            let config = Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = make_op_resolve_context(&config, Path::new("/tmp/current"));
            assert_eq!(
                OpBackend.resolve("MY_KEY", None, &ctx).unwrap(),
                "correct-secret"
            );
            assert_eq!(
                OpBackend::resolve_batch(&["MY_KEY"], &ctx)
                    .remove("MY_KEY")
                    .unwrap()
                    .unwrap(),
                "correct-secret"
            );
        });
    }

    #[test]
    fn resolve_batch_rejects_multiple_items_without_metadata() {
        let script = "#!/bin/sh\nif [ \"$2\" = \"list\" ]; then\n  echo '[{\"id\":\"item-a\",\"title\":\"MY_KEY\"},{\"id\":\"item-b\",\"title\":\"MY_KEY\"}]'\n  exit 0\nfi\necho '{\"fields\":[]}'\nexit 0\n";
        with_mock_op(script, || {
            let config = Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = super::super::ResolveContext {
                dir: Path::new("/tmp"),
                config: &config,
                project: None,
                repository: None,
                interaction: None,
            };
            let mut results = OpBackend::resolve_batch(&["MY_KEY"], &ctx);
            let result = results.remove("MY_KEY").expect("batch result should exist");
            let error = result.expect_err("duplicate items without metadata should fail");
            assert!(
                error
                    .to_string()
                    .contains("Resolve the duplicate items in 1Password")
            );
            assert!(error.to_string().contains("item-a, item-b"));
        });
    }

    #[test]
    fn resolve_batch_disambiguates_with_repository_only() {
        let script = "#!/bin/sh\nif [ \"$2\" = \"list\" ]; then\n  echo '[{\"id\":\"other-item\",\"title\":\"MY_KEY\"},{\"id\":\"repo-item\",\"title\":\"MY_KEY\"}]'\n  exit 0\nfi\nif [ \"$2\" = \"get\" ] && [ \"$4\" = \"--format=json\" ]; then\n  case \"$3\" in\n    other-item) echo '{\"id\":\"other-item\",\"fields\":[{\"label\":\"repository\",\"value\":\"other-repo\"}]}' ;;\n    repo-item) echo '{\"id\":\"repo-item\",\"fields\":[{\"label\":\"repository\",\"value\":\"test-repo\"}]}' ;;\n    *) exit 1 ;;\n  esac\n  exit 0\nfi\nif [ \"$2\" = \"get\" ] && [ \"$4\" = \"--fields\" ] && [ \"$3\" = \"repo-item\" ]; then\n  echo 'repository-password'\n  exit 0\nfi\necho 'unexpected command' >&2\nexit 1\n";
        with_mock_op(script, || {
            let config = Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = super::super::ResolveContext {
                dir: Path::new("/tmp"),
                config: &config,
                project: None,
                repository: Some("test-repo".to_string()),
                interaction: None,
            };
            let mut results = OpBackend::resolve_batch(&["MY_KEY"], &ctx);
            let result = results.remove("MY_KEY").expect("batch result should exist");
            assert_eq!(result.unwrap(), "repository-password");
        });
    }

    // Kills mutants: 147 (== → !=), 168 (delete !), 171 (== → !=) in resolve_by_metadata.
    //
    // 3 items share the title "MY_KEY":
    //   item-a: repo=test-repo, project=other-project
    //   item-b: repo=test-repo, project=test-project  ← correct answer
    //   item-c: repo=other-repo, project=test-project
    //
    // Repository filter narrows to [item-a, item-b] (len=2, so no early return at line 147).
    // Project filter narrows to [item-b] (len=1, returns b-password at line 171).
    #[test]
    fn resolve_by_metadata_narrows_by_repo_then_project() {
        let script = "#!/bin/sh\n\
            if [ \"$2\" = \"list\" ]; then\n\
              echo '[{\"id\":\"item-a\",\"title\":\"MY_KEY\"},{\"id\":\"item-b\",\"title\":\"MY_KEY\"},{\"id\":\"item-c\",\"title\":\"MY_KEY\"}]'\n\
              exit 0\n\
            fi\n\
            if [ \"$2\" = \"get\" ] && [ \"$4\" = \"--format=json\" ]; then\n\
              case \"$3\" in\n\
                item-a) echo '{\"id\":\"item-a\",\"fields\":[{\"label\":\"repository\",\"value\":\"test-repo\"},{\"label\":\"project\",\"value\":\"other-project\"}]}' ;;\n\
                item-b) echo '{\"id\":\"item-b\",\"fields\":[{\"label\":\"repository\",\"value\":\"test-repo\"},{\"label\":\"project\",\"value\":\"test-project\"}]}' ;;\n\
                item-c) echo '{\"id\":\"item-c\",\"fields\":[{\"label\":\"repository\",\"value\":\"other-repo\"},{\"label\":\"project\",\"value\":\"test-project\"}]}' ;;\n\
                *) echo 'unknown item' >&2; exit 1 ;;\n\
              esac\n\
              exit 0\n\
            fi\n\
            if [ \"$2\" = \"get\" ] && [ \"$4\" = \"--fields\" ]; then\n\
              case \"$3\" in\n\
                item-a) echo 'a-password' ;;\n\
                item-b) echo 'b-password' ;;\n\
                item-c) echo 'c-password' ;;\n\
                *) echo 'unknown item' >&2; exit 1 ;;\n\
              esac\n\
              exit 0\n\
            fi\n\
            echo 'unexpected command' >&2\n\
            exit 1\n";
        with_mock_op(script, || {
            let result = OpBackend::resolve_by_metadata(
                "MY_KEY",
                None,
                Some("test-repo"),
                Some("test-project"),
                None,
                None,
                None,
            );
            assert_eq!(result.unwrap(), "b-password");
        });
    }

    // Kills mutant 215: match guard `contains("more than 1 item")` replaced with `true`.
    // A non-"more than 1 item" error must be returned directly, not trigger disambiguation.
    #[test]
    fn backend_resolve_with_vault_non_multiple_item_error_propagated() {
        let script = "#!/bin/sh\n\
            if [ \"$2\" = \"get\" ] && [ \"$3\" = \"MY_KEY\" ]; then\n\
              echo 'item not found' >&2\n\
              exit 1\n\
            fi\n\
            if [ \"$2\" = \"list\" ]; then\n\
              echo '[{\"id\":\"abc\",\"title\":\"MY_KEY\"}]'\n\
              exit 0\n\
            fi\n\
            echo 'found-via-disambiguation'\n";
        with_mock_op(script, || {
            let config = Config {
                defaults: Defaults {
                    op: crate::config::OpConfig {
                        vault: Some("MyVault".to_string()),
                        ..Default::default()
                    },
                    ..Defaults::default()
                },
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = make_op_resolve_context(&config, Path::new("/tmp"));
            let result = OpBackend.resolve("MY_KEY", None, &ctx);
            let err = result.unwrap_err();
            assert!(
                format!("{err}").to_lowercase().contains("item not found"),
                "unexpected error: {err}"
            );
        });
    }

    // Kills mutant 216: `||` replaced with `&&` in the vault branch.
    // Disambiguation must trigger when only repository is set (project is None).
    #[test]
    fn backend_resolve_with_vault_disambiguates_when_only_repository_set() {
        let script = "#!/bin/sh\n\
            if [ \"$2\" = \"get\" ] && [ \"$3\" = \"MY_KEY\" ]; then\n\
              echo 'more than 1 item found' >&2\n\
              exit 1\n\
            fi\n\
            if [ \"$2\" = \"list\" ]; then\n\
              echo '[{\"id\":\"abc\",\"title\":\"MY_KEY\"}]'\n\
              exit 0\n\
            fi\n\
            echo 'resolved-value'\n";
        with_mock_op(script, || {
            let config = Config {
                defaults: Defaults {
                    op: crate::config::OpConfig {
                        vault: Some("MyVault".to_string()),
                        ..Default::default()
                    },
                    ..Defaults::default()
                },
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = super::super::ResolveContext {
                dir: Path::new("/tmp"),
                config: &config,
                project: None,
                repository: Some("git@github.com:example/test-repo.git".to_string()),
                interaction: None,
            };
            let result = OpBackend.resolve("MY_KEY", None, &ctx);
            assert_eq!(result.unwrap(), "resolved-value");
        });
    }

    // Kills mutant 238→false: match guard replaced with `false` in no-vault branch.
    // A "more than 1 item" error with context set must trigger disambiguation.
    #[test]
    fn backend_resolve_no_vault_disambiguates_on_multiple_items() {
        let script = "#!/bin/sh\n\
            if [ \"$2\" = \"get\" ] && [ \"$3\" = \"MY_KEY\" ]; then\n\
              echo 'more than 1 item found' >&2\n\
              exit 1\n\
            fi\n\
            if [ \"$2\" = \"list\" ]; then\n\
              echo '[{\"id\":\"abc\",\"title\":\"MY_KEY\"}]'\n\
              exit 0\n\
            fi\n\
            echo 'resolved-value'\n";
        with_mock_op(script, || {
            let config = Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = make_op_resolve_context(&config, Path::new("/tmp"));
            let result = OpBackend.resolve("MY_KEY", None, &ctx);
            assert_eq!(result.unwrap(), "resolved-value");
        });
    }

    // Kills mutant 238→true: match guard replaced with `true` in no-vault branch.
    // A non-"more than 1 item" error must be returned directly, not trigger disambiguation.
    #[test]
    fn backend_resolve_no_vault_non_multiple_item_error_propagated() {
        let script = "#!/bin/sh\n\
            if [ \"$2\" = \"get\" ] && [ \"$3\" = \"MY_KEY\" ]; then\n\
              echo 'some other error' >&2\n\
              exit 1\n\
            fi\n\
            if [ \"$2\" = \"list\" ]; then\n\
              echo '[{\"id\":\"abc\",\"title\":\"MY_KEY\"}]'\n\
              exit 0\n\
            fi\n\
            echo 'found-via-disambiguation'\n";
        with_mock_op(script, || {
            let config = Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = make_op_resolve_context(&config, Path::new("/tmp"));
            let result = OpBackend.resolve("MY_KEY", None, &ctx);
            let err = result.unwrap_err();
            assert!(
                format!("{err}").to_lowercase().contains("some other error"),
                "unexpected error: {err}"
            );
        });
    }

    // Kills mutant 239: `||` replaced with `&&` in no-vault branch.
    // Disambiguation must trigger when only repository is set (project is None).
    #[test]
    fn backend_resolve_no_vault_disambiguates_when_only_repository_set() {
        let script = "#!/bin/sh\n\
            if [ \"$2\" = \"get\" ] && [ \"$3\" = \"MY_KEY\" ]; then\n\
              echo 'more than 1 item found' >&2\n\
              exit 1\n\
            fi\n\
            if [ \"$2\" = \"list\" ]; then\n\
              echo '[{\"id\":\"abc\",\"title\":\"MY_KEY\"}]'\n\
              exit 0\n\
            fi\n\
            echo 'resolved-value'\n";
        with_mock_op(script, || {
            let config = Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = super::super::ResolveContext {
                dir: Path::new("/tmp"),
                config: &config,
                project: None,
                repository: Some("git@github.com:example/test-repo.git".to_string()),
                interaction: None,
            };
            let result = OpBackend.resolve("MY_KEY", None, &ctx);
            assert_eq!(result.unwrap(), "resolved-value");
        });
    }

    // Kills mutant 260: entire `store` body replaced with `Ok(())`.
    // store must propagate op failures rather than silently returning Ok.
    #[test]
    fn backend_store_fails_when_op_fails() {
        with_mock_op("#!/bin/sh\necho 'op error' >&2\nexit 1\n", || {
            let config = Config {
                defaults: Defaults::default(),
                log: LogConfig::default(),
                updates: UpdateConfig::default(),
                projects: vec![],
            };
            let ctx = StoreContext {
                dir: Path::new("/tmp"),
                config: &config,
                project: None,
                repository: None,
            };
            let result = OpBackend.store("MY_KEY", "my-value", &ctx);
            assert!(result.is_err(), "expected Err when op fails, got Ok");
        });
    }

    // Kills mutant 406: entire `with_mock_op` body replaced with `()`.
    // The closure must actually be called, not silently dropped.
    #[test]
    fn with_mock_op_invokes_closure() {
        let invoked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let invoked_clone = invoked.clone();
        with_mock_op("#!/bin/sh\necho 'test'\n", move || {
            invoked_clone.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        assert!(
            invoked.load(std::sync::atomic::Ordering::SeqCst),
            "with_mock_op did not invoke the closure"
        );
    }

    #[test]
    fn reference_url_with_vault_returns_op_url() {
        let config = Config {
            defaults: Defaults {
                op: crate::config::OpConfig {
                    vault: Some("Dev".to_string()),
                    ..crate::config::OpConfig::default()
                },
                ..Defaults::default()
            },
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        };

        let ctx = super::super::StoreContext {
            dir: Path::new("/tmp/project"),
            config: &config,
            project: None,
            repository: None,
        };

        let url = OpBackend.reference_url("API_KEY", &ctx);
        assert_eq!(url.as_deref(), Some("op://Dev/API_KEY/password"));
    }

    #[test]
    fn reference_url_with_vault_and_item() {
        let config = Config {
            defaults: Defaults {
                op: crate::config::OpConfig {
                    vault: Some("Work".to_string()),
                    item: Some("shared".to_string()),
                    ..crate::config::OpConfig::default()
                },
                ..Defaults::default()
            },
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        };

        let ctx = super::super::StoreContext {
            dir: Path::new("/tmp/project"),
            config: &config,
            project: None,
            repository: None,
        };

        let url = OpBackend.reference_url("SECRET", &ctx);
        assert_eq!(url.as_deref(), Some("op://Work/shared/SECRET"));
    }

    #[test]
    fn reference_url_without_vault_returns_none() {
        let config = Config {
            defaults: Defaults::default(),
            log: LogConfig::default(),
            updates: UpdateConfig::default(),
            projects: vec![],
        };

        let ctx = super::super::StoreContext {
            dir: Path::new("/tmp/project"),
            config: &config,
            project: None,
            repository: None,
        };

        let url = OpBackend.reference_url("KEY", &ctx);
        assert_eq!(url, None);
    }
}
