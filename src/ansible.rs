//! Reads the vault settings that Ansible takes from `ansible.cfg` and the environment.
//!
//! Finding settings never runs a password script. The user decides whether to use them.

use std::{
    collections::HashMap,
    env, fs,
    path::{Path, PathBuf},
};

use crate::{keyring::Identity, vault::DEFAULT_VAULT_ID};

#[derive(Clone)]
pub struct Settings {
    /// Where the settings come from, for people.
    pub origin: String,
    pub identities: Vec<Identity>,
    pub encrypt_id: Option<String>,
    pub only_matching_ids: bool,
    pub fixed_salt: Option<String>,
}

/// Looks for the settings that apply to a file. Returns `None` if they do not mention vaults.
pub fn find(file: Option<&Path>) -> Option<Settings> {
    let environment = |name: &str| env::var(name).ok();
    let working_directory = env::current_dir().unwrap_or_default();
    let config = config_file(file, &working_directory, &environment);
    read(config.as_deref(), &working_directory, &environment)
}

type Environment<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Like Ansible, uses the first file that exists. In place of the working directory, it
/// searches the folders above the open file first, because apps start in the home folder.
fn config_file(
    file: Option<&Path>,
    working_directory: &Path,
    environment: Environment,
) -> Option<PathBuf> {
    let from_environment = environment("ANSIBLE_CONFIG").map(|path| {
        let path = expand(&path, working_directory, environment);
        if path.is_dir() {
            path.join("ansible.cfg")
        } else {
            path
        }
    });
    let above_file = file
        .into_iter()
        .flat_map(|file| file.ancestors().skip(1))
        .map(|directory| directory.join("ansible.cfg"));
    from_environment
        .into_iter()
        .chain(above_file)
        .chain([
            working_directory.join("ansible.cfg"),
            expand("~/.ansible.cfg", working_directory, environment),
            PathBuf::from("/etc/ansible/ansible.cfg"),
        ])
        .find(|path| path.is_file())
}

fn read(
    config: Option<&Path>,
    working_directory: &Path,
    environment: Environment,
) -> Option<Settings> {
    let defaults = config
        .and_then(|path| fs::read_to_string(path).ok())
        .map(|text| defaults_section(&text))
        .unwrap_or_default();
    let config_directory = config
        .and_then(Path::parent)
        .unwrap_or(working_directory)
        .to_owned();
    // Relative paths and scripts start from the place that mentions them.
    let setting = |variable: &str, key: &str| {
        environment(variable)
            .map(|value| (value, working_directory.to_owned()))
            .or_else(|| {
                let value = unquoted(defaults.get(key)?).to_owned();
                Some((value, config_directory.clone()))
            })
            .filter(|(value, _)| !value.trim().is_empty())
    };

    let default_id = setting("ANSIBLE_VAULT_IDENTITY", "vault_identity")
        .map_or(DEFAULT_VAULT_ID.to_owned(), |(value, _)| value);
    let mut identities = Vec::new();
    if let Some((list, directory)) = setting("ANSIBLE_VAULT_IDENTITY_LIST", "vault_identity_list") {
        identities.extend(
            list.split(',')
                .map(|entry| unquoted(entry.trim()))
                .filter(|entry| !entry.is_empty())
                .map(|entry| identity(entry, &default_id, &directory, environment)),
        );
    }
    if let Some((path, directory)) = setting("ANSIBLE_VAULT_PASSWORD_FILE", "vault_password_file") {
        let path = expand(&path, &directory, environment);
        identities.push(Identity::file(&default_id, path, directory));
    }
    let encrypt_id = setting("ANSIBLE_VAULT_ENCRYPT_IDENTITY", "vault_encrypt_identity");
    let fixed_salt = setting("ANSIBLE_VAULT_ENCRYPT_SALT", "vault_encrypt_salt");
    let only_matching_ids = setting("ANSIBLE_VAULT_ID_MATCH", "vault_id_match")
        .is_some_and(|(value, _)| is_true(&value));
    if identities.is_empty() && fixed_salt.is_none() && !only_matching_ids {
        return None;
    }
    Some(Settings {
        origin: config.map_or("the environment".to_owned(), |path| {
            path.display().to_string()
        }),
        identities,
        encrypt_id: encrypt_id.map(|(value, _)| value),
        only_matching_ids,
        fixed_salt: fixed_salt.map(|(value, _)| value),
    })
}

/// Reads a `--vault-id` value: `id@source`, or only a source.
pub fn vault_id_argument(argument: &str) -> Identity {
    let environment = |name: &str| env::var(name).ok();
    let directory = env::current_dir().unwrap_or_default();
    identity(argument, "", &directory, &environment)
}

/// Reads a `--vault-password-file` value.
pub fn password_file_argument(argument: &str) -> Identity {
    let environment = |name: &str| env::var(name).ok();
    let directory = env::current_dir().unwrap_or_default();
    let path = expand(argument, &directory, &environment);
    Identity::file(DEFAULT_VAULT_ID, path, directory)
}

fn identity(
    argument: &str,
    default_id: &str,
    directory: &Path,
    environment: Environment,
) -> Identity {
    let (vault_id, source) = argument.split_once('@').unwrap_or((default_id, argument));
    if matches!(source, "prompt" | "prompt_ask_vault_pass") {
        return Identity::typed(vault_id, "");
    }
    let path = expand(source, directory, environment);
    Identity::file(vault_id, path, directory.to_owned())
}

/// Reads the `[defaults]` section with the rules of Python's `configparser`.
fn defaults_section(text: &str) -> HashMap<String, String> {
    let mut settings: HashMap<String, String> = HashMap::new();
    let mut is_defaults = false;
    let mut last_key: Option<String> = None;
    for line in text.lines() {
        let content = without_comment(line).trim();
        if content.is_empty() {
            continue;
        }
        if line.starts_with(char::is_whitespace)
            && let Some(value) = last_key.as_ref().and_then(|key| settings.get_mut(key))
        {
            value.push('\n');
            value.push_str(content);
        } else if let Some(section) = content
            .strip_prefix('[')
            .and_then(|rest| rest.split_once(']'))
        {
            is_defaults = section.0 == "defaults";
            last_key = None;
        } else if is_defaults && let Some((key, value)) = content.split_once(['=', ':']) {
            let key = key.trim().to_lowercase();
            settings.insert(key.clone(), value.trim().to_owned());
            last_key = Some(key);
        } else {
            last_key = None;
        }
    }
    settings
}

fn without_comment(line: &str) -> &str {
    if line.trim_start().starts_with(['#', ';']) {
        return "";
    }
    line.match_indices(';')
        .map(|(at, _)| at)
        .find(|at| line[..*at].ends_with(char::is_whitespace))
        .map_or(line, |at| &line[..at])
}

fn unquoted(value: &str) -> &str {
    ['"', '\'']
        .into_iter()
        .find_map(|quote| value.strip_prefix(quote)?.strip_suffix(quote))
        .unwrap_or(value)
}

fn is_true(value: &str) -> bool {
    ["y", "yes", "on", "1", "true", "t"].contains(&value.trim().to_lowercase().as_str())
}

/// Resolves `~`, `$NAME`, `${NAME}` and relative paths.
fn expand(path: &str, directory: &Path, environment: Environment) -> PathBuf {
    let mut expanded = String::new();
    let mut rest = path.trim();
    while let Some(at) = rest.find('$') {
        expanded.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        let (name, after) = match rest.strip_prefix('{').and_then(|rest| rest.split_once('}')) {
            Some(parts) => parts,
            None => rest.split_at(
                rest.find(|character: char| !character.is_ascii_alphanumeric() && character != '_')
                    .unwrap_or(rest.len()),
            ),
        };
        match environment(name) {
            Some(value) => {
                expanded.push_str(&value);
                rest = after;
            }
            None => expanded.push('$'),
        }
    }
    expanded.push_str(rest);

    let from_home = expanded
        .strip_prefix('~')
        .filter(|rest| rest.is_empty() || rest.starts_with('/'));
    match (from_home, env::home_dir()) {
        (Some(rest), Some(home)) => home.join(rest.trim_start_matches('/')),
        _ => directory.join(expanded),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyring::Source;

    fn path(identity: &Identity) -> &Path {
        match &identity.source {
            Source::File(file) => &file.path,
            Source::Typed(_) => panic!("expected a password file"),
        }
    }

    fn settings(config: &str, variables: &[(&str, &str)]) -> (tempfile::TempDir, Option<Settings>) {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("ansible.cfg");
        fs::write(&file, config).unwrap();
        let environment = |name: &str| {
            let (_, value) = variables.iter().find(|(known, _)| *known == name)?;
            Some((*value).to_owned())
        };
        let settings = read(Some(&file), Path::new("/work"), &environment);
        (directory, settings)
    }

    #[test]
    fn reads_every_vault_setting() {
        let (directory, settings) = settings(
            "[other]\nvault_password_file = no\n\
             [defaults]\n# vault_password_file = no\n\
             Vault_Password_File: \"pass word\" ; comment\n\
             vault_identity_list = dev@~/dev;x, prod@$KEYS/prod,\n  ask@prompt, bare\n\
             vault_encrypt_identity = prod\nvault_id_match = Yes\nvault_encrypt_salt = pepper\n\
             [later]\nvault_encrypt_salt = no\n",
            &[("KEYS", "/keys")],
        );
        let settings = settings.unwrap();
        let ids: Vec<&str> = settings
            .identities
            .iter()
            .map(|identity| identity.vault_id.as_str())
            .collect();
        assert_eq!(ids, ["dev", "prod", "ask", "default", "default"]);
        let home = env::home_dir().unwrap();
        assert_eq!(path(&settings.identities[0]), home.join("dev;x"));
        assert_eq!(path(&settings.identities[1]), Path::new("/keys/prod"));
        assert!(settings.identities[2].is_blank());
        assert_eq!(path(&settings.identities[3]), directory.path().join("bare"));
        assert_eq!(
            path(&settings.identities[4]),
            directory.path().join("pass word")
        );
        assert_eq!(settings.encrypt_id.as_deref(), Some("prod"));
        assert_eq!(settings.fixed_salt.as_deref(), Some("pepper"));
        assert!(settings.only_matching_ids);
    }

    #[test]
    fn the_environment_wins() {
        let (_directory, settings) = settings(
            "[defaults]\nvault_password_file = config\n",
            &[
                ("ANSIBLE_VAULT_PASSWORD_FILE", "variable"),
                ("ANSIBLE_VAULT_IDENTITY", "team"),
            ],
        );
        let identities = settings.unwrap().identities;
        assert_eq!(identities.len(), 1);
        assert_eq!(identities[0].vault_id, "team");
        assert_eq!(path(&identities[0]), Path::new("/work/variable"));
    }

    #[test]
    fn ignores_configuration_without_vault_settings() {
        assert!(settings("[defaults]\nforks = 5\n", &[]).1.is_none());
    }

    #[test]
    fn finds_the_configuration_above_the_open_file() {
        let directory = tempfile::tempdir().unwrap();
        let nested = directory.path().join("group_vars/all");
        fs::create_dir_all(&nested).unwrap();
        let config = directory.path().join("ansible.cfg");
        fs::write(&config, "").unwrap();
        let file = nested.join("vault.yml");
        let found = config_file(Some(&file), Path::new("/work"), &|_| None);
        assert_eq!(found, Some(config));
    }
}
