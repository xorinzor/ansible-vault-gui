# Ansible Vault GUI

A desktop GUI app that encrypts and decrypts Ansible Vault files and single YAML values.
Implements the functionality of `ansible-vault` in Rust, no `ansible-vault` installation or binary required.

The `ansible-vault` command works on whole files, and changing one `!vault` value takes several manual steps. This app does both in one window and leaves the rest of your YAML untouched, including comments. Ansible can read everything it encrypts, and the reverse.

**Disclaimer:** Developed using Claude Code

![The app with a YAML file open, one encrypted value selected, and its decrypted text shown](docs/screenshot.png)

[Install](#install) · [Usage](#usage) · [Security](#security) · [Development](#development) · [License](#license)

## Install

Download the package for your system from the releases page:

| System | Package |
| --- | --- |
| Ubuntu 20.04+, Debian 11+ | `.deb` |
| Fedora, RHEL 8+, and compatible | `.rpm` |
| Other Linux with glibc 2.28+ | `.tar.gz` |
| macOS 11+ | `.dmg` |

The Linux packages exist for x86-64 and ARM64. Install the `.deb` or `.rpm` with your package manager. **Ansible Vault** then appears in your app menu:

```bash
sudo apt install ./ansible-vault-gui_*_amd64.deb
sudo dnf install ./ansible-vault-gui-*.x86_64.rpm
```

The `.tar.gz` holds the `ansible-vault-gui` program, which you can run from any folder.

The macOS package is not signed, so macOS warns on first start. Try to open the app once. Then open **System Settings > Privacy & Security** and click **Open Anyway**.

To compile the app yourself, see [Build from source](#build-from-source).

## Usage

### Quick start

1. Paste the vault password at the top of the window.
2. Paste text into the editor, click **Open…**, or drop a file on the window.
3. Encrypt or decrypt [one value](#encrypt-or-decrypt-one-yaml-value) or the [whole document](#encrypt-or-decrypt-a-whole-document).
4. Click **Copy** or **Save**. An open file changes on disk only when you save it.

### Encrypt or decrypt one YAML value

Select the value under **YAML values** or click it in the text. Switch between **List** and **Tree** to see full paths or nested keys. **Filter by key** and the **Plaintext** and **Encrypted** checkboxes narrow down both. Then click:

- **Encrypt value** to replace the value with an encrypted one.
- **Decrypt value** to replace it with the plain text.
- **View** to read an encrypted value without changing the document. The copy icon copies it, and **Hide** hides it again.

Encrypting `db_password` changes only that value:

```yaml
# Before
db_user: app
db_password: hunter2 # rotate yearly

# After
db_user: app
db_password: !vault | # rotate yearly
  $ANSIBLE_VAULT;1.1;AES256
  62313365396662343061393464336163...
```

Good to know:

- Ansible reads every vault value as a string. An encrypted `8080` therefore decrypts to `"8080"`.
- The list skips empty values, aliases, and values with other custom tags.

### Encrypt or decrypt a whole document

Click **Encrypt document** or **Decrypt document**. The app asks for confirmation before it saves decrypted secrets over an encrypted file.

The editor colors YAML and shows only text. For binary files, use **Files…**.

### Change the password

1. Enter the current password, and open the file or paste the text.
2. Click **Change password…**.
3. Enter the new password twice, or select another password from your list.
4. Click **Change**, then save the file.

This covers the whole document, or every encrypted value in it. If the document has several vault IDs, **What to change** limits the change to one of them.

### Work on several files

Click **Files…** and add files, or drop them on the window. The app then encrypts, decrypts, or changes the password of all of them in place. If one file fails, the others continue.

### Use several passwords and vault IDs

Click **Passwords…** to add:

- more passwords, each with an optional vault ID;
- password files, including files that another password in the list encrypts;
- scripts that print a password. Scripts with a name that ends in `-client` receive `--vault-id`, as in Ansible;
- the vault settings from `ansible.cfg` and the `ANSIBLE_VAULT_` variables.

Decryption tries the password with the same vault ID first and then the others.

**Encrypt with** selects the password for encryption. **Automatic** gives a text the password and vault ID it had before you decrypted it. New texts get the first password in the list.

The app searches for `ansible.cfg` in the folders above the open file, then where Ansible looks. It uses the settings only after you click **Use Ansible settings**.

### Start from the command line

The app takes the password options of `ansible-vault`. One file opens in the editor, several open in the file list:

```bash
# Open one file and type the password in the app
ansible-vault-gui group_vars/all/vault.yml

# Read the password from a file
ansible-vault-gui --vault-password-file ~/.vault/prod group_vars/all/vault.yml

# Use two vault IDs and encrypt with the first
ansible-vault-gui --vault-id prod@~/.vault/prod --vault-id dev@prompt \
  --encrypt-vault-id prod group_vars/*/vault.yml
```

Run `ansible-vault-gui --help` for all options.

### Shortcuts

On macOS, use Cmd instead of Ctrl.

| Shortcut | Action |
| --- | --- |
| Ctrl+O | Open a file |
| Ctrl+Shift+O | Open the file list |
| Ctrl+S | Save |
| Ctrl+Shift+S | Save as |
| Ctrl+E | Encrypt or decrypt the selected value |
| Ctrl+Shift+E | Encrypt or decrypt the document |
| Ctrl+R | Change the password |
| Ctrl+P | Manage passwords |
| Tab, Shift+Tab | Indent or unindent with 2 or 4 spaces, like the rest of the document |

## Security

- The app never stores the vault password and never passes it to another program.
- Decrypted content reaches the disk only when you save it, or when you decrypt files in place.
- The app runs a password script only when it needs that password. The password list marks scripts, so check it after you load Ansible settings from a project you do not trust.
- Leave **Fixed salt** empty unless you need repeatable output. Texts with the same password and salt reveal parts of each other.
- Only you can read a new file, and saving keeps the permissions of an existing one.
- The app makes no network connections.
- The encryption primitives come from [RustCrypto](https://github.com/RustCrypto). The app implements the vault format around them and [proves it correct](#formal-verification).
- The vault format fixes the key derivation at 10,000 rounds of PBKDF2, which is weak by current standards. Use a long, random vault password.

## Development

### Build from source

You need [Rust](https://rustup.rs) and a C compiler. On macOS, `xcode-select --install` provides one.

```bash
cargo run --release
```

These scripts write packages to `dist`:

| Script | Runs on | Builds |
| --- | --- | --- |
| `./packaging/build-linux.sh [x86_64\|aarch64]` | Linux | `.deb`, `.rpm`, `.tar.gz` |
| `./packaging/build-macos.sh` | macOS | `.dmg` |

### Test

```bash
cargo test                 # needs no ansible-vault
cargo test -- --ignored    # compares the app with a real ansible-vault
```

Set `ANSIBLE_VAULT_BIN` to compare with a binary outside your `PATH`. Set `SCREENSHOT_DIR` to save images of the window.

### Release

Set the version in [Cargo.toml](Cargo.toml) and push a matching tag, such as `v0.1.0`. The [GitHub workflow](.github/workflows/ci.yml) builds all packages and publishes the release.

### Formal verification

[Verus](https://github.com/verus-lang/verus) proves the vault format code in [envelope.rs](src/vault/envelope.rs). The proofs hold for every input, not only for tested ones:

- Decrypting an encrypted text with the same password returns the original text.
- The app returns decrypted text only after the authentication code matched.
- An encrypted text names the vault ID that it received.
- The format code never panics, overflows, or reads out of bounds.

Run the proofs after each change to that file:

```bash
rustup toolchain install 1.100.1
./verification/verify.sh
```

The script downloads a pinned Verus release into `target` and checks its checksum. The app itself does not depend on Verus.

The proofs do not cover:

- The RustCrypto primitives and the code that calls them in [primitives.rs](src/vault/primitives.rs). The proofs assume that both work as described in the `assumed` module.
- Compatibility with Ansible. The tests check that against real `ansible-vault` output.
- The password handling, the YAML editing, and the window.
- Timing side channels.

## License

This program is free software. You can redistribute and modify it under the [GNU General Public License](LICENSE), version 3 or any later version. It comes without any warranty.
