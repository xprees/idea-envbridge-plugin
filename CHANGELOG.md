# Changelog

## [Unreleased]

## [2026.3.49] - 2026-12-29

### Added

- **Lock the Bitwarden vault.** A new *Lock the vault* option for the built-in Bitwarden sign-in methods (email and master
  password, API key, SSO): `never` (the default, as before), `restart`, or a number of idle minutes. With `restart` or minutes the
  decrypted vault key is never written to the IDE's password storage, only kept in memory, and wiped when the IDE closes or after
  that many minutes without use (the decrypted vault in memory goes with it). A locked vault's reads fail with *… is locked; sign
  in to unlock it*, and Sign In then asks only for the master password, no two-step login. A session stored with the key earlier
  is rewritten without it; Sign Out wipes the key from memory too
- **Scheme completion in `.env` files.** Typing the `#` of a binding comment (`KEY= # `) now offers the reference schemes

  (`infisical://`, `doppler://`, `vault://`, `op://`, …), the bound provider first and in bold; accepting one goes straight on
  to its keys (written as `# infisical://`). Ctrl+Space also offers them as the value (`KEY=`). Providers without a connection are greyed out; write-only

  ones (Cloudflare) aren't offered.
- **Switch environments from the tool window.** Double-click an environment (or *Use This Environment* in its context menu) to
  bind the project to it, so references, run configurations and terminals read it. In the bound project it switches right away;
  in another project or connection it asks *Bind this project to <project> / <environment>?* first and changes connection,
  project and environment together. Switching to a production environment asks first, in the tool window, the status bar and
  the missing-secret inspection's *Switch to environment* quick-fix alike. The double-click no longer expands the environment, and the environment in use is marked *in use*
- **Create, rename and delete environments where the secret manager allows it.** *New Environment…* is offered only for
  providers that can create environments (Infisical, Doppler branch configs, AWS Secrets Manager, Vault with an environment
  layout), and New / Alt+Insert on a project creates an environment instead of a secret. *Edit Environment…* (also F4 and
  Shift+F6 on an environment) changes an Infisical environment's name and slug or a Doppler environment's or config's name,
  warning that a new slug breaks references to the old one; this project's binding follows. *Delete Environment…* asks for the
  slug to be typed, asks again for production and refuses the environment in use. *Read-only* turns them off. AWS and Vault
  environments are parts of secret names and paths, so they aren't renamed or deleted

### Fixed

- **Security: importing a whole environment no longer sets variables that make programs run code.** `NODE_OPTIONS`,
  `BASH_ENV`, `PROMPT_COMMAND`, `LD_PRELOAD` / `DYLD_*`, `JAVA_TOOL_OPTIONS`, `PYTHONSTARTUP`, `GIT_SSH_COMMAND`,
  `GIT_CONFIG_*`, `npm_config_*` and similar can make the next launch or terminal run code, so whoever could write to a bound
  environment could run code on your machine; a scope import (`infisical://*`, the default of new terminal tabs) set them
  anyway. They are now left out with a warning naming them. Reference one by name (`NODE_OPTIONS=infisical://NODE_OPTIONS`)
  or list it in *Settings › Tools › EnvBridge › Allow from whole-environment imports* to keep it
- **Applying a production environment in Settings › This Project asks first**, like switching in the tool window, the status
  bar and the quick-fix; declined, nothing is applied
- **Security: Sign Out sticks, and other hardening of sign-in, command-line tools and secret hand-offs.**
  - **Sign Out** of a Vault / OpenBao connection (token, AppRole, userpass, LDAP) or an Infisical machine identity no longer
    signs in again on the next background use with the stored secret (AppRole even minted a new token right after revoking the
    old one). The connection now stays signed out, in the tool window too, until you click *Sign In*; the stored secret is kept,
    so you don't have to type it again. Values a read fetched while you signed out are no longer put back into the cache
  - The **Bitwarden Secrets Manager** *Identity URL* and *API URL* options now need `https://` (plain `http://` only for
    `localhost`), like the server address; an address saved earlier is refused when used, so the access token is never sent over
    plain HTTP to another host
  - **`bw`, `op` and `aws`** are looked up only in absolute PATH entries (never a relative one, which resolved against the
    project when the IDE was started with `idea .`, nor a project's `node_modules/.bin`), a configured path must be absolute, and
    they run in a directory of EnvBridge's own instead of the IDE's working directory, as Wrangler already did
  - The **Infisical browser sign-in** shows the account the instance tells for the received token, not the email the
    (unauthenticated) callback request claims
  - **Console masking** now also masks each line of a multi-line value (a PEM key printed line by line) and a value's
    JSON-escaped and URL-encoded forms, and is in place before the process starts, so its first output is masked too. It remains
    best effort, as the README now says: a value split across output chunks, other encodings and saved console logs aren't caught
  - ***New Terminal Tab with Secrets*** hands the values only to a tab of the same project (another open project's new terminal
    could take them), withdraws them when the tab can't be opened or after 30 seconds, and reports success once the tab took them
  - **Copied secrets** are now also removed from the IDE's clipboard history (*Paste from History*) when the clipboard is
    cleared; clipboard managers and the OS's clipboard history may still keep a copy (documented)
- **Security: plain database passwords are no longer saved to `.idea/dataSources.xml`.** The *EnvBridge secrets* data source
  authentication said it accepted "a plain value" and saved only references, but it saved whatever was typed in the password
  field, and the IDE writes that into the shared `.idea/dataSources.xml` that projects commit. The password must now be a
  secret reference: a plain value is marked in the dialog and never saved (use the IDE's *User & Password* authentication to keep
  one in its password storage). A plain password saved by an earlier version still connects, so nobody is locked out, but it is
  never shown or written again, the dialog and each first connection warn about it, and the dialog can remove it. If one was
  committed, rotate it
- **Security: Vault secrets are read only from mounts the server confirms as KV.** A reference such as
  `vault://auth/token/lookup-self#id` made EnvBridge read Vault's token lookup as if it were a KV version 1 secret, so the Vault
  token itself came back as the "secret" value (and could reach a terminal or a launched process). References and the *KV mounts*
  setting now refuse Vault's own paths `auth/`, `sys/`, `identity/` and `cubbyhole/` with a clear error. A mount is read only when
  Vault confirms it is a KV secrets engine (its preflight, or a mount listing the token may read); when it can't, only a mount
  entered in the connection's *KV mounts* is read, and an answer that doesn't look like KV version 1 is never taken for it.
  Otherwise the read is refused, with a hint to add the mount to the connection's settings
- **Security: secrets are resolved only for trusted projects.** A repository could commit `.idea/workspace.xml` (with `git add -f`) and so
  choose what new terminal tabs get (including variable names), turn *Only use the bound project* off, and replace the production
  pattern with a list that matches nothing, even in a project the user had not trusted. Now launches, terminals (*Load Secrets
  into Terminal*, *New Terminal Tab with Secrets* and the automatic terminal integration), *Fill .dev.vars*, local Secrets Store
  seeding, revealing values in the editor and the background key listings do nothing in an untrusted project; user actions say to
  trust the project first. The project's EnvBridge settings moved out of `.idea/workspace.xml` into the IDE's own workspace file;
  existing settings are moved once, the first time the project is trusted. A project's production environments now add to the
  name pattern instead of replacing it
- **Security: secret names can no longer run commands in a terminal.** *Load Secrets into Terminal* wrote names from the secret
  manager into the file the shell loads without checking them, so a secret named e.g. `A=1;touch x;B` ran a command. Now only
  names made of letters, digits and `_` are written, for every shell. Command Prompt also leaves out values containing `"`. Names
  written into `.env.example` and `.dev.vars` must be valid dotenv keys. Names no process can hold (empty, `=`, control
  characters) are left out of launches and terminal tabs. Every left-out name is listed in a warning
- **Security: EnvBridge no longer writes or reads project files through symbolic links.** *Create .env from Template…*,
  *Update .env.example*, *Fill .dev.vars* (values and references), the `.gitignore` offers and the reference updates after a move
  followed a link committed to the repository, so e.g. a `.env` linked to `.git/config` could be turned into git configuration that
  runs a command, and a linked `.dev.vars` copied the file it pointed to into the project. They now refuse a file that is a symbolic
  link, or whose folder links out of the project, with a message naming the file; the link and its target are left alone
- **Hardening: production guard, `.env.<env>` targets, hostile patterns and env-spec parsing.**
  - The production guard now also matches each part of a name between `-`, `_`, `.`, `:` and `/`, so suffix names such as the
    Worker `api-production` that a Wrangler `[env.production]` block names (and *Sync to Cloudflare…* targets) ask first;
    `preprod` still doesn't match `prod*`
  - *Move File to Secret Manager…* and the reference updates after a move or rename read a `.env.<env>` file in its environment,
    as launches and *Extract* do: a value moved from `.env.production` to `dev` gets a reference naming `dev` (it read prod
    before), and a bare reference in that file is no longer rewritten when a `dev` secret of the same name moves
  - *Move File to Secret Manager…* refuses a `.env` file that is a symbolic link or lies outside the project before anything is
    written to the secret manager
  - Finding references no longer freezes the IDE on a `KEY=` line with a long run of blanks (quadratic backtracking): the scan is
    linear, lines over 8 KiB are skipped, and it can be cancelled
  - A `.env.schema` `@type=string(matches=…)` pattern that backtracks without end gives up after about 100 ms and is reported as
    "couldn't be checked" (a warning) instead of hanging; the launch checks now run off the UI thread
  - Deeply nested env-spec values (`a(a(a(…`) are a parse error instead of a `StackOverflowError` in the editor

[Unreleased]: https://github.com/xprees/idea-infisical-plugin/compare/2026.3.49...HEAD
[2026.3.49]: https://github.com/xprees/idea-infisical-plugin/commits/2026.3.49
