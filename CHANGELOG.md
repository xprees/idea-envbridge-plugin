# Changelog

## [Unreleased]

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
- **Cloudflare (write-only).** A new provider for **Secrets Store** and **Workers secrets**: the tool window lists your
  accounts, their stores and Workers, and each secret's name, scopes, comment and dates (Cloudflare never returns values, so none
  are shown). Create secrets, set a new value (*Edit Secret…*: an empty value keeps the current one), change a store secret's
  comment and scopes, rename (store secrets keep their value) and delete; changing a Worker's secret deploys a new version of it.
  Signs in with an API token (Secrets Store and Workers Scripts, Read / Edit), kept only in the IDE's password storage.
  `cloudflare://store/<store>/<NAME>` and `cloudflare://worker/<script>/<NAME>` name secrets but are never resolved: launches,
  terminals and `.env` files leave them out with a warning, a project can't be bound to Cloudflare, and moving or copying out of
  Cloudflare is refused. *Read-only* and the production guard apply
- **Sync to Cloudflare…** Push values into a Cloudflare Secrets Store or a Worker's secrets from an environment, folder or
  selected secrets of any other provider (tool window; pasting copied secrets onto a Cloudflare store or Worker too) or from a
  `.env` file (references resolved as a launch would). The dialog compares names, never values (Cloudflare has none to give):
  missing names are added, existing ones are only overwritten when ticked, and names only in Cloudflare are only deleted when
  ticked and confirmed. Optional name mapping (prefix, case), comment and scopes for new store secrets. Values are read only when
  the sync runs and never shown; a Worker gets one new version for all changes. Each secret reports its own outcome; *Read-only*
  and the production guard apply
- **Wrangler files and Cloudflare secrets.** In `wrangler.toml`, `wrangler.json` and `wrangler.jsonc` (top level and
  `[env.<name>]`): completion of `store_id` and `secret_name` in `secrets_store_secrets` bindings and of `secrets.required` names,
  from your Cloudflare connections; warnings for a secret the store doesn't have, an unknown store ID and a required secret that
  isn't set on the Worker, with *Create secret in Cloudflare…* and *Sync to Cloudflare…* quick-fixes; Ctrl+click selects the store,
  Worker or secret in the Secrets tool window, and a gutter icon on the Worker's `name` shows how many secrets it has. Quiet without
  a Cloudflare connection; names only, listed in the background, never a request for what the file says
- **Local development with Wrangler.** `wrangler dev`, `wrangler pages dev` and Vite with `@cloudflare/vite-plugin` launched
  from a run configuration get your secret manager's values through their process environment, nothing written to disk
  (`CLOUDFLARE_INCLUDE_PROCESS_ENV=true` is added in memory when the Worker declares no `secrets`; a `.dev.vars` file that would
  shut them out is warned about); references in the `.env` files Wrangler reads are resolved at launch. *Fill .dev.vars from
  Secret Manager…* compares `secrets.required` with the file and writes references into `.env.<env>` (preferred) or plain values
  into `.dev.vars.<env>` (confirmed, production guard, owner-only file, `.gitignore` entry offered); names already there are only
  overwritten when ticked. *Seed Local Secrets Store…* runs the project's `wrangler secrets-store secret create` locally with each
  value on stdin. An inspection marks `secrets.required` names a `.dev.vars` file lacks, with the fill as quick-fix. Values never
  appear in logs, command lines or notifications
- **Wrangler login for Cloudflare.** A second Cloudflare sign-in method that reuses the Wrangler CLI's browser login instead of a
  pasted API token: Sign In runs `wrangler auth token --json` (Wrangler 4.57.0+, global install or a path you set; never a
  project's `node_modules/.bin/wrangler`), and when Wrangler isn't logged in asks before running `wrangler login`, which opens
  the browser. The OAuth token is kept in memory only, fetched again after a few minutes or when Cloudflare refuses it, and never
  logged or put on a command line; Wrangler's output is size-capped and checked. Sign Out forgets it and offers (never runs on its
  own) `wrangler logout`. Everything else Cloudflare does works the same with either method
- **Bitwarden and Vaultwarden.** A new secret manager: `bw://Work/Database/password` reads a value of a vault item, from a
  folder or collection (nested ones as more segments; names or IDs), an item and a field: `username`, `password`, `totp` (the
  current code, computed from the stored key; `otpauth://` keys too), `uri`, `notes` or a custom field (text, hidden, boolean).
  `bw://Work/Database/*` imports every value of an item, `bw://Work/**` and `bw://**` every item below a folder or in the vault;
  `?connection=` picks a connection. A name that matches several items, folders or fields is refused, listing the candidates by
  name and ID. Bitwarden (US and EU) and self-hosted servers, Vaultwarden included. Sign in with email and master password
  (two-step login with an authenticator app or an email code, new-device verification), a personal API key, or single sign-on
  in the system browser (PKCE). The vault is synced once per launch and decrypted in the IDE (PBKDF2 and Argon2id accounts,
  organization and per-item keys); the **master password is never stored**: it is asked for when unlocking, and only the
  decrypted vault key and the tokens are kept in the IDE's password storage until Sign Out. Every encrypted value's MAC is checked
  before decryption, and writes are always encrypted as AES-256-CBC with HMAC-SHA256. Create, edit, rename, move and delete values
  (a new secret in a folder or collection is a new login item); items are never deleted, and every other field of an item is
  kept as it was. Replaced passwords, and hidden fields that are replaced or removed (as `name: value`), go into the item's
  password history (newest five), as the Bitwarden apps keep it. Completion, hints and the tool window work as for the other providers
- **Upgrade weak Bitwarden password hashing.** EnvBridge never changes an account's password hashing on its own. When a
  Bitwarden account still uses fewer than 600,000 PBKDF2 rounds, a notification (after signing in, and on the first use of the
  connection in an IDE session) offers **Upgrade security…**, which works like the web vault's *Encryption key settings*: it
  explains the effects and asks to confirm, asks for the master password, re-encrypts the same vault key with 600,000 rounds
  (checked locally before anything is sent) and signs in again. *Don't ask again for this connection* turns it off
- **varlock `bwp()`.** In the varlock mode, `bwp("item")`, `bwp("item", field=…)` and `bwp(id, "item")` of
  `@varlock/bitwarden-plugin` read through your Bitwarden connection, with the plugin's meaning: the item is its ID or what
  `bw get item` finds by name, username, URI or notes anywhere in the vault (several matches stop the launch, naming them), the
  default field is the password, and `field=totp` gives the stored seed, not a code. `@initBwp`, its credentials and
  `@type=bwSessionToken` are known to completion, hover and the checks
- **Bitwarden Secrets Manager.** A new secret manager: `bws://DB_PASSWORD` reads a secret of the bound project,
  `bws://Backend/DB_PASSWORD` one of another project (by name or ID), `bws://*` and `bws://Backend/*` every secret of a project;
  `?connection=` picks a connection. Each project is an EnvBridge project with one environment (Secrets Manager has none). US
  and EU cloud and self-hosted servers (optional identity and API URLs). Signs in as a machine account with its access token,
  kept only in the IDE's password storage; values are decrypted in the IDE with the organization key the server sends encrypted
  with the access token's own key, as Bitwarden's SDK does, after checking each MAC. Create, edit (note as the comment), rename,
  move (the secret keeps its ID) and delete secrets, encrypted as AES-256-CBC with HMAC-SHA256. Duplicate keys read the oldest
  and refuse writes, naming the secrets. One sync serves all projects, and later reads ask only for changes. Sign Out removes the
  session and the access token
- **varlock `bitwarden()`.** In the varlock mode, `bitwarden("<secret id>")` and `bitwarden(id, "<secret id>")` of
  `@varlock/bitwarden-plugin` read the Secrets Manager secret with that ID through your Secrets Manager connection;
  `@initBitwarden(apiUrl=…, identityUrl=…)` picks the connection with those addresses, and `accessToken=` is never read.
  `@initBitwarden`, `bitwarden()` and the `bitwardenAccessToken`, `bitwardenSecretId` and `bitwardenOrganizationId` types are
  known to completion, hover and the checks
- **Bitwarden through the Bitwarden CLI.** Three sign-in methods for those who prefer the official client, *Bitwarden CLI: email +
  password* (with two-step login codes), *Bitwarden CLI: API key* and *Bitwarden CLI: SSO*, through the `bw` you installed. Each
  connection gets its own `bw` data directory under the IDE's system directory, so your own `bw` login and server setting stay
  untouched. The master password reaches `bw` only in an environment variable of that one process (`--passwordenv`), never on its
  command line, and is never stored; the session key (`BW_SESSION`) is kept in the IDE's password storage and given to `bw` only in
  its environment; values written go to `bw` on stdin. Slower than the built-in client (about a second per `bw` call). When an
  account still uses fewer than 600,000 PBKDF2 rounds, `bw` would raise them permanently while signing in (other devices are then
  logged out): EnvBridge asks first
- **Ask for a password, a code or a confirmation while signing in.** Providers can now ask for a password (in a password field,
  returned as characters the provider wipes), a short text such as a two-step login code, or an OK / Cancel confirmation during
  sign-in
- **Pick secrets for database data sources.** The user and password fields of the *EnvBridge secrets* authentication have a
  "…" button that opens the same chooser as *Bind to Secret…* (every folder of the bound environment, matching names first,
  never values) and fills in the reference. The fields' example text follows the bound provider.
- **Move a `.env` file to the secret manager.** *Move File to Secret Manager…* (editor and project view context menu of a `.env`
  file, not of templates such as `.env.example`) sends every plaintext value to the bound project: to the environment the file
  name names (`.env.production` → `prod`; dev↔development, prod↔production, stage↔staging, test↔testing) or else the selected one,
  both environment and folder changeable. A preview lists each key as create, overwrite (only when ticked) or skip (same value,
  or unticked), values masked unless shown. Moved lines get a reference as *Extract Value to Secret Manager…* writes it, in one
  undoable change; keys whose write failed keep their value and are reported. Respects *Read-only* and asks before production
- **Compare `.env` files.** *Compare .env Files…* (context menu of `.env` files and directories, and next to *Compare
  Environments…* in the Secrets tool window) shows the keys of a directory's `.env*` files side by side: present as a
  reference (shown) or as plaintext (never shown), empty, or missing; templates are included and marked
- **`.env` templates** (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`, also `example.env` and
  `.env.local.example`). Templates get no plaintext-secret warnings and no *Bind* / *Extract* intentions, and are never read at
  launch (an environment named `example` doesn't add `.env.example` to layered files). A launch EnvBridge handles warns about keys
  the template next to its `.env` files lists without a value (or `# @required`) that nothing sets: no secret, `.env` file, value on
  the configuration, local override or IDE environment variable (not blocking; keys with a placeholder value are optional).
  Inspections in the template mark such keys the bound environment and the `.env` files don't provide, and keys of the `.env`
  files the template doesn't list (quick fix: add `KEY=`). **Update .env.example** (editor menu of `.env` files, *Tools* menu)
  appends the keys of the `.env` files and of the bound environment's secrets without values, keeping comments, order,
  placeholders and keys no longer used. **Create .env from Template…** creates `.env` or `.env.local` from a template, binding
  every key that is a secret of the bound environment (`KEY= # infisical://KEY`) and copying placeholders otherwise; it asks
  before replacing a file. Secret values are never written to any file
- **Environment names in `.env` file names.** Built-in aliases `dev` ↔ `development`, `prod` ↔ `production`, `stage` ↔
  `staging`, `test` ↔ `testing`: with *Layered .env files*, environment `dev` reads `.env.development` and
  `.env.development.local` next to `.env.dev` and `.env.dev.local` (`.local` files above shared ones, the environment's own name
  winning within each), and `production` also reads `.env.prod`. A new table in *Settings › Tools › EnvBridge › This Project*
  (*.env file names of environments*, empty by default) replaces the aliases per environment (`prod` → `live, production`);
  suffixes are checked to be plain file name parts
- **References in `.env.production` read production.** A reference without an environment in `.env.<name>` or
  `.env.<name>.local`, where the name belongs to an environment of the bound project (`.env.production` → `prod`, also through the
  table), reads that environment: in the editor (hints, hover and gutter actions, the missing-secret inspection, completion,
  *Bind to Secret* / *Extract Value*) and at launch whenever such a file is read (attached, or layered), as an explicit `?env=`
  would, so the production guard asks before such values are used. *Move File to Secret Manager…* picks its environment by
  the same rule (with the table). `.env`, `.env.local`, `.env.schema`, `.env.defaults`, templates
  (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`) and names no environment claims keep following the selected
  environment
- **The `.env` files your framework loads.** With *Layered .env files* off, Node.js and npm launches now resolve references in
  exactly the files the tool loads by itself, read from the npm script in `package.json` (and scripts it runs) or the Node.js
  file and its arguments: Vite's `.env.[mode]` / `.env.[mode].local` (`--mode`, else development for `vite` / `vite dev`,
  production for `vite build` / `vite preview`), Next.js by its command (`next dev`, `next build` / `next start`, `NODE_ENV=test`
  without `.env.local`), Nuxt's `--dotenv <file>` (else only `.env`), Create React App (`react-scripts start` / `build` /
  `test`) and dotenv-flow (`NODE_ENV`). As before only references are passed; other commands keep `.env` and `.env.local`.
  Together with the file name mapping, `next start` resolves the references in `.env.production` against `prod`

- **AWS: read an older version of a secret.** `aws-sm://myapp/dev#DB_PASSWORD?versionStage=AWSPREVIOUS` reads the version with
  that staging label, `?versionId=<id>` one version by its ID (not both at once). The default stays `AWSCURRENT`. Such references
  only read: EnvBridge never writes a pinned version, caches it apart from the current one, and editor hints don't report its
  keys as missing (they only know the current keys)
- **AWS: binary secrets** (`SecretBinary`) are read as text when they are valid UTF-8, as varlock reads them; others are still
  refused, and EnvBridge doesn't write binary secrets

- **AWS IAM Identity Center: choose the account and role.** When an SSO connection names no account ID or role name and you can
  use several, *Sign In* shows a searchable list of your accounts (name, ID and email, all pages of them) and then the roles of the
  one you chose, and remembers the choice in the connection's settings. A **Choose…** button next to the account ID in the
  connection's settings lists them too (reusing the stored sign-in, or signing in in the browser) and fills the fields; use it
  to switch later. Changing only the account or role keeps the sign-in. Tokens and role credentials stay in the IDE's password
  storage and memory, never in settings
- **Decorators in `.env` files.** Comments in the env-spec format of varlock's `.env.schema` work in every `.env` file a launch reads: `# @required` stops a launch whose value is empty or unset and names the variables (also the header's `@defaultRequired=true` / `infer`; `@optional` overrides), `# @sensitive` masks the value in the console like a secret, `# @internal` keeps a variable out of the process, and `# @type=port` (also `string(startsWith=…)`, `enum(…)`, `url`, `number`, `boolean`, `email`, `uuid`) reports values that don't fit when the launch starts. Projects whose `.env` files use none of these launch exactly as before; *Apply env-spec decorators of .env files at launch* in the settings turns it off. In the editor, decorator names are completed after `# @` and a new inspection reports malformed, unknown or misspelled decorators (with a fix), `@required` together with `@optional`, invalid types and plain values that don't match their type
- **Layered `.env` files** (setting, off by default): launches read `.env.schema`, `.env`, `.env.local`, `.env.[environment]` and `.env.[environment].local`, later ones winning, where the environment is the one the launch uses (status bar, `ENVBRIDGE_ENVIRONMENT`, *Run with environment…*)
- **varlock compatibility mode** (setting, off by default): launches resolve varlock's function values in `.env.schema` and the
  layered `.env` files themselves, through your signed-in EnvBridge connections and without Node.js or the varlock CLI:
  `infisical()`, `vaultSecret()` (also `raw=true`), `op()`, `doppler()`, `awsSecret()`, `ref()`, `${VAR}` interpolation (with
  `:-default`), `concat()`, `fallback()`, `forEnv()`, `eq`/`if`/`ifs`/`not`/`and`/`or`/`isEmpty`. `@initInfisical`,
  `@initHcpVault`, `@initDoppler` and `@initAws` give project, environment, paths and prefixes and pick the connection by URL or
  region (credentials in them are never read, inline ones are warned about); an instance ID maps to the connection of that name.
  `@currentEnv` picks the environment (after *Run with environment…*), `@import(…)` brings in other files of the project.
  `exec()`, `$(…)`, `keychain()`, `varlock()` and `generateOtp()` are refused and unknown functions unsupported: the launch stops
  before anything is fetched, naming the variable and the function and offering to open the file. Resolved values are masked
  like other secrets, and `@required` / `@sensitive` / `@internal` / `@type` apply to them. In the editor, hints, hover and the
  missing-secret inspection understand the functions, *Extract Value to Secret Manager…* writes `KEY=infisical()`, and renaming or
  moving a secret rewrites the functions that read it
- **varlock editor support** (with *varlock compatibility mode* on, in `.env.schema` files, the `.env` files next to one and `.env`
  files using decorators): highlighting of decorators, functions, `$KEY` references and types that works on top of a DotEnv plugin
  or plain text (colours under *Editor › Color Scheme › varlock (EnvBridge)*); completion of header and variable decorators by
  position, `@type` names and options (also the plugins' data types), the parameters of the plugins' `@init…(…)`, decorator
  values, functions (core and the 1Password, Infisical, Vault, Doppler and AWS plugins'), enum
  values after `KEY=` (also from `.env.schema` when editing `.env`) and variable names of all layered files after `$` and in
  `ref(…)`; a *varlock rules in .env files* inspection for deprecated decorators, unknown functions, plugin functions without their
  plugin, references to undefined variables, `@currentEnv` pointing at a missing variable, `@import` of missing files and values
  that don't match a `@type` from another file; documentation on hover for decorators and functions; Ctrl+click from `$KEY` /
  `ref(KEY)` to the variable and from `@import(…)` to the file; Enter continues `#` comments. Nothing in these files is ever run
- **varlock plugins checked against their published packages** (`@varlock/1password-plugin` 2.0.7, `infisical-plugin` 2.1.3,
  `hashicorp-vault-plugin` 2.1.2, `doppler-plugin` 2.0.2, `aws-secrets-plugin` 1.3.0): `awsSecret("name#db.host")` reads nested
  JSON and names secrets exactly also under a connection's *Name layout*; `vaultSecret(…, raw=true)` of a one-field secret gives
  that field's value, and of several fields (like a whole `awsSecret("name")`) the stored JSON with its types (`5432` stays a
  number, `null` stays `null`); `allowMissing` only where the plugin has it (`infisical()`, `op()`), with the function's value winning over
  the instance's; `@initOp(connectHost=…)` picks your 1Password Connect connection, `account=` / `@initAws(profile=…)` prefer a
  matching connection. `awsParam()` (Parameter Store), `vaultToken()` and the bulk loaders (`infisicalBulk()`, `dopplerBulk()`,
  `opLoadEnvironment()` in `@setValuesBulk`) now stop a launch with a message saying why and what to use instead. The plugins'
  data types (`dopplerServiceToken`, `awsAccessKey`, `opServiceAccountToken`, …) are completed, checked and make variables
  sensitive and internal as the plugins do; documentation lists each `@init…`'s parameters and which are credentials
- **Vault/OpenBao: environments in paths.** A connection's new *Environment layout* says where the environment is in your
  paths, with `{project}` and `{env}`: `{project}/{env}` for `secret/myapp/dev/db`, `{env}/{project}`, `{env}` for a mount per
  application. Projects then are `secret/myapp` with the environments found in Vault, so the environment switcher, the
  production guard, *Compare environments* and *Run with environment…* work without namespaces. The short reference
  `vault://./db#password` (or `vault://#KEY` for the environment's own path) reads the selected environment, `?env=prod` fixes
  one; full references such as `vault://secret/myapp/dev/db#password` keep meaning exactly that secret. *New Environment…*
  writes nothing until the first secret is added. Empty (the default) keeps namespaces as environments, so existing
  connections and references are unchanged
- **Infisical: tags, secret rotations and reminders.** The tool window shows each secret's tags, a *rotated* badge on secrets a
  secret rotation manages (hover for its name, whether it runs automatically, and its last and next rotation) and the secret's
  reminder. *Edit Secret…* and *New Secret…* pick tags from the project's tags. *Rotate Now…* on a rotated secret runs its secret
  rotation (with confirmation and the production guard; not while *Read-only* is on; a missing *Rotate Secrets* permission is
  explained). The value and key of a rotated secret aren't changed from the IDE, since Infisical refuses that; its comment and
  tags can be
- **Vault/OpenBao: description and metadata of KV v2 secrets.** Hovering over a secret path or field shows its `custom_metadata`
  (the `description` key as the description, the rest as tags), read only then, never while listing. *Edit Secret…* edits it;
  when the token's policy doesn't allow writing metadata, the value is still saved and you are told why the metadata wasn't
- **1Password: item tags and *Only items tagged*.** Item tags are shown on items and their fields. The new connection option
  *Only items tagged* limits the tool window, whole-vault imports and completion to items with one of the given tags
- **AWS Secrets Manager: name layouts.** A connection's *Name layout* describes how its secrets are named, with `{project}` and
  `{env}`: `{env}/{project}` for `prod/myapp`, `acme/{env}/{project}`, `{project}-{env}`; the default `{project}/{env}` is the
  naming used so far, so existing connections and references are unchanged. Names that don't follow the layout aren't shown (the
  tool window says how many), fixed text at the start filters on the server, and new environments are named by the layout.
  References keep naming project and environment (`aws-sm://myapp/prod#KEY`), so they work under any layout
- **AWS Secrets Manager: fewer billed requests.** Secrets needed together (a launch's references, the environments read for
  completion) are read up to 20 per `BatchGetSecretValue` request, and values are kept in memory with their version, so browsing
  and completion only re-read secrets whose version changed since the last listing (launches still always read current values).
  Where `BatchGetSecretValue` isn't allowed, secrets are read one by one as before
- **AWS Secrets Manager: descriptions, tags and rotation.** A secret's description is the comment of its keys, and editing a
  key's comment changes the description (without making a new version). The tool window shows each environment's description,
  tags and rotation schedule, and *Rotate Now…* starts a rotation of secrets that have rotation turned on (with confirmation and
  the production guard; not while *Read-only* is on)
- **AWS Secrets Manager: IAM Identity Center sign-in in the IDE**, without the AWS CLI: enter the SSO start URL and region (and
  the account and role, unless there is only one), confirm the code in the browser, done. The session tokens are kept in the IDE's
  password storage and renewed automatically, the role credentials only in memory; sign-out logs out of the AWS access portal
- **Vault/OpenBao: KV version 1 mounts.** Reading, listing, injecting and writing (create, edit, rename, move, delete) now work on
  KV v1 secrets engines too, next to KV v2. Each mount's version is found the way the Vault CLI finds it, so nothing needs to be
  configured; moves also work between KV v1 and KV v2 mounts. KV v1 has no versions or check-and-set, so a change someone else
  makes to the same secret at the same moment can't be detected there (KV v2 writes keep refusing it), and removing a KV v1
  secret's last field deletes the secret for good
- **1Password: Open in Dashboard** for connections through the 1Password app or a service account: an item opens through its
  1Password private link, a vault in your account's web app (the account comes from `op whoami`). Connect servers have no link
- **AWS Secrets Manager** (unofficial integration), reading, injecting and writing. A connection is an account in one region; a
  secret named `<prefix>/<env>` holding key/value JSON is environment `<env>` of project `<prefix>`, and its fields are the keys
  (plain-string secrets are one key). References `aws-sm://myapp/dev#DB_PASSWORD`, `aws-sm://myapp/dev#*` for every key,
  `aws-sm://#KEY` for the bound secret (following the selected environment), `?connection=`. Sign in with an access key (kept in
  the IDE's password storage), an AWS profile (static keys from `~/.aws`; SSO, role and `credential_process` profiles through
  the AWS CLI v2) or the IDE's environment variables. Create, edit, rename, move, copy and delete keys and create environments,
  each write checked against concurrent changes (staging-label check-and-set); AWS secrets are never deleted. Requests are signed
  by the plugin (AWS Signature Version 4, tested against the AWS test suite), so no AWS SDK is bundled. Tested against a
  signature-checking mock and LocalStack
- **Secrets tool window, compact and keyboard-friendly.** The copy variants are in a *Copy* submenu; the toolbar keeps the everyday
  actions (sign-out stays in the settings and the connection's menu). Copy, cut and paste secrets between folders and environments
  (*Paste* copies or moves them, with confirmation). The IDE's standard shortcuts from your keymap work in the tree: Alt+Insert
  new secret, F4 edit, Shift+F6 rename, Ctrl+C / Ctrl+X / Ctrl+V, Delete, F6 move, Ctrl+Alt+Shift+C copy reference, Ctrl+Q reveal,
  Ctrl+Alt+Y refresh; the context menu shows them. *New Environment…* in a project's context menu, for providers that can create one
- **Masked secret hints:** a click selects the secret in the Secrets tool window; the right-click menu has *Preview Secret Value*
  (shown next to the caret until the next keystroke) and *Copy Secret Value*
- **Connection dialog: links to where credentials are made** under token-style sign-in methods: the Doppler dashboard and its
  token guide, the Infisical instance and its machine identity guide, the Vault UI and the AppRole guide, 1Password's service
  account and Connect guides
- **Renaming secrets** from *Edit Secret…*: the dialog has an editable *Key*. A new key renames the secret in the secret manager
  (Infisical: `newSecretName`; Vault/OpenBao: the field is renamed in one check-and-set write, keeping its place, its type and
  the other fields; 1Password: the field's label; Doppler: a change request naming the original, its note carried over), keeping
  the value unless you change it. A name already used in the folder is refused before anything is written. *Update references
  in this project* (on by default) rewrites run configurations, `.env` files and the terminal's references to the new name, as
  one command Edit › Undo puts back
- **Moving secrets updates their references** in the project: run configurations' environment variables, `.env` files (values
  and binding comments) and the terminal's references follow the secrets to their new folder or environment (*Update
  references in this project*, on by default). Edit › Undo puts them back in one step; *Undo Move* in the notification also
  moves the secrets back
- **1Password: writing.** *New Secret…*, *Edit Secret…*, *Move…*, *Delete…* and *Extract value to …* work for 1Password
  connections (all three access methods): a secret is a field of an item; a new secret at a vault's root becomes a Password item
  (`op://vault/KEY/password`); the item's notes are the secrets' comment; fields are moved between items (copy first, remove
  after); items are never deleted. With the CLI, values go to `op` only on its standard input as item JSON, never on its command
  line; with Connect, an item changed meanwhile is refused instead of overwritten. *Read-only* turns it off as for every provider
- **Doppler** (unofficial integration), reading, injecting and writing: Doppler projects are projects and configs (`dev`,
  `dev_personal`, `stg`, `prd`, branch configs) are environments. References `doppler://KEY`, `doppler://prd:KEY`,
  `doppler://*` for every secret of a config, `?project=` and `?connection=`; Doppler's computed values (its `${…}` references
  resolved). Sign in through the system browser like `doppler login` (the IDE shows the code to compare, the token is kept in the
  IDE's password storage and revoked on sign-out) or with a personal, service account or service token (a service token offers
  just its project and config). Create, edit (with notes), move between configs and delete secrets, and create branch configs;
  uppercase names are checked before anything is sent. Reads the Doppler CLI's `doppler.yaml`. Tested against a mock of the
  Doppler API (Doppler can't be self-hosted)
- **1Password** (unofficial integration), reading and injecting: 1Password's own secret references work as they are
  (`op://vault/item/[section/]field`, names or IDs), plus `op://vault/item/*` for every field of an item, `op://vault/**` for
  every item of a vault and `?connection=`. Access through the 1Password app via the 1Password CLI (the app approves, nothing to
  paste), a service account token (given to the CLI only in its environment, never on its command line) or a 1Password Connect
  server. Vaults are projects with one environment (`default`), items are folders
- Sign-in methods that need no instance address (a CLI talking to its desktop app): the connection dialog hides the address
- *Only use the bound project* accepts references that name the bound project by its name (a 1Password vault), not only its ID
- **HashiCorp Vault and OpenBao** (KV v2, namespaces), reading and injecting: `vault://secret/app/db#password`, `#*` for every
  field of a secret and `#**` for every secret below a path, `?namespace=` and `?connection=`. Sign in with OIDC in the system
  browser (the Vault CLI's redirect URI), a token or the Vault CLI's `~/.vault-token`, AppRole, userpass or LDAP; tokens and
  passwords only in the IDE's password storage, renewable tokens renewed before they expire. Mounts are listed from the server or
  set on the connection. Creating, editing, moving and deleting fields, with check-and-set (a change made meanwhile is refused,
  other fields keep their values and types)
- Choosing the secret manager when adding a connection, once there are several
- Opt-in integration tests against real Doppler and 1Password test accounts (run when their credentials are set as
  repository secrets)
- Integration tests against real HashiCorp Vault, OpenBao and self-hosted Infisical servers in Docker (images pinned)
  (`scripts/integration/start.sh`, `./gradlew integrationTest`), run in CI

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
- Connection dialog: the password-storage hint read "Settings › Appearance Behavior": the bundle turned the `&` into a mnemonic
  marker, which was dropped; it now reads "Appearance & Behavior"
- Connection dialog: switching the sign-in method (e.g. Vault OIDC → Token) cleared options every method shares (Vault's
  namespace, namespaces, mounts and *Environment layout*; AWS's region, name prefix and name layout; 1Password's 1Password CLI
  path and *Only items tagged*). They now keep what was typed; method-specific options (an auth mount, a client ID) still start
  empty
- *New Terminal Tab with Secrets* (and terminal tabs with secrets turned on) with a Vault, AWS, Doppler or 1Password binding
  failed with "No Infisical project is bound…", because the default terminal reference was `infisical://*`. Without terminal
  references of its own, a tab now gets every secret of the bound environment written for the bound secret manager
  (`vault://#*`, `aws-sm://#*`, `doppler://*`, the bound 1Password item), shown as the empty text of the setting; references you
  configured are kept as they are
- Run Configuration Preview and launches: the example reference and the "no project is bound" error mentioned
  `infisical://DB_PASSWORD` and `infisical init` whatever was bound. The example is now written for the bound secret manager
  (`DB_PASSWORD=vault://#DB_PASSWORD`), and the error suggests a project file only where the secret manager has one
- Console masking: when a secret's value equalled an environment name (`APP_MODE=prod`) or `localhost`, EnvBridge's own launch
  summary showed `[••••••:/db]` instead of `[prod:/db]`. The summary names no values and is no longer masked; program output is
  masked as before
- 1Password: hover, inlay hints, the missing-secret inspection and completion didn't know `op://<vault>/<item ID>/<field>`
  while the keys index listed the item by its title (they treated it as unknown): an item is now matched by its ID too (and a
  section by its ID), with no extra requests, since the item listing already has the IDs
- Vault with an environment layout: full references such as `vault://secret/myapp/dev/db#password` got no hint and no warning
  in the editor although launches resolved them: hover, inlay hints and the missing-secret inspection now match them in the
  environment and folder they name (the selected environment, or the root of another one the index knows), and completion
  offers the full form's path segments and keys. Full paths elsewhere stay unknown, not missing
- Secrets tool window: the tooltip of a secret or folder whose details are read on demand stayed on "Loading details…" until
  the mouse moved; it now shows the details as soon as they arrive while the mouse is still over that row
- Completion inside `op://` and `vault://` references never offered anything: `op://` now completes the vault, then the item,
  then its fields (also those in sections); `vault://` the mount, path segments and, after `#`, the secret's fields, also in the
  short forms `vault://#KEY` and `vault://./db#KEY` of an environment layout. Names and keys only, never values
- Hover, inlay hints and the missing-secret inspection ignored `op://` references that name the vault by its name (only the
  vault ID that *Copy reference* writes matched): the vault now matches by ID or name (a name in other letter case too, when no
  other vault has it), the item and section in any letter case, and a field written without its section is found in the item
- 1Password field labels with spaces (`op://Private/Stripe/api key`) were cut at the space in the editor: they are now recognized
  when the reference is quoted or is the whole value of a `KEY=` line (a trailing ` # comment` is left out)
- The background keys index (completion, hints, tooltips) re-read everything whenever it reloaded, because it reloads every
  10 minutes while cached listings expire after 5: a reload after a binding or settings change, or soon after the tool window
  read the same folder, now reuses what was read. It never refreshes more often than the cache time you set, and *Refresh* in the
  Secrets tool window now also reloads it, from the server
- Connection dialog: the redirect URIs of Vault OIDC and Infisical OAuth lost their `<port>`, and the password storage note its
  "&"; the dialog shrinks back after choosing a sign-in method with fewer fields
- Network failures read as words ("the connection was refused or the server can't be reached…") instead of exception class
  names like `ConnectException`
- Settings: a connection whose sign-in failed shows *can't sign in* instead of *signed in*; *Sign In* / *Sign Out*, *Check* and
  *Reload Projects* are off while there is no connection; the project file option names every provider's file
- Settings › This Project: with the connection on *Automatic*, changes to the project, environment, folder or production
  environments weren't saved (*Apply* stayed off)
- Editing only a secret's comment (or leaving its value as shown) no longer replaces an Infisical or Doppler value that holds
  `${…}` references with their expanded text
- Moving or renaming secrets no longer rewrites references that name no environment: those follow the selected environment, so
  rewriting them would break the other environments, where the secret didn't change. The notification counts them and offers
  *Update Those Too*. References are matched as launches resolve them (the connection they name, a run configuration's
  environment, a 1Password vault named instead of its ID)
- Edit › Undo of reference updates keeps run configuration and terminal edits made after them
- Copying secrets copies them as stored (Infisical duplicates them, Doppler copies raw values), so references in values keep
  working; a secret that already exists at the destination is left alone
- No *Undo Move* after a move that overwrote secrets at the destination (moving back couldn't restore them)
- Saving, moving and copying can't be cancelled halfway any more, and a rename that went through although a later step failed
  (Doppler's note) is finished and reported instead of shown as an error
- *New Terminal with Secrets*: when no terminal tab can be opened, the secrets are withdrawn instead of going to the next tab
- Settings: adding a connection could do nothing (seen in Rider): the provider chooser opened centred on the focus and could end up
  behind the Settings dialog; it now opens under the + button. An empty connection list has an *Add a connection…* link
- Secrets tool window without connections: the empty tree has an *Add a connection…* link that opens the settings and starts adding
- Settings opened without a project (Welcome screen) show only what applies to every project (connections, general options),
  instead of project sections that would only have changed the template for new projects
- Settings: a project bound to a connection removed since kept *Apply* enabled without any change
- Doppler: browser sign-in failed with *HTTP 400: Invalid CLI version*; it now tells Doppler a CLI release version, as the Doppler
  CLI does
- 1Password: moving fields to the source item named another way (a title in other letter case) could delete them
- Editing a connection (a new token or password, another namespace or option) takes effect right away instead of after the
  old session expires
- Doppler: production configs (`prd`, `prd_*`) are production for the prod guard; a `doppler.yaml` list binds the entry that
  holds the project directory (or nothing), not the first one; a passing server problem no longer ends a browser sign-in
- Vault: a move that would overwrite without Overwrite, or whose source field is gone, changes nothing and says why;
  removing a secret's last field is protected by check-and-set; `.` / `..` in paths are refused
- 1Password names with emoji work in references; item names starting with `-` are refused rather than passed to the CLI
- *Settings › This Project* no longer reads project files on the UI thread, and uses the selected connection's provider
- Changing secrets (and other requests with a body) on Infisical instances served over plain `http://` (a local self-hosted one)
  failed with HTTP 405: such requests now use HTTP/1.1 instead of an HTTP/2 upgrade
- OpenBao: an expired or revoked token is recognised although the server only says "permission denied", so the plugin signs in
  again instead of reporting missing permissions

### Changed

- **Fewer requests in the background**, so editor features stay within secret managers' rate limits (a 1Password service
  account's hourly limit, Doppler's) even with several IDEs open. Completion, hints and tooltips now read:
  - **Vault/OpenBao**: only the bound secret path (*This Project › Folder*) and the secrets below it, a couple of requests,
    instead of walking the whole mount (up to ~500 requests every 10 minutes)
  - **1Password**: only the bound item, one `op item get` or Connect request, instead of every item of the vault (up to 101 calls).
    Bound to a whole vault, and for `op://vault/**` imports, only items whose version changed since they were last read are read
    again
  - **Doppler**: root configs and the bound config, no longer every branch and personal config (nor the bound config twice)

  With Vault and 1Password, keys of other secrets and items are no longer suggested in completion; references to them still
  resolve when you run. Leave the folder at `/` to index everything as before
- The run configuration variable that picks the environment is `ENVBRIDGE_ENVIRONMENT` (for every secret manager);
  `INFISICAL_ENVIRONMENT` keeps working
- Intention and inspection descriptions no longer assume Infisical
- Actions and messages shared by every secret manager no longer say "Infisical": *Run with Secrets Environment…*, *Add Secrets
  to Run Configuration…*, *New Terminal Tab with Secrets*, *Load Secrets into This Terminal*, *Bind to Secret…*, *Extract Value
  to Secret Manager…*
- New plugin icon: a suspension bridge carrying a key (the Secrets tool window keeps its key icon)
- **Reference format**: folders are absolute from the environment's root and the environment goes before a colon:
  `infisical://KEY` (root), `infisical://workers/KEY`, `infisical://prod:KEY`, `infisical://prod:workers/KEY`. The binding's
  folder is only a default for new secrets and the tool window. References written the old way (`infisical://prod/KEY`) now
  name folder `/prod`; a launch with one stops and says what to write instead
- Completion always shows each key's folder; after `infisical://workers/` it lists that folder's keys
- Tested against Vault 2.2, OpenBao 2.7 and Infisical v0.167.17; Rider 2026.3 added to the verified IDEs

### Added

- The plugin is called **EnvBridge** (an unofficial Infisical integration); existing settings and sign-ins are kept

- Connections to Infisical Cloud (US, EU), dedicated and self-hosted instances, with three sign-in methods: browser sign-in (like
  the Infisical CLI), OAuth application (read-only, PKCE) and machine identity (Universal Auth). Credentials are stored only in
  the IDE's password storage
- Secret references in the environment variables of run configurations: `KEY=infisical://KEY`, `infisical://prod:backend/KEY`,
  whole-folder imports with `infisical://*` and `…/**`. Values are fetched fresh for every launch and put into an in-memory copy of
  the configuration
- Injection for Application, JUnit, TestNG, Spring Boot, Kotlin, Gradle, Maven and other run configurations with standard
  environment variables, for every executor (Run, Debug, Coverage, Profile)
- Fail closed: a launch whose secrets can't be loaded stops, with Sign in, Retry and Run without secrets once
- Project binding from the Infisical CLI's `.infisical.yaml` / `.infisical.json` (project, environment, Git branch mapping, folder)
  or from the settings, with `INFISICAL_ENVIRONMENT` per run configuration
- Injection for Node.js, npm / pnpm / Yarn / Bun scripts, Python (pytest, Django, FastAPI, Flask), Go and Docker (image,
  Dockerfile, Docker Compose) run configurations. Docker gets the values as container / `docker compose` environment, without
  writing files
- `.env` files attached to a run configuration may hold `infisical://` references instead of secrets
- Terminal (opt-in per project in the plugin's settings): new tabs get the referenced secrets
- Editor integration in every language: completion of secret keys where code reads environment variables and after
  `infisical://`, a gutter icon to reveal / copy / override a secret, a tooltip with the environments that define it, masked
  inlay hints, and an inspection for secrets missing in the bound environment
- Status bar widget with the bound environment and a switcher; *Run with Infisical Environment…*; a prod guard that asks before
  production secrets reach a process; environment comparison
- Injected values are masked in Run and Debug consoles; local overrides of secrets are kept in the IDE's password storage
- Rider: injection for .NET Project and .NET Executable run configurations (ASP.NET Core included); `appsettings*.json`
  marks settings an Infisical secret overrides and reports plaintext secrets
- Database data sources: an "Infisical" authentication option with user and password as secret references
- *Add Secrets to Run Configuration…* (Run menu): pick secrets of the bound folder, or the whole folder, and their references are
  written into a run configuration's environment variables. *Copy as Environment Variables* in the tool window copies
  `NAME=infisical://…` lines to paste into any Environment Variables dialog
- The Run console starts with a line naming the variables that came from secrets and their environment and folder (no values);
  secrets with empty values are named there, warned about at launch and shown as "(empty)" in the run configuration preview
- **New Terminal Tab with Infisical Secrets** (terminal toolbar, *Tools* menu): one terminal tab, in any shell, whose environment
  holds the secrets of the bound folder or the project's terminal references, without enabling the terminal integration
- `.env` binding comments: `KEY= # infisical://KEY` or `KEY=local-fallback # infisical://prod:KEY`. Tools outside the IDE
  read the plain value; launches from the IDE get the secret; the editor shows a masked shadow value (`dev ••••••`) and the
  key icon (reveal, copy, override) on the binding
- `.env` files: an inspection marks plaintext values of variables that are secrets in the bound folder; its quick fixes (and
  *Fix all*) bind them, clearing the value or keeping it as a local fallback. *Bind to Infisical* binds an empty `KEY=` line
- Node.js and npm: references in the *Environment file* field, and in the `.env` / `.env.local` that Nuxt, Vite or Next.js
  read by themselves, are resolved at launch
- **Move secrets** in the tool window: *Move…*, Cut / Paste and drag and drop onto folders or environments, with a confirmation
  (destination folder with completion, environment, overwrite). Built on Infisical's documented duplicate + delete: the
  original is removed only after the copy worked; a destination waiting for approval keeps it
- **Delete secrets** in the tool window, confirmed by typing the key (with *Copy Name*) or the number of secrets
- Completion after `infisical://` offers the keys of every folder of the bound environment, each with its folder, inserting
  `folder/KEY`; folder references get the gutter icon, the masked hint (now with the folder) and the missing-secret check
- A launch that can't find a key in the bound folder names the folders that define it, with the reference to use
- Prod guard: can be turned off (*Ask before secrets from production environments are used or changed*), and a project can pick
  its own production environments (*This Project › Production environments*, with a chooser) for other naming conventions
- *New Secret…*: the folder field completes the environment's folders; *Extract value to Infisical…* prefills the comment
  from the `#` comment lines directly above the variable
- **Edit Secret…** in the Secrets tool window: value (filled in masked) and comment, through `PATCH /api/v4/secrets/{name}`;
  prod guard and change requests as for creating
- **Read-only** setting: turns off creating and editing secrets and environments; every write is refused before it is sent
- *Bind to Infisical secret…* offers the secrets of every folder of the bound environment, root included, with their folder;
  keys from another folder are bound as `infisical://folder/KEY`
- *Copy Key* in the Secrets tool window (toolbar and context menu); several selected secrets give one key per line
- **Load Infisical Secrets into This Terminal** (terminal toolbar and context menu, *Tools* menu): sets the secrets in the shell of
  the current tab, in its own syntax: PowerShell (no script execution needed), cmd, bash / zsh / sh (Git Bash and WSL paths
  on Windows) or fish. Values travel through an owner-only temporary file the shell loads and deletes, never through the
  terminal's screen or history; refused while a command is running
- **New Environment…** in the Secrets tool window: name and slug (derived from the name), then selected
- **Create secrets**: *New Secret…* in the Secrets tool window, and *Extract value to Infisical…* on a plaintext `.env` value
  (creates the secret, then binds the line and clears the value). Production-like environments ask first; folders with a
  change policy get a change request. OAuth connections are read-only and say so
- `.env`: *Bind to Infisical secret…* chooses any key of the bound environment (same and similar names first) and asks whether
  to clear the value or keep it as a local fallback
- Click a masked hint (`dev ••••••`) to open the secret in the Secrets tool window, selected; the gutter's *Show in tool window*
  selects it too
- Secrets tool window: browse projects, environments, folders and secrets with masked values, reveal with auto-hide, copy with
  clipboard auto-clear, copy reference, open in dashboard, run configuration preview

### Fixed

- A personal override now always wins over the shared secret of the same folder, whichever the API lists first
