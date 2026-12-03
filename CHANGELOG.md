# Changelog

## [Unreleased]

## [2026.3.35] - 2026-12-03

### Added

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

### Fixed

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

### Changed

- Tested against Vault 2.2, OpenBao 2.7 and Infisical v0.167.17; Rider 2026.3 added to the verified IDEs

[Unreleased]: https://github.com/xprees/idea-infisical-plugin/compare/2026.3.35...HEAD
[2026.3.35]: https://github.com/xprees/idea-infisical-plugin/commits/2026.3.35
