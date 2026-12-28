# Design: EnvBridge

Status: agreed plan (grill session, 2026-11-19). Milestones M1–M4 below; this document is kept up to date as they land.

> This is an unofficial community project. It is not affiliated with, endorsed by or sponsored by Infisical Inc.
> "Infisical" is a trademark of Infisical Inc. and is used here only to describe what the plugin works with.

## Goals

- Use Infisical secrets while developing locally **without keeping them in `.env` files**: they are fetched when a run
  configuration starts and handed to the process in memory.
- Work **inside the UIs the IDE already has** (the environment variables of a run configuration, the *Modify options* menu, the
  editor) instead of adding parallel screens. One tool window to browse secrets is the only new surface.
- **Security first**: sign in through the system browser, tokens only in the IDE's credential store (PasswordSafe), secret values
  never written to disk, logs, run configuration files or the IDE's caches.
- Any Infisical instance: US Cloud, EU Cloud, dedicated and self-hosted (base URL per connection).
- **Modular**: Infisical is the first implementation of a provider interface, so other secret managers can be added later.
- IntelliJ Platform **2026.1+**, every IDE (IDEA, WebStorm, PyCharm, GoLand, Rider, DataGrip, …).

Non-goals for v1: deleting secrets, syncing secrets to files. Creating and editing secrets and creating environments are the only writes, always on an explicit user action (*New Secret…*, *Edit Secret…*, *Extract Value to Secret Manager…*, *Move File to Secret Manager…*, *New Environment…*), through `SecretsClient.createSecret` / `updateSecret` / `createEnvironment`, all guarded by `SecretsService` so the *Read-only* setting holds everywhere (later also moving and deleting secrets, renaming and deleting environments through `renameEnvironment` / `deleteEnvironment` (*Edit Environment…*, *Delete Environment…*) and, for AWS Secrets Manager, *Rotate Now…* through `rotateSecret`, guarded the same way).

## Identity and licensing

- Plugin ID `cz.xprees.secrets` (neutral, so it can grow beyond Infisical), packages `cz.xprees.secrets.core` and
  `cz.xprees.secrets.infisical`, display name **EnvBridge** (renamed from "Secrets for Infisical (Unofficial)"; the
  description opens with the unofficial-integration note). Internal identifiers (credential store service name, settings
  storage) keep the old name so existing settings and sign-ins survive the rename.
- The plugin description, README and NOTICE say it is unofficial and not affiliated with Infisical Inc.
- No Infisical logos or other brand assets; the plugin uses its own key icon.
- Apache-2.0. No code is copied from the Infisical CLI (MIT outside `ee/`): its documented behaviour (browser login callback,
  `.infisical.yaml`) is reimplemented. If a snippet is ever ported, its MIT notice goes into `NOTICE`.

## Architecture

One Gradle module (like the Lottie and Comark plugins). Integrations with other plugins are optional `<depends>` with their own
`config-file`, so the plugin loads in every IDE.

```
cz.xprees.secrets
  core/        provider-agnostic model and services
    model      SecretConnection, ProviderProject, ProviderEnvironment, SecretFolder, SecretEntry, SecretScope, SecretValue
    provider   SecretProvider (extension point cz.xprees.secrets.provider), SecretsClient, AuthMethod
    auth       CredentialVault (PasswordSafe), TokenSet
    reference  SecretReference (`<scheme>://…` parser), reference resolution
    resolve    SecretResolver (launch-time, always fresh), SecretCache (memory-only TTL for UI/editor)
    envspec    env-spec parser (.env files with # @decorators), validation, types, merged layers (no platform deps)
    settings   connections (application level), project binding (project level)
  infisical/   InfisicalProvider, InfisicalClient (REST), auth flows, project config (.infisical.yaml / .infisical.json)
  vault/       VaultProvider (HashiCorp Vault / OpenBao, KV v1 and v2)
  onepassword/ OnePasswordProvider (op CLI, Connect)
  doppler/     DopplerProvider, DopplerClient, DopplerApi / DopplerHttp (REST v3), DopplerAuth (CLI browser flow, tokens),
               DopplerGrammar (doppler://), DopplerProjectFile (doppler.yaml)
  aws/         AwsSecretsManagerProvider, AwsClient, AwsApi / AwsHttp (JSON 1.1), AwsSigV4 (request signing, no SDK),
               AwsAuth (access keys, environment), AwsProfiles (~/.aws files), AwsCli (export-credentials),
               AwsGrammar and AwsSecretNames (aws-sm://), AwsNameLayout (name <-> project/environment per connection),
               AwsMemory (listing and values in memory), AwsSso (IAM Identity Center sign-in)
  cloudflare/  CloudflareProvider, CloudflareClient, CloudflareApi / CloudflareHttp (REST v4), CloudflareGrammar (cloudflare://),
               CloudflareCredentials (API token, or WranglerLogin: `wrangler auth token`). Write-only: lists names, never reads values
               wrangler/: Wrangler file model (TOML, JSON), CloudflareIndex, completion / inspection / navigation
  run/         launch-time injection: SecretsProgramRunner (clone-and-delegate), EnvPatcher extension point, per-tech patchers
  ui/          tool window, settings pages, login dialogs, notifications
  editor/      (M3) completion, inlays, hover, inspections, console masking, status bar
```

### Provider interface

```kotlin
interface SecretProvider {               // extension point cz.xprees.secrets.provider
    val id: String                       // "infisical"
    val displayName: String
    val referenceScheme: String          // "infisical" -> infisical://…
    val authMethods: List<AuthMethod>
    fun createClient(connection: SecretConnection): SecretsClient
}

interface SecretsClient {                 // blocking, called off the EDT
    fun listProjects(): List<ProviderProject>             // with their environments
    fun listFolders(scope: SecretScope): List<SecretFolder>
    fun listSecrets(scope: SecretScope): List<SecretEntry>
}
```

Optional parts of the SPI, all with defaults so providers that don't need them change nothing (added for AWS Secrets Manager,
generic on purpose):

- `SecretsClient.listSecrets(scope, fresh)`: whether the caller needs current values (launches) or accepts values as fresh as the
  shared cache's (browsing, the keys index). `SecretsService.secrets()` passes its `fresh` flag through.
- `SecretsClient.prefetch(scopes)`: a hint that a launch is about to read these scopes, for providers that read several secrets
  per request; `LaunchSecretResolver` calls it (through `SecretsService.prefetch`) before resolving. Never fails.
- `SecretsClient.rotateSecret(scope)` and `SecretsService.rotateSecret`: start the provider's rotation (guarded like a write).
- `ProviderEnvironment.metadata: SecretMetadata?` (`description`, `tags`, `rotation: RotationInfo(enabled, lastRotated,
  nextRotation, managed, name)`, `reminder: SecretReminder(repeatDays, note)`): non-secret facts the tool window shows as a
  tooltip; *Rotate Now…* is offered where `rotation.enabled`.
- `SecretEntry.metadata` and `SecretFolder.metadata` (the same `SecretMetadata`): what a **listing** already says about one secret
  or folder at no extra cost (Infisical tags, rotation and reminder; 1Password item tags). Shown as a badge after the name and in
  the tooltip. See [Secret metadata](#secret-metadata-tags-rotation-reminders-custom-metadata).
- `SecretProvider.hasSecretDetails(connection, entry)` and `SecretsClient.secretDetails(scope, key)`: details a listing leaves
  out because they cost a request per secret (Vault `custom_metadata`, an Infisical rotation's schedule), read **on demand only**
  (hovering in the tool window, the Edit dialog), never while listing or indexing.
- `SecretsClient.metadataEditor(scope, key)` → `MetadataEditor(current, tagChoices, freeForm, note)`, `updateMetadata(scope, key,
  metadata)` and `createSecret(scope, key, value, comment, metadata)`: what the Edit / New Secret dialogs may change (tags picked
  from a list, or a description and `key=value` tags typed in) and the write. `createSecret` with metadata defaults to create +
  `updateMetadata`; Infisical overrides it to send both in one request. `SecretsService` wraps them (read-only and cache rules
  as for every write; `metadataEditor` returns null while *Read-only* is on).
- `SecretsClient.rotateSecret(scope, key)`: rotate what manages one secret (Infisical's secret rotation); defaults to
  `rotateSecret(scope)`, so AWS is unchanged.
- `SecretProvider.forget(connectionId)`: called whenever `SecretsService.invalidate` runs, so provider-side memory (AWS's values
  read ahead) is dropped with the shared cache. `SecretProvider.listingNote(connection)`: a line the tool window shows under a
  connection's projects (AWS: how many names didn't fit the name layout).
- `AuthOption.validate`: a check the connection dialog runs on a non-blank option value (AWS: the name layout, SSO settings;
  Vault: the environment layout).
- `AuthOption.keepsSession`: changing only such an option keeps the stored session (AWS SSO account ID and role name).
  `AuthMethod.chooser` (`OptionChooser`): a *Choose…* button in the connection dialog that fills option fields from what the
  signed-in user can use (AWS SSO account and role). `SignInInteraction.canChoose` / `choose(…)`: a flow may ask the user to pick
  one of several items (a modal searchable list in the IDE; unsupported by default).
- Per-connection reference semantics (added for Vault's [environment layout](#environment-layout)):
  `SecretProvider.switchesEnvironments(connection)` (defaults to the `switchesEnvironments` property),
  `followsSelection(connection, reference)` (whether moves leave a reference because it follows the selected environment; by
  default: the connection switches environments and the reference names none), `referenceDefaults(connection, reference,
  defaults)` (the defaults a reference reads with, used by launches and reference rewriting), `equivalentScope(connection,
  scope)` (the same folder as references written in another form name it, handed to `MovedReferences` as `alsoNamed`) and
  `referencedProject(connection, reference)` (the project a reference reads, for *Only use the bound project*). All default
  to the previous behaviour.

A provider also contributes how it is configured per project (Infisical: `.infisical.yaml`) and, optionally, what the
background keys index reads (`keysIndexScope`, see [Caching](#caching)). Everything else (run configurations, references, tool
window, caching, credentials) is shared.

## Authentication

Every connection has a **base URL** (presets: `https://app.infisical.com`, `https://eu.infisical.com`, or custom). Custom URLs must
be `https://`, except loopback addresses. Tokens are kept in PasswordSafe under
`Secrets for Infisical — <connection id>/<kind>` (former name, kept for compatibility), never in XML settings.

| Method | When | Flow |
|---|---|---|
| **Browser sign-in** (default) | Any user, no admin setup | The plugin listens on `127.0.0.1:<random port>` and opens `<base>/login?callback_port=<port>` in the system browser, as the Infisical CLI does. The web app posts the session to the loopback server. |
| **OAuth application** | Orgs that want least-privilege tokens | OAuth 2.0 authorization code with PKCE (S256) and `state`. An org admin registers an OAuth application with redirect URI `http://127.0.0.1:<port>/callback` (port configurable, default 51327) and shares the client ID and secret. The secret goes to PasswordSafe. Tokens are scoped to `secrets:read` and refresh tokens rotate. |
| **Machine identity** | Headless or locked-down setups | Universal Auth (client ID and client secret), access token renewed before it expires. |

Hardening of the browser sign-in callback, which the CLI contract leaves open:

- one server per attempt, bound to loopback only, closed after the first valid request or after 5 minutes;
- accepts only `POST` with `Content-Type: application/json`. That forces a CORS preflight, which is answered only for the
  configured instance's origin, and the `Origin` header must equal it;
- the received token is checked against the configured instance before anything is stored;
- the account shown is the one the instance tells for that token (`GET /api/v1/user`, else the token's own `email` claim), never
  the `email` of the request body: anyone who can reach the loopback port (another OS user on a shared host) can send a body,
  and the CLI contract has no nonce to tell them apart. On a shared host, OAuth (`state` + PKCE) is the safer method;
- the refresh token is kept, sessions are renewed and failures lead to a new sign-in (no silent fallbacks).

Sign-out deletes the session, clears the caches (`SecretsService.invalidate` also bumps the connection's cache generation, so a
read still in flight doesn't put its values back) and, for browser sessions, revokes the session on the server where possible. A
machine identity's client secret stays in the password storage, so *Sign In* needs no retyping, but Sign Out persists a
per-connection "signed out" marker (`CredentialVault.SLOT_SIGNED_OUT`): while it is set the connection reports no credentials
(the tool window shows it signed out) and nothing signs in in the background. Only an explicit *Sign In* clears it.

## Project binding

A project is bound to *connection + project + environment + folder*. Sources, highest first:

1. The IDE binding (*Settings › Tools › EnvBridge › Project*), stored in the IDE's own product workspace file (IDs only; see
   *Untrusted projects* below).
2. `.infisical.yaml` / `.infisical.json`, looked up like the CLI does (the project directory and its parents, `.yaml` before
   `.json`): `project-id`, `environment`, `secret-path`, `overrides.git-branch`, `general.domain`.

A `domain` from a project file is **never trusted silently**: a committed file could send your token to another server. It only
selects among the connections you created. If it names an instance with no matching connection, resolution stops and tells you to
add a connection for that instance yourself, if you trust it.

### Environment resolution for a launch (CLI-compatible)

1. An explicit environment in the reference (`infisical://prod:…`) or the run configuration's Infisical section
2. `ENVBRIDGE_ENVIRONMENT` (or the older `INFISICAL_ENVIRONMENT`) set on the run configuration
3. The environment picked in the IDE (status bar / binding)
4. `.infisical.yaml` git-branch override (last segment of the branch name)
5. `.infisical.yaml` default environment
6. `dev`

## Injecting secrets into run configurations

Opt-in per run configuration, inside the run configuration's own **Environment variables** (no new dialog):

- **Per-variable references**: `DB_PASSWORD=infisical://DB_PASSWORD`. The full syntax is
  `infisical://[<env>:][<folder>/…/]<KEY>[?project=<id>&connection=<id>]`. Folders are absolute from the environment's root (no
  folder: the root), so the reference alone says which secret it is; the environment comes from the binding unless written before
  the colon. `?path=/backend` and `?env=prod` are accepted too. The binding's folder is only a default for new secrets and the
  tool window.
- **Whole scope**: a variable whose value ends with `/*` (`/**` for subfolders too) imports every secret of that scope. Its key is
  only a label and is not passed on, e.g. `INFISICAL=infisical://*` or `INFISICAL=infisical://staging:backend/**`.
- **Precedence**: plain values set on the run configuration > per-variable references > whole-scope imports.

Only the references are stored, in the run configuration's normal settings and `.run/*.xml` files, so they can be shared.

At launch `SecretsProgramRunner` (registered first) sees a configuration that has references. It resolves them in the background
with a progress indicator, always fetching fresh values, clones the run profile in memory, patches the clone's environment and
hands it to the runner the IDE would have used, for any executor (Run, Debug, Coverage, Profiler). The original configuration is
never modified, so secrets cannot end up in `workspace.xml`. **Fail closed**: if a reference cannot be resolved, the launch is
stopped with a notification offering *Sign in*, *Retry* and *Run without secrets once*.

Each technology plugs in with a small `EnvPatcher` (extension point `cz.xprees.secrets.envPatcher`) that reads and writes a
configuration's variables:

| Milestone | Targets |
|---|---|
| M1 | Platform `CommonProgramRunConfigurationParameters` (Application, JUnit, TestNG, Spring Boot, Kotlin, shell scripts, …), Gradle and other external-system run configurations, Maven |
| M2 | Node.js / npm / Bun, Python (incl. FastAPI, Django, pytest), Go, Docker image / Dockerfile / Compose (the Docker run configuration's environment variables: the container's environment, or the `docker compose` process environment for `${VAR}` interpolation; no temporary env file was needed), `.env` files holding references, Terminal (opt-in per project, through the terminal's `ShellExecOptionsCustomizer`, which replaces the deprecated `LocalTerminalCustomizer` and is still marked experimental) |
| M4 (done) | Rider `.NET Project` and `.NET Executable` configurations (ASP.NET Core included), patched through the platform's public XML form of environment variables, so no Rider API is needed; launch-profile configurations read `launchSettings.json` and can't be patched. `appsettings*.json` awareness (`Section__Key` ⇄ `Section:Key`): overridden settings marked, plaintext secrets reported. Database data sources: an "EnvBridge secrets" authentication provider (`connectionInterceptor`) whose password is a reference (plain passwords are refused, see *Data source passwords are references only*) and whose user is a reference or a plain name, resolved at connect time |

### Variable names are untrusted (threat model)

A scope import brings in every name of a bound environment, so anyone who can write a secret there chooses the names that
reach the developer's machine. Most providers allow free text (Vault KV field names, 1Password field labels, AWS JSON keys, BWS
keys, Bitwarden custom fields). `core/resolve/EnvNames` checks names at every sink:

- **Process environments** (run configurations, new terminal tabs, Docker): no shell parses the map, so dotted names are fine.
  `EnvResolution` leaves out an empty name or one with `=`, NUL or a control character (scope imports and reference variables)
  and warns.
- **Shell files** (*Load Secrets into Terminal*, `ShellSyntax`, every shell including PowerShell): the file is code the shell runs,
  so only `^[A-Za-z_][A-Za-z0-9_]*$` names are written. cmd also refuses values with `"` (it can't escape them inside
  `set "…"`) and line breaks. Left-out names are listed in a warning.
- **dotenv files** (`.env.example` updates, *Fill .dev.vars*, `NAME=<reference>` lines in `.env`): only the key grammar the
  dotenv parsers read back (`[A-Za-z_][A-Za-z0-9_.\-]*`), so a name can't add or change a line.

Warnings show names escaped (control characters as `\n`, `\u001b`, …) and shortened, and never values.

### Data source passwords are references only (threat model)

The "EnvBridge secrets" authentication (`database/InfisicalDatabaseAuthProvider`) saves its fields as data source *additional
properties*. The Database plugin writes those into the CONFIG part, the shared `.idea/dataSources.xml` that projects commit
(`LocalDataSourceSerialization.serializeHeaderInner` keeps only `user` / `storage` out of it); only `secret-storage`,
`auth-provider` and `user-name` go to the ignored `dataSources.local.xml`. Earlier versions invited "a plain value" and saved
whatever was typed, so a password could be committed in cleartext (audit ENV-05, CWE-312).

- **Only references are saved.** `PasswordValue.of` reads the field with every provider's reference grammar
  (`SecretReference.parse`, as `EnvResolution.plan` reads launch values). `save()` writes a reference or a blank; a plain value or
  a malformed reference is never written, and the stored property is left as it was. `AuthWidget` has no validation hook, so the
  widget marks the field (error outline, an inline error row) as soon as it holds such a value. The user may stay a plain name:
  it isn't a secret, and the IDE's own user name sits in the data source too.
- **The field stays a text field.** What it may hold is a reference, which isn't secret, has to be checked by eye and is written
  by the "…" picker; a `JBPasswordField` would hide exactly that. A plain value is refused, not kept.
- **Legacy plain passwords keep working, but are never written again.** `reset()` doesn't put one into the field (it is never on
  screen) and shows a warning with a *Remove* link; `save()` leaves the property untouched while the field is blank, so the data
  source still connects, until a reference replaces it or *Remove* clears it. `interceptConnection` still passes it to the
  driver and warns once per data source and IDE session. Locking users out of their databases on upgrade would be worse than a
  value that is already in the repository's history; the warning tells them to rotate it into a secret manager or the IDE's
  *User & Password* authentication (PasswordSafe).

### Project files can be symbolic links (threat model)

A repository can commit symbolic links, and both the IDE's VFS (`SafeFileOutputStream` truncates the file in place) and plain
NIO follow them. A committed `.env -> .git/config` plus a template whose unbound lines are `[core]` / `fsmonitor = <cmd>` would
make *Create .env from Template…* write git configuration that the next `git status` runs; `.dev.vars -> ~/.aws/credentials` would
make *Fill .dev.vars* copy the credentials into the work tree. `core/io/SafeProjectFiles` is checked before every read-then-write
of a file whose name comes from the project (`.env`, `.env.local`, `.env.<env>`, `.env.example` and the other templates,
`.dev.vars`, `.gitignore`, the `.env` files *Move* updates references in):

- the file must not be a symbolic link (dangling ones included), wherever it points;
- under the project's base path or a content root, its real location (the parent's real path plus its name) must stay under that
  root's real path, so a folder that links out of the project is refused; links that stay inside are fine;
- outside every project root (a parent repository's `.gitignore`), only the link check applies: that location was not chosen by
  the repository.

A refused file is never read, followed, replaced or deleted; the action stops before asking anything and says which file and why.
The `.dev.vars` merge reads with `NOFOLLOW_LINKS`. `GitIgnore` ignores a linked `.gitignore`, as git does. Edits to a document the
user has open in an editor (intentions, quick-fixes, *Move File to Secret Manager*) are not checked: they change the text the user
is looking at.

### Untrusted projects (threat model)

A repository controls more than its source: `.idea/workspace.xml` (ignored by `.idea/.gitignore`, but `git add -f` commits it),
run configurations, `.env` files, data sources and provider project files all arrive with a clone. Older versions kept the
project's EnvBridge state (`SecretsForInfisicalProject`: terminal on/off and references, "only use the bound project", the
production list, the environment and `.env` name overrides) in `.idea/workspace.xml`, and nothing checked Trusted Projects, so a
hostile repository could choose which of the victim's secrets reach every new terminal tab, with attacker-chosen names, turn the
bound-project restriction off and switch the production guard off, all in a project the user had refused to trust. The IDE
itself treats these files as hostile until the project is trusted (safe mode; the terminal's own project environment is
refused).

- **All resolution requires a trusted project** (`core/resolve/ProjectTrust`, on `TrustedProjects.isProjectTrusted`).
  `LaunchSecretResolver.resolve` and `fetcher` refuse with `UntrustedProjectException` before anything is read, which covers
  every launch (`SecretsProgramRunner`, all run-configuration patchers, Docker), terminals, `.env` sync sources and database
  connections. Entry points check first: user actions (*Load Secrets into Terminal*, *New Terminal Tab with Secrets*, running a
  configuration, *Fill .dev.vars* with values, seeding the local Secrets Store, revealing or copying a value in the editor) say
  "trust the project first"; automatic paths (the terminal customizer on every new tab, the `KeysIndex` and `CloudflareIndex`
  background listings on project open) do nothing and log only a debug line.
- **Not gated:** browsing in the Secrets tool window (the user picks each node; nothing reaches a process or a file), dialogs
  opened from it, writes, and settings pages. Values are masked there and only revealed on request.
- **Project state lives outside the repository.** `ProjectSecretsSettings` (component `EnvBridgeProject`) is stored in
  `StoragePathMacros.PRODUCT_WORKSPACE_FILE` (`<IDE config>/workspace/<project id>.xml`), which can't be committed. Every field
  steers resolution, so all of them moved. The old component is read by `LegacyProjectSecretsSettings` only to be migrated: in a
  trusted project, the first access copies each field that is still at its default, marks the import done (`legacyImported`)
  and clears the old component, so it leaves `.idea/workspace.xml`. In an untrusted project it is never imported or honoured;
  a later `workspace.xml` is never imported again. Trusting a project accepts its old state, as it accepts its build scripts.
  (The product workspace file is keyed by the project ID kept in `workspace.xml`; a repository that fixes that ID still can't
  put state into the file, only share one with another repository that fixes the same ID.)
- **The production list is additive.** A project's own production environments are OR-ed with the global name pattern, so
  project state can mark more environments as production but never take one off the pattern.

## Caching

- Values are kept **in memory only**. Browsing and editor features use a short-lived cache (default 5 minutes, configurable),
  which is cleared on sign-out, when the project closes and on demand.
- Every launch fetches fresh values.
- A keys-only index (`KeysIndex`, no values) lives longer, for completion, hover, inlays and inspections.

### The keys index: what it reads and when

**When.** The index snapshot is reloaded when it is older than its *refresh interval*, `max(10 minutes, cache TTL)`, and when
the binding or the connections change. Its reads go through the secrets cache but accept cached listings up to the refresh
interval old (`SecretsService.secrets(…, maxAgeMs)`), not just the cache TTL. So:

- the periodic reload re-reads (its own listings are older than the interval by then): at most one full index read per interval;
- a reload right after a binding or settings change, or soon after the tool window or a hover read the same folder, reuses
  what was read and costs no requests (before, with the 5-minute TTL and a 10-minute interval, every reload missed the cache);
- a cache TTL longer than 10 minutes slows the index down with it: it never refreshes more often than the cache would;
- *Refresh* in the tool window clears the cache and then reloads the index, so what the user asked for is read fresh. Writes
  from the IDE clear the connection's cache and reload the index too.

Keys shown by the editor can therefore be up to two intervals old (a listing up to one interval old in a snapshot up to one
interval old); launches never use the index.

**What.** `SecretProvider.keysIndexScope(bound, environments)` returns a `KeysIndexScope`: the environments whose root folder is
read (the keys a reference without a folder reads, and "which environments define this key" in hover, completion and the
missing-secret inspection) and one folder of the bound environment read with its subfolders (what completion and hover know
about folders). The snapshot also keeps every environment's name (`environmentNames`) for the status bar switcher, *Run with
environment…* and *Compare environments*, whether its keys are indexed or not, and the folder it indexed (`indexedFolder`): a
reference to a folder outside it is *unknown* to the editor (no hint, no "missing" warning), not missing.

| Provider | Environments' roots read | Folder read | Per refresh (requests) |
|---|---|---|---|
| Infisical, AWS (default) | Every environment of the project | Bound environment from `/`, recursive | 1 per environment + 1 recursive listing |
| Doppler | Root configs and the bound config; branch and personal configs (`ProviderEnvironment.branchOf`) are left out | None (a config is flat; the root read has every key) | 1 per root config (+1 when bound to a branch config) |
| Vault / OpenBao | None (a mount's root holds no fields); with an [environment layout](#environment-layout) every environment's own path | The bound secret path, recursive (`KeysIndexScope.boundFolder`) | A secret path: 1 LIST + 1 GET (+ the mounts listing); bound to `/`: the whole mount as before, up to `MAX_RECURSIVE_PATHS`; with a layout + 1 GET per environment |
| 1Password | None (a vault's root holds no fields) | The bound item (`KeysIndexScope.boundFolder`) | One `op item get` / request (Connect: +1 list when the item is named by title); bound to the vault: 1 list + 1 per item **changed** since the last read |

**Trade-off (Vault, 1Password):** completion and hover know only the keys of the bound secret path / item (and, for Vault, the
paths below it). Keys of other secrets or items aren't suggested and get no hint, and references to them aren't reported as
missing; they resolve at launch exactly as before, because launches read every reference fresh and never consult the index.
Binding the vault's / mount's root (folder `/`) indexes everything, as before, at the old cost (1Password then re-reads only
changed items). The Vault and 1Password per-namespace / per-vault root reads were dropped because they read nothing.

**Doppler:** hover's "defined in", the struck-out "only in other environments" completions and the missing-secret inspection
consider root configs (`dev`, `stg`, `prd`) and the bound config, not other branch or personal configs; switching and *Run with
environment…* still offer every config.

**1Password item memory** (`OnePasswordItemMemory`): a whole-vault read (`op://vault/**`, or the index bound to a vault's root)
lists the vault's items (`op item list --vault … --format json`, Connect `GET /v1/vaults/{id}/items`) and reads with `op item
get` / `GET …/items/{id}` only the items whose `version` or update time (`updated_at` from the CLI, `updatedAt` from Connect)
differs from when this connection last read them; the others come from memory. Kept per connection, vault and item, memory only
(never persisted; values included, like the secrets cache), forgotten on sign-out, for an item this IDE writes (in case a
listing were slow to show the new version) and for items no longer listed. A listing without either field reads every item, as
before. This also applies to launches with `op://vault/**`: the listing is always read fresh and the version changes with every
edit, so the values are the current ones.

## Tool window "Secrets" (right side)

- Tree: connections › projects › environments › folders › secrets (imported and personal-override secrets are marked), with speed
  search. Keys and comments are visible, values masked.
- *Reveal* hides the value again after a few seconds. *Copy value* clears the clipboard after 30 s if it still holds the secret,
  and removes the value from the IDE's clipboard history (*Paste from History*; `CopyPasteManagerEx.removeContent`), which copies
  in whatever it finds on the system clipboard. Clipboard managers and the OS's own history (Windows' Win+V, …) may still keep a
  copy: Java's AWT clipboard can't set their "concealed" hints (`ExcludeClipboardContentFromMonitorProcessing`,
  `org.nspasteboard.ConcealedType`, `x-kde-passwordManagerHint`).
  *Copy reference* gives `infisical://…`, *Copy as KEY=…*, and *Open in dashboard*.
- *Run configuration preview* (dry run): pick a run configuration and see the final variables it would receive and where each
  comes from (explicit, reference, scope), values masked.

### Switching, creating and editing environments

- **Double-click an environment** (or *Use This Environment* in its context menu) to bind the project to it: what references,
  run configurations and terminals read. Within the bound project (same connection and project, as `SecretBindingService` works
  them out) only the environment changes, like the status bar switcher (the folder stays). In another project or connection the
  user is asked first (*Bind this project to Shop / Staging?*); then connection, project and environment change together and the
  folder is reset. A production environment (the prod guard, see the status bar below) asks first in both cases (one question: the bind
  question says it), unless the guard is off. The status bar switcher and the missing-secret inspection's *Switch to environment*
  quick-fix go through the same code (`ui/EnvironmentSwitch`), so they ask for production too: every user action that changes the
  environment does (the settings page's binding form is the exception: it is the binding itself, applied as a whole). Nothing happens for the environment already in use. Providers that can't be bound (Cloudflare,
  write-only) keep the plain double-click (expand). The binding is the IDE's own, in the product workspace file
  (`ProjectSecretsSettings.update`, which fires `BINDING_TOPIC`); a project file is never written.
- The double-click must not also expand or collapse the environment: `DefaultTreeUI` toggles a node on the press (or release)
  whose click count is the tree's toggle count, before the panel's listener sees the click. The tree's `processMouseEvent`
  consumes the second press and release on a bindable environment, which `BasicTreeUI`'s handler then ignores
  (`SwingUtilities2.shouldIgnore`); every other node still expands on a double-click. After the switch the tree is built again
  (`BINDING_TOPIC`) and the environment is selected, left collapsed. The environment in use is bold with *in use* after it.
- **Capabilities** (SPI, default off): `SecretProvider.canCreateEnvironments`, `canRenameEnvironments`, `canDeleteEnvironments`,
  each refinable per connection and project (`canCreateEnvironments(connection, projectId)`, …), and `environmentsHaveNames`
  (whether an environment has a display name besides its slug). The writes are `SecretsClient.createEnvironment`,
  `renameEnvironment(projectId, environment, name, slug)` and `deleteEnvironment(projectId, environment)`, through
  `SecretsService` (*Read-only*, cache invalidation) like every write.

  | Provider | Create | Rename | Delete | Why |
  |---|---|---|---|---|
  | Infisical | yes | yes | yes | `POST` / `PATCH` / `DELETE /api/v1/projects/{id}/environments[/{envId}]` (the current API; the deprecated `/api/v1/workspace/…` paths are the same calls). Delete is a soft delete on current instances (restorable for a grace period; `hardDelete` isn't sent). Off over OAuth (`secrets:read`) |
  | Doppler | yes (branch configs) | yes | yes | Root configs are environments: `PUT /v3/environments/environment` (`project`, `environment`, `slug` in the body) and `DELETE /v3/environments/environment?project&environment` (all its configs). Branch configs: `POST /v3/configs/config?project&config` with `name`, `DELETE /v3/configs/config?project&config`. Paths and shapes as the Doppler CLI sends them (`pkg/http/api.go`). A config has no display name (`environmentsHaveNames` false) |
  | AWS Secrets Manager | yes | no | no | An environment is part of secret names (name layout): renaming or deleting one means re-creating or deleting every secret |
  | Vault / OpenBao | with an environment layout | no | no | An environment is a path segment: renaming or deleting it means moving or deleting every secret under it. Namespaces are an administrator's job |
  | 1Password, Bitwarden, Bitwarden Secrets Manager | no | no | no | No environments (one fixed one) |
  | Cloudflare | no | no | no | Its "environments" are stores and Workers, managed in Cloudflare |

- *New Environment…* is listed only where the provider can create one. With a project itself selected (it has no folder for a
  secret), the toolbar's New and Alt+Insert create an environment instead of a secret (the action shows *New Environment…*),
  where the provider can; elsewhere they create a secret as before. The context menu keeps both entries.
- *Edit Environment…* (context menu; F4 and Shift+F6 on an environment, which on a secret edit the secret): name and slug. While
  the slug differs, the dialog warns that whatever names the old slug breaks (references such as `infisical://dev:KEY`, other
  projects' and machines' bindings, run configurations, project files, CI). This project's IDE binding follows a renamed slug, and
  so does its list of production environments (`EnvironmentSwitch.environmentRenamed`); references in files aren't rewritten
  (`ReferenceUpdater` rewrites per key, not per environment, and a reference without an environment can't be told apart). A
  production environment (old or new slug) asks once more.
- *Delete Environment…* (context menu): refused for the environment in use (switch first); otherwise the user types its slug to
  confirm, and production asks once more.

## Secret metadata: tags, rotation, reminders, custom metadata

Generic model (see the SPI list): `SecretMetadata` on environments (AWS: one AWS secret is one environment), on secrets
(`SecretEntry.metadata`) and on folders (`SecretFolder.metadata`). **Where tags live:** a tag belongs to whatever the provider
attaches it to, so the same type is used at each level rather than a new field per provider: Infisical tags are per secret
(`SecretEntry`), a 1Password tag is per item, which is a folder in EnvBridge (`SecretFolder`, and repeated on the item's fields so
a field shows them too), an AWS tag is per AWS secret, i.e. per environment (`ProviderEnvironment`, unchanged), and Vault's
`custom_metadata` is per secret path, which is a folder whose fields are the keys (read on demand for the folder or any of its
fields). Values are never part of it; tags and descriptions aren't logged.

**Cost rule**: listings only carry what the listing response already contains. Anything that needs a request per secret is a
*detail* (`secretDetails`), read once when the user hovers over the node (the tooltip shows "Loading details…" until then; the
result is kept with the node until the folder is read again) or when the Edit dialog opens (`metadataEditor`).

| Provider | Shown (from the listing) | On demand | Edited (Edit / New Secret) | Rotate Now |
|---|---|---|---|---|
| Infisical | `tags[].slug`, `isRotatedSecret` (badge *rotated*), `secretReminderRepeatDays` / `secretReminderNote` | the managing rotation's name, auto-rotation on/off, last and next rotation | tags picked from the project's tags (`tagIds`), on create and edit | the secret rotation managing the secret (Secret Rotations v2) |
| 1Password | item `tags` on items and their fields | — | — (read-only) | — |
| Vault / OpenBao KV v2 | — | `custom_metadata` (`description` key = description, other keys = tags) | description and `key=value` lines → `custom_metadata` | — |
| Vault / OpenBao KV v1 | — | — (KV v1 has no metadata) | — | — |
| AWS Secrets Manager | description, tags, rotation per environment (unchanged) | — | description as the comment (unchanged) | `RotateSecret` (unchanged) |
| Doppler | — (no tags, no public rotation API) | — | — | — |
| Cloudflare | store secrets: scopes as tags, status and dates as the description; Workers: `#secret_key` | — | store secrets: scopes picked from Cloudflare's list | — |

### Infisical

| Purpose | Call (verified in the API reference at infisical.com/docs and in the backend source) |
|---|---|
| Tags, rotation flag, reminder of each secret | `GET /api/v4/secrets` (already used): `secrets[].tags[] {id, slug, name, color}`, `isRotatedSecret`, `rotationId`, `secretReminderRepeatDays`, `secretReminderNote` |
| One secret's description, without its value | `GET /api/v4/secrets?…&viewSecretValue=false&includeImports=false&recursive=false`, picking the shared secret by key |
| The project's tags | `GET /api/v1/projects/{projectId}/tags` → `tags[] {id, slug, …}`; on 404 (older instances) the deprecated `GET /api/v1/workspace/{projectId}/tags` → `workspaceTags[]`. Both exist in the pinned v0.167.17 |
| Set tags | `PATCH /api/v4/secrets/{name}` with `tagIds` (and nothing else when only tags change); `POST /api/v4/secrets/{name}` with `tagIds` for a new secret. The backend **replaces** the secret's tags with `tagIds` (it deletes the secret's tag links, then inserts the given ones; `secret-v2-bridge-fns.ts`), so an empty list removes all |
| The project's rotations | `GET /api/v2/secret-rotations?projectId=` → `secretRotations[] {id, name, type, isAutoRotationEnabled, lastRotatedAt, nextRotationAt, …}` (every rotation type) |
| Rotate now | `POST /api/v2/secret-rotations/{type}/{rotationId}/rotate-secrets` (the route is per rotation type: `postgres-credentials`, `aws-iam-user-secret`, …; the type comes from the listing) |

- Tags are shown and stored by **slug** (`SecretMetadata.tags` = slug → ""); writes map slugs to IDs with the project's tag list
  and refuse an unknown slug before writing. Moving or copying (`/api/v4/secrets/duplicate` with `attributesToCopy.tags`) keeps
  tags, as before.
- **Rotated secrets**: Infisical refuses changing a rotated secret's value or name (`Cannot update rotated secret name or value`)
  but accepts its comment and tags. EnvBridge's Edit dialog therefore keeps value and key read-only for such a secret, with an
  explanation, and `InfisicalClient.updateSecret` refuses a changed value or a rename before sending anything; comment and
  tags still work. *Rotate Now…* on such a secret rotates its secret rotation (every secret it maps changes), with the same
  confirmation, production guard and *Read-only* check as AWS.
- **Permissions**: listing tags needs the project role's Tags *Read* permission; listing rotations Secret Rotation *Read*; rotating
  Secret Rotation *Rotate Secrets* (`ProjectPermissionSecretRotationActions.RotateSecrets`). Each 403 becomes a FORBIDDEN error
  naming the permission. 404 on the rotations list (an instance without Secret Rotations v2) says so. A failed tag listing in a
  dialog only hides the tags (the value can still be saved).
- The v4 response's `secretMetadata[]` (key/value pairs) isn't shown or edited (not part of this change).

### Vault / OpenBao (KV v2)

`GET <mount>/metadata/<path>` → `data.custom_metadata` (string map, or null) and `POST <mount>/metadata/<path>` with only
`{"custom_metadata": {…}}` (other metadata settings such as `max_versions` are left as they are; the map is replaced as a whole).
Read only for a hover or the Edit dialog, never while listing, so a recursive listing still costs one LIST per folder and one
GET per secret. The key `description` is shown as the description, the others as tags; metadata belongs to the secret path, so
the dialog says it applies to every field of it. Policies need `read` / `update` on `<mount>/metadata/<path>`; a 403 names the
missing capability, and the value edit (on `<mount>/data/<path>`) is separate: it is saved first and still works when the
metadata write is refused (the notification reports the metadata failure). When only the metadata changed, no new version of
the secret is written. KV v1 mounts have no metadata: nothing is read, the dialog shows no metadata fields, and
`updateMetadata` is refused.

### 1Password

Item `tags` come with `op item list --format json` (`Item.tags?: string[]` in 1Password's `op-js` type definitions, the type its
`item list` returns) and with Connect's item listing (`tags: string[]` in Connect's OpenAPI spec, `docs/openapi/spec.yaml`), so
showing them costs nothing. Tags are read-only. The connection option **Only items tagged** (`onlyTagged`, comma-separated)
narrows the vault's item listing, and with it the tool window, whole-vault imports (`op://vault/**`) and the keys index, to
items with one of these tags (a tag also matches its nested tags: `env` matches `env/dev`). It is applied by EnvBridge to the
full listing rather than with `op item list --tags` (which `op-js` shows exists, with any-of semantics according to user
reports): item path segments are titles only when unique in the vault, and working them out from a filtered list could
address an item by a title an untagged item shares. Connect's `filter` query parameter is documented for `title eq` only, so
Connect is filtered the same way. A reference that names an item (`op://vault/Item/field`) is resolved whatever its tags.

### Tests

`SecretMetadataPlatformTest`: Infisical listings with tags, rotation flag and reminder (other listings unchanged), tag choices and
`tagIds` writes (replace, clear, unknown slug refused before writing), a new secret's tags in its create request, the older
tags route, 403 on tags, *Read-only*; rotation details read without values, *Rotate Now* by rotation type, 403 on listing and on
rotating, a rotated secret's value and name refused while comment and tags go through (`MockInfisical`). Vault: no metadata
request while listing (also recursive), details on demand, editing, KV v1 without metadata, 403 on reading and writing
metadata with the value edit still working (`MockVault`). 1Password: tags on items and fields, *Only items tagged* on folders
and the recursive listing (nested tags), an item named explicitly still read, through Connect and `FakeOp`. Tooltip lines,
badges and the `key=value` parser. Integration: `VaultIntegrationTest` / `OpenBaoIntegrationTest` read seeded
`custom_metadata`, write, replace and clear it (an empty map clears it on both servers), get 403 where the policy allows only
reading metadata (the value write still works) and none at all; `InfisicalIntegrationTest` lists the seeded tags, creates a
secret with a tag, changes and clears tags, and copies a secret with its tags (v0.167.17). Secret rotations need a database
or cloud connection to rotate, so they are tested against the mock only.

## Editor integration (M3, done)

Language-agnostic by design: variable names are found by text patterns, so completion (`completion.contributor language="any"`),
hover and gutter (`externalAnnotator language=""`) and the missing-secret inspection (no language) work in every file type. Inlay
hints have to be registered per language, so they are, in the optional configs of the plugins that define the languages (Java,
Kotlin, JavaScript/TypeScript, Python, Go, YAML, Properties, XML, Shell, `.env`, PHP, Ruby, Rust, plain text). A keys-only index
(`KeysIndex`, see [the keys index](#the-keys-index-what-it-reads-and-when)) feeds them; it never holds values.


- Completion of secret keys in `System.getenv("…")`, `process.env.…`, `Bun.env.…`, `os.environ[…]` / `os.getenv`, `os.Getenv`,
  `Environment.GetEnvironmentVariable`, `${VAR}` in Compose / YAML / properties / `.env.example`, and in the environment variables
  table of run configurations. *Go to declaration* selects the secret in the tool window.
- Completion inside references whose grammar says what is typed (`ReferenceGrammar.completionContext` → `ReferenceCompletion`
  project / folder / key): `op://` the vault (every listed vault, by name), `op://<vault>/` the items, `op://<vault>/<item>/` the
  item's fields (also those in sections, which a reference without its section finds) and `op://<vault>/<item>/<section>/`
  that section's; `vault://` the mount, `vault://<mount>/…/` path segments, `vault://<mount>/<path>#` the secret's fields, and the
  short forms `vault://#`, `vault://./…/` and `vault://./<folder>#` of an environment layout. Names come from the keys index
  (projects from the project listing it already reads), so only the bound project's indexed folders are offered; another vault or
  mount gets nothing. Inserted names are written as the grammar writes them (1Password names raw with spaces, others
  percent-encoded); matching is a plain case-insensitive prefix, so names with spaces complete. `/` and `#` open the popup.
  Other schemes (`infisical://`, …) complete keys with `[env:][folder/]` as before.
- Matching references against the index: the project by its ID or by its listed name / slug when no other project shares it
  (`KeysIndex.Snapshot.namesProject`); with `SecretProvider.namesIgnoreCase` (1Password, as `OnePasswordConnect.pick` resolves
  names: exactly, then ignoring case when unique) the vault name and the item / section folder in any letter case; with
  `SecretProvider.keysInSubfolders` (1Password) a field referenced without its section is found in the item's sections, top-level
  fields first. Keys (field labels) always match exactly. Other names of an indexed folder come with its listing
  (`SecretEntry.pathAliases` -> `KeysIndex.Snapshot.folderAliases`, no extra request): 1Password lists `/<item ID>` for an item
  listed by its title and a section's ID for one listed by its label, so `op://<vault>/<item ID>/<field>` is matched like
  `op://<vault>/<item title>/<field>` (hover, inlays, the inspection, completion). IDs match exactly, before letter case is
  ignored; an alias that would name two folders is dropped.
- References in another form of an indexed place (`SecretProvider.indexedReference`, applied by
  `KeysIndex.Snapshot.indexed`): with a Vault environment layout a full reference whose path follows the layout, in the
  connection's namespace, is matched as the layout project, environment and folder it names, as a launch reads it
  (`vault://secret/myapp/dev/db#password` -> `secret/myapp/{env}`, `dev`, `/db`). Hints then name that environment and folder.
  The selected environment's folders and the root of every other indexed environment are known; another environment's
  folders, another project, another namespace or a path outside the layout stay "unknown" (no hint, no warning), not missing.
  Completion offers the full form's path segments down to those folders, and their keys after `#`.
- References with spaces (1Password labels such as `op://Private/Stripe/api key`) are found where their extent is unambiguous:
  the whole of a quoted string (`"…"`, `'…'`, `` `…` ``), or the whole value of a `KEY=` line (also `export KEY=`) up to a
  ` # comment`. Elsewhere, unquoted, a space still ends a reference, so following text is never swallowed. Such a match is used
  only when it parses; otherwise the plain match (up to the first space) is kept. The `KEY=` extent is a linear hand-written
  scan (`EnvReferences.assignmentValue`; the regex it replaced backtracked quadratically on a long run of blanks), placeholders
  (`${VAR}`, one line) and references are looked for line by line, lines longer than 8 KiB (`MAX_LINE_LENGTH`) are skipped, and
  the scan calls `ProgressManager.checkCanceled()` per line, since it runs in read actions on text a repository chooses.
- Masked inlay hints (`Infisical · dev · ••••`) and hover with comment, environments that define the key, *Reveal* and *Copy*.
- Inspection: referenced variable missing from the bound environment (quick fixes: switch environment, open dashboard).
- Console masking (best effort): injected values are replaced by `••••` in the Run and Debug consoles, registered in
  `processStarting` (before `startNotify()`, so the first output is covered). Each line of a multi-line value (a PEM key; at least
  4 characters) and the value's JSON-escaped and URL-encoded forms are masked too. A console filter sees one output chunk at a
  time, so masking can't catch a value split across chunks, other encodings (base64, hex, …) or console output already saved to
  a file; the program printing its own secret is the root cause.
- Status bar widget: bound project and environment, with a quick switcher. Environments matching the *prod guard* pattern
  (default `prod*`) are shown in red and ask for confirmation before a launch. The pattern is matched against the whole name and
  against each token of it (split on `- _ . : /`), so `api-production` and `worker:api-prod` match `prod*`; a token is matched
  whole, so `preprod` doesn't. Picking a production environment in the switcher asks first (as the tool window's double-click
  does, `EnvironmentSwitch`).
- *Run with environment…*: run a configuration once against another environment without editing it.
- Environment coverage and comparison: which environments define a key, and a keys-only diff of two environments.
- Personal overrides: Infisical personal overrides are honoured (`includePersonalOverrides`).
- *Move File to Secret Manager…* (`MoveDotEnvToSecretManagerAction`, `MoveDotEnvDialog`, logic in `editor/DotEnvMove`): the
  candidates are the file's plaintext lines as *Extract* sees them (`isPlaintext`; no binding comment, not empty), one per key
  (the last, as a launch reads it), with the value `DotEnv.parse` loads (quotes and escapes resolved). Templates
  (`DotEnvTemplates.isTemplate`) and defaults files (`DotEnvTemplates.isDefaults`: `.env.schema`, `.env.defaults`) are not
  offered (`DotEnvMove.canMove`). The target environment comes from the file name (`DotEnvMove.environmentForFile`, i.e.
  `EnvFileNames.environmentFor` with the project's table and the keys index's environments, the same answer the editor and
  launches get, see *Environment names and file names*), else the binding's. `plan` compares with the target folder's own secrets
  (fresh read, no imports, no subfolders): `CREATE`, `OVERWRITE` (unticked by default: an existing value is only replaced on
  purpose), `SAME` (no write; the line still gets its reference, since the secret already holds that value). `write` goes key by
  key through `SecretsService.createSecret` / `updateSecret`, so the *Read-only* setting and providers that can't write refuse as
  everywhere (and `refusal` says so before trying); the production guard asks first. `applyReferences` then rewrites only the
  lines whose write was applied (not failed, not a change request) with `bindToReference`, the same edit *Extract* makes (binding
  comment, or a varlock function in varlock mode), using `KeysIndex.Snapshot.reference` of the file's snapshot
  (`EditorReferences.snapshot`, as *Extract*: in `.env.production` a reference to `prod` is written bare, one to `dev` names it)
  and `createdSecretLocation`, all in one `WriteCommandAction` (one undo). Failures are reported by key with the provider's
  message. Before anything is written to the provider (when the action opens, on *Move* and in `move`), `fileRefusal` refuses a
  file that is a symbolic link or whose folder links out of the project (`SafeProjectFiles`), or that isn't a file of the
  project at all, so no value leaves for the secret manager when the file edit couldn't follow.
- *Compare .env Files…* (`CompareEnvFilesAction`, `CompareEnvFilesDialog`, pure model `core/resolve/DotEnvComparison`): keys ×
  the `.env*` files directly in a directory, each cell `REFERENCE` (with the reference text; a binding comment counts),
  `PLAINTEXT`, `EMPTY` or `MISSING`. The model never keeps plaintext values. Editor documents are read, so unsaved changes count.
  Templates and defaults files (`DotEnvComparison.isTemplate` = `DotEnvTemplates.isTemplate` or `isDefaults`) are listed last and
  marked.
- **One definition of template names.** `DotEnvTemplates.SUFFIXES` (`example`, `sample`, `template`, `dist`) is the only list of
  template words; `DotEnvTemplates.isTemplate`, `EnvFileNames` (a template is never an environment), `DotEnvComparison` and
  `DotEnvMove` all use it. `DotEnvTemplates.DEFAULTS_SUFFIXES` (`schema`, `defaults`) are **not** templates: launches read them
  (`.env.schema` as the lowest layer, dotenv-flow's `.env.defaults`), plaintext warnings apply there, but they belong to no
  environment (`EnvFileNames` reserves the words), aren't moved as an environment's values and are grouped with the templates
  when comparing.

## env-spec decorators and layered .env files

Ideas borrowed from [varlock](https://github.com/dmno-dev/varlock) (MIT; its `.env.schema` "env-spec" format, pinned to varlock
1.25.0), implemented natively: they work in **any** `.env` file EnvBridge reads for a launch, without varlock and without the
varlock compatibility mode. No varlock code is used; the grammar is reimplemented from its README and RFC.

### Parser (`core/envspec`, pure Kotlin, no platform dependencies)

`EnvSpecParser.parse(text): EnvSpecFile` never throws. Calls and arrays nest at most `MAX_NESTING` (32) deep: deeper text is a
`NESTING_TOO_DEEP` error and the rest of the line is read as text, so a hostile file can't overflow the stack. It returns:

- `header: EnvSpecHeader?` — the comment text at the top of the file ended by a divider (`# ---` / `# ===`), with the **root
  decorators**; without a divider the top comment block belongs to the first item;
- `items: List<EnvSpecItem>` — `key`, `value: EnvSpecValue?` (null for `KEY=`, i.e. undefined; `KEY=""` is an empty quoted
  literal), `decorators` (those of the comment block directly above, then the trailing ones of `KEY=v # @required`), plain
  `comments` (the description), `trailingComment` (e.g. an EnvBridge binding `infisical://…`), `line` and ranges;
- `detachedDecorators` — decorator comments a blank line separates from the next item;
- `diagnostics: List<EnvSpecDiagnostic>` — `code`, `severity`, `range` (offsets into the text) and `args` (never item values).

Values are a small AST, never evaluated: `EnvSpecValue.Literal(value, quote)` (unquoted text or `'…'`, `"…"` with escapes,
`` `…` ``, `"""…"""`, triple backticks), `Ref` (`$NAME`, `${NAME}`), `Array` (`[a, b]`) and `Call(name, args)` with
`EnvSpecArg(key?, value)` (`string(startsWith=sk-)`, `enum(a, b)`, `regex("^x", i)`, `op(op://vault/item/field)`). A decorator
(`EnvSpecDecorator`) is `@name` (= `@name=true`, `booleanValue`), `@name=value` (`value`) or the function style `@name(args)`
(`args`, e.g. `@docs(https://…)`, `@import(./.env.other, pick=[K])`). Item values may be calls and references too, so the
varlock mode can read `KEY=op(op://…)` from the same tree. Double-quoted values may span lines, as in `DotEnv`.

On top of it, still pure:

- `EnvSpecDecorators`: the decorators of varlock 1.25.0 (root, item, deprecated, plugin `@init*` / `@generate*`), `NATIVE` (those
  EnvBridge acts on) and a misspelling `suggestion`.
- `EnvSpecValidation.check(file)`: meaning checks for the editor (only in files that use decorators): unknown / misspelled,
  misplaced (root ↔ item), repeated, `@required` + `@optional`, `@sensitive` + `@public`, invalid `@defaultRequired` /
  `@defaultSensitive`, unknown `@type`, invalid type options, literal values that don't fit their type.
- `EnvSpecType`: `string(startsWith=, endsWith=, matches=regex(…)|"…"|/…/, minLength=, maxLength=, isLength=)`, `enum(…)`,
  `number(min=, max=, isInt=)`, `integer`, `port`, `url`, `boolean`, `email`, `uuid`; other varlock types (`ip`, `domain`,
  `timeZone`, …) are accepted unchecked; the plugins' data types (`PLUGIN`: `awsAccessKey`, `dopplerServiceToken`, …, see the
  varlock mode below) with their checks and implied sensitivity / `internal` (`impliesSensitive`, `impliesInternal`, ranking below
  explicit decorators and above `@defaultSensitive`). `accepts(value)` and `expected` (for messages; no value). A `matches=`
  pattern is the repository's text, so it runs through `BoundedRegex`: the input is a `CharSequence` that checks for cancellation
  and a 100 ms deadline every few thousand reads; on timeout `verdict(value)` is null, "couldn't check", which the editor reports
  as `TYPE_NOT_CHECKED` and the launch as its own warning, never as a mismatch (`accepts` treats it as accepted).
- `EnvSpecLayers.of(files, environment, defaults)`: per key `required`, `sensitive`, `internal`, `type`, merged over the files of a
  launch (lowest precedence first). A later file's explicit decorator wins; without one, the root defaults of the **first file
  that declares the key** apply (varlock applies defaults per file); a file without them uses `Defaults.NATIVE` (not required, not
  sensitive; varlock's reading of unmarked files is `Defaults.VARLOCK`). `@defaultRequired=infer`: required when that file gives
  the item a value. `@defaultSensitive=inferFromPrefix(PUBLIC_)`: keys with the prefix are public, others sensitive.
  `@required=forEnv(prod)` and the like are evaluated against the launch's environment; other function values are ignored.
  `check(environment)` → missing required keys, type mismatches (key + expected), sensitive values, internal keys.

### At launch

`EnvFileReferences.prepare(profile, configured, resolver, override)` (in the launch's background task) reads the files, and
`LaunchChecks.apply` (in the same background task, since `matches=` patterns run there) applies the decorators to the resolved
environment before `SecretsProgramRunner` hands it on:

| Decorator | Effect |
|---|---|
| `@required` (root `@defaultRequired`; `@optional` overrides) | A required key whose final value (files, resolved references and the configuration's own values) is empty or unset **stops the launch**: an error notification names the keys (*Retry*, *Settings*). Values are never shown |
| `@sensitive` (root `@defaultSensitive`; `@public` overrides) | Its non-empty value joins the secret values masked in the console (`SECRET_VALUES` → `SecretMaskingService`, same 4-character minimum) |
| `@internal` | Resolved and checked, but removed from the environment given to the process; a value set on the configuration itself is kept. An attached file declaring internal keys is read by EnvBridge and detached from the copy, so the IDE can't load them again |
| `@type` | A value that doesn't fit is reported in a warning notification (*Some values of … don't match their @type*: `KEY: the value doesn't match @type=port`), never the value; a value a `matches=` pattern couldn't check in time gets its own line (`KEY: the value couldn't be checked against @type=…`). **Not blocking**, deliberately: types are a hint and a wrong warning must not stop work; no setting |

Which launches: those EnvBridge already took (references) and, new, configurations whose env files use a `NATIVE` decorator
(`EnvFileReferences.usesDecorators`, checked in `canRun`; parsed files are cached by modification time). Projects whose files
use none of them launch exactly as before. *Apply env-spec decorators of .env files at launch* (`envSpecDecorators`, on) turns
it all off. The files: attached env files, the program's own files (Node.js tools: those its tool loads, see *The tool's own
files* below, else `.env` / `.env.local`) and a `.env.schema` next to either (its decorators only, unless layered). For the program's own files, EnvBridge only checks and masks: the program loads
them itself, so `@internal` can't keep a key from it there.

Not covered: terminals (they don't read `.env` files); without the varlock mode also varlock's `@import`, `@currentEnv`,
function values and the other decorators (recognised, no effect).

### Layered env files

*Layered .env files* (`layeredEnvFiles`, **off** by default because it passes variables that weren't passed before): a launch reads
`.env.schema` < `.env` < `.env.local` < `.env.[env]` < `.env.[env].local` (`EnvFileReferences.layerNames`) from the program's
directory, and an attached `.env` brings the same siblings along. `[env]` is the launch's environment for the bound provider
(`layerEnvironment`): *Run with environment…* > `ENVBRIDGE_ENVIRONMENT` on the configuration > the binding's environment (status
bar, project file, default); a name that isn't a plain file name part (`../x`) is ignored. With layering EnvBridge passes **all**
variables of these files (references resolved; the configuration's values still win) and detaches an attached file it expanded.
From `.env.schema` only static values count (defaults): undefined items and function calls are not passed on.

### The tool's own files (layering off)

Without layering, EnvBridge resolves references in exactly the files the launched tool loads by itself ("follow the framework"),
and only references are passed, as before: the tool reads the plain values itself. `EnvPatcher.dotenvCommand(profile)` gives
the command line (`NpmEnvPatcher`: the scripts of *Run script* / `start` / `test` from `package.json`, read with a
modification-time cache, through `DotenvTools.npmCommand`, which expands scripts that only run another script — `npm run x`,
`pnpm x`, `yarn x`, `bun run x`, three levels deep — and appends the configuration's arguments, those after `--` when there is
one since npm keeps the earlier ones; `NodeJsEnvPatcher`: `node <node options> <file> <application parameters>`), and the pure
`DotenvTools.detect(command, configuredEnv)` tokenizes it like a POSIX shell, splits it at `&&` / `||` / `;` / `|`, skips
assignments (`NODE_ENV=test`), runners (`npx`, `bunx`, `cross-env`, `pnpm exec`, `yarn dlx`, `pnpm vite`) and `node` with its
options, and recognises the first segment it can (`EnvFileReferences.dotenvTool`, used by `dotenvFiles`):

| Tool | Recognised as | Mode | Files, lowest precedence first |
|---|---|---|---|
| Vite | `vite`, `node_modules/.bin/vite`, `node_modules/vite/…` | `--mode x` / `-m x`; else development (`vite`, `dev`, `serve`, others), production (`build`, `preview`) | `.env`, `.env.local`, `.env.[mode]`, `.env.[mode].local` |
| Next.js | `next` | `NODE_ENV=test` → test; `next` / `dev` → development; `build` / `start` → production; other subcommands: not recognised | `.env`, `.env.[mode]`, `.env.local` (not for test), `.env.[mode].local` |
| Nuxt | `nuxt`, `nuxi`, `@nuxt/cli` | – | `--dotenv <file>` (relative to the directory), else `.env` |
| Create React App | `react-scripts` | `start` → development, `build` → production, `test` → test | as Next.js |
| dotenv-flow | `node -r` / `--require` / `--import dotenv-flow/config`, or a `node` (`tsx`, `ts-node`, `nodemon`) script when `package.json` depends on `dotenv-flow` | `NODE_ENV` (configuration or command), none without | `.env.defaults`, `.env`, `.env.local` (not for test), `.env.[NODE_ENV]`, `.env.[NODE_ENV].local` |

A mode that isn't a plain file name part only drops the mode files. Unrecognised commands keep `.env` and `.env.local`. The
file name mapping below applies on top: references in a mode file named after an environment of the bound project (`.env.production`) read that
environment (`Prepared.variableEnvironments`), so `next start` resolves the references of `.env.production` against `prod` and the
production guard asks. Not covered: `dotenv-cli` (`dotenv -e file -- cmd`), Vite's `envDir` and other config-file settings
(`vite.config.*` isn't read), Astro / SvelteKit / Remix (Vite underneath, but their CLIs aren't recognised), Bun's own `.env`
loading.

### .env templates (`.env.example` and friends)

Committed files that list the variables an app expects without real values. Pure rules in `core/resolve/DotEnvTemplates`
(unit tested in `DotEnvTemplatesTest`), IDE side in `editor/DotEnvTemplateFiles`, `DotEnvTemplateInspections`,
`DotEnvTemplateActions`.

- **Names** (`DotEnvTemplates.isTemplate`, letter case ignored): `.env.example`, `.env.sample`, `.env.template`, `.env.dist`; the same
  words before `.env` (`example.env`, `sample.env`, `template.env`, `dist.env`, also `app.example.env`, since `*.env` files are
  `.env` files to EnvBridge); and `.env.` names whose last part is one of the words (`.env.local.example`). `env.example` (no dot
  in front) isn't a `.env` file at all, so it isn't a template either. A directory's template (`DotEnvTemplateFiles.template`, the
  launch check, *Update .env.example*) is the first existing of `.env.example`, `.env.sample`, `.env.template`, `.env.dist`,
  `example.env`, `sample.env`, `template.env`, `dist.env`; a new one is `.env.example`.
- **Quiet**: `DotEnvLines.isSecretsFile` (a `.env` file that isn't a template) gates the plaintext-secret inspection, *Bind to
  Secret*, *Bind to Secret…* and *Extract Value to Secret Manager…*: a template is meant to be committed, so nothing there invites a
  binding or a secret. Completion, hints, hover and the missing-secret inspection stay (references in a template are harmless).
- **Never read at launch**: the program's own files are those its tool loads (*The tool's own files* above; a template only when
  the command names it itself, as `nuxt dev --dotenv .env.example`)
  or `.env` / `.env.local`, and the layers are `layerNames`, which drops an
  environment named like a template word (an environment `example` adds no `.env.example`). A template attached explicitly to a
  configuration (*Environment file(s)*) is the configuration's choice and is read like any attached file; EnvBridge never adds one.
- **Required keys** (`DotEnvTemplates.keys`): a key without a value (`KEY=`, `KEY=""`, or only a binding comment) is required; a
  key with a placeholder value (`PORT=3000`) is optional, since the app has something to start from. `# @required` / `# @optional`
  on the key decide instead (env-spec decorators, parsed by `EnvSpecParser`).
- **Launch check**: `EnvFileReferences.templateKeys` reads the required keys of the templates in the program's dotenv directory and
  in the directories of the attached files into `Prepared.templateRequired`; `LaunchChecks.apply` reports those that nothing gives a
  non-empty value: the resolved environment (secrets, local overrides, values on the configuration), the values of the `.env` files
  read for the launch, the configuration's values, and the IDE's own environment (`System.getenv()`, which the process inherits).
  Keys `@required` already stops on, and varlock `@init…` credential keys, are left out. The result is a WARNING notification
  (*Variables listed in a .env template are not set for …*) and a line in the console summary; the launch goes on. Only launches
  EnvBridge takes over (references, decorators, varlock values) are checked: a template alone doesn't make EnvBridge claim a
  launch, which would change how every launch of a project with an `.env.example` runs.
- **Inspections** on templates, WEAK WARNING: *Required key of a .env template that nothing provides*
  (`DotEnvTemplateUnsetKeyInspection`: a required key that is neither a secret of the bound environment's root nor set, non-empty
  or bound, in a `.env` file next to the template; silent while no keys snapshot is loaded, and the IDE's environment isn't
  consulted since it differs per machine) and *Key of a .env file missing from its .env template*
  (`DotEnvTemplateOutdatedInspection`: only in the directory's template; a commented-out `# KEY=` counts as listed; the fix appends
  `KEY=`).
- ***Update .env.example*** (editor and project view menus of `.env` files, *Tools* menu for the project directory):
  `DotEnvTemplates.merge` appends `KEY=` for each key of the directory's `.env` files (`.env`, `.env.local`, then the others) and of
  the bound environment's root secrets that the template doesn't mention. Conservative: existing lines, comments, order and
  placeholder values stay, keys no longer used stay; nothing is ever removed and no value is ever copied.
- ***Create .env from Template…*** (editor and project view menus of a template): a small dialog picks `.env` or `.env.local`;
  an existing file is replaced only after a Yes/No confirmation. `DotEnvTemplates.instantiate` copies the template and turns each
  line whose key is a secret of the bound environment's root into `KEY= # <reference>` (the binding comment of *Bind to Secret*,
  `KeysIndex.Snapshot.reference`); other lines keep the template's placeholder or stay empty. Lines that already hold a reference or
  a binding, and multi-line values, are left alone. A binding comment works with and without the varlock mode.
- **Security**: none of these writes a secret value: templates only ever get `KEY=`, created `.env` files get references.

### Environment names and file names

`core/envspec/EnvFileNames` (pure; `ProjectSecretsSettings.envFileNames()` gives the project's) maps both ways and is the one place
other features ask:

- `suffixesFor(environment)`: the environment's own name first, then its other names: the project's table row for it
  (`ProjectSecretsSettings.state.envFileSuffixes`, one row per line `prod = live, production`, edited as a table in *This
  Project*, empty by default), else the built-in aliases (`dev`/`development`, `prod`/`production`, `stage`/`staging`,
  `test`/`testing`, both directions, letter case ignored for the lookup). A row replaces the aliases of its environment only
  (`dev = dev` turns them off). Suffixes must be plain file name parts (`[A-Za-z0-9_][A-Za-z0-9_-]*` with inner dots), not
  `local`, `schema`, `defaults` or a template name and not ending in `.local`; the table is validated on *Apply*
  (`EnvFileNames.problems`, a `ConfigurationException` names each bad row), and `parse` drops invalid entries anyway.
- `layerNames(env, names)`: every shared file below every `.local` file, the preferred suffix last in each group:
  `.env.schema` < `.env` < `.env.local` < `.env.development` < `.env.dev` < `.env.development.local` < `.env.dev.local` for `dev`.
  So a personal `.local` file always beats a committed one, and on a conflict between two names of one environment the exact
  name wins. (Rejected: alias tier entirely below the exact tier, which would let a committed `.env.dev` beat a personal
  `.env.development.local`.)
- `environmentFor(fileName, knownEnvironments)`: `.env.<x>` / `.env.<x>.local` (also `<x>.env` / `<x>.local.env`) belongs to the environment of the bound project
  whose suffixes contain `<x>` (ignoring case), its own name preferred (`.env.production` is `production` when the project has
  that environment, else `prod`). No environment part (`.env`, `.env.local`), defaults files (`.env.schema`, `.env.defaults`), templates (`.env.example`,
  `.env.sample`, `.env.template`, `.env.dist`, also `.env.prod.example`) and suffixes no known environment claims: null, i.e. the
  previous behaviour (follow the selected environment). Known environments: `KeysIndex.Snapshot.environmentNames`; at launch, when
  the index isn't loaded, the project listing through `SecretsService` (off the EDT only).

**Environment from the file name.** A reference without an environment that a launch reads from such a file reads that
environment: `EnvFileReferences.prepare` records `Prepared.variableEnvironments` (variable → environment, for the file the final
value came from; not for values set on the configuration), and `LaunchSecretResolver.resolve(…, variableEnvironments)` uses it as
that variable's binding environment (`EnvResolution.resolve(variableDefaults = …)`), so provider defaults (`referenceDefaults`,
Vault layouts) apply as for any selected environment. It ranks like an explicit `?env=`: above *Run with environment…*,
`ENVBRIDGE_ENVIRONMENT` and the status bar; a reference naming an environment keeps it. The resolved scopes carry the environment,
so `Result.environments` and with it the production guard see `prod` values read this way. The run configuration preview does
the same. In the varlock mode this applies to EnvBridge references among plain values; varlock functions (`infisical()`) keep
varlock's environment (`@currentEnv`), at launch and in the editor (`EnvReferences.Found.varlock`).

In the editor, `EditorReferences.snapshot(file)` returns `KeysIndex.Snapshot.forEnvironment(env)` for such a file: the bound
environment becomes the file's (bare references fall back to it, completion lists its root keys, new references are written
without an environment), folders are unknown there (only root keys of other environments are indexed), and an environment that
isn't indexed is unknown rather than missing (`isBoundIndexed`). Hints, hover (tooltip and gutter actions read
`Resolved.target`, the reference with the file's environment filled in), the missing-secret inspection, completion, the plaintext
inspection, *Bind* / *Extract* and *Move File to Secret Manager…* use it. `ReferenceUpdater` (the reference updates after a move
or rename) reads each such file with that environment's defaults (`environmentFor` with the keys index's environments, no
request), and its bare references don't count as following the selection: in `.env.production` a bare reference to a moved `dev`
secret is left alone, one to a moved `prod` secret is updated.

### Editor

`EnvSpecInspection` (*env-spec decorators in .env files*, WARNING, text-based, every `.env*` file) shows the parser's
diagnostics and `EnvSpecValidation` in files that use decorators, with *Change to @…* for misspellings.
`EnvSpecDecoratorCompletionContributor` completes decorator names after `# @` and `KEY=v # @` (prefix match). The varlock mode adds
more on top (see *Editor support* below).

### Settings

| Setting (application, *General*) | Default | Meaning |
|---|---|---|
| `envSpecDecorators` | on | Launches act on decorators (only files using them are affected) |
| `layeredEnvFiles` | off | Layered env files as above |
| `varlockCompatibility` | off | The single switch of the varlock compatibility mode: editor support and resolving values (below; implies layered files) |

### varlock compatibility mode: resolving varlock values

`SecretsAppSettings.state.varlockCompatibility` (off) is the single switch. EnvBridge resolves varlock's function values itself
(no Node.js, no varlock CLI, no plugin code), through the user's EnvBridge connections. Behaviour follows varlock 1.25.0 and its
plugins (`@varlock/1password-plugin` 2.0.7, `infisical-plugin` 2.1.3, `hashicorp-vault-plugin` 2.1.2, `doppler-plugin` 2.0.2,
`aws-secrets-plugin` 1.3.0, `bitwarden-plugin` 2.0.3). Function names, argument shapes, `@init…` parameters and data types were **verified against the
published npm packages** (each README and the `registerResolverFunction` / `registerRootDecorator` / `registerDataType` calls in
its `dist/plugin.cjs`, read, never run); nothing is copied. What each plugin registers:

| Plugin | Functions | Root decorator | Data types |
|---|---|---|---|
| 1password 2.0.7 | `op`, `opLoadEnvironment` | `@initOp` | `opServiceAccountToken`, `opConnectToken` |
| infisical 2.1.3 | `infisical`, `infisicalBulk` | `@initInfisical` | `infisicalClientId`, `infisicalClientSecret` |
| hashicorp-vault 2.1.2 | `vaultSecret`, `vaultToken` | `@initHcpVault` | `vaultToken` |
| doppler 2.0.2 | `doppler`, `dopplerBulk` | `@initDoppler` | `dopplerServiceToken` |
| aws-secrets 1.3.0 | `awsSecret`, `awsParam` (SSM Parameter Store) | `@initAws` | `awsAccessKey`, `awsSecretKey` |
| bitwarden 2.0.3 | `bwp` (Password Manager, through `bw`); `bitwarden` (Secrets Manager, HTTP API) | `@initBwp`; `@initBitwarden` | `bwSessionToken`; `bitwardenAccessToken`, `bitwardenSecretId`, `bitwardenOrganizationId` |

Verified semantics, and what EnvBridge does with them:

| Function / decorator | varlock | EnvBridge |
|---|---|---|
| `op(ref)`, `op(id, ref)`, `allowMissing=` | 1–2 args, 2 = static instance first; `allowMissing` on the call wins over `@initOp(allowMissing=)` (also `false`) | Same; the `op://` text is the reference; `?attribute=otp` refused |
| `@initOp(...)` | `account`, `connectHost` (static), `allowMissing`, `cacheTtl`; credentials `token`, `connectToken`, `allowAppAuth`, `useCliWithServiceAccount` | `connectHost` selects the 1Password **Connect** connection with that URL (fails without one); `account` prefers a connection with that account option; credentials never read |
| `infisical()`, `(name)`, `(name, path)`, `(id, name)`, `(id, name, path)`, `allowMissing=` | 0–3 args; with 2, any **static** first argument is the instance (so the README's `infisical("KEY", "/path")` fails in 2.1.3); call `allowMissing` wins over init's | 2 args: instance only when declared (deliberate, see below); call `allowMissing` wins over init's |
| `@initInfisical(...)` | `projectId`, `environment`, `secretPath` (static), `siteUrl`, `allowMissing`, `cacheTtl`; credentials `clientId`, `clientSecret`, `identityId`, `oidcToken` | `siteUrl` selects the connection; the rest map to the reference |
| `vaultSecret([id,] "path#key", key=, raw=true)` | 0–2 args; field = `key=` > `#key` > item key; `raw` must be static `true`; without a field: one field → its value, else `JSON.stringify` of all; first segment = mount; `pathPrefix`, `defaultPath`; no `allowMissing` | Same, `raw=false` is `INVALID_CALL`; `raw=true` of a one-field secret gives that value (was always JSON); several fields: the stored JSON, types kept (`SecretEntry.jsonValue`) |
| `vaultToken([id])` | The instance's client token | **Refused** (`CREDENTIAL`): EnvBridge never hands a sign-in token to a process (was a generic "unsupported") |
| `@initHcpVault(...)` | `url` (required), `namespace`, `defaultPath`, `pathPrefix`, `cacheTtl`; credentials `token`, `roleId`, `secretId`, `jwtRole`, `jwtAuthPath`, `oidcToken` | `url` selects the connection |
| `doppler()`, `doppler(name)`, `doppler(id, name)` | 0–2 args, 2 = static instance first; reads the config's `computed ?? raw` values; no `allowMissing`, no named args | Same shape as guessed before; a stray `allowMissing=` is now ignored (it used to make a missing secret undefined) |
| `@initDoppler(...)` | `project`, `config` (both required), `cacheTtl`; credential `serviceToken` | `project`, `config` → `doppler://config:KEY?project=` |
| `awsSecret()`, `("name")`, `("name#key")`, `("name", key="k")`, `(id, "name")` | 0–2 args, 2 = static instance first; first `#` splits; `key=` wins over `#key`; `namePrefix` prepended to the name; key lookup: an exact top-level key, else a **dot-separated path into nested JSON** (`#db.host`); no key: the raw `SecretString`; ARNs accepted; no `allowMissing` | Same, now with dotted paths (`VarlockLaunch.jsonPath`) and the name read **literally under any name layout** (`SecretProvider.referenceForLiteralName`: under `{env}/{project}` the name is split by the layout, a name it can't split is refused). Without a key: a plain string as is, a JSON secret as stored (types kept) |
| `@initAws(...)` | `region` (required), `namePrefix`, `profile`, `cacheTtl`; credentials `accessKeyId`, `secretAccessKey`, `sessionToken`, `oidcRoleArn`, `oidcSessionName`, `oidcToken` | `region` narrows to that region's connections (fails without one); `profile` prefers a connection with that profile option |
| `awsParam(...)` | SSM `GetParameter` (with decryption), names must start with `/`, `#key` / `key=` as `awsSecret` | **Unsupported, with its own message** (see below) |
| `bwp("item")`, `bwp("item", field=)`, `bwp(id, "item")` | 1–2 args, 2 = static instance first; `bw get item <query> --nointeraction`: a GUID is an ID (`cipherService.get`), anything else `searchCiphersBasic` over non-deleted, non-archived items (every whitespace-separated term, lowercased and without accents, in the name, the subtitle (a login's username), a URI's host name or the notes, or ≥ 8 characters starting the ID); more than one result is an error. `extractBwItemField`: `password`, `username`, `notes`, `totp` (`login.totp`, the stored seed), `uri` (first) exactly, else the first custom field matching case-insensitively (`value ?? ""`); a missing one is an error. Default field `password` (also for `field=""`) | Same search and field rules (`BitwardenTree.search` / `varlockField`), on the decrypted vault of the Bitwarden connection (native or CLI backend). Differences: cards' and identities' subtitles and SSH key fingerprints aren't searched (not decrypted), archived items aren't left out, and a value an organization hides ("hide passwords") is refused. No item: `MISSING_SECRET`; several, or no such field: `INVALID_CALL` naming items (name, type, ID) and field names, never values |
| `@initBwp(...)` | `id`, `sessionToken`, `masterPassword`, `sessionTtl`, `cacheTtl`, `appDataDir` (bw's data directory) | No server URL: the binding's connection, or a connection named like the instance. `sessionToken`, `masterPassword` are credentials (never read; inline values warned about); the rest ignored |
| `bitwarden("<secret id>")`, `bitwarden(id, "<secret id>")` | 1–2 args, 2 = static instance first; the ID must be a UUID (else a schema error); `GET {apiUrl}/secrets/{id}` after the access-token login, the decrypted `value`; no `allowMissing` | Same, through the Bitwarden Secrets Manager connection (`bws`): the secret with that ID among those the machine account can read (one sync, `BwsClient.varlockItemField`). Not a UUID: `INVALID_CALL`; no such secret: `MISSING_SECRET`. Labelled with where the secret is, `bws://<project ID>/<key>` (`VarlockItemSearch.varlockItemReference`) |
| `@initBitwarden(...)` | `id`, `accessToken` (required), `apiUrl` and `identityUrl` (static; default the US cloud), `cacheTtl` | `apiUrl` / `identityUrl` given: the Secrets Manager connection whose API / identity addresses (`BwsAuthMethods.urls`) are those, else `NO_CONNECTION`; neither: the binding's connection or one named like the instance (the plugin's US-cloud default isn't enforced, so an EU or self-hosted connection works without repeating its URLs). `accessToken` is a credential, never read |
| `opLoadEnvironment`, `infisicalBulk(path=, tag=)`, `dopplerBulk()` | Return a JSON object for `@setValuesBulk(…)` | `BULK` with a message per function (see below); as an item value `UNSUPPORTED` / `BULK_ONLY` |

**`awsParam()` (decision).** Refused at launch with "`awsParam()` reads AWS Systems Manager Parameter Store, which EnvBridge
doesn't support: keep the value in AWS Secrets Manager and read it with `awsSecret(…)`, or set it on the run configuration"
(`UnsupportedReason.SSM`). Adding read-only `GetParameter` was considered and left out: values a launch reads must come through a
provider and a reference scheme (sources, masking, the launch summary, the production guard, *only the bound project*), and
there is no Parameter Store provider; the connection's endpoint is Secrets Manager's (a VPC endpoint or custom URL can't be turned
into the SSM one reliably); and it would need its own IAM permission and error handling. Not small, so not done.

**Bulk loaders (decision).** `@setValuesBulk(…)` stays unsupported. varlock's semantics are a general mechanism (`format=json|env`,
`createMissing`, `pick` / `omit` globs, `enabled`) whose values replace the definitions **of the decorator's own file** while higher
layers still win; reproducing that in EnvBridge's layer merge for three loaders is more than a compatibility shim should carry, and
a half-right version would put the wrong secret into a process. The refusal now says what to do per loader: `infisicalBulk()` →
`infisical()` per variable or an EnvBridge scope import `infisical://*` (which imports every secret, not only declared ones);
`dopplerBulk()` → `doppler()` or `doppler://*`; `opLoadEnvironment()` → 1Password Environments aren't read, use `op(…)`.
`@setValuesBulk(…, enabled=false)` is skipped (varlock loads nothing either).

**Plugin data types.** `EnvSpecType.PLUGIN` holds the plugins' types with the plugins' flags and checks: sensitive and internal
`opServiceAccountToken` (must start with `ops_`), `opConnectToken`, `infisicalClientSecret`, `vaultToken`, `dopplerServiceToken`;
public `infisicalClientId`, `awsAccessKey` (20 characters `A-Z0-9`); sensitive `awsSecretKey` (40 characters); sensitive and
internal `bwSessionToken` (non-empty) and `bitwardenAccessToken` (`0.<id>.<secret>:<key>`, checked as loosely as the plugin
does); public `bitwardenSecretId` and `bitwardenOrganizationId` (UUIDs). As in varlock, a
type's sensitivity ranks below `@sensitive` / `@public` and above `@defaultSensitive`, and its `internal` below `@internal`
(`EnvSpecLayers`), so `DOPPLER_TOKEN` typed `dopplerServiceToken` is masked and not handed to the process.

**Pure core (`core/varlock`, no platform dependencies).**

- `VarlockCompiler` turns the env-spec AST into `VarlockExpr` (`Text`, `Undefined`, `Ref`, `Pure(function, args)`,
  `Secret(SecretCall)`). It expands strings as varlock's `expand()` does (not single-quoted ones; `\$` is kept): `$A` / `${A}` →
  `Ref`, `${A:-d}` / `${A-d}` → `fallback(ref(A), "d")`, mixed text → `concat`, and `$(cmd)` → refused (varlock makes it `exec`).
  Unquoted `true` / `false` are booleans, `undefined` is no value. `PURE` = `concat`, `fallback`, `forEnv`, `eq`, `if`, `ifs`, `not`,
  `and`, `or`, `isEmpty`; `ref(NAME)`; `cache(x, …)` is `x`. `REFUSED` = `exec` (COMMAND), `keychain`, `varlock` (LOCAL_ENCRYPTION),
  `generateOtp` (OTP), `vaultToken` (CREDENTIAL). Anything else is `UNSUPPORTED` (`random*`, `remap`, `regex`, `domainFromUrl`,
  other plugins' functions); `EXPLAINED` adds a reason for `awsParam` (`SSM`) and the bulk loaders used as values (`BULK_ONLY`).
  Problems (`VarlockProblem`: code, key, args) carry names only.
- Instance IDs: a secret function given its most arguments (`VarlockProvider.maxArgs`) takes the instance first, which must be
  static (a literal without `$`, or single-quoted) (`vaultSecret(id, ref)`, `op(id, ref)`, `doppler(id, name)`,
  `awsSecret(id, name)`, `infisical(id, name, path)`). **`infisical(a, b)` deviates on purpose**: `@varlock/infisical-plugin`
  2.1.3 treats any static first argument as an instance (verified in its `dist`), which contradicts its own README example
  `infisical("KEY", "/path")`; EnvBridge treats `a` as an instance only when an `@initInfisical(id=a)` declares it, else as name
  and path. An ID no `@init…` declares is `UNKNOWN_INSTANCE`. Named arguments a plugin doesn't read (`VarlockProvider.namedArgs`)
  are dropped, as varlock ignores them.
- `VarlockEvaluator` evaluates lazily per item (memoized, cycles → `CYCLE`) with varlock's semantics: `concat` (undefined as ""),
  `fallback` (first value neither undefined nor ""), `forEnv` (needs a current environment, else `NO_ENVIRONMENT`), `eq` (strict),
  `if` / `ifs` / `not` / `and` / `or` (short-circuit, varlock truthiness), `isEmpty`. `ref` reads the varlock definitions first,
  then `external` (values the launch already has, then the IDE's process environment). Every `VarlockValue` carries the
  `SecretUse`s (reference, scope, value; masked `toString`) it was made from, through `ref`. Arguments of secret functions and
  `@init…` values made from secrets are refused (`INVALID_CALL`, `SECRET_IN_DECORATOR`): they would end up in request URLs
  (Infisical's `secretPath`) and in messages.
- `VarlockSecrets.map(provider, itemKey, args, named, init, connection)` builds the reference text in the provider's grammar and
  parses it with `SecretReference.parse`, so it is validated like a hand-written reference:

  | Function | Reference |
  |---|---|
  | `infisical([name], [path])` | `infisical://[environment:][secretPath/]NAME?project=projectId` (`@initInfisical`); name defaults to the item; `allowMissing` (call or init) |
  | `vaultSecret([ref], key=, raw=)` | `ref` = `path[#key]`, path defaults to `defaultPath`, `pathPrefix` prepended, first segment = mount; field = `key=` > `#key` > item name; `raw=true` → `vault://mount/path#*` (`Mapped.singleField`): one field gives its value, more the JSON object as stored (types kept); `namespace` → `?namespace=` |
  | `op(ref)` | the `op://` text, `?connection=` added for a mapped instance; `OnePasswordGrammar` refuses `?attribute=otp` |
  | `doppler([name])` | `doppler://config:NAME?project=project` |
  | `awsSecret([ref], key=)` | `aws-sm://namePrefix+name#key`; a key with a dot also carries `Mapped.jsonPath` (tried when no top-level key has the whole name); without a key `#*`: a plain-string secret (one key named like the name's last segment) gives its string, otherwise the JSON of the fields |
  | `bitwarden(secretId)` | `bws://<id>` for the connection only; `Mapped.itemSearch` = (id, `value`), read like `bwp()` through `VarlockItemSearch` (`BwsClient`) |
  | `bwp(query, field=)` | `bw://query/field` as a label only (connection, sources, launch summary); `Mapped.itemSearch` carries query and field, and the launch asks the connection's client (`VarlockItemSearch`, implemented by `BitwardenClient`) instead of listing a scope, since a Bitwarden reference names a place while `bwp()` searches, and `totp` is a code in a reference but the seed in varlock. A query with `/` can't be a segment and is refused (use the ID) |

  `allowMissing` (call, else instance; varlock truthiness) only for `infisical()` and `op()` (`VarlockProvider.allowMissing`);
  the missing-secret message of the others doesn't suggest it.

  `VarlockSecrets.call(reference, itemKey, init, instance)` is the inverse (`infisical()` when the secret has the item's name), or
  null when the instance can't name it (another environment / project than its `@init…`, Vault short references, AWS `#KEY`
  short references, scope imports; a Bitwarden `totp`, which is a code in a reference but the seed in `bwp()`). A Bitwarden
  reference becomes `bwp("<item name>"[, field="f"])`: the item's name as bw's query, which finds it when no other item matches
  that text. `VarlockSecrets.find(text)` finds secret calls with static arguments in a `.env` file (for the
  editor and reference updates; `op(…)` is left to the `op://` finder, `bwp(…)` is left out since it searches rather than names a
  place the keys index knows).

**At launch** (`run/`). `EnvFileReferences.prepare` takes `prepareVarlock` when the mode is on:

1. Environment: *Run with environment…* > the value of the item `@currentEnv` names (evaluated purely from the run
   configuration, the base files `.env.schema` / `.env` / `.env.local` and the IDE's environment; a secret function there is
   `SECRET_IN_DECORATOR`) > `layerEnvironment` (`ENVBRIDGE_ENVIRONMENT`, the binding). Names that aren't plain file name parts are
   ignored.
2. Files: always layered (`specFiles(profile, env)`), each preceded by its `@import(path, pick=, omit=, allowMissing=, enabled=)`
   files, recursively, each file once, depth ≤ 10. The import path is resolved against the importing file's real directory and
   must lie inside the project's real base directory (symbolic links followed): else `IMPORT_OUTSIDE`. A missing file is
   `IMPORT_MISSING` unless `allowMissing=true`; `enabled=false` / `forEnv(…)` skips it. Imported items rank below the importing file.
3. Per key the highest-precedence definition wins; `KEY=` defines nothing (varlock: undefined). An EnvBridge binding comment
   stands for its reference. Plain values (`Text`) go to `Prepared.envs` (so `infisical://` references resolve as before),
   expressions to `VarlockPlan.definitions`. Keys set on the run configuration are skipped (they win).
4. `@init…`: only `VarlockProvider.connectionArgs` are compiled (`projectId`, `environment`, `secretPath`, `siteUrl`,
   `allowMissing`; `url`, `namespace`, `defaultPath`, `pathPrefix`; `account`, `connectHost`, `allowMissing`; `project`,
   `config`; `region`, `namePrefix`, `profile`). `credentialArgs` are never evaluated; names they refer to become `credentialKeys`
   (exempt from `@required`), and a secret written inline (`SECRET_CREDENTIALS`) adds a warning naming the decorator and argument.
   `ignoredArgs` (`cacheTtl`) are ignored. `@setValuesBulk` → `BULK` (unless `enabled=false`); `@plugin` is ignored.
5. Decorators: `EnvSpecLayers.of(..., Defaults.VARLOCK, always = true)`: varlock's reading of unmarked files (required,
   sensitive), applied even when no file uses a decorator.

`SecretsProgramRunner`: `canRun` also claims configurations whose files hold varlock values (`usesVarlock`: a call, a reference,
an unquoted / double-quoted `$`, or `@import` / `@currentEnv` / `@init…`). In the background task: `VarlockLaunch.checkProblems`
(before any request: refusals stop here, so a refused `exec` never leads to a fetch or a started process) → the usual
`resolver.resolve` → `VarlockLaunch.resolve`, which evaluates every definition. Secret functions go through
`LaunchSecretResolver.fetcher` (same bindings, `referenceDefaults`, "only the bound project" check and fresh fetching as
`resolve`, one fetch per scope; a missing folder is empty). A missing secret is `MISSING_SECRET` unless `allowMissing`. All
problems of a launch are collected into one `VarlockLaunchException` (a `SecretProviderException`, CONFIGURATION), shown by
`SecretsNotifications.varlockFailed` (one line per key and function, *Open <file>* at the item's line, *Retry*, *Settings*).

Instance → connection (`VarlockLaunch.connectionFor`), chosen as least surprising: a server named in `@init…` (`siteUrl` of
Infisical, `url` of Vault, `connectHost` of 1Password, matched among Connect connections) selects the connection with that base
URL, and **fails** (`NO_CONNECTION`) when there is none, as the project file's domain does: the file never makes EnvBridge talk to
a new server. AWS's `region` narrows to that region's connections, failing likewise. Among the rest, a named instance uses the
connection whose name equals the ID (case-insensitive); else `account` (1Password) / `profile` (AWS) prefer a connection with
that option, without failing when none has it (connections often leave them to the CLI's default); otherwise the binding chooses
(bound connection, else the provider's first; with `region`, the region's first), as for `scheme://` references. No extra setting.
`awsSecret()` names secrets literally: `SecretProvider.referenceForLiteralName` (AWS) re-splits the name by the connection's name
layout, so a non-default layout reads the very secret varlock would.

Results: a value made from secrets gets `Source.Varlock(functions, secrets)` (summary `[varlock infisical(): dev:/]`, prod
guard environments, preview); a value made only of plain parts is `Source.Explicit`. `Result.partialSecretValues` holds every
secret used, so a secret inside a `concat(…)` is masked on its own too. Local overrides apply to varlock keys.
`LaunchChecks` then applies the decorators to the resolved values (`Prepared.check` drops `credentialKeys` from the missing ones).

**Editor** (small hooks; the varlock editor support proper lives elsewhere). `EditorReferences.of` adds `VarlockSecrets.find`
results in `.env` files when the mode is on, so masked hints, hover, the missing-secret inspection and *Show in tool window*
work on `infisical()` & co. `rebind` (*Extract Value to Secret Manager…*, *Bind to Secret…* when clearing the value) writes
`KEY=<call>` via `DotEnvLines.setValue` when `VarlockSecrets.call` can express the reference with the file's default instance,
else the usual binding comment; a function value isn't offered for extraction. `MovedReferences.varlockEdits` (used by
`ReferenceUpdater` for `.env` files) rewrites calls of the default instance whose secret was renamed or moved, when the target
can still be named (`infisical("OLD")` → `infisical("NEW")`, a folder → `infisical("K", "/folder")`).

Left out: `@setValuesBulk` (also `infisicalBulk`, `dopplerBulk`, `opLoadEnvironment`; see the decision above), `random*`,
`remap`, `regex`, `domainFromUrl`, `awsParam` (Parameter Store isn't a provider; see above), `vaultToken` (refused), directory
imports, `@disable`, terminals, rewriting calls of named instances or with dynamic arguments, key order of a whole AWS secret
beyond what the JSON object keeps, binary AWS secrets that aren't valid UTF-8 (varlock decodes `SecretBinary` as UTF-8 and
replaces what isn't; EnvBridge decodes valid UTF-8 the same way and refuses the rest), AWS version pins in `awsSecret()` (the
aws-secrets plugin 1.3.0 has no `versionStage` / `versionId` argument and always reads `AWSCURRENT`; `aws-sm://…?versionStage=`
references are EnvBridge's own and `VarlockSecrets.call` never writes them as a call), empty Infisical values
(varlock 2.1.3 fails on them; EnvBridge passes ""), varlock's process-environment precedence over file values (EnvBridge: the
configuration wins, then files, then the IDE's environment for names no file defines).

**Typed JSON.** Vault `raw=true` (several fields) and a whole AWS JSON secret pass the stored JSON through with its types, as
varlock does (`{"port":5432}` stays a number). `SecretEntry.jsonValue` (default false) marks a value that is the JSON text of a
non-string field; only the Vault provider (`VaultApi.readFields`, `isJson`) and the AWS client set it, other callers keep reading
the same text as before. A JSON `null` field is marked too, with an empty value (its text, as before): a string is never marked,
so a marked empty value can only be `null`, and `VarlockLaunch.json` writes it back as `null` (as varlock keeps it); a single
field read alone stays `""`. `VarlockLaunch.json` rebuilds the object from it (a marked value that doesn't parse stays a string), and
an AWS dotted key only walks into a field marked as JSON, so a string holding JSON text isn't walked into, as in varlock. The
whole value is masked as a secret like any other.

Tests: `VarlockTest` (expansion, refusals and explained unsupported functions, instance detection for every plugin, named
arguments, `allowMissing` precedence, mapping both ways, AWS dotted keys and `jsonPath`, the editor finder, evaluation, cycles,
rename edits), `VarlockPlatformTest` (a launch against `MockInfisical`, `MockVault` and `FakeOp` with `infisical()`,
`vaultSecret()`, `op()`, `ref()`, `concat()`, `fallback()`, raw JSON, masking and sources; missing secrets, unknown Vault URL,
varlock defaults; `exec()` refused through the runner with no request and no command run; `@import` with `pick`, outside paths,
missing files; `@currentEnv` precedence; the mode off; inline credentials; editor references and extract),
`VarlockBitwardenPlatformTest` (`bwp()` against `MockBitwarden`: items in a folder, a collection and at the root, by name, ID
and URI host plus username, every built-in field, the stored TOTP seed, custom fields ignoring case, a named instance,
`bwSessionToken` masked and internal and never sent; no item, several items, a missing field and a query with `/`),
`BitwardenGrammarTest` (bw's search and the plugin's field rules on a vault),
`VarlockBwsPlatformTest` (`bitwarden()` against `MockBws`: by ID in a project and without one, an upper-case ID, a named
instance, `bitwardenAccessToken` masked and internal and never sent, `apiUrl` / `identityUrl` choosing the connection and an
unknown one refused; an unknown ID, a non-UUID and no argument),
`VarlockProvidersPlatformTest` (`doppler()` with instances against `MockDoppler`, `dopplerServiceToken` masked and internal;
`awsSecret()` names, `#key`, `key=`, nested and dotted keys, plain and whole secrets, `namePrefix`, region mismatch and a
`{env}/{project}` name layout against `MockAwsSecretsManager`; `awsParam()`, `vaultToken()` and the bulk loaders' messages,
`enabled=false`).

#### Editor support (`editor/varlock`)

Target: parity with varlock's VS Code extension (`varlock.env-spec-language`), for which no JetBrains equivalent exists. Everything
is text-based on the env-spec parser's tree, so it works on whatever language a file has.

**When it applies** (`VarlockMode.isActive`): the setting is on, the file has a `.env`-style name (`DotEnvLines.isDotEnv`: `.env`,
`.env.*` including `.env.schema`, `*.env`), and varlock is actually used there: the file is `.env.schema`, a `.env.schema` lies in
its directory (varlock layers the files of one directory), or the file itself uses decorators or function-call values. Other
`.env` files get only the general env-spec features above, so turning the mode on doesn't change projects without varlock.

**Coexisting with DotEnv plugins.** `.env` files may belong to the optional `ru.adelf.idea.dotenv` plugin (EnvBridge only adds
inlay hints for its language, `secrets-lang-dotenv.xml`); `.env.schema` is plain text when nothing claims it. EnvBridge registers
**no file type and no language**: highlighting is an `ExternalAnnotator` (`VarlockAnnotator`, `language=""`) adding
`TEXT_ATTRIBUTES` annotations over the file's own highlighting (decorators, function names, `$KEY` / `${KEY}` / `ref(KEY)`,
`@type` names, argument names, `true` / `false` / `infer`, strings in decorators, `@import` paths). Keys and comments are coloured
only when the file is plain text, so a DotEnv plugin's colours stay. Colours (`VarlockHighlighting`, falling back to standard
scheme keys) are configurable on *Editor › Color Scheme › varlock (EnvBridge)* (`VarlockColorSettingsPage`).

**Context** (`VarlockContext`, cached until any PSI changes): the file plus the `.env*` files of its directory (`.env.schema`,
`.env`, `.env.local`, others, `.local` last) and the files or directories the headers `@import` (one level, relative paths only).
It gives each key's definitions, a key's `@type` (the file's own, else the highest layer declaring one), and the plugins the
headers load (`@initOp` / `@initInfisical` / `@initHcpVault` / `@initDoppler` / `@initAws`, or `@plugin(…)` whose package names
1Password, Infisical, Vault, OpenBao, Doppler or `aws-secrets`; any other `@plugin` or `@init…` marks "unknown plugins").

| Feature | Implementation |
|---|---|
| Completion | `EnvSpecDecoratorCompletionContributor` offers root decorators (with the plugins' `@init…`) in the header, item decorators below a divider or an item and after a value, both at the top of a file without header; deprecated ones are left out; `()` or `=` is inserted by how varlock writes the decorator. `VarlockCompletionContributor`: `@type=` names (with the plugins' data types, `EnvSpecType.PLUGIN`, labelled with their plugin), parameter names inside a plugin's `@init…(` (`VarlockProvider.initArgs`, those already written left out, credentials labelled as never read; functions after `=`), type options (`string(startsWith=…)`, `number(min=…)`, …), decorator values (`true` / `false` / `infer` / `inferFromPrefix()`, functions after switches such as `@required=`), `$KEY` after `@currentEnv=`, function names in values and arguments (`VarlockCatalog.FUNCTIONS`: core and plugin, `()` inserted), enum values (and `true` / `false` for `boolean`) after `KEY=` from the key's `@type` in any layer, layered keys after `$`, `${` and in `ref(…)` |
| Checks | `VarlockInspection` (*varlock rules in .env files*, WARNING): deprecated decorators (`@envFlag` → `@currentEnv`, `@redactLogs` → `@redact` with a rename fix, `@generateTypes` → `@generateTsTypes`, `@docsUrl` → `@docs`) and bare `/regex/` options, unknown functions (with a suggestion; silent when a header loads an unknown plugin, whose functions can't be known), plugin functions whose plugin no header loads, references to keys no layer defines (`VARLOCK_*` excepted), `@currentEnv` naming a missing key, `@import` of a missing file unless `allowMissing=true`, plain values that don't fit a `@type` of another layer (an invalid enum value in `.env`). Misplaced root / item decorators, `@required` + `@optional`, invalid types and same-file type mismatches stay with `EnvSpecInspection`, so nothing is reported twice |
| Documentation | `VarlockDocumentationTargetProvider` (`DocumentationTargetProvider`, offset-based): decorators and functions, a short text from the bundle (`varlock.doc.*`, plugin texts paraphrased from the plugins' READMEs; a plugin's `@init…` lists the parameters EnvBridge reads, the credentials it never reads and the ignored ones) and a link to varlock's reference pages or the plugin's page (`/plugins/<name>/`; anchors and the Doppler / AWS paths not checked against the live site) |
| Navigation | `VarlockGotoDeclarationHandler`: `$KEY`, `${KEY}`, `ref(KEY)`, `@currentEnv=$KEY` to every definition in the layers (`.env.schema` first; a `FakePsiElement` navigating to the key's offset), `@import(./x)` to the file or directory |
| Comments | `VarlockEnterHandler`: Enter at the end of a `#` comment line continues it with `# ` (same indentation); not after a divider or an empty `#`, nor when the language already continued it. Comment toggling is left to the file's language (a DotEnv plugin has it; plain text has none) |

Never evaluated in the editor: functions are only matched by name, `exec(…)` is never run, plugins are never loaded.

### Tests

`EnvSpecParserTest` (grammar, header and divider rules, trailing and multi-line values, CRLF, the research examples, malformed
input with diagnostics, a fuzz run), `EnvSpecSemanticsTest` (validation codes, types, merging, `infer`, `inferFromPrefix`,
`forEnv`, the launch check), `EnvSpecPlatformTest` (a missing required key blocks a launch through the runner and names the keys;
files without decorators aren't taken over; sensitive values masked, internal keys not passed, type warnings without values; the
program's own `.env`; layering order with the status-bar environment, `ENVBRIDGE_ENVIRONMENT`, *Run with environment…* and an
attached `.env`; schema `infer`; the inspection and its fix; completion; setting defaults), `VarlockEditorPlatformTest` (varlock
mode: highlighting on a plain-text `.env.schema`, decorator completion by position and its insertions, types, options, values,
enum values from another layer, functions and layered keys, every varlock check and the rename fix, unknown plugins, documentation
texts and links, navigation to keys across layers and to imports, Enter, when the mode applies, and nothing varlock-specific with
the setting off).

## Second provider: HashiCorp Vault and OpenBao

Chosen next (over 1Password, Doppler and the cloud managers) for reach: Vault is the enterprise default and OpenBao, its
open-source fork under the Linux Foundation, shares its API, so one provider covers both. No good JetBrains integration
exists for either. 1Password is the likely provider after it.

**Scope, first version:** reading and injecting (sign-in, tool window, references in run configurations, terminal, `.env`,
editor hints), then writing fields (see *Writes* below). Engines: **KV v2**, **KV v1** (since the version after the first, see
[KV version 1](#kv-version-1)) and **namespaces** (Vault Enterprise / HCP Vault, OpenBao). Dynamic secrets are a later candidate.

### Model mapping

| EnvBridge | Vault / OpenBao |
|---|---|
| Project | A KV mount, version 1 or 2 (`secret`, `kv`, …) |
| Environment | A namespace (`root` when the instance has none, or the connection's namespace); with an [environment layout](#environment-layout), a path segment (`secret/myapp/dev`) |
| Folder | A path below the mount (`app/`, `app/db`) |
| Secret (key = value) | A field of a secret (`password` in `secret/app/db`) |

A secret path holds several fields, so a path is shown as a folder whose entries are its fields.

### References

`vault://<mount>/<path…>#<field>`, as Vault users write paths (`vault kv get secret/app/db`):

```
vault://secret/app/db#password        field password of secret/app/db
vault://secret/app/db#*               every field of that secret (scope import)
vault://secret/app/db#password?namespace=team-a&connection=<name>
```

The mount is always written, so a reference alone says which secret it is; the namespace comes from the binding unless
given. The short form `vault://./db#password` (relative to the bound project, following the selected environment under an
environment layout) is described in [Environment layout](#environment-layout). Each provider now brings its own reference grammar (`SecretProvider.referenceGrammar`); `infisical://` keeps its
`env:folder/KEY` form.

### API (KV v1 and v2, namespaces via `X-Vault-Namespace`, token via `X-Vault-Token`)

| Purpose | Call |
|---|---|
| Mounts the token can use | `GET /v1/sys/internal/ui/mounts` (type `kv` / `generic`, with their versions); no compatibility promise, so mounts can also be listed in the connection |
| A mount's KV version | `GET /v1/sys/internal/ui/mounts/<mount>` → `data.type` and `data.options.version`, else the listing above or `GET /v1/sys/mounts`; a mount the server doesn't confirm as KV is not read unless configured (see [KV version 1](#kv-version-1)) |
| Folders and secrets of a path | KV v2 `LIST /v1/<mount>/metadata/<path>`, KV v1 `LIST /v1/<mount>/<path>` (`GET …?list=true`); keys ending in `/` are folders |
| Fields of a secret | KV v2 `GET /v1/<mount>/data/<path>` → `data.data`, KV v1 `GET /v1/<mount>/<path>` → `data`; non-string values are passed as JSON |
| Check / renew the token | `GET /v1/auth/token/lookup-self`, `POST /v1/auth/token/renew-self` |

### Sign-in (browser first; tokens and secrets only in the IDE's password storage)

| Method | Flow |
|---|---|
| **OIDC (browser)** | `POST /v1/auth/<mount>/oidc/auth_url` with the role and `redirect_uri` `http://localhost:8250/oidc/callback` (the Vault CLI's, so roles already allowing the CLI work), open the system browser, receive `code` and `state` on the hardened loopback listener, check `state`, then `GET /v1/auth/<mount>/oidc/callback?code&state` → `auth.client_token` |
| Token | A pasted token (or the Vault CLI's `~/.vault-token`), checked with `lookup-self` |
| AppRole | `POST /v1/auth/<mount>/login` with `role_id` and `secret_id` (the secret in password storage) |
| Userpass / LDAP | `POST /v1/auth/<mount>/login/<username>` with the password |

Auth mount paths default to the method names (`oidc`, `approle`, `userpass`, `ldap`) and can be changed. Renewable tokens
are renewed before they expire; otherwise the user signs in again (the launch fails closed, as with Infisical).

### Implementation notes (first version)

- Mounts are listed in the sign-in namespace and offered for every namespace of the connection (its namespace plus *More
  namespaces*); a mount missing in another namespace reads as empty there.
- The OIDC listener binds `127.0.0.1` (never all interfaces) while the redirect URI says `localhost`, as the Vault CLI's does;
  browsers fall back from `::1` to `127.0.0.1`. The callback must carry the `state` from `auth_url`, and a `client_nonce` ties the
  callback to this IDE's request.
- A token connection's token (or the CLI's `~/.vault-token`) is the user's own: sign-out forgets the session but never revokes it.
  Tokens from OIDC, AppRole, userpass and LDAP are revoked on sign-out.
- Sign-out sticks: the stored token, AppRole secret ID or password stays in the password storage (so *Sign In* needs no
  retyping), but a per-connection "signed out" marker (`CredentialVault.SLOT_SIGNED_OUT`) makes `hasCredentials()` false and
  stops every background re-login (`renewLocked`) until an explicit *Sign In* clears it. Without it, AppRole would mint a new
  token right after `revoke-self`.
- **Writes**: a write changes one field of a KV v2 secret. The client reads the secret (`GET data/<path>`, fields as JSON and
  `metadata.version`), changes the field and writes the whole secret as a new version with `options.cas` = the version read
  (0 for a new secret), so a concurrent change fails with "check-and-set parameter did not match" instead of being lost, and
  other fields keep their JSON types. Removing the last field deletes the latest version (`DELETE data/<path>`, a soft delete
  Vault can undo); a deleted latest version still reports its version, which the next write names. Moves copy all fields into
  the destination in one version, then re-read the source and remove them in another; a failed removal is reported per key
  (`notRemoved`) with both copies kept. KV v2 has no per-field comments, so comments are ignored. Writes at the mount's root
  (`/`) are refused: fields live in secrets. `createEnvironment` is refused (namespaces are an administrator's job), except under an environment layout.
  Integration tests cover writes on real Vault and OpenBao, including check-and-set and a move between namespaces.

### KV version 1

KV v1 mounts work like KV v2 ones for everything: listing, reading, references and launches, and every write the client
implements (`createSecret`, `updateSecret` including the rename to `newKey`, `deleteSecret`, `moveSecrets`; the SPI has no
`copySecrets`, copying in the tool window is a create per secret). Only the API differs:

| | KV v2 | KV v1 |
|---|---|---|
| Read | `GET <mount>/data/<path>` → `data.data`, `data.metadata.version` | `GET <mount>/<path>` → `data` |
| List | `LIST <mount>/metadata/<path>` | `LIST <mount>/<path>` |
| Write | `POST <mount>/data/<path>` `{"options":{"cas":<version>},"data":{…}}` | `POST <mount>/<path>` with the fields as the body (replaces the whole secret) |
| Remove the last field | write, then `DELETE <mount>/data/<path>` (soft delete of the latest version, restorable) | `DELETE <mount>/<path>` (gone for good; nothing is written first) |

**Detecting the version** follows the Vault CLI (`vault kv`'s preflight request, `kvPreflightVersionRequest`): `GET
sys/internal/ui/mounts/<mount>`; type `kv` (older servers: `generic`) with `data.options.version` `"2"` is KV v2, a missing or
null `options`, a missing or empty version, or `"1"` is KV v1. Another engine type is refused (CONFIGURATION) rather than read
as KV. Listing the mounts (`sys/internal/ui/mounts`) gives every mount's version too, so mounts found that way need no
preflight. The result is remembered per connection (id and address), namespace and mount (`VaultKvVersions`, memory only, 10
minutes, cleared on sign-out); any failed operation on the mount forgets it, so the next one asks again. That covers a mount
upgraded meanwhile (`vault kv enable-versioning`): a KV v1-style request to a KV v2 engine is answered with 404 and the engine's
warning "Invalid path for a versioned K/V secrets engine", which EnvBridge reports ("is a KV version 2 engine now; refresh")
instead of reading it as "no such secret", so a stale version can't make a secret look empty or send a write to a wrong path.

**Only mounts confirmed as KV are read** (security fix ENV-04). A reference names its mount, and a reference can come from a
file someone else wrote. Before, a preflight refused with 403 followed by any 2xx answer to the KV v1-style probe made the mount
"KV v1", and KV v1 returns the whole `data` object as fields: `vault://auth/token/lookup-self#id` read the token lookup and
returned the Vault token itself as a secret. Now:

- `auth/`, `sys/`, `identity/` and `cubbyhole/` (`VaultApi.RESERVED_MOUNTS`, matched on the first segment of the mount,
  case-sensitively as Vault's router is) are refused by the reference grammar (full form, and a layout `?project=`), by the
  *KV mounts* setting and again by the client before any request. They are never secrets engines EnvBridge may read.
- `VaultApi.confirmKv` asks the server what the mount is: the preflight, else the `sys/internal/ui/mounts` listing, else
  `sys/mounts` (only tokens with a policy on it can read it). Type `kv` or `generic` confirms it, with the version taken from
  `options.version`. Any other type is refused (CONFIGURATION), as before. None of these read the mount itself.
- A mount the server doesn't confirm is read only when it is one of the connection's configured **KV mounts**, which means the
  user vouched that it is KV. Only for such a mount is the version probed (below), and only an answer shaped like KV v1's counts
  as version 1 (`data` object, no `auth`, no `lease_id`, and either `data.keys` for a LIST or KV v1's refresh interval,
  `lease_duration` > 0, for a read). Any other unconfirmed mount, such as one only a reference names, is refused with a message
  that says why and how to add it (FORBIDDEN when the preflight was refused, else CONFIGURATION). Real Vault and OpenBao let any
  token with some capability below a mount read its preflight, so this only affects servers or proxies that hide `sys/`, and
  configuring the mounts there was already needed to list them.

**When the preflight doesn't answer** for a configured mount (an old server without the endpoint, a proxy that blocks `sys/`, or a
token Vault refuses there; Vault also answers 403 for a mount that doesn't exist), the version is **probed at the operation's own
path, the KV v1 way**: `GET <mount>/<path>` (or `LIST <mount>/` for the mount's root and for a first segment a KV v2 engine reserves: `data`,
`metadata`, `config`, `delete`, `undelete`, `destroy`, `subkeys`, `detailed-metadata`, whose KV v1-style read KV v2 would answer
itself). An answer shaped like KV v1's (see above) means KV v1; a 404 with KV v2's "invalid path" warning means KV v2; a plain 404 (`{"errors":[]}`, no such
secret) means KV v1, since a KV v2 engine never answers a non-prefixed path that way; a 404 with an error (`no handler for
route`: no such mount) and anything else (403) say nothing. When neither tells, the operation uses **KV v2 and nothing is
remembered** (the behaviour before KV v1 support, so no KV v2 setup changes). Why this order rather than "try the KV v2 path and
fall back to KV v1 on 404": a KV v2 404 is ambiguous (a KV v1 mount answers `GET <mount>/data/<path>` with a plain 404 too, as
does a KV v2 secret that doesn't exist yet), and a KV v2 write to a KV v1 mount isn't refused at all: it would create a secret
literally named `data/<path>` holding `options` and `data`. Probing the KV v1 path is unambiguous in the cases that matter
(policies written for a KV v1 mount allow `<mount>/<path>`; policies for KV v2 allow `<mount>/data/…`, so the probe is refused
and KV v2 is used), and a wrong guess of KV v1 on a KV v2 mount only produces the engine's 404 warning, never a write. The
preflight endpoint authorizes any token that has some capability below the mount, so in practice the probe is only needed for
servers or proxies that hide the endpoint.

**No concurrency control on KV v1.** KV v1 has no versions, no metadata endpoint and no check-and-set: every write is a
read-modify-write of the whole secret (read the fields as stored JSON, change one, `POST` all of them). A change someone else
makes to the same secret between EnvBridge's read and its write (milliseconds) is overwritten, and **can't be detected**;
likewise a field added by someone else in the instant before the last field's removal is deleted with the secret. The rest of
the safety rules are unchanged: other fields keep their values and JSON types; a rename is one write of the whole secret with
the field renamed in place, refused before anything is written when the new name is taken; a move writes the destination
first, then re-reads the source and removes the fields (a failed removal leaves both copies, reported in `notRemoved`);
conflicts at the destination refuse the whole move before anything is written unless *Overwrite*. Moves work across KV
versions (each side uses its mount's API).

**Dashboard link**: `dashboardUrl` runs on the EDT and only uses the remembered version: KV v1 opens the Vault UI's
`/ui/vault/secrets/<mount>/list` and `/show/<path>` routes, KV v2 (or unknown) `/kv/list` and `/kv/<path>/details` as before.

### Environment layout

Open-source Vault and OpenBao have no namespaces, so with the mapping above every project has one environment (`root`) and the
environment switcher, the prod guard, *Compare environments* and *Run with environment…* have nothing to work with. Most teams
put the environment into the path instead: `secret/myapp/dev/db` and `secret/myapp/prod/db`. A connection's *Environment
layout* option (`environmentLayout`, `VaultEnvironmentLayout`) says where, like AWS's [name layout](#name-layout):

- **Empty (the default): nothing changes.** The environment is the namespace and projects are mounts; existing connections,
  bindings and references behave exactly as before.
- **A template over the path inside a mount**: `/`-separated segments, each `{env}`, `{project}` or literal text. `{env}`
  exactly once, `{project}` at most once, placeholders are whole segments (a Vault LIST lists one path level, so
  `{project}-{env}` couldn't be listed). Literal segments may not contain `{`, `}`, `#`, `?` or whitespace, nor be `.` / `..`.
  Examples: `{project}/{env}` (`secret/myapp/dev/db`), `{env}/{project}` (`secret/dev/myapp/db`), `{env}` (a mount per
  application: `kv-myapp/dev/db`), `apps/{project}/{env}`. The connection dialog validates it (`AuthOption.validate`).

| EnvBridge | With an environment layout (`{project}/{env}`, secret `secret/myapp/dev/db#password`) |
|---|---|
| Project | A mount plus the value of `{project}`, shown as `secret/myapp`. Its ID is the path with the project filled in and `{env}` kept: `secret/myapp/{env}` (a mount with `/` in its name written `%2F`, as in references). Without `{project}` it is the mount: ID `kv-myapp/{env}`, shown `kv-myapp` |
| Environment | The value of `{env}` (`dev`) |
| Folder | The path below the environment's path: `/` is `secret/myapp/dev` itself, `/db` is `secret/myapp/dev/db` |
| Secret (key = value) | A field, as before. The environment's own path may be a secret too (unlike a mount's root), so `/` can hold keys |
| Namespace | The connection's *Namespace* (the sign-in namespace) for everything. *More namespaces* aren't listed with a layout; a full reference can still name one (`?namespace=`) |

**Why the ID keeps `{env}`.** A layout project's ID must not be mistaken for a mount: a full reference
(`vault://secret/app/db#f`) still reaches the client as the scope *mount `secret`, path `/app/db`*, and under `{env}` alone
the project of mount `kv-myapp` would otherwise have the ID `kv-myapp` too. EnvBridge treats a project ID with exactly one
`{env}` segment after the first as a layout project (`VaultLayoutProject`); no reference's mount looks like that. The ID also
says by itself where an environment's secrets are: the client reads a layout scope without the template (the physical path is
the ID with `{env}` replaced, plus the folder), so a scope keeps meaning the same path while the template is being edited.
Changing the template changes the IDs, so the project is bound again, as with AWS's name layout. `{project}` is one segment: a
project spanning segments (`team/myapp`) would make `{project}/{env}` ambiguous (`team/myapp/dev/db`: project `team`,
environment `myapp`?) and listing it would need a walk of the whole mount.

**Listing** walks the template in every KV mount (configured, or listed as before): a literal segment is appended, a
placeholder is a LIST of the path so far. At a placeholder that is the template's last segment both folders and secrets count
(`secret/myapp/dev` may be a secret, a folder, or both); elsewhere only folders. `{project}/{env}` costs 1 LIST per mount plus 1
per project, `{env}/{project}` 1 plus 1 per environment, at most 500 LISTs (`MAX_RECURSIVE_PATHS`, then CONFIGURATION). A
project's environments are those found for it. Paths shallower than the template, or whose literal segments differ, aren't
shown (full references still read them); Vault can't tell other paths of the same shape from the convention, so a mount that
mixes layouts shows them as projects too (list only the layout's mounts in the connection's *KV mounts*). A mount whose first
LIST is refused (403) is left out, unless every mount is; a deeper LIST that is refused leaves out that project or environment
only (a token often may list the mount but not every path in it). The listing is cached like any project listing.

**New environment** writes nothing: a Vault path exists once a secret is stored there, and an empty placeholder secret would be
litter in the Vault UI and in `vault kv list`. The environment is remembered in memory for the connection and project
(`VaultNewEnvironments`, until it is listed for real, sign-out or the IDE restarts), so it shows in the tree and the switcher,
and the first secret written to it creates its path. The slug must be one path segment (no `/`, not `.` / `..`) and must not
exist yet; the name is ignored (a path has none).

**References.** The grammar can't depend on the connection (references are parsed before a connection is chosen, and the same
text must not change meaning when someone sets a layout), so the forms are told apart by their text:

```
vault://secret/myapp/dev/db#password        full form, unchanged: mount secret, path myapp/dev/db; never follows the selection
vault://#password                           short form: the bound project in the selected environment, its own path (secret/myapp/<env>)
vault://./db#password                       short form: folder /db of the bound project in the selected environment
vault://./db#password?env=prod              short form with the environment fixed
vault://./db#*                              every field of that secret (scope import; #** for every secret below it too)
vault://./db#password?project=secret/other/{env}&env=prod   short form naming another layout project (written by moves)
```

- **Short form**: no path at all (`vault://#field`), or a path whose first segment is `.` (`vault://./a/b#field`). The full
  form always starts with the mount and has always refused `.` segments, and Vault normalises `.` away, so `./` can't be a mount
  and no existing reference changes meaning; it reads like a relative path: relative to the bound project and the selected
  environment. Parameters: `?env=`, `?project=` (a layout project ID, so it must contain a `{env}` segment) and
  `?connection=`; `?namespace=` is refused (the connection's namespace applies). `?env=` and `?project=` are refused on the full
  form (its path says both). Rejected alternatives: "a reference without `?namespace=` follows the layout when one is
  configured" (the grammar has no connection, and existing references would silently change meaning); a project marker such as
  `vault://@myapp/db` (it still needs the mount, and `@` is legal in mount names); `vault:///db` (an empty first segment is
  accepted today as a full reference with a leading slash).
- Without a layout the short form is valid too and reads relative to the binding: the bound mount and the bound namespace
  (`?env=` names a namespace there). It never follows a selection there, since namespaces aren't switched.
- **Full references keep their meaning under a layout**: they read the mount and path as written, in the namespace of
  `?namespace=` or else the connection's namespace, not the selected environment (which is no namespace any more):
  `SecretProvider.referenceDefaults` replaces the binding's environment in their defaults. They never follow the selection.
- `build()` (*Copy Reference*, completion, moves): a layout scope of the bound project gives the short form, leaving out the
  environment when it is the bound one; a layout scope of another project, or without a binding, gives the full path (explicit,
  readable without knowing the layout). Mount scopes (no layout) are built as before.
- **Following the selection**: a short reference without `?env=` on a connection with a layout follows the selected
  environment (`SecretProvider.switchesEnvironments(connection)` is true for that connection, and
  `followsSelection(connection, reference)` says which references follow), so moves and renames leave it unless asked, exactly
  like `infisical://KEY`, `doppler://KEY` and `aws-sm://#KEY`.
- **Moves and renames** rewrite short references through the layout scopes and full references through the same folders'
  physical scopes (`SecretProvider.equivalentScope`: mount, the connection's namespace, full path), which `MovedReferences` gets
  as a further (source, destination) pair; a full reference stays a full reference. When a grammar writes the destination in
  another form than the scope (the full path of another project), `MovedReferences` keeps the reference as the grammar built
  it instead of applying its "keep the written form" rules, which assume the scope's terms.
- Prod guard, *Compare environments*, *Run with environment…*, `ENVBRIDGE_ENVIRONMENT` and the status bar work on environment
  names, so they need nothing Vault-specific. `defaultEnvironment` is `dev` with a layout.

**Keys index** (`keysIndexScope`, decided from the bound project's ID, so it needs no connection): with a layout, like
Infisical, every environment's root (its own path: one GET each) for "defined in", plus the bound folder with its subfolders;
without a layout only the bound folder, as before.

**KV v1 and v2** need nothing extra: a layout only changes which mount and path the client sends, the KV version is detected per
mount as before, and writes at an environment's own path are allowed (it is a path below the mount, not the mount's root). The
dashboard link opens the physical path.

**Only use the bound project** (on by default) compares projects as listings name them
(`SecretProvider.referencedProject`): a full reference whose path follows the layout, in the connection's namespace, is in that
layout project (`vault://secret/myapp/prod/db#f` is in `secret/myapp/{env}`), so it is accepted while that project is bound;
a full path elsewhere, or a short reference with another `?project=`, is refused as before.

**Editor hints** (completion, hover, inlays, the missing-secret inspection) know short references and, through
`SecretProvider.indexedReference`, full references whose path follows the layout in the connection's namespace: they are
matched as the layout project, environment and folder (`vault://secret/myapp/dev/db#password` is `/db` of `dev`), the same
mapping as `referencedProject` and a launch. The selected environment's folders and every indexed environment's root are known;
another environment's folders and full paths outside the bound project are "unknown" (no hint, no warning), not missing.

**Known limits.** *More namespaces* aren't listed with a layout (use one connection per namespace).

### Tests

A mock Vault server (like `MockInfisical`): KV v2 and KV v1 mounts (`mounts`: version per mount, also "no options"), the mount
preflight (can be refused), KV v2's 404 warning for non-prefixed paths, LIST, reads and writes of both versions, namespaces, each
auth method including the OIDC round trip, expired tokens and permission errors; the grammar round-trips; launches resolving
`vault://` references. KV v1 tests: listing and reading by preflight, by the mount listing (no preflight) and by the probe (KV v1,
KV v2, a new secret, a reserved name); creating, changing, renaming and deleting fields (the whole secret as the body, no
`cas`, the secret deleted with its last field); conflicts refused before writing; moves within KV v1, across namespaces and in
both directions between KV v1 and KV v2 (destination written first); a source that refuses the removal; a mount upgraded to
KV v2 meanwhile; the dashboard link per version; launches. `KeysIndexScopePlatformTest` counts the requests of a keys index
refresh: bound to `secret/app/db` 3 (mounts, LIST, GET) against 9 for the old whole-mount read of the mock, and hover / the
missing-secret inspection still knowing the bound secret's fields while another path is unknown. Integration tests (`scripts/integration/setup.sh` mounts a KV v1
engine `legacy` on Vault and OpenBao, also in OpenBao's `team-a` namespace) cover listing, reading, the preflight and the probe
against the real servers, create / update / rename / delete, moves between KV v1 secrets, KV v1 ↔ KV v2 and across namespaces,
and launches.

Environment layout: `VaultGrammarTest` covers the short form (root, folders, `?env=`, `?project=`, scope imports), round trips
of both forms, malformed references and `build()` per scope; `VaultPlatformTest` covers listing with `{project}/{env}`,
`{env}/{project}` and `{env}` on KV v1 and v2 (requests counted), reads in the connection's namespace, launches resolving short
references per selected environment, `ENVBRIDGE_ENVIRONMENT` and *Run with environment…* while full references stay put,
*Only use the bound project*, writes and moves into environment paths, new environments, and renames and moves updating short
and full references; `MovedReferencesTest` the `alsoNamed` pairs. `ReferenceEditorPlatformTest` covers full references under a layout in the
editor: matched in the selected environment's folders and another environment's root, unknown elsewhere (another environment's
folder, project or namespace), the inspection, and completion of the full form. Integration tests (`setup.sh` seeds
`secret/envbridge-layout/{dev,prod}/…` and the same in KV v1 `legacy`) list, read, write and launch against Vault and OpenBao.

### Known limits (keys index)

- The keys index reads only the bound secret path and the paths below it (see [the keys index](#the-keys-index-what-it-reads-and-when)):
  completion and hover don't know other secrets of the mount. Bound to the mount's root (`/`) it walks the whole mount, one LIST
  per folder and one GET per secret (at most `MAX_RECURSIVE_PATHS` = 500; more leaves the folder index empty), once per refresh
  interval.

## Third provider: 1Password

Chosen after Vault for reach among individual developers and small teams: many already keep their API keys in 1Password and
write `op://` references for `op run` / `op inject`. EnvBridge reads those same references, so a `.env` or run configuration
written for the CLI works in the IDE unchanged, without `op run` wrapping every launch.

**Scope:** reading and injecting (tool window, references in run configurations, terminal, `.env`, editor hints) in the
first version; creating, changing, moving and deleting fields since then (see [Writes](#writes-1password)).
`supportsWrites` is true, so the generic write actions (tool window *New / Edit / Move / Delete*, `.env` *Extract value to …*)
work for 1Password connections, behind the same *Read-only* setting as every other provider.

### Model mapping

| EnvBridge | 1Password |
|---|---|
| Project | A vault (ID = vault ID, name and slug = vault name) |
| Environment | None in 1Password: every vault has one, `default` (`defaultEnvironment()`) |
| Folder | An item: `/<item title>` (the item's ID when its title is shared with another item, contains `/` or is blank). A section is addressable as `/<item>/<section>` (label, else ID) but not shown as a folder |
| Secret (key = value) | A field with a value (key = its label, else its ID). Empty fields are left out |

`listFolders("/")` lists the vault's items; `listSecrets("/<item>")` returns every field of the item, top-level fields first (a
section without a label, such as the CLI's `add more`, counts as top level), then by section; each entry's `path` names its
section. `listSecrets("/<item>/<section>")` returns one section's fields. `listSecrets("/", recursive)` reads every item of the
vault, at most 100 (each is a CLI call or request; more is a CONFIGURATION error naming item imports instead). Sections are not
shown as folders because a reference may leave the section out (below): listing their fields under the item keeps one place
per field in the tool window, and *Copy reference* gives the short form.

### References

1Password's [secret reference syntax](https://developer.1password.com/docs/cli/secret-reference-syntax/), scheme `op`:

```
op://<vault>/<item>/<field>               field of the item (any section; top-level fields first)
op://<vault>/<item>/<section>/<field>     field of a section
op://<vault>/<item>/*                     every field of the item (EnvBridge extension, scope import)
op://<vault>/<item>/<section>/*           every field of a section
op://<vault>/**                           every field of every item (EnvBridge extension, capped)
op://<vault>/<item>/<field>?connection=<name>
```

`OnePasswordGrammar` maps the vault to `projectId`, `/<item>[/<section>]` to `path` and the field to `key`; `environment` is
always left open (the binding's, `default`). Decisions:

- **Names** are written raw, spaces included, as 1Password writes them (so a reference copied from the tool window works with
  `op run` too). Characters outside 1Password's allowed set (letters, digits, `-`, `_`, `.`, space) are percent-encoded on
  output and decoded on input; `%2F` is refused (1Password requires the ID for a name with `/`). Raw leading or trailing
  blanks are refused as typos (`%20` writes them). Stars count only when written raw: `%2A` is a field called `*`.
- **The vault is always written** (`build()` puts the vault ID there; the binding can't shorten an `op://` reference).
- **`?attribute=`**: only `value` (the default) is accepted. `otp`, `type` and `ssh-format` would need a value that isn't a
  field's value; they are refused with a message rather than resolving to something else. Unknown parameters are refused.
- **Section omitted**: resolution takes the first field with that label in the item, top-level first. As far as known
  (unverified, see limits) `op read` also finds a field without its section when the label is unique.
- **Case**: field labels match case-sensitively (core compares keys exactly); vault and item names are passed to `op`
  (which matches them itself) or, for Connect, matched exactly first and then ignoring case when that is unique.
- **Bound project**: a reference names the vault by name (`op://Dev/…`) while the binding stores its ID. *Only use the bound
  project* therefore accepts a reference that names the bound project by its slug or name (`LaunchSecretResolver.namesProject`,
  a generic core change; only when the IDs differ is the project list consulted). The editor (hover, inlay hints, the
  missing-secret inspection, completion) matches the vault the same way, by ID or by name, the name also in another letter case
  when no other vault has it (`KeysIndex.Snapshot.namesProject`, from the vault list the index already reads).

### Access methods

| Method | How | Credentials |
|---|---|---|
| **1Password app (through the CLI)** (default) | `op` as a child process: `op vault list`, `op item list --vault <v>`, `op item get <item> --vault <v> --reveal`, `op whoami`, all `--format json`, optional `--account <shorthand / sign-in address / ID>`. The 1Password app authorizes the CLI (biometrics / system password) | None in the IDE. `SLOT_SESSION` only remembers that the user signed in (so background features don't run `op` for a user who never did) |
| **Service account (through the CLI)** | The same commands | The token is a secret option (PasswordSafe), given to `op` only as `OP_SERVICE_ACCOUNT_TOKEN` in its environment, never on argv |
| **1Password Connect server** | `GET /v1/vaults`, `GET /v1/vaults/{vaultId}/items`, `GET /v1/vaults/{vaultId}/items/{itemId}` (writes: `POST …/items`, `PUT …/items/{itemId}`, see [Writes](#writes-1password)) with `Authorization: Bearer`. Names are resolved to IDs by listing (one list per client, i.e. per operation); a 26-character ID is fetched directly | The access token is a secret option (PasswordSafe) |

The CLI methods don't use the connection's base URL. A small generic SPI addition, `AuthMethod.usesBaseUrl` (default true),
lets the connection dialog hide the address for them and lists not show it; a valid URL is still saved (the previous one, else
the provider's first preset, `http://localhost:8080`, the usual local Connect address) so switching the method later works.

Finding `op`: the connection's path if set (it must be absolute; an error if it doesn't exist; no fallback to another binary), else
the absolute entries of `PATH` (never relative ones, which resolve against the IDE's working directory, nor `node_modules/.bin`:
`CliLookup`), then the usual install locations (`/opt/homebrew/bin`, `/usr/local/bin`, `/usr/bin`, `/snap/bin`, `~/.local/bin`; on Windows WinGet's
links and `Program Files\1Password CLI`), because an IDE started from the Dock or Start menu may lack the shell's `PATH`. Not
found: CONFIGURATION with an install hint. `op` runs in the user's home directory, never the IDE's (possibly project) directory.

Process handling: `ProcessBuilder`, stdin closed at once (`op` must never wait for a password), stdout and stderr drained on
their own threads with size caps, polling for cancellation (progress indicator, sign-in interaction), timeouts of 120 s for the
app (the user may have to approve) and 60 s for service accounts. `--reveal` (op 2.24+) makes sure concealed values are in the
JSON; an `op` that doesn't know the flag is called again without it.

Errors from `op` (exit code non-zero) are classified from stderr, shown without the `[ERROR] <date> <time>` prefix, on one
line, at most 300 characters: not signed in / authorization dismissed / app not reachable / invalid token → AUTH_REQUIRED;
"isn't a vault / item" → NOT_FOUND; "more than one … matches" → CONFIGURATION ("name it by its ID"); permission → FORBIDDEN;
network → NETWORK. Connect: 401 → AUTH_REQUIRED, 403 → FORBIDDEN, 404 → NOT_FOUND, its `message` shown shortened.

Sign-out: the app method forgets the "signed in" marker (the app's own authorization of the CLI expires by itself); service
account and Connect forget the stored token.

### Writes (1Password)

Every write is a **read-modify-write of one item**: read the item's whole JSON (CLI `op item get … --reveal`, Connect `GET`),
change it (`OnePasswordEdits`: add / change / remove fields, set notes), save it whole. Everything not touched (URLs, tags,
other fields, the read `version`) is sent back as it was read. After a save, the item 1Password returns is checked by field
IDs (never values): a field that should exist but doesn't, or should be gone but isn't, is a SERVER error ("didn't apply the
change"), so a CLI that ignores or merges the piped JSON can't pass for success.

| Operation | `/<item>` or `/<item>/<section>` | `/` (vault root) |
|---|---|---|
| `createSecret(key, value, comment)` | Adds a **concealed** field labelled `key` to the item's top level, or to the section (by label, else ID; a missing section is NOT_FOUND, sections aren't created). Refused (CONFIGURATION) when the item has a field whose key is `key` **anywhere** (any section): a reference without section must stay unambiguous. A non-blank `comment` is **appended** to the item's notes as `key: comment` (an existing item's notes are never replaced by a create) | Creates a **new item** titled `key`, category **Password**, value in its `password` field (purpose `PASSWORD`), `comment` as its notes. Refused (CONFIGURATION) when the vault has an item with that title (ignoring case): to add a field, choose `/<item>` |
| `updateSecret(key, value, comment?)` | Sets the field's value (found as listings and references find it: in the section if given, else top-level first). A non-null `comment` **replaces the item's notes**: 1Password fields have no comment, so listings give every field the item's notes as `SecretEntry.comment`, and *Edit Secret* shows and edits them | CONFIGURATION (a root holds items, not secrets) |
| `deleteSecret(key)` | Removes the field. A **built-in** field (one with a `purpose`: a login's username / password, the notes) is **emptied** instead: items keep their built-in fields, and empty fields aren't listed, so it disappears from the tool window | CONFIGURATION: **EnvBridge never deletes items.** The tool window shows no secrets at a vault's root (items are folders), so no UI action asks for it; deleting / archiving an item is left to 1Password |
| `moveSecrets(…, destination, overwrite)` | Different items (also across vaults): every field is copied into the destination item in **one save** (with `overwrite`, a field with the same key there gets the value; without it, any such field refuses the whole move before anything is written), then removed from the source item in **a second save** (read again first, for its current version). If the copy's save fails, nothing changed and the error is thrown; if the removal fails, every key is in `MoveResult.notRemoved` with the reason (it exists in both items). Same item, other section: the fields just change section, one save | As destination: CONFIGURATION (choose an item). As source: CONFIGURATION |
| `createEnvironment` | CONFIGURATION (1Password has no environments) | |

Decisions:

- **Root items are Password items, not API Credentials.** A Password item's layout is exactly one concealed field plus notes,
  which is what a key / value / comment is. An API Credential item comes with `username`, `type`, `filename`, `hostname`,
  `valid from`, `expires` that would stay empty (and which a sparse template may or may not get filled in by the CLI / Connect),
  so its layout fits worse. The new item is addressed as `op://<vault>/<key>/password`; `SecretProvider.createdSecretLocation`
  (a small generic SPI addition, default: the scope's folder and the key) tells the *New Secret* dialog and *Extract value to …*
  that the secret is `/<key>` / `password`, so they select it and bind the `.env` line to a reference that resolves.
- **New fields** get a random 26-character 1Password-style ID (lowercase letters and digits) not used in the item, type
  `CONCEALED`; moved fields keep their type but not their `purpose` (the destination may have its own built-in field).
- **No item deletion at all**, so the Connect `DELETE /v1/vaults/{v}/items/{id}` endpoint and `op item delete` are not used.
  (`op item delete` moves an item to *Recently Deleted* unless `--archive` is given; whether Connect's DELETE is permanent is
  not documented clearly enough to rely on.) An item whose last custom field was deleted or moved stays, empty.
- **The New Secret dialog's folder** completes `/` plus `/<item>` for every item (`allFolders` over `listFolders`); sections
  aren't offered (they are typed as `/<item>/<section>`). Its default is the selected node's folder: an item, a secret's
  `/<item>/<section>`, or the vault's root (then a new item). Its key pattern (`[A-Za-z_][A-Za-z0-9_.-]*`) is also a valid item
  title and field label.

**Connect:** `POST /v1/vaults/{v}/items` (the template plus `vault.id`) and `PUT /v1/vaults/{v}/items/{id}` with the whole item,
including the `version` it was read with. **409** (and 412) is CONFIGURATION "the item was changed meanwhile (…); refresh and try
again". As far as known, Connect rejects a PUT with an outdated `version`; if a server doesn't, the last write wins within the
read-modify-write window (milliseconds). `PATCH` (RFC 6902 on `fields`) would send less, but PUT of the item as read keeps
everything else unchanged and is one code path with the CLI. The HTTP client is now pinned to **HTTP/1.1**, like the other
providers' (over plain `http://`, the usual local Connect address, Java's default HTTP/2 sends an h2c upgrade that breaks
request bodies on some servers).

**CLI (app and service account): a value is never on `op`'s command line** (other local processes can read argv). That rules
out `op item edit <item> 'field=value'` assignment statements entirely; there is no fallback to them. Instead:

| Operation | Command | stdin |
|---|---|---|
| Create a root item | `op item create --vault <vault> --format json [--account …]` | The item template JSON (`title`, `category: PASSWORD`, `fields`) |
| Change an item | `op item edit <item ID> --vault <vault ID> --format json [--account …]` | The whole item JSON as read with `op item get`, changed |

`OnePasswordCli.run` writes the JSON to stdin from its own thread (so a process that never reads it can't block past the
timeout) and closes it; for reads stdin is still closed at once. Neither stdin nor stdout is logged. Before an edit, an item
whose concealed values came back masked (`[use 'op item get … --reveal' …]`, an `op` that didn't reveal) is refused, so the
placeholder can never overwrite the real values.

`op` features relied on, and confidence (from 1Password's documentation and release notes as remembered, **not verified
against a live account or a real `op` binary** while writing this; the tests use a fake `op`):

- `op item create` reads an item JSON template from **piped stdin** (documented, e.g. `op item get … --format json | op item
  create --vault …` to copy an item; the template shape is `op item template get Password`'s): **high**.
- `op item edit <item>` reads the **whole item JSON from piped stdin** and makes the item match it (fields left out are
  removed), as with `--template` (added in op 2.x, used with the output of `op item get --format json`): **medium**. If an `op`
  ignores the piped JSON or merges instead, the field-ID check after the save reports "didn't apply the change"; nothing is
  then claimed as done. A user with such an `op` can update it or use Connect.
- `op item edit` / `create` print the resulting item with `--format json`: **medium-high** (if they print nothing, the check
  is skipped).
- The CLI has no optimistic concurrency that EnvBridge can use: an item changed between `op item get` and `op item edit` (a
  fraction of a second) is overwritten.

### Dashboard link

*Open in Dashboard* for the CLI methods (desktop app, service account); Connect connections have none (a Connect server
belongs to no signed-in account, and its address is not 1Password's web app).

- **Account**: `op whoami --format json` (no secret on argv; a service account's token only in `op`'s environment as for every
  call) → `url` (the sign-in address, `https://my.1password.com`) and `account_uuid`. Run at sign-in (after `vault list`, which is
  what makes the app authorize the CLI) and, when nothing is remembered yet, after `vault list` in `listProjects` (background;
  a failure only means no link). `url` must be `https://` with a host; otherwise, or without `account_uuid`, there is no link.
- **Item IDs**: the tool window's item folders may be titles; `listFolders` remembers each folder segment's item ID per vault.
  A segment that is itself an ID needs nothing.
- Both live in memory only (`OnePasswordDashboard`), per connection id, method and account option, and are forgotten on
  sign-out. An account UUID and item IDs are not secrets (1Password puts them in its own links).
- **`dashboardUrl` is called on the EDT** (the tool window's *Open in Dashboard* action), so it never runs `op`: it builds the
  address from what is remembered, or returns null before the account is known (in practice the vault list that shows the
  connection's vaults has filled it).
- **Address**: an item, a section or a field (any path below a vault whose project ID is a vault ID) opens through the private
  link `https://start.1password.com/open/i?a=<account UUID>&v=<vault ID>&i=<item ID>&h=<sign-in host>`, the format the 1Password
  apps' *Copy Private Link* produces, which opens the item in the 1Password app or the web app for the right account. A vault,
  the connection, or an item whose ID isn't known opens the account's web app (`https://<sign-in host>/`, which shows the
  vaults after sign-in): the web app's own routes for a single vault are not documented, so no deeper link is guessed.

### Security notes

- No secret on a command line: argv carries only vault / item names and IDs, flags and the account. Values written go to
  `op` on stdin, as part of the item's JSON. The service account token goes
  through the child's environment, which other users' processes can't read.
- Inherited `OP_SERVICE_ACCOUNT_TOKEN`, `OP_CONNECT_HOST`, `OP_CONNECT_TOKEN` and `OP_SESSION_*` are removed so `op` uses the
  connection's credentials only (`OP_ACCOUNT` is also removed for service accounts).
- Neither `op`'s output nor Connect's bodies are logged; `OpField.toString()` leaves the value out; values become `SecretValue`s.
- The path to `op` is a setting the user chose; EnvBridge does not verify the binary's signature (1Password documents how to).
- Connect follows the other HTTP clients: IDE proxy and certificates, no redirects, `https://` except loopback.

### Tests

- `OnePasswordGrammarTest`: parsing, formatting and round trips (sections, `*`, `**`, encoded names, a field called `*`),
  building references, malformed references with their messages, other schemes unaffected.
- Dashboard link: the private link after sign-in and listing (item by title once listed, by ID at once, a field in a section,
  a vault by name falling back to the account), nothing before sign-in or after sign-out, a service account's `whoami` run once
  while listing (token never on argv), no link without `account_uuid` or with a non-`https://` address, none for Connect.
- `FakeOp`: a POSIX shell script written to a temp dir that answers `vault list`, `item list`, `item get`, `whoami` from
  fixture JSON, logs argv and whether `OP_SERVICE_ACCOUNT_TOKEN` was set, can require a token, act signed out, and report an
  ambiguous title like `op` does. `MockOnePasswordConnect`: a JDK HttpServer with the three Connect endpoints, bearer check,
  403 and 404.
- `KeysIndexScopePlatformTest`: a keys index refresh bound to an item reads that item only (one `op item get`, against `item
  list` + four `item get` for the vault before); bound to a vault, an unchanged vault costs one listing, an item another client
  changed (`FakeOp.touch`, `MockOnePasswordConnect.touch` raise its version) is read again with its new value and the others
  aren't; sign-out forgets the items; an item written through the IDE is read again although the fake's listing keeps its version.
- `OnePasswordPlatformTest`: each method lists vaults, items and fields; sections by label and ID; duplicate titles; the
  whole-vault import and its cap; the token only in the environment; errors (op missing, not signed in, wrong token, missing
  item, ambiguous title, Connect 401 / 403); launches resolving `op://` references against a bound vault (vault by name and by
  ID, section given or not, item import, fail closed, another vault refused while restricted).
- Writes: `FakeOp` also answers `item create` / `item edit`, which read the item JSON from stdin, store it (edits are seen
  under every name through symlinks) and **fail when stdin is empty or an argument is an assignment statement**; it can refuse
  to edit one item (permission error) and ignore edits. `MockOnePasswordConnect` keeps items in memory with versions: `POST`,
  `PUT` (409 unless the body carries the current `version`), `DELETE`; it can refuse PUTs of an item and change one "meanwhile".
  `OnePasswordPlatformTest` covers, on the CLI and on Connect: creating a field (top level, section, comment into notes),
  duplicate label refused, root-level Password item (template, notes, existing title refused), updating value and notes,
  deleting a field and emptying a built-in one, root deletion refused, moving between items and sections, overwrite refused
  then allowed, a move whose source can't be saved (`notRemoved`, copy kept), a Connect conflict (409 → "changed meanwhile",
  nothing changed), an `op` that ignores the piped item, masked values refused, every written value absent from argv, and
  *Read-only* blocking each write before anything is sent.

### Known limits and uncertainties

- **JSON shapes are from documentation and memory, not verified against a live account** while writing this: CLI items
  (`id`, `title`, `vault`, `category`, `sections[] {id, label}`, `fields[] {id, type, purpose, label, value, section {id,
  label}, reference}`), CLI vaults (`id`, `name`), `whoami` (`url`, `email`, `user_type`, `account_uuid`), Connect vaults (`id`, `name`) and
  items (`sections[]`, fields with `section {id}` only). The parser is lenient (missing keys are skipped, a non-string `value`
  is passed as JSON, `null` / empty output is an empty list).
- Whether `op read` resolves `op://vault/item/field` for a field inside a section is assumed, not verified; EnvBridge does.
- The `op` error texts used for classification are known examples; an unknown text is SERVER with the text shown.
- `--reveal` behaviour of older CLI versions is assumed (retry without it on "unknown flag").
- Background features (completion's keys index, every 10 minutes or the cache TTL if longer) run `op` for a signed-in app
  connection: one `op item get` for the bound item, or, bound to a vault's root, `op item list` plus one `op item get` per
  changed item. When the app's authorization of the CLI has expired, the app may ask to approve at that moment. Signing out stops it.
- The keys index reads only the bound item: completion and hover don't know other items' fields (they still resolve at launch).
  An item referenced by its ID is matched like by its title (the item read has its ID). The reverse, bound to `/<item ID>`
  while a reference names the title, isn't (a single item read can't tell whether its title is unique): unknown, not missing.
- That `op item list --format json` reports `version` and `updated_at` per item is taken from 1Password's `op-js` type
  definitions (`Item`, `version?: number`, `updated_at: string`, the type it gives `item list`), and Connect's `version` /
  `updatedAt` from `connect-sdk-go` (`onepassword.Item`, which its `GetItems` decodes the list into); not verified against a live
  account or server. The fixtures (`FakeOp`, `MockOnePasswordConnect`) list both. Without either field every item is read.
- `?attribute=otp`, `?attribute=type`, `?ssh-format=` and field lookup by field ID (except where ID and label are equal, as for
  built-in `username` / `password`) are not supported.
- A whole-vault import makes one `op` call per item that changed since this connection last read it (≈0.5 s each; the first
  time, every item); it is capped at 100 items.
- The dashboard link's private-link format (below) is from 1Password's apps as remembered, not verified against a live
  account while writing this.
- Writes through the CLI rely on `op item edit` accepting piped item JSON (confidence above); there is no argv fallback.
- Writes don't check that the item is unchanged since the tool window showed it, only since the operation read it (Connect:
  `version`; CLI: none). Items are never deleted; sections aren't created; moving into a vault's root is refused.
- A whole item is sent back on every write, values of all its fields included (to the same `op` / Connect server it was read
  from, which already holds them).

## Sixth provider: Bitwarden and Vaultwarden

Bitwarden is the password manager many developers already have (often through their employer's organization), and Vaultwarden
is the server people self-host for it. Unlike 1Password, Bitwarden's server never sees plaintext: the vault is encrypted by
the clients. EnvBridge therefore implements the client side itself (`bitwarden/BitwardenCrypto`, `BitwardenNative`) instead of
depending on a CLI, so it works without `bw` installed and syncs the vault once per launch rather than once per value.

**Scope:** reading, injecting and writing at parity with the other providers. `supportsWrites` is true, behind *Read-only*.

### Model mapping

| EnvBridge | Bitwarden |
|---|---|
| Project | The whole vault: one project, `vault` (`BitwardenProvider.PROJECT`), named after the account |
| Environment | None in Bitwarden: one, `default` (`switchesEnvironments = false`) |
| Folder | A personal folder or an organization collection by its full name (Bitwarden nests by `/` in names: `Work/Prod`), or by ID when the name is shared; then an item inside it: `/<container…>/<item>` (`/<item>` for an item in no folder and no collection; any item also as `/<item ID>`) |
| Secret (key = value) | The item's built-in values `username`, `password`, `totp` (the current code), `uri` (the first URI), `notes`, then custom fields by name |

`BitwardenTree` builds this from one decrypted `BwVault`. Containers are folders plus collections; an item's placements are
its folder and each of its collections (folders before collections, names before IDs), so an organization item in two
collections is listed under both. Aliases (`SecretFolder.aliases`) map an item's ID path to its named path, so the keys index
and the editor accept either. Items whose names clash within a container are listed by ID.

Entries (`BitwardenTree.entries`): built-ins first (login items only; empty ones skipped), the TOTP code computed per RFC 6238
(`BitwardenTotp`: base32 seeds, `otpauth://` URIs with `algorithm`, `digits` and `period`, `steam://` seeds), the notes also as
every entry's comment, then custom fields: text, hidden and boolean. Linked fields are skipped (they point at a built-in), as
are blank names; a custom field that shadows a built-in or another field's name is left out of listings, and a reference to it
fails as ambiguous. When an organization hides passwords from the user (`viewPassword = false`), values are marked `valueHidden`
(masked, no reveal or copy in the tool window), as the Bitwarden clients do; launches still get them, as autofill does.

### References

`bw://[folder-or-collection/…/]item/field`, `bw://…/item/*` (every value of an item), `bw://…/**` and `bw://**` (recursive),
`?connection=`. The last segment is the field, the one before it the item, the rest the container's full name (nested names
are more segments; a segment with an encoded `/` is refused: use the ID). Names or IDs everywhere. A name is matched exactly
first, then ignoring case (`namesIgnoreCase`). A name matching several candidates is a CONFIGURATION error that lists them by
name and ID (never values) and says to use the ID. Names keep their spaces (`allowsSpaces`), so the editor recognizes them like
1Password's when quoted or as a whole `KEY=` value. The project is always `vault`, so references don't depend on the binding;
*This Project › Folder* only chooses what the keys index reads and where the tool window opens.

### Protocol (the documented Bitwarden server API; Vaultwarden implements the same)

- **URLs** (`BitwardenUrls`): the US and EU clouds have separate hosts (`identity.bitwarden.com` / `api.bitwarden.com`,
  likewise `.eu`); a self-hosted server or Vaultwarden serves `<base>/identity` and `<base>/api`. As for every other client: no
  redirects, the IDE's proxy and certificates, `https://` except loopback.
- **Device**: token requests carry `deviceType` (Linux / macOS / Windows CLI, 23–25, so the server treats EnvBridge as a CLI
  client), `deviceIdentifier` (a UUID derived from the connection ID, stable across restarts so new-device emails aren't sent
  every time), `deviceName` `EnvBridge`, and the `Bitwarden-Client-Name` / `-Version` and `Device-Type` headers.
- **Prelogin** `POST /identity/accounts/prelogin/password` (falling back to `/accounts/prelogin` on older servers) gives the KDF.
  Its parameters are bounded before use (PBKDF2-SHA256 5,000–2,000,000 iterations; Argon2id 2–10 iterations, 16–1024 MiB,
  1–16 lanes, through the platform's Bouncy Castle), so a hostile server can't make EnvBridge derive with trivial settings.
- **Keys**: master key = KDF(password, trimmed lowercased email); master password hash = PBKDF2(master key, password, 1); the
  stretched master key (HKDF-Expand `enc` / `mac`) decrypts the protected user key (64 bytes: 32 encryption + 32 MAC). The user
  key decrypts the RSA private key (PKCS#8), which decrypts each organization key (RSA-OAEP, EncString types 3 and 4). A
  cipher's own `key` (item key), when present, is decrypted with the user or organization key and decrypts that cipher.
- **EncStrings**: only type 2 (AES-256-CBC + HMAC-SHA256) is decrypted, and only after the HMAC over IV‖data is checked with
  `MessageDigest.isEqual` (constant time). Type 0 (AES-CBC without a MAC) and every other or unknown type are refused with a
  message naming the type, as is a malformed string (lengths, base64). Writes always produce type 2 with a fresh IV.
- **Token** `POST /identity/connect/token`: the `password` grant (with the `Auth-Email` header), `client_credentials`
  (`scope=api`, the personal API key), `authorization_code` (SSO, PKCE) and `refresh_token`. Two-step login: a 400 naming
  `TwoFactorProviders2` (authenticator 0 and email 1 are supported; Duo, YubiKey and WebAuthn are refused with a CONFIGURATION
  message suggesting the API key) lets the user choose when several apply. For email it sends the code
  (`POST /api/two-factor/send-email-login` with the master password hash), then asks for the code with `askText` and repeats
  the request with `twoFactorToken` / `twoFactorProvider` (`twoFactorRemember=0`). A new-device verification request
  (`newDeviceOtp`) is answered the same way. An SSO-required response tells the user to use SSO.
- **Session** (`SLOT_SESSION`, a `TokenSet`): access and refresh tokens and their expiry, plus in `extra` the user key (base64),
  the user ID (the JWT's `sub`) and the email. It is refreshed under a per-connection lock before it expires; an API-key session
  without a refresh token signs in again with the stored key. A refresh refused with 400 or 401 removes the session and is
  AUTH_REQUIRED, as is a 401 that persists after one renewal (`authorized {}`).
- **Sync** `GET /api/sync?excludeDomains=true`, decrypted into a `BwVault` and kept in `BitwardenVaultMemory` (in memory, per
  connection; forgotten on sign-out and invalidate). A read within 10 s reuses it. After that, fresh reads first ask
  `GET /api/accounts/revision-date` and sync again only when it changed; browsing reuses it for 10 minutes. A cipher that can't
  be decrypted (an unknown EncString type, a missing organization key) is kept with a problem note shown in the listing;
  references to it fail with that message, and the rest of the vault still works. Deleted (trashed) ciphers are left out.

### Sign-in

| Method | Flow |
|---|---|
| Email and master password (`password`) | prelogin → `askPassword` → keys derived, password array zeroed → token (2FA and new device as above) → user key decrypted → master key wiped |
| Personal API key (`api-key`) | `client_id` (`user.<uuid>`, checked) and `client_secret` from `CredentialVault` secret options → `client_credentials` → the account's KDF → `askPassword` (up to three tries; a MAC failure on the protected user key means "the master password is wrong") |
| Single sign-on (`sso`) | `LoopbackServer` on the first free port of 8065–8070 (the ports Bitwarden's server allows for the CLI client's redirect), PKCE S256, and a random `state` compared in constant time (the server appends `_identifier=…`, stripped first). The system browser opens `<web vault>/#/sso?clientId=cli&redirectUri=…&state=…&codeChallenge=…[&identifier=…]` → `authorization_code` → `askPassword`. Accounts without a master password (trusted-device encryption, Key Connector) are refused with a message: they need device keys or a key server EnvBridge doesn't implement |

`SignInInteraction.askPassword(title, prompt): CharArray?` and `askText(title, prompt): String?` default to null, so other
callers and providers are unaffected. `IdeSignInInteraction` implements them with `AskTextDialog` on the EDT; the password
field's characters are returned and the field cleared. The master password is never stored. **What is stored** after unlock is
the decrypted user key plus the tokens, as Bitwarden's own clients store them for "stay unlocked" (vault timeout "never"):
restarting the IDE doesn't ask again, and anyone who can read the IDE's password storage can decrypt the vault (they could read
every other provider's tokens too). The method descriptions say so. Sign Out removes the session and the in-memory vault.

### Writes

| Action | Item path | Container path or root |
|---|---|---|
| New | a hidden custom field, or an empty built-in filled; an existing name is refused; the comment is appended to the notes as `KEY: comment` | a new login item (name = key, value = password, comment = notes; in the folder, or in the collection and its organization); a name already there is refused |
| Update | the value; a non-null comment replaces the notes; a new key renames a custom field (built-ins keep their names) | — |
| Delete | a custom field is removed, a built-in emptied; never the item | refused: items are not deleted |
| Move / copy | stored values (the TOTP seed, not the code) go into the destination item in one save, then are removed from the source in a second; `notRemoved` reports a failed removal | not a destination |

Each write is a read-modify-write of one cipher (`BwItemEdit`, `NativeItemEdit`): `GET /api/ciphers/{id}`, change only the
touched JSON members (keys matched ignoring case, since servers differ between PascalCase and camelCase), re-encrypt only the
changed values with the cipher's item key or its owner's key, and `PUT` it back with the `lastKnownRevisionDate` that was read
and `encryptedFor` = the user ID. Every other member (other fields, URIs with their match settings, the password history,
favorite, reprompt, `key`) is sent as it was; response-only members are stripped. Before the `PUT`, the password history is
kept as Bitwarden's clients keep it (`CipherService.updateModelfromExistingCipher` and `adjustPasswordHistoryLength` in
`bitwarden/clients`), by comparing the item as read with the edit's plain state: a replaced login password is put first, then
each hidden field of the item as read that has a name and a value and that the edit removed, renamed or gave another value
(matched by exact name, the first hidden field of that name), as `name: value`; the newest 5 entries are kept, each
encrypted as type 2 with the item's key; `passwordRevisionDate` is set when the password changed. Text and boolean fields have
no history. This is also what `bw edit` does, so both backends leave the same history. New URIs get a `uriChecksum`. New items go to `POST /api/ciphers`
(personal) or `POST /api/ciphers/create` with `collectionIds` (organization). A server "out of date" refusal becomes
CONFIGURATION "changed in Bitwarden since it was read; refresh and try again". The in-memory vault is dropped after each write.

### Weak KDF: offered upgrade (`BitwardenKdfUpgrade`, `BitwardenNative.upgradeKdf`)

Bitwarden's default is PBKDF2 with 600,000 iterations since 2023; older accounts may still have 100,000 (or Vaultwarden's
minimum). The native client never changes the KDF while signing in (the CLI does, hence its consent dialog below).

- **Notice**: after a native sign-in (always) and on the first vault read of a connection in an IDE session (`loadVault`;
  an index, a launch, the tool window), the KDF is read with prelogin (one unauthenticated request; a failure is ignored). If it
  is PBKDF2 below 600,000, `SecretsNotifications.info` (a balloon, non-blocking) says "weaker password hashing (N rounds)" with
  **Upgrade security…** and *Don't ask again for this connection*. The latter goes to
  `SecretsAppSettings.bitwardenKdfNoticeOff` (connection IDs, not secret). An editor banner was considered; the concern is
  the account, not a file, so a notification fits better.
- **Upgrade** (a backgroundable task with `IdeSignInInteraction`): `confirm` with the effects (permanent 600,000 rounds, password
  and vault unchanged, other devices logged out and sign in again with the same password), then `askPassword`. The master key
  from the current KDF must unwrap the sync profile's `key` to exactly the session's user key (else "wrong password", nothing
  sent). The new master key (600,000) wraps the SAME user key (type 2 with the stretched key); that wrapped key is decrypted
  again locally and compared in constant time with the user key before anything is sent, so the user key can't be lost.
- **Request**: `POST /api/accounts/kdf` with `{masterPasswordHash: <current hash>, authenticationData: {kdf, masterPasswordAuthenticationHash:
  <new hash>, salt}, unlockData: {kdf, masterKeyWrappedUserKey, salt}}`, where `kdf` = `{kdfType: 0, iterations: 600000,
  memory: null, parallelism: null}` and `salt` = the email trimmed and lowercased. This is the body of the official server's
  `ChangeKdfRequestModel` (`AccountsController.PostKdf` → `ChangeKdfCommand`) and of Vaultwarden's `ChangeKdfData`
  (`post_kdf`), which both check the current hash, the same KDF and salt in both parts, and the minimums. Both then end every
  session (security stamp, logout push).
- **Afterwards**: the stored session is removed and the connection signs in again by its method with the password already
  given (`GivenPassword` answers the first password prompt with a copy; a two-step code or the SSO browser step may be asked
  again). The password and the derived keys are wiped.
- **Tests**: `BitwardenKdfUpgradePlatformTest` against `MockBitwarden` (which checks the body as Vaultwarden does): no KDF
  change on sign-in, the notice after sign-in and once on first use, *Don't ask again*, no notice at 600,000, Cancel and a
  wrong password send nothing, the body (old hash, new hash, same user key re-wrapped, same KDF and salt), signing in again
  with the API key too. `BitwardenIntegrationTest`: a 100,000-round Vaultwarden account upgraded to 600,000, the vault
  (personal, item-key and organization items) readable through the new session, and a fresh sign-in unwrapping the
  original user key.

### Bitwarden CLI backend (`BitwardenCli`, methods `cli-password`, `cli-api-key`, `cli-sso`)

For people who prefer Bitwarden's own client. The same `BitwardenBackend` interface, so the mapping, references and writes are
those above; only where the decrypted vault comes from differs. Verified with `@bitwarden/cli` 2026.11.1 against Vaultwarden.

- **Isolation**: each connection runs `bw` with `BITWARDENCLI_APPDATA_DIR` = `<IDE system dir>/envbridge-bitwarden/<connection>`
  and runs `bw logout` + `bw config server <base URL>` there before signing in. The user's own `bw` login (in its default data
  directory) and server setting are never touched. Reusing the user's login was considered and not offered: `bw` keeps one
  session per data directory, so EnvBridge unlocking there would invalidate the `BW_SESSION` their shell holds, and pointing it
  at the connection's server would change their configuration.
- **Sign-in**: three methods mirroring the native ones, each with only its own fields (and the optional path to `bw`).
  *Email + password* → `bw login <email> --passwordenv <VAR> --raw`; "Code is required." → the user picks authenticator or
  email (bw doesn't list the account's methods), email first runs `--method 1` without a code so the server sends one, then
  `--method <m> --code <c>`. *API key* → `bw login --apikey` with `BW_CLIENTID` / `BW_CLIENTSECRET` in its environment, then
  `bw unlock --passwordenv <VAR> --raw` (three tries). *SSO* → `bw login --sso [identifier]` (bw opens the browser and runs its
  own callback; 5-minute timeout), then unlock. The session is checked with `bw status` (`unlocked`) and stored as a `TokenSet`
  whose access token is the session key.
- **KDF consent**: `bw` raises PBKDF2 below 600,000 iterations to 600,000 when it logs in (password) or unlocks (API key, SSO):
  it re-derives the master key, re-wraps the user key and posts `/api/accounts/kdf`, which logs out every device. That is a
  permanent account change the native client never makes, so before `bw` gets the master password EnvBridge reads the KDF with
  prelogin (the configured email; for API key and SSO the `userEmail` of `bw status` after the login) and, when it is weak or
  can't be read, asks once with `SignInInteraction.confirm` (OK / Cancel; false by default, so headless flows never consent).
  The dialog says the hashing is permanently raised to 600,000 rounds, that the password and vault stay the same, that other
  devices are logged out and sign in again with the same password, and that the built-in methods avoid it. Cancel → CANCELLED
  (after an API key or SSO login, `bw logout` first). Agreed: the upgrade ends `bw`'s own session too (`--raw` prints
  `undefined`, status `unauthenticated`), so EnvBridge logs out and runs the method once more, asking for the master password
  again with a note why (and a new two-step code, or SSO, if the account needs one); prelogin then reports 600,000.
- **Speed**: every `bw` call starts Node (about a second); there is no change marker cheaper than `bw sync`, so a fresh read
  after the 10 s reuse window syncs again. Documented in the method descriptions and the README; caching is the same as native.
- **Master password**: `bw` takes it as a positional argument (visible to every local user in `ps` / `/proc/<pid>/cmdline`),
  `--passwordfile` (on disk), `--passwordenv <VAR>`, or an interactive prompt (needs a TTY; off under `BW_NOINTERACTION`); it has
  no stdin option. `--passwordenv` with a random variable name set only in that child's environment is the safest:
  `/proc/<pid>/environ` is readable only by the user and root, nothing reaches disk. The JVM hands a child its environment as
  Strings, so that copy can't be wiped; the `CharArray` from the dialog is.
- **Every call**: inherited `BW_*` and `BITWARDENCLI_APPDATA_DIR` removed; `BW_NOINTERACTION=true`; `BW_SESSION` only in the
  environment, never `--session`; stdin closed unless an item is written; stdout and stderr drained on threads; timeout,
  cancellation; positional arguments starting with `-` refused. stderr is filtered (stack traces and `bw`'s ServerConfig notes
  dropped), shortened and classified; "Vault is locked." / "You are not logged in." also remove the stored session.
- **Reads**: `bw sync`, then `bw list items|folders|collections|organizations` in parallel (each `bw` start costs about a
  second). `revision()` is null (bw has nothing cheaper than a sync), so a fresh read after the 10 s reuse window syncs again.
  "No Folder" (empty ID) and trashed items are skipped.
- **Writes**: `bw sync`, `bw get item <id>`, change the plain JSON (`CliItemEdit`), then `bw edit item <id>` with the JSON
  base64-encoded (what `bw encode` does) on stdin; new items with `bw create item`. `bw` encrypts (new items get an item key),
  computes URI checksums, sends the revision date it synced (a stale copy is refused: "out of date" → CONFIGURATION), and keeps the
  password history itself, also for replaced or removed hidden fields (`name: value`, as the Bitwarden apps do), so the CLI edit
  adds no history entries.
- **Found**: the connection's path (absolute), else `bw` / `bw.exe` / `bw.cmd` in PATH's absolute entries (never relative ones nor
  `node_modules/.bin`: `CliLookup`) and in npm's, Homebrew's, snap's, Chocolatey's, Scoop's and winget's locations; missing →
  CONFIGURATION with an install hint. `bw` runs in its own data directory, never the IDE's (possibly project) directory.
- **Observed**: `bw` 2026.11.1 refuses plain `http://` servers, even on loopback ("Insecure URL not allowed"), and raises an
  account's PBKDF2 iterations below 600,000 when it signs in (`POST /api/accounts/kdf`), which on some servers invalidates the
  session it just made (`--raw` then prints `undefined`; a second login works). Vaultwarden keeps the session since 1.38. The integration tests therefore run `bw` against a second
  Vaultwarden over HTTPS with a throwaway certificate (`NODE_EXTRA_CA_CERTS`, and the IDE's `CertificateManager` for prelogin)
  and register accounts at 600,000 iterations, except the consent test's (100,000: registered at 600,000, Vaultwarden's minimum
  since 1.38, then lowered in its database, `VaultwardenDatabase`).
- **Tests**: `FakeBw` (a POSIX shell script logging argv and which variables each call got) for `BitwardenCliPlatformTest`:
  nothing secret on any command line, the password only in the one process's environment under a random name, the data
  directory per connection, no other `BW_*` variable, 2FA (authenticator and email), API key, SSO, three password tries, the
  KDF consent (asked before the login or unlock, Cancel stops and logs out, agreed → signed in again, unreadable settings asked
  about), reads,
  writes on stdin (no history added), conflicts, a stale session, sign-out deleting the directory, a missing `bw`, error
  classification. `BitwardenCliIntegrationTest` with the real `bw`: password sign-in, reads and writes checked in the server's
  stored ciphers, the API key, authenticator 2FA, a wrong password, a 100,000-round account (Cancel leaves it unchanged; agreed →
  raised to 600,000 and signed in); skipped without `bw`.
- **Not verified**: `bw login --sso` (needs an identity provider), the email two-step code (needs SMTP), the official cloud.

### Dashboard

`<web vault>/#/vault?itemId=<id>` for an item and its values. The web vault is `vault.bitwarden.com` / `vault.bitwarden.eu`
for the clouds, the base URL otherwise.

### varlock

`@varlock/bitwarden-plugin` 2.0.3 has two parts: `@initBwp` + `bwp("item", field=…)` read the Password Manager vault through
`bw get item` and map to this provider; `@initBitwarden` + `bitwarden(secretId)` read **Bitwarden Secrets Manager** and map to
the `bws` provider (below). See *varlock compatibility mode* for both.

### Tests

- `BitwardenCryptoTest`: the Bitwarden SDK's published vectors for PBKDF2 and Argon2id master keys and master password hashes,
  stretching, KDF validation, the type 2 round trip, MAC and malformed-string refusal, type 0 / 1 / 7 / unknown refusal, a wrong
  password, RSA types 3 and 4 with the SDK's test key, TOTP (RFC 6238 vectors, `otpauth://`).
- `BitwardenGrammarTest`: parsing, formatting, nested names, IDs, `*` / `**`, malformed references, the tree's placements,
  aliases and ambiguity messages.
- `MockBitwarden`: a JDK HttpServer speaking the identity and API endpoints with real encryption (folders, collections,
  organizations, items with and without item keys), 2FA (authenticator, email, a choice of both), new-device OTP, the API key,
  SSO, short-lived tokens and revocation, revision dates and conflicts. `BitwardenPlatformTest` covers every sign-in, that the
  password array is zeroed, refresh and expiry, reads, launches from one sync, ambiguity, type 0 refusal, writes (fields kept
  verbatim, password history, item keys, organization items), move and copy, conflicts, *Read-only*, the dashboard link.
- `BitwardenIntegrationTest` against a pinned `vaultwarden/server` (`scripts/integration/start.sh`) registers throwaway
  accounts with keys the test generates, creates nested folders, an organization with nested collections, and items with and
  without item keys through the API, then signs in as a user (password; authenticator 2FA on a second account; the personal API
  key) and covers reads, launches, writes (checked with a fresh sync and the stored ciphers), a stale save refused, refresh and
  an invalid session, and a wrong master password.

### Known limits and unverified assumptions

- Verified against Vaultwarden 1.37.5 only. The official cloud's identity and API responses are assumed to match (Vaultwarden
  follows them) but weren't checked against a live bitwarden.com account. The cloud may ask unknown clients for a captcha,
  which isn't handled (the personal API key avoids it); a new-device code is handled.
- SSO and the email two-step code are tested against the mock only (they need an identity provider and SMTP).
- Not supported: WebAuthn / FIDO2, YubiKey OTP and Duo two-step login; trusted-device and Key Connector accounts; Bitwarden
  Send; card and identity built-ins (their custom fields work); attachments; creating folders or collections.
- Vaultwarden accepts a revision date up to one second older than the cipher's, so two saves within one second can both pass.
- The native client adds a replaced password to the password history; unlike the Bitwarden apps (and `bw`), it doesn't record
  replaced or removed hidden custom fields there.
- The whole vault is synced and held decrypted in memory while it is used, as the Bitwarden clients do.

## Fourth provider: Doppler

Chosen after 1Password because Doppler is popular with application teams that want hosted secrets per environment without
running a server, and has no JetBrains integration. Its model (projects, environments, configs of flat key/value secrets) is
close to Infisical's, so reading **and writing** fit the existing SPI with no core changes.

**Scope, first version:** reading and injecting, plus every write the tool window offers (create, edit with note, move between
configs, delete, new branch config). Doppler is SaaS only and can't be self-hosted, so there are **no integration tests against a
real server**: everything is tested against a mock of the API (below).

### Model mapping

| EnvBridge | Doppler |
|---|---|
| Project | A Doppler project (ID = slug = the project's name as the API takes it, `backend`) |
| Environment | A Doppler **config**: `dev`, `dev_personal`, `stg`, `prd`, branch configs such as `dev_feature`. Configs hold the secrets; Doppler's environments only group them. Shown as the config's name, branch configs as `dev_feature (branch of dev)` |
| Folder | None: a config is a flat list. `listFolders` is empty; any path other than `/` is NOT_FOUND ("Doppler has no folders") |
| Secret (key = value) | A secret of the config, with Doppler's **computed** value (Doppler references `${KEY}`, `${env.config.KEY}` resolved by the server); the comment is the secret's note |
| Organization (dashboard links) | The workplace (from `/v3/me`) |

`defaultEnvironment()` is `dev` (Doppler creates `dev`, `stg` and `prd` in every new project). Doppler adds `DOPPLER_PROJECT`,
`DOPPLER_CONFIG` and `DOPPLER_ENVIRONMENT` to every config; `listSecrets` leaves them out, so scope imports don't inject them
(they describe the binding, which the IDE already knows; `doppler run` sets them, EnvBridge deliberately doesn't). A reference to
one of them is therefore NOT_FOUND. Secrets whose value is restricted (`computed` null or `computedVisibility: restricted`) are
listed with `valueHidden`. Dynamic secrets are not requested (`include_dynamic_secrets=false`).

### References

The default path grammar with scheme `doppler`, without folders (`DopplerGrammar`, a thin wrapper around `PathGrammar`):

```
doppler://DB_PASSWORD                   DB_PASSWORD of the bound config
doppler://prd:DB_PASSWORD               DB_PASSWORD of config prd of the bound project
doppler://dev_personal:*                every secret of config dev_personal (scope import)
doppler://DB_PASSWORD?project=web&connection=<name>
```

A folder segment or `?path=` is refused at parse time ("Doppler has no folders: write doppler://[config:]KEY"); `**` is accepted
and means `*`. Config names (lowercase, digits, `_`) always fit the `config:` prefix form.

### API (v3, `https://api.doppler.com`, `Authorization: Bearer <token>`)

| Purpose | Call |
|---|---|
| Account, workplace, token type | `GET /v3/me` → `name`, `type`, `workplace {slug, name}`, `user {email}` |
| Projects | `GET /v3/projects?page&per_page=100` → `projects[] {slug, name}` (paged, ≤ 20 pages) |
| Configs of a project | `GET /v3/configs?project&page&per_page=100` → `configs[] {name, environment, root, locked}` |
| Secrets of a config | `GET /v3/configs/config/secrets?project&config&include_dynamic_secrets=false` → `secrets {KEY: {raw, computed, note, computedVisibility}}` |
| Create / change secrets | `POST /v3/configs/config/secrets?project&config` `{secrets: {KEY: VALUE}}` (project and config also in the body) |
| Delete a secret | The same call with the value null, `{secrets: {KEY: null}}`, as `doppler secrets delete` sends |
| Secret note | `POST /v3/projects/project/note?project` `{project, secret, note}` (a note belongs to the project, shared by its configs) |
| New branch config | `POST /v3/configs?project` `{environment, name}` |
| Browser sign-in | `GET /v3/auth/cli/generate/2?hostname&version&os&arch` (no token) → `{code, polling_code, auth_url}`; `POST /v3/auth/cli/authorize` `{code: polling_code}` every 2 s while it answers **409**, until `{token, name, dashboard_url}` (a 200 with `error` = failed) |
| Sign-out | `POST /v3/auth/cli/revoke` `{token}` (`/v3/auth/revoke` is for service account identity tokens) |

`DopplerHttp` uses the JDK HttpClient like `VaultHttp`: IDE proxy and certificates, no redirects, HTTP/1.1, 10 s / 30 s timeouts;
the token only ever goes in the `Authorization` header, the polling code only in a request body, and no body is logged. Errors:
401 → AUTH_REQUIRED, 403 → FORBIDDEN, 404 → NOT_FOUND, 429 → SERVER ("Doppler rate limited the request; retry in N s" from
`Retry-After`), other 4xx → CONFIGURATION, 5xx → SERVER, I/O → NETWORK. Doppler's `messages` are shown, joined and capped at 300
characters; a message about a locked config becomes CONFIGURATION "the config is locked in Doppler: …" whatever the status.

### Sign-in

| Method | Flow | Credentials |
|---|---|---|
| **Browser sign-in** (default) | The Doppler CLI's `doppler login` flow: `generate_2` with the computer's name (`EnvBridge (<host>)`, the token's name in the user's Doppler token list), open `auth_url` in the system browser, show "check that Doppler shows the code `<code>`, then approve" as the progress text, poll `authorize` every 2 s (or the server's `poll_interval`), stop on cancel, give up after 5 minutes. Pending = 409 / 202 / a success without a token / a 400 saying "pending"; any other 4xx = declined or expired (AUTH_REQUIRED) | The CLI token in `SLOT_SESSION` (PasswordSafe), revoked on sign-out (local copy forgotten first, so a failed revoke never keeps it) |
| **Token** | A pasted personal (`dp.pt.`), service account (`dp.sa.`) or service token (`dp.st.`), checked with `/v3/me` on *Sign In* | A secret option (PasswordSafe). Sign-out forgets it, never revokes it (the user's own) |

The session slot also caches what `/v3/me` said (workplace, token type, user), keyed to the token, so listings ask once. A
browser session Doppler refuses (401) is forgotten, so the UI offers to sign in again; there is nothing to refresh. The
`auth_url` is opened only if it is `https` (or loopback, for tests).

**Service tokens** are bound to one config and may not list projects. When `/v3/me` reports a service token (or, if it reports no
type, the token starts with `dp.st.`), or listing projects is FORBIDDEN, `listProjects` offers just the token's project with its
one config: from `/v3/me` if it names them, else from that config's own `DOPPLER_PROJECT` / `DOPPLER_CONFIG` (a secrets read
without `project` / `config`, which Doppler answers for the token's config). Projects whose configs a token may not list are
shown without configs.

### Writes

All writes go through `SecretsService` (so *Read-only* and the prod guard apply) and are explicit user actions.

- **Names** must match `[A-Z_][A-Z0-9_]*` (Doppler's rule: uppercase letters, digits, underscores); checked before any request,
  with a suggested name (`db-url` → `DB_URL`).
- **Create** reads the config first and refuses an existing key ("edit it instead"); **update** refuses a missing one (NOT_FOUND).
  Both send one `POST /v3/configs/config/secrets`. Doppler's `change_requests` form isn't used (it needs the same permission and
  adds nothing here). A key that the config only inherits counts as existing (the listing doesn't tell them apart).
- **Notes**: a non-empty comment on create, or a changed comment on update, sets the secret's note. The value is written first;
  if the note then fails, the error says the value was saved. Notes are per project, so editing one in `dev` changes it for every
  config.
- **Delete**: `DELETE …/secret`, one request per key; a missing key is NOT_FOUND.
- **Move** between configs (and projects): checks every key exists and is readable in the source and, without *overwrite*, is
  absent from the destination (else nothing happens); copies the **raw** values (so `${…}` references keep referring) in one
  request; carries notes over when the project changes; then deletes each key from the source. A key whose deletion fails stays in
  both configs and is reported in `MoveResult.notRemoved`: a failure never loses a secret.
- **New environment** creates a **branch config**. Doppler names a branch config after its environment (`dev_feature` in `dev`);
  the dialog's slug may use hyphens (`dev-feature`), which become underscores. The longest existing environment that prefixes the
  name is used; otherwise CONFIGURATION with the allowed prefixes. The dialog's display name isn't used (a config has only a name).
  New Doppler environments (as opposed to configs) are created in the dashboard.
- **Locked configs**, config inheritance and access rules are Doppler's to enforce; their refusals come back as CONFIGURATION or
  FORBIDDEN with Doppler's message. A read-only service token gets FORBIDDEN on writes.

### Project file

`readProjectFile` reads the Doppler CLI's repository file `doppler.yaml` (also `doppler.yml`), looked up in the project directory
and its parents, so the binding picks up the project and config that `doppler setup` would. `setup:` may be one `{project,
config}` or a list of them with a `path` (relative to the file); the entry whose path is the project directory wins, then one for
the file's own directory, then the first. SnakeYAML's `SafeConstructor`, files over 256 KB ignored. The user's
`~/.doppler/.doppler.yaml` (which holds the CLI's tokens and scoped settings) is never read.

### Dashboard

`https://dashboard.doppler.com/workplace/<workplace>/projects/<project>/configs/<config>`, the workplace from `/v3/me`; without it
the dashboard's start page. For another API address, `api.<domain>` becomes `dashboard.<domain>`.

### Tests

- `DopplerGrammarTest`: keys, `config:` prefixes, `*` / `**`, `?project=` / `?connection=` round trips, folders refused,
  building short references; `doppler.yaml` in both forms, nested directories, malformed files.
- `MockDoppler`: a JDK HttpServer with `/v3/me`, projects, configs (one project forbidden), secrets with computed `${KEY}`
  values and the `DOPPLER_*` metadata, writes, delete, notes, branch configs, the browser sign-in (409 until approved after N
  polls, or declined), revocation, service tokens bound to one config, locked configs, failing deletions and a 429 with
  `Retry-After`.
- `KeysIndexScopePlatformTest`: a keys index refresh reads `dev`, `stg` and `prd` (3 requests, against 5 before: also
  `dev_personal` and `dev` a second time), coverage of keys over the root configs, every config still offered for switching, a
  bound personal config indexed; the cache rule (a reload within the interval reuses listings even with the cache TTL at 0, a
  cleared cache reads fresh, a longer TTL lengthens the interval).
- `DopplerPlatformTest`: registration; listings with each token type (service token offered alone, without listing projects);
  the browser sign-in round trip (code in the progress text, polling code only in bodies, token only in the header, never in
  exceptions or `toString`, revoked on sign-out), declined, cancelled and timed-out sign-ins, a revoked session; error mapping
  (401, 403, 404, 429); create / update / note / delete; name validation; a locked config; *Read-only*; move with a partial
  failure, conflicts and a cross-project note; branch configs; launches through `LaunchSecretResolver` with a binding (bound
  config, `config:` prefix, `?project=`, scope import without metadata, fail closed, *Only use the bound project*); `doppler.yaml`.

### Known limits and unverified assumptions

docs.doppler.com could not be reached from the build environment. The endpoints above were **checked against the Doppler CLI's
source** (`DopplerHQ/cli`, `pkg/http/api.go`, `pkg/http/http.go`, `pkg/models/api.go`, `pkg/cmd/login.go`, `pkg/cmd/secrets.go`):
the browser sign-in (`GET …/generate/2`, `authorize` with the polling code, 409 = pending, `POST /v3/auth/cli/revoke`), the
`/v3/me` fields (`workplace {name, slug}`, `type`, `name`, `token_preview`, `slug`), projects (`id, name, description`), configs
(`name, environment, root, locked, inheritable`), secrets (`secrets {KEY: {raw, computed, rawVisibility, computedVisibility,
note}}`), deleting with a null value, notes and error bodies (`messages`). The mock follows that wire format. Still unverified:

- Whether `/v3/me` names a service token's project and config (the CLI's model has no such fields; the config's metadata secrets
  are used).
- The note endpoint's shape (`project` sent both as query parameter and in the body).
- That a service token may read secrets without `project` / `config` parameters (the CLI relies on this).
- That `workplace.slug` is what the dashboard's `/workplace/<…>` path takes.
- Branch config names with digits and underscores only (hyphens become underscores); Doppler may allow more.
- No retry on 429: the error says when to retry. Pagination stops at a short page (≤ 2 000 projects or configs).
- `ENVBRIDGE_ENVIRONMENT` (or `INFISICAL_ENVIRONMENT`) on a run configuration picks the config (the core's override variable); `DOPPLER_CONFIG` /
  `DOPPLER_PROJECT` / `DOPPLER_TOKEN` in the IDE's or run configuration's environment are not read.
- The keys index reads root configs and the bound config only (`root` from the configs listing; when Doppler omits it, a name
  without `_` counts as root). Keys that exist only in another branch or personal config aren't shown as "defined elsewhere".

## Fifth provider: AWS Secrets Manager

Chosen after Doppler because it is where most teams on AWS already keep application secrets, and JetBrains has no
integration that injects them into run configurations. It is the first provider whose API needs **request signing** (AWS
Signature Version 4) rather than a bearer token.

**Scope, first version:** reading and injecting, plus every write the tool window offers (create, edit, rename, move, copy,
delete a key, new environment). Integration tests run against **LocalStack** in Docker; no real AWS account was used.
Added since: per-connection name layouts, batched and version-checked reads (fewer billed requests), descriptions, tags,
rotation and *Rotate Now*, and an in-IDE IAM Identity Center sign-in (sections below).

**No AWS SDK.** The SDK for Java v2 would add several megabytes and dozens of transitive artifacts for five API calls. The
plugin signs requests itself (`AwsSigV4`, about 150 lines, unit-tested against the AWS SigV4 test suite) and speaks the JSON 1.1
protocol with the JDK HttpClient like the other providers.

### Model mapping

The usual way to keep application configuration in Secrets Manager is **one secret per application and environment holding a
JSON object of key/value pairs** (the console's "key/value" secret type), named `<app>/<env>`: `myapp/dev` →
`{"DB_PASSWORD": "…", "API_KEY": "…"}`. EnvBridge maps that convention directly:

| EnvBridge | AWS Secrets Manager |
|---|---|
| Connection | An AWS account (credentials) in one region (the endpoint `https://secretsmanager.<region>.amazonaws.com`) |
| Project | The **name prefix**: everything before the last `/` of a secret's name (`myapp` for `myapp/dev`, `team/myapp` for `team/myapp/dev`, `/prod` for `/prod/web`). Names without `/` belong to the project *(no prefix)* (ID `~`, a character AWS names can't contain) |
| Environment | The **last segment** of the name (`dev`, `stg`, `prod`). The secret *is* the environment: `myapp/dev` |
| Folder | None: `listFolders` is empty; any path other than `/` is NOT_FOUND |
| Secret (key = value) | A **top-level field of the secret's JSON object**. String values as they are; numbers, booleans, objects and arrays as their JSON text (as for Vault). A secret whose `SecretString` is not a JSON object (a **plain string**) is listed as a single key named after the name's last segment (`STRIPE_KEY` for `myapp/STRIPE_KEY`) |

Alternatives considered:

- **Project = the secret, environment = none** (like 1Password's single environment): simplest, but loses the environment
  switcher, the prod guard by environment name and `aws-sm://#KEY` references that follow the selected environment, which is
  what makes `<app>/<env>` naming useful in the IDE.
- **Project = first segment, environment = second, folders = the rest** (`myapp/dev/db` → folder `/db`): fits `app/env/component`
  names but not the equally common deeper prefixes (`team/myapp/dev`) and leaves single- and two-segment names awkward. "Last
  segment is the environment" works for any depth of prefix, and the name is always `project + "/" + environment`, so a
  reference written with the full name maps back without asking AWS.
- **One AWS secret per variable** (`myapp/dev/DB_PASSWORD`, plain strings): supported as a side effect (project `myapp/dev`,
  each variable an "environment" with one key), but not the primary model: every variable would be a separate API call and a
  separate secret billed monthly.
- **Environment-first names** (`prod/myapp`) and other schemes: handled by the per-connection *Name layout* (below).

### Name layout

The table above describes the default layout `{project}/{env}`. A connection's *Name layout* option (`nameLayout`) is a template
with the placeholders `{project}` and `{env}` for teams that name secrets differently (`AwsNameLayout`):

- Each placeholder exactly once; between them a non-empty literal separator (`{project}{env}` can't be split); literal text
  only of characters AWS allows in names (letters, digits, `/_+=.@-`), no `//`, not ending with `/`. Separators other than `/`
  are allowed (`{project}-{env}`, `{env}.{project}`). Leading and trailing literals are allowed (`acme/{env}/{project}`,
  `{project}/{env}/config`). The connection dialog validates the template (`AuthOption.validate`).
- Matching: the literals exactly; `{env}` is non-empty and never contains `/` (as in the default, and as `?env=` requires);
  `{project}` is non-empty and may span several `/` segments. Where a name could be split more than one way, `{project}` takes as
  much as it can and `{env}` as little: in `{project}/{env}` the environment is the last segment (today's rule), in
  `{env}/{project}` the first, in `{project}-{env}` the text after the last `-` (`my-app-dev` → `my-app` / `dev`). Implemented as
  an anchored regex with a greedy project and a lazy, slash-free environment.
- The default template keeps the original mapping exactly (`AwsSecretNames.split/join`), including *(no prefix)* for names without
  `/` and the `/`-prefixed names, so existing connections and references are unchanged. Other layouts have no *(no prefix)*
  project.
- Names that don't match are **not shown**. `listProjects` counts them, and the tool window shows "N secrets are not shown: their
  names don't follow the name layout …" under the connection (`SecretProvider.listingNote`).
- New secrets (new environments, keys moved or copied to a missing environment) are named by the template, and refused when the
  name wouldn't be read back as the same project and environment (`{project}-{env}` with environment `a-b`).
- ListSecrets' `name` filter is the template's fixed leading literal (`acme/`), combined with the *Secret name prefix* option:
  the longer one when one starts with the other; when they exclude each other, listing is CONFIGURATION.
- **References are layout-independent**: `aws-sm://myapp/dev#KEY` names project `myapp` and environment `dev` (split at the last
  `/` as before) and the client maps them to the secret's name through the layout (`dev/myapp` under `{env}/{project}`). The
  same reference therefore works for connections with different layouts (tested with both).

Names AWS allows but the mapping can't express are left out of listings and refused in references: a name ending with `/` or
containing `//`. Secrets scheduled for deletion are not listed (ListSecrets' default). **Binary secrets** (`SecretBinary`, base64 in
the JSON protocol) are read as their UTF-8 text when the bytes are valid UTF-8 (decoded strictly, nothing replaced; varlock
decodes them as UTF-8 too), then like a `SecretString` (a JSON object's fields are keys, anything else one plain key), from
`GetSecretValue` and `BatchGetSecretValue` alike. Bytes that aren't valid UTF-8 stay CONFIGURATION "holds a binary value
(SecretBinary), which EnvBridge doesn't read". Writes leave binary secrets alone: a write would store `SecretString`, so a write to
one is refused before anything is sent ("reads it as text but doesn't change it"; the invalid ones with the message above).

### References

Scheme `aws-sm` (`AwsGrammar`). The secret is named the way AWS users name it (`aws secretsmanager get-secret-value --secret-id
myapp/dev`), the key after `#`:

```
aws-sm://myapp/dev#DB_PASSWORD               key DB_PASSWORD of secret myapp/dev
aws-sm://team/myapp/prod#DB_PASSWORD         prefix team/myapp, environment prod
aws-sm://myapp/dev#*                         every key of myapp/dev (scope import; ** means the same)
aws-sm://#DB_PASSWORD                        key DB_PASSWORD of the bound secret (bound prefix + selected environment)
aws-sm://#DB_PASSWORD?env=prod               bound prefix, environment prod (?project=<prefix> names another prefix)
aws-sm://myapp/dev#DB_PASSWORD?connection=Work
aws-sm://myapp/dev#DB_PASSWORD?versionStage=AWSPREVIOUS   the version labelled AWSPREVIOUS (read only)
aws-sm://myapp/dev#DB_PASSWORD?versionId=<id>             one version by its ID (read only)
```

- The part before `#` is *project/environment* (split at the last `/`), which is the secret's name under the default layout; with
  another name layout it is mapped to the name through the layout (see *Name layout*).
- The full name pins prefix and environment; `aws-sm://#KEY` takes both from the binding, so it follows the environment picked
  in the status bar, like `doppler://KEY`. `build()` writes the short form only when the scope is the bound project *and*
  environment (as `PathGrammar` does), else the full name.
- `?env=` / `?project=` exist for references that name only one of the two, which the core produces when it rewrites
  references after a move (an omitted project stays omitted). A name can't be combined with them (it already says both);
  `?env=` can't contain `/`. A name without `/` can't be told apart from a one-segment short form, which is why the partial
  forms are parameters rather than path segments.
- A name is written raw when it uses only the characters AWS allows in names (letters, digits, `/_+=.@-`); anything else
  (managed secrets' `!`, a `#` or `?` in a key) is percent-encoded. Keys are encoded like other providers' segments; `%2A` is a
  key called `*`.
- Refused with a message: no `#` ("add #KEY, or #* for every key"), an empty key, whitespace, `*` inside the name, a name
  ending with `/` or containing `//`, unknown parameters. The query may follow the name or the key (as in `vault://`).
- **Pinned versions** (`?versionStage=<label>`, `?versionId=<id>`; `AwsVersion`): read with `GetSecretValue` `{SecretId,
  VersionStage}` or `{SecretId, VersionId}`. Both at once is a configuration error ("can't be combined") when the reference is
  parsed, so a launch fails closed naming the variable; `versionStage=AWSCURRENT` is the default and is dropped from the
  reference. The pin travels as `SecretReference.version` → `SecretScope.version` (the parameter as written,
  `versionStage=AWSPREVIOUS`); the scope is the cache key of `SecretsService`, so another version never answers for the current
  one. The client reads pinned scopes one by one (`BatchGetSecretValue` takes no version), never keeps them in `AwsMemory` and
  leaves them out of read-ahead. They only read: `SecretsService` and the client refuse every write, move, copy and rotation of a
  pinned scope before sending anything, `MovedReferences` leaves pinned references as they are (the older version keeps its
  keys) and `VarlockSecrets.call` doesn't turn them into `awsSecret()`. Editor hints treat them as unknown rather than missing
  (`EditorReferences.resolve`: the keys index lists current keys only), so no hint, gutter icon or missing-key warning. Pins
  work with scope imports (`#*?versionStage=AWSPREVIOUS`) and the short form.
- **No `?region=`**: a connection is one region; a secret in another region is reached through a connection for that region
  (`?connection=`). Cross-region references would need the client to sign for another endpoint with the same credentials,
  which the SPI's scope doesn't carry.

### API (JSON 1.1: `POST /`, `Content-Type: application/x-amz-json-1.1`, `X-Amz-Target: secretsmanager.<Action>`)

| Purpose | Action |
|---|---|
| Projects and environments | `ListSecrets` `{MaxResults: 100, NextToken, Filters: [{Key: "name", Values: [prefix]}]}` (the name prefix option and the layout's fixed start), paged, ≤ 100 pages (10 000 secrets; more is CONFIGURATION "set a name prefix"). Each entry's `Description`, `Tags`, `RotationEnabled`, `LastRotatedDate`, `NextRotationDate`, `LastChangedDate` and `SecretVersionsToStages` are kept (in memory) for comments, the tool window and change detection: no `DescribeSecret` per secret |
| Several environments' keys at once | `BatchGetSecretValue` `{SecretIdList: [≤ 20 names], NextToken}` → `SecretValues[]` (`Name`, `VersionId`, `SecretString`) and `Errors[]` (`SecretId`, `ErrorCode`, `Message`), see *Fewer requests* |
| Description of a secret | `UpdateSecret` `{SecretId, Description, ClientRequestToken}` without `SecretString`, so no new version (the token, which the SDKs always send, names a version only together with a value; LocalStack requires it); `DescribeSecret` to see whether a secret has one |
| Rotate now | `RotateSecret` `{SecretId, ClientRequestToken}` (the secret's stored rotation settings, `RotateImmediately` defaulting to true) |
| Keys of an environment | `GetSecretValue` `{SecretId: name}` → `SecretString` / `SecretBinary`, `VersionId`; a pinned reference adds `VersionStage` or `VersionId` |
| Create an environment, or the first key of a missing secret | `CreateSecret` `{Name, SecretString, ClientRequestToken}` (fails with `ResourceExistsException` if it exists: an atomic create) |
| Change keys | `PutSecretValue` + `UpdateSecretVersionStage`, see *Writes* |
| Sign-in check | `ListSecrets` `{MaxResults: 1}` |

Errors (`__type`, possibly prefixed `…#`, or `x-amzn-ErrorType`; message from `message` / `Message`, capped at 300 characters):
`UnrecognizedClientException`, `InvalidSignatureException`, `SignatureDoesNotMatch`, `ExpiredTokenException`,
`InvalidClientTokenId`, `IncompleteSignature`, `MissingAuthenticationToken` → AUTH_REQUIRED (with "check the system clock" for
an expired signature); `AccessDeniedException` and any 403 → FORBIDDEN; `DecryptionFailure` → FORBIDDEN ("can't decrypt with
its KMS key"); `ResourceNotFoundException` → NOT_FOUND; `ThrottlingException` / `TooManyRequestsException` / 429 → SERVER
("AWS throttled the request; retry in a moment"); other 4xx → CONFIGURATION; 5xx → SERVER; I/O → NETWORK (`NetworkErrors`).
AWS messages name secrets and ARNs, never values.

`AwsHttp` follows `DopplerHttp`: JDK HttpClient, IDE proxy and certificates, no redirects, HTTP/1.1, 10 s / 30 s timeouts,
user agent `EnvBridge-IntelliJ`. Credentials are used only to compute the `Authorization` header (the secret access key never
leaves the IDE; the session token goes in `X-Amz-Security-Token`). Nothing is put in URLs; bodies are not logged.

### Fewer requests

Secrets Manager bills API requests (per 10 000), so the client avoids repeated reads where that doesn't weaken freshness:

- **Launches** (`fresh`): `LaunchSecretResolver` hands every scope of the launch to `prefetch`; the AWS client reads them with
  `BatchGetSecretValue`, 20 names per request, and keeps the values in memory marked *read ahead*. Each read-ahead value serves
  **one** read within 15 seconds (the launch's own), so a launch reads N secrets in ⌈N/20⌉ requests and never gets a value read for
  another launch. Without a prefetch, fresh reads are single `GetSecretValue` calls, as before.
- **Browsing and the keys index** (not `fresh`): values are kept in memory (`AwsMemory`) with the `VersionId` they are. A read is
  answered from memory when the last listing (no older than the cache time, *Settings › Tools › EnvBridge*) shows the same
  `AWSCURRENT` version (from `SecretVersionsToStages`), or, for listings without version IDs, the same `LastChangedDate` as when the
  value was read. A secret that has to be read is read together with up to 19 other environments of the same project whose
  values are missing or out of date, in one `BatchGetSecretValue`. So the keys index (which lists projects, then reads each
  environment) costs one `ListSecrets` page per 100 secrets plus one batch per 20 *changed* environments, instead of one
  `GetSecretValue` per environment every refresh. `KeysIndex` itself is unchanged; this is all inside the AWS client.
- **Never persisted**: values live in memory only, at most 500 per connection, at most an hour old, and are dropped whenever
  `SecretsService.invalidate` runs (`SecretProvider.forget`: after every write, sign-in, sign-out, Refresh) and on sign-out. The
  listing (names, metadata, versions; no values) stays until the next listing or a global invalidate.
- **Fallback**: `BatchGetSecretValue` needs `secretsmanager:BatchGetSecretValue` **and** `GetSecretValue` on each secret (AWS's
  documented requirement). When the whole request is refused (AccessDenied, any other 4xx such as an endpoint that doesn't know
  the action, or HTTP 501), the client reads with `GetSecretValue` and doesn't try the batch for that connection for an hour
  (in memory). Throttling or 5xx fall back for that read only. Per-secret `Errors` are mapped like a single read's error
  (`ResourceNotFoundException` → NOT_FOUND, `AccessDeniedException` → FORBIDDEN, `DecryptionFailure` → FORBIDDEN, …) and affect
  only that secret.
- AWS's pricing page wasn't reachable from the build environment; EnvBridge assumes requests are billed per API call, as AWS
  documents for Secrets Manager. CloudTrail logs one `GetSecretValue` event per secret of a batch (AWS API reference).

IAM permissions: reading `ListSecrets`, `GetSecretValue`, `BatchGetSecretValue` (optional but recommended); writing
`PutSecretValue`, `UpdateSecretVersionStage`, `CreateSecret`; descriptions `UpdateSecret`, `DescribeSecret`; *Rotate Now*
`RotateSecret` (plus `lambda:InvokeFunction` on the rotation function, as AWS documents).

### Signing (`AwsSigV4`)

Signature Version 4 as specified in the AWS General Reference: canonical request (method, canonical URI, sorted query, sorted
lower-case headers with trimmed values, signed header list, hex SHA-256 of the body) → string to sign (`AWS4-HMAC-SHA256`,
`X-Amz-Date`, credential scope `<date>/<region>/secretsmanager/aws4_request`, hash of the canonical request) → signing key
(HMAC-SHA256 chain `AWS4<secret>` → date → region → service → `aws4_request`) → `Authorization: AWS4-HMAC-SHA256
Credential=…, SignedHeaders=…, Signature=…`. Signed headers: `content-type`, `host` (with the port when not the default),
`x-amz-date`, `x-amz-target` and, for temporary credentials, `x-amz-security-token`. The clock is injectable for tests.

Tests: the cases `get-vanilla`, `get-vanilla-query-order-key-case`, `get-vanilla-with-session-token`, `post-vanilla`,
`post-vanilla-query`, `post-header-key-sort` and `post-x-www-form-urlencoded` of the AWS SigV4 test suite (the copy in
`awslabs/aws-c-auth`, `tests/aws-signing-test-suite/v4`: canonical request, string to sign and signature each compared), plus
the mock server re-computing every request's signature with the same secret.

### Region and endpoint

The connection's address is the regional endpoint; the presets are the common regions (`us-east-1` … `sa-east-1`). The region is
the connection's *Region* option if set, else read from the host (`secretsmanager[-fips].<region>.amazonaws.com[.cn]`), else
CONFIGURATION "set the region". A custom address (LocalStack `http://localhost:4566`, a VPC endpoint
`https://vpce-….secretsmanager.<region>.vpce.amazonaws.com`) is allowed with the usual rule: `https://`, plain `http://` only
for loopback.

### Sign-in

| Method | Credentials | Where they live |
|---|---|---|
| **Access key** (default) | Access key ID, secret access key, optional session token | All three are secret options (PasswordSafe). The access key ID isn't secret by AWS's definition, but it identifies the account's user, so it isn't put in settings either. Sign-out forgets them (never deactivates the key: it is the user's own) |
| **AWS profile** | A profile of `~/.aws/credentials` / `~/.aws/config` (`AWS_SHARED_CREDENTIALS_FILE` / `AWS_CONFIG_FILE` honoured), name in the connection (default `default`) | Read **at use time**, never copied to PasswordSafe or settings. Static keys (`aws_access_key_id`, `aws_secret_access_key`, `aws_session_token`) are read from the files directly. Profiles that get credentials another way (`sso_session` / `sso_start_url`, `role_arn`, `credential_process`, `web_identity_token_file`) are handed to the AWS CLI: `aws configure export-credentials --profile <name> --format process` (AWS CLI v2.9+), whose stdout is the credential JSON. argv carries only the profile name; stdin is closed; stdout is never logged; temporary credentials are kept in memory until five minutes before they expire |
| **IAM Identity Center (SSO)** | SSO start URL, SSO region, account ID and role name (both optional: the only one is used, several are chosen at sign-in or with *Choose…* and saved) | Access token, refresh token and the OIDC client registration (client ID and secret, expiry) in the session slot (PasswordSafe), as one JSON entry; role credentials in memory only, until five minutes before they expire. See below |
| **Environment variables** | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` of the IDE process | Read at use time; nothing stored |

*Sign In* checks the credentials with `ListSecrets {MaxResults: 1}` and shows the access key ID shortened (`AKIA…WXYZ`) and the
region. Profile and environment connections store a "signed in" marker in the session slot (as the 1Password app method does),
so background features (the keys index) don't run the AWS CLI for a connection nobody signed in to; sign-out removes it and the
in-memory credentials. An `aws` CLI failure that says the SSO session expired or the token is invalid is AUTH_REQUIRED with "run
`aws sso login --profile <name>`"; a missing CLI is CONFIGURATION with an install hint. The CLI is found like `op`: PATH's absolute entries, then the
usual install locations; it runs in the user's home directory. Variables that would make it use other credentials (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
`AWS_SESSION_TOKEN`, `AWS_PROFILE`) are removed from its environment.

Setup links: the IAM console's *Security credentials* page (`https://console.aws.amazon.com/iam/home#/security_credentials`)
and the AWS docs on access keys and on named profiles / IAM Identity Center.

**IAM Identity Center (SSO) in the IDE** (`AwsSso`), without the AWS CLI, following what `aws sso login` does (the OAuth 2.0
device authorization grant):

1. `POST https://oidc.<sso region>.amazonaws.com/client/register` `{clientName: "EnvBridge-IntelliJ", clientType: "public",
   scopes: ["sso:account:access"]}` → `clientId`, `clientSecret`, `clientSecretExpiresAt` (the scope is what makes AWS issue refresh
   tokens, as the CLI's `sso_registration_scopes` default does).
2. `POST …/device_authorization` `{clientId, clientSecret, startUrl}` → `deviceCode`, `userCode`, `verificationUri(Complete)`,
   `expiresIn`, `interval`. The IDE opens `verificationUriComplete` (only an `https` address) with `SignInInteraction.openBrowser`
   and shows "check that AWS shows the code ABCD-EFGH, then allow access" through `interaction.status`, as the Doppler sign-in does.
3. `POST …/token` `{clientId, clientSecret, grantType: "urn:ietf:params:oauth:grant-type:device_code", deviceCode}` every
   `interval` seconds (default 5): `authorization_pending` → keep polling; `slow_down` → five seconds more; `expired_token` →
   AUTH_REQUIRED "the code expired"; `access_denied` → AUTH_REQUIRED; a passing network or 5xx error is tolerated a few times.
   Errors are read from the JSON `error` field or the exception name (`x-amzn-ErrorType` / `__type`).
4. Account and role (`AwsSsoAssignments`): the connection's options, else `GET
   https://portal.sso.<region>.amazonaws.com/assignment/accounts?max_result=100` / `…/assignment/roles?account_id=…&max_result=100`,
   every page followed with `next_token` (at most 50 pages; a repeated token stops): one → used without asking; several → the
   user picks (below); none → FORBIDDEN. Without a way to ask (`SignInInteraction.canChoose` false: tests, headless) several are
   a CONFIGURATION error listing them ("set the account ID in the connection's settings: 1234… (Dev), …").
5. `GET …/federation/credentials?account_id=…&role_name=…` with `x-amz-sso_bearer_token: <access token>` → `roleCredentials`
   (`accessKeyId`, `secretAccessKey`, `sessionToken`, `expiration` in epoch **milliseconds**), checked with `ListSecrets`
   `{MaxResults: 1}` before anything is stored.

**Choosing the account and role.** `SignInInteraction.choose(title, items, text, selected)` asks the user to pick one item:
the IDE's `IdeSignInInteraction` shows `ChooseItemDialog` (a modal list with a search field filtering the rows) on the EDT with
`invokeAndWait` in the progress indicator's modality, while the sign-in thread waits. Accounts show *name · ID · email*, then
the roles of the chosen account; the only account or role is taken without asking. Cancel → CANCELLED, nothing stored. A pick
made during *Sign In* is saved in the connection's options (`ssoAccountId`, `ssoRoleName`, plain settings: they aren't secret;
via `SecretsAppSettings.addOrUpdate` on the EDT), so later sign-ins don't ask; a single account/role taken automatically isn't
saved, so a second one added later is offered at the next sign-in. The connection dialog has a **Choose…** button next to the
account ID (`AuthMethod.chooser`, an `OptionChooser`): under a cancellable modal progress it runs `AwsSso.chooseForSettings` for
the connection as the fields describe it (new connections get their ID when the dialog opens): the stored access token is reused
when it belongs to the same start URL and region and is still good (renewed with the refresh token if needed; a 401 from the
portal falls back to signing in), else the device flow runs. It fills the two fields and saves nothing; cancelling the choice
leaves the fields unchanged. A device-flow session is **not stored** by the chooser: it comes back as
`OptionChoice.pendingSession`, kept by the dialog (memory only) and stored under the connection's ID by OK
(`ConnectionDialog.applySession`), and only if the settings saved are the ones it was made for (else the usual staleness rule
applies). Cancelling the dialog drops it, so an edited connection keeps exactly the session it had (even after a Choose… for a
changed start URL), and a new connection leaves nothing behind. When OK stored such a session, the connection is signed in:
the settings page skips its "Sign in now?" question (`ConnectionDialog.signedIn`). The one exception: renewing a still-valid
stored token for the same settings stores the renewed one right away, because the refresh may have spent the old refresh token.
The account ID and role name are `AuthOption.keepsSession`: changing only them keeps the stored session
(`ConnectionDialog.sessionStale` ignores them; a session a Choose… just used for the same settings is kept too). At use time
the options win over the account and role the session was made with, and the role credentials in memory are only reused for
the account and role the connection names now, so switching takes effect without signing in again. To switch later: *Choose…*
in the connection's settings, or clear both fields and sign in again (until then the session's account and role are used).

Afterwards, `keys()` uses the role credentials in memory until five minutes before they expire, then fetches new ones with the
stored token. The token is renewed with `CreateToken` `{grantType: "refresh_token", refreshToken, clientId, clientSecret}` when it
expires within 15 minutes (the CLI's window), or when the portal answers 401 (revoked early); a refused refresh (`invalid_grant`),
an expired client registration or a missing refresh token → AUTH_REQUIRED "sign in again". A Secrets Manager AUTH_REQUIRED drops
the role credentials and retries once. Sign-out calls `POST …/logout` with the token (best effort) and forgets the session and the
credentials. A changed start URL or SSO region makes the stored session unusable (the connection dialog drops sessions on any
option change but the account ID and role name anyway). None of these endpoints is SigV4-signed: the OIDC calls are unauthenticated JSON, the portal takes the bearer
header. Tokens never go into URLs (only account ID and role name do, which aren't secret), logs or messages.

The shapes were verified against botocore's service models (`botocore/data/sso-oidc/2019-06-10/service-2.json`,
`sso/2019-06-10/service-2.json`: operations, members, query and header names, error shapes) and the AWS CLI v2's
`SSOTokenFetcher` (registration with `scopes`, polling with `interval`, `slow_down` +5 s, `expired_token`, refresh-token grant) on
GitHub; the AWS documentation site wasn't reachable from the build environment. Tested against a mock only (`MockAwsSso`,
with paging) and a fake portal function (`AwsSsoAssignmentsTest`): LocalStack's community edition has no IAM Identity Center, so
there is no integration test. China regions use `amazonaws.com.cn`; other partitions (GovCloud is
`amazonaws.com` too) are untested.

Setup links for the method: the IAM Identity Center console (`https://console.aws.amazon.com/singlesignon/home`) and the IAM
Identity Center user guide (`https://docs.aws.amazon.com/singlesignon/latest/userguide/what-is.html`).

### Writes

All writes go through `SecretsService` (*Read-only* and the prod guard apply) and are explicit user actions. Every write is a
**read-modify-write of one secret's JSON object** with a real check-and-set:

1. `GetSecretValue` → the JSON object and its `VersionId` *V0* (the version that has `AWSCURRENT`).
2. Change the object (add / change / rename / remove keys; untouched keys keep their JSON types and order).
3. `PutSecretValue` `{SecretString, ClientRequestToken: <new UUID V1>, VersionStages: ["ENVBRIDGE_PENDING"]}`: a new version
   that is **not yet current** (readers still get *V0*).
4. `UpdateSecretVersionStage` `{VersionStage: "AWSCURRENT", MoveToVersionId: V1, RemoveFromVersionId: V0}`. AWS documents
   that this fails if `AWSCURRENT` is attached to another version than `RemoveFromVersionId`, so if anyone changed the secret
   after step 1, nothing becomes current and the user gets CONFIGURATION "the secret was changed meanwhile; refresh and try
   again". AWS moves `AWSPREVIOUS` to *V0* by itself.
5. `UpdateSecretVersionStage` `{VersionStage: "ENVBRIDGE_PENDING", RemoveFromVersionId: V1}`, best effort (also after a failed
   step 4), so no helper label stays behind; a version without labels is deprecated and removed by AWS.

What AWS offers was checked: `PutSecretValue` and `UpdateSecret` have no condition on the current version
(`ClientRequestToken` only makes a retry idempotent), so a plain `PutSecretValue` would silently overwrite a concurrent change.
The staging-label move is the same mechanism rotation functions use, and it costs one extra permission:
`secretsmanager:UpdateSecretVersionStage`. Without it, step 4 is FORBIDDEN and the message says so ("nothing changed; EnvBridge
needs secretsmanager:UpdateSecretVersionStage to write safely"); there is deliberately no fallback to an unchecked write. The
staging labels `AWSPENDING` (rotation's) are never touched. LocalStack implements the same check (verified by the integration
test that writes a version meanwhile).

| Operation | Behaviour |
|---|---|
| `createSecret(key, value)` | Adds the key to the environment's JSON object; refused (CONFIGURATION) if the key exists. If the secret doesn't exist (yet), `CreateSecret` with `{key: value}`. A plain-string secret is refused ("holds a plain string, not key/value JSON"): EnvBridge never converts a secret's format |
| `updateSecret(key, value, comment, newKey)` | Changes the value (as a JSON string; a value left as it was keeps its JSON type). With `newKey`: renamed in the same write, keeping its place; refused before writing if `newKey` exists. A plain-string secret's single key: its value is replaced (`PutSecretValue` of the plain string, with the same check-and-set); renaming it is refused (its name is the secret's) |
| `deleteSecret(key)` | Removes the key. The last key leaves `{}`. **The AWS secret itself is never deleted** (`DeleteSecret` is not used at all; even with a recovery window, deleting a secret other services may read is not an IDE's call). A plain-string secret's key: refused |
| `moveSecrets` | Within a connection (other environment or prefix): every key written to the destination in **one** check-and-set write (overwrite: as given; without it, any existing key refuses the whole move before anything is written), then the source re-read and the keys removed in **another**. A failed removal is reported per key in `MoveResult.notRemoved`, both copies kept. The destination secret is created if missing |
| `copySecrets` | One check-and-set write to the destination with the values as stored (JSON types kept); keys that exist there fail individually |
| `createEnvironment(projectId, name, slug)` | `CreateSecret` `<prefix>/<slug>` (named by the connection's name layout) with `{}` (Description = the dialog's name when it differs from the slug). The slug must be valid in an AWS name and contain no `/` |

Comments: Secrets Manager has no per-key comments. A secret's `Description` (from ListSecrets, no extra request) is the comment
of **all its keys**. *Edit Secret…* sends a changed comment as `UpdateSecret` `{Description}` without a value, which AWS documents
makes no new version (verified on LocalStack: the current `VersionId` stays); the dialog says it applies to the whole secret. A
comment given when creating a key becomes the description only when that creates the AWS secret or the secret has no description
yet (one `DescribeSecret`), so adding a key never overwrites a description others wrote. Moves and copies don't carry comments.
Key names are free-form JSON keys; only blank names and names with surrounding blanks are refused (`renameTarget`), since the New
Secret dialog already checks env-var style names.

**Rotation**: environments whose secret has `RotationEnabled` show "rotation on" and, as a tooltip, the last and next rotation
(with the description and tags). *Rotate Now…* (context menu of such an environment or its keys) asks for confirmation, then
again through the production guard for a production environment, honours *Read-only* (`SecretsService.rotateSecret`), and calls
`RotateSecret` with the secret's stored settings; a secret the last listing shows without rotation is refused before calling AWS.
The rotation itself runs in AWS (a Lambda or managed rotation). A rotation that finishes while EnvBridge writes the same secret
moves `AWSCURRENT`, so that write fails as "changed meanwhile, nothing was changed" (correct: the user refreshes and writes again
on top of the rotated value); EnvBridge never touches `AWSPENDING`.

### Dashboard

`https://<region>.console.aws.amazon.com/secretsmanager/secret?name=<url-encoded name>&region=<region>`, or the region's secret
list (`…/secretsmanager/listsecrets?region=<region>`) without a scope. Only for `amazonaws.com` endpoints; LocalStack and other
custom addresses get none.

### Tests

- `AwsSigV4Test`: the test-suite vectors above (canonical request, string to sign, signature), the signing key derivation.
- `AwsGrammarTest`: full names with any prefix depth, leading `/`, `#*` / `#**`, the short `#KEY` form, percent-encoding of
  names and keys, `?connection=` before and after the key, round trips, `build()` with and without a binding, and every
  malformed form with its message; name ↔ project/environment mapping; `?versionStage=` / `?versionId=` (round trips, the
  scope carrying them, `AWSCURRENT` dropped, both at once and empty values refused); strict UTF-8 decoding of binary values.
- `AwsNameLayoutTest`: the default layout equals the original mapping; environment-first, fixed-start, suffixed and `-`/`.`
  separated layouts; the "shortest environment" rule; creation refusing names that wouldn't read back; every invalid template with
  its reason; the server-side prefix combined with the name prefix option.
- `AwsFeaturesPlatformTest` (mocks): listing, reading, writing and creating under `{env}/{project}`; the fixed start as the
  ListSecrets filter, the hidden-names note, a clash with the name prefix; the same references under both layouts; a launch reading
  its secrets in one batch (and a missing one failing closed), read-ahead values never serving a second launch, the
  AccessDenied fallback remembered for an hour, per-secret batch errors, browsing re-reading only changed versions (by version ID
  and by `LastChangedDate`), the keys index from one batch; descriptions as comments, the description edit without a new version,
  descriptions from new keys; rotation info, *Rotate Now* only with rotation on and not when read-only, a rotation during a write
  refused as "changed meanwhile"; the IAM Identity Center device flow (slow_down, pending, the code shown, the URL opened, tokens
  only in PasswordSafe, never in URLs), pinned versions (a launch with `AWSPREVIOUS`, a version ID and the current value: current
  secrets batched, each pin its own `GetSecretValue`; browsing caches and `AwsMemory` keeping versions apart; an unknown label;
  both pins refused; every write to a pinned scope refused with nothing sent; the editor treating pins as unknown), binary
  secrets (valid UTF-8 JSON and plain text read, also batched; invalid UTF-8 refused; writes refused; JSON `null` marked),
  account/role picking, several accounts and roles chosen at sign-in across pages and
  remembered in the settings (no token there), cancelling the choice, *Choose…* reusing the stored token or signing in (its
  session stored only on OK; Cancel after a Choose… for a changed start URL keeps the old session working), a
  switched account/role used with the same session, denied and expired codes, role credentials re-fetched, the token
  renewed with the refresh token, AUTH_REQUIRED when that fails, sign-out with logout; option validation.
- `MockAwsSecretsManager`: a JDK HttpServer speaking JSON 1.1. It **verifies each request's SigV4 signature** with the known
  secret (and rejects a wrong one with `InvalidSignatureException`, an unknown key with `UnrecognizedClientException`), checks
  the credential scope's region and service, and implements `ListSecrets` (pages, name filter), `GetSecretValue` (also by
  `VersionStage` / `VersionId`),
  `CreateSecret`, `PutSecretValue` and `UpdateSecretVersionStage` (with AWS's `RemoveFromVersionId` check); `DeleteSecret` is
  answered with an error and asserted never to be called. It can deny actions per secret (`AccessDeniedException`), throttle,
  and change a secret "meanwhile".
- `AwsPlatformTest`: registration, presets and setup links; listing prefixes / environments / keys (JSON types, plain strings,
  binary refused, *(no prefix)*), pagination, the name-prefix option; each sign-in method (access key with and without session
  token, profile with static keys, profile through a fake `aws` CLI printing `export-credentials` JSON, environment variables);
  values never in URLs, `toString` or exception messages; error mapping (403 AccessDenied, ResourceNotFound, throttling, wrong
  key); writes (create, update, rename, delete, move, copy, new environment, conflicts refused before writing, the check-and-set
  refusing a concurrent change with nothing changed, the helper label removed); *Read-only*; launches resolving `aws-sm://`
  references (full names, short form following the bound environment, scope import, fail closed, *Only use the bound project*).
- `AwsIntegrationTest` against LocalStack (`scripts/integration/start.sh` starts `localstack/localstack:4.14.0` with only
  Secrets Manager; `setup.sh` seeds `envbridge-it/dev` with a description and tags, `envbridge-it/prod`, a plain string and the
  environment-first `dev/envbridge-it-ef`, `prod/envbridge-it-ef`): listing, reading, launches, writes including the
  check-and-set against a real implementation of `UpdateSecretVersionStage`; the `{env}/{project}` layout (listing, a reference
  resolving under it, creating); `BatchGetSecretValue` (LocalStack 4.14 implements it, including per-secret `Errors`; the
  AccessDenied fallback is mock-only because LocalStack doesn't enforce IAM); descriptions and tags from ListSecrets, the
  description edit keeping the current version; `RotateSecret` refused (LocalStack needs a rotation Lambda, so a real rotation
  isn't tested); references pinned with `versionStage=AWSPREVIOUS` and `versionId=` (an unknown label, both at once, writes
  refused); binary secrets created with `SecretBinary` (valid UTF-8 read, also through `BatchGetSecretValue`; invalid UTF-8
  refused; writes refused).
- `MockAwsSso`: the `sso-oidc` and portal endpoints (device code and refresh-token grants, OAuth errors, bearer header, logout).

### Known limits and unverified assumptions

- **Not tested against a real AWS account.** The JSON shapes, error names and the staging-label check follow the AWS API
  reference as remembered and LocalStack 4.14's behaviour. Real AWS error messages for the failed staging move may differ from
  LocalStack's ("Version stage AWSCURRENT not found in version …"); any `InvalidParameterException` from step 4 is treated as a
  concurrent change.
- SSO / assume-role profiles depend on the AWS CLI v2 (`export-credentials`, 2.9+); that path is tested with a fake CLI only.
- The in-IDE IAM Identity Center sign-in is tested against a mock only (shapes from botocore and the AWS CLI source); no real
  Identity Center instance was used. Whether every region issues refresh tokens for the `sso:account:access` scope wasn't checked;
  without one, the user signs in again when the access token expires (typically after 8 hours, set by the administrator).
  `credential_process` is not run by EnvBridge directly (the CLI runs it).
- No cross-region references; one connection per region. Pinned versions (`?versionStage=` / `?versionId=`) only read, one
  `GetSecretValue` each (not batched); the tool window, hover values and the keys index show the current version only. Binary
  secrets are read only when valid UTF-8 and never written.
- The keys index (completion) re-reads the bound project's environments every 10 minutes; with the version check and batches
  that is one `ListSecrets` page per 100 secrets and one `BatchGetSecretValue` per 20 changed environments (one `GetSecretValue`
  per changed environment where the batch is denied). The `LastChangedDate` fallback has second resolution on AWS; the version ID
  check, used whenever ListSecrets returns `SecretVersionsToStages`, has none of that limit.
- Listings are capped at 10 000 secrets per connection; use the name prefix option for larger accounts.
- Secrets replicated to other regions are read from the connection's region only; replica-region writes are refused by AWS
  and come back as CONFIGURATION with AWS's message.

## Seventh provider: Bitwarden Secrets Manager

Bitwarden Secrets Manager is Bitwarden's product for application secrets: an organization's secrets, grouped in projects, read
by **machine accounts** with **access tokens**. It shares Bitwarden's servers, encryption format and web app with the password
vault, but not its data model, its sign-in or its API, so it is its own provider (`bws/`: `BwsProvider`, `BwsClient`,
`BwsAccessToken`, `BwsGrammar`), reusing the vault provider's HTTP client (`BitwardenApi`), URLs (`BitwardenUrls`) and
cryptography (`BitwardenCrypto`, `SymmetricKey`). Like the SDK (`bitwarden-sm`, which `bws` and the official integrations use),
it decrypts in the IDE.

**Scope:** reading, injecting and writing at parity with the other providers; varlock's `bitwarden(id)`.

### Model mapping

| EnvBridge | Secrets Manager |
|---|---|
| Connection | A machine account (its access token) on the US cloud, the EU cloud or a self-hosted server; the token names the organization |
| Project | A project, by ID (`slug` = ID); its name for display and references. Secrets given to the machine account without a project: pseudo-project `-` (*(no project)*), read-only for creation |
| Environment | None in Secrets Manager: one, `default` (`BwsProvider.ENVIRONMENT`, `switchesEnvironments = false`) |
| Folder | None: always `/` |
| Secret (key = value) | A secret: key, value, note (the comment). Keys are unique per project only by convention |

**Why one environment per project.** Secrets Manager has no environments, and projects are both its grouping and its access
unit: a machine account is granted projects. Teams that separate environments do it with projects (`Backend prod`,
`Backend dev`) and a machine account per deployment. Mapping projects to environments of one EnvBridge project was considered and
rejected: no project relation says which projects belong together, a naming convention would be guessed, and the bound "project"
would then span projects a machine account may partly not read. So a project is a project; binding picks the one a developer
works with, and other projects are named in the reference (`bws://Backend dev/KEY`), which *only the bound project* restricts as
for other providers. The environment switcher is hidden (`switchesEnvironments = false`).

**Duplicate keys.** Secrets Manager allows two secrets with the same key in a project. Reads take the oldest (`creationDate`),
the tool window's listing note names the duplicates (`listingNote`), and writes to such a key fail with CONFIGURATION, naming the
secrets' IDs, since EnvBridge can't tell which one is meant.

### References: `bws://`

`bws://KEY` (the bound project), `bws://<project>/KEY`, `bws://<project>/*` and `bws://*` (scope imports; `**` is the same as `*`),
`?connection=`. At most two segments, since there are no folders; a `/`, a leading or trailing space, `%`, `?`, `#` or `*` alone in
a key or project name is percent-encoded (`BwsGrammar.encode`; inner spaces stay, `allowsSpaces`). Projects are an ID or a name:
an ID first, then the exact name, then the name ignoring case when that names one (`namesIgnoreCase`); several matches are a
CONFIGURATION error listing names and IDs. Completion offers projects by name (by ID when the name needs encoding), then keys.

**Why its own scheme.** `bw://` belongs to the password vault and means `container/…/item/field`; Secrets Manager's
`project/key` would be ambiguous inside it (is `bw://Backend/DB_PASSWORD` item *Backend*'s custom field or project *Backend*'s
secret?) and would tie two unrelated sign-ins to one connection type. `bws` is the name of Bitwarden's own Secrets Manager CLI,
so it reads as what it is, and it keeps every scheme one provider.

### Protocol (from the SDK: `bitwarden-core` / `bitwarden-crypto` / `bitwarden-sm` 4.0.0 and `bitwarden-api-api` 4.0.0)

- **Access token** `0.<access token ID>.<client secret>:<encryption key>` (`BwsAccessToken`, as `AccessToken::from_str`):
  version `0`, the ID a UUID, the encryption key 16 bytes of base64 (padding optional). Errors never repeat the token. The
  connection dialog validates the format (`AuthOption.validate`).
- **Token key**: `derive_shareable_key(encryption key, "accesstoken", "sm-access-token")`: PRK = HMAC-SHA256 keyed with
  `bitwarden-accesstoken` over the 16 bytes, then HKDF-Expand(PRK, info, 64) = encryption key (32) ‖ MAC key (32).
- **Login**: `POST <identity>/connect/token`, form `scope=api.secrets`, `client_id=<ID>`, `client_secret`,
  `grant_type=client_credentials`. The answer has `access_token` (a JWT whose `organization` claim is the organization's ID),
  `expires_in` and `encrypted_payload`, a type 2 EncString under the token key whose plaintext is `{"encryptionKey": "<base64 of
  the 64-byte organization key>"}`. There is no refresh token: renewal repeats the login. 400 / 401 mean a revoked, expired or
  wrong token (AUTH_REQUIRED).
- **Reads**: `GET /organizations/{org}/projects` (`data[]` with encrypted `name`) and `GET /organizations/{org}/secrets/sync`
  (`{hasChanges, secrets: {data: [{id, key, value, note, creationDate, projects: [{id}]}]}}`, every secret the machine account
  can read, values included); later syncs pass `lastSyncedDate` and an answer with `hasChanges = false` keeps what was read.
  Every EncString is MAC-checked (constant time) before decryption; type 0 and unknown types are refused (`BitwardenCrypto`).
  A secret or project name that can't be decrypted is left out (or shown by ID) and named in the listing note.
- **Writes**: `POST /organizations/{org}/secrets` `{key, value, note, projectIds}`; `PUT /secrets/{id}` with the same plus
  `valueChanged`; `POST /secrets/delete` with a JSON array of IDs, answered per ID (`data[{id, error}]`; an error fails the
  delete with its message). Key, value and note are always type 2 under the organization key; key and note are trimmed, as the
  SDK does. Limits checked before sending: key 1–500 characters, value 1–25,000.
- **Addresses**: US cloud `identity.bitwarden.com` / `api.bitwarden.com`, EU `identity.bitwarden.eu` / `api.bitwarden.eu`,
  self-hosted `<base>/identity` / `<base>/api` (`BitwardenUrls.of`); the *Identity URL* / *API URL* options override either
  (`BwsAuthMethods.urls`). They follow the base URL's rule (`SecretConnection.normalizeBaseUrl`: `https://`, plain `http://` only
  for loopback), checked in the connection dialog and again before every request (`BitwardenApi.send`), so an address saved
  before the rule sends nothing, not even the access token's client secret.

### Sign-in and session

One method, `access-token`. The access token is the connection's secret option (`CredentialVault` slot `option.accessToken`),
never in settings XML, logs, URLs, argv or messages. After a login the session (`SLOT_SESSION`, a `TokenSet`) holds the JWT, its
expiry, a display label with the token's ID prefix and the organization's ID, and the decrypted organization key (base64), so a
restarted IDE reads without logging in again. A request with an expired session logs in first; a 401 logs in again once and
retries. Sign In forgets the cached sync and logs in now. **Sign Out removes the session and the access token**, like Doppler's
token method. The auth method's description says all this (`auth.bws.token.description`).

### Fewer requests

Clients are created per operation, so the last sync is kept per connection in `BwsMemory` (decrypted, in memory only):
a launch reuses it for 10 seconds (`REUSE_MS`), browsing and the keys index for 10 minutes (`BROWSE_MS`); after that a fresh read
asks `secrets/sync?lastSyncedDate=` and keeps the state when nothing changed. One sync serves every project. Writes forget it.

### Writes

| Action | Request |
|---|---|
| New secret | `POST` with the project; refused in *(no project)* (a machine account creates in a project), for a key the project has, and for an empty value |
| Edit | `PUT` with the new value, the note (the comment; unchanged when not given) and a new key when renamed (refused when the project has that key); `valueChanged` as the SDK sends it |
| Delete | `POST /secrets/delete` with the one ID |
| Move | `PUT` with the destination project: the secret keeps its ID, value and note. A destination key needs *Overwrite*, which deletes the destination's secret after the move. Copy uses the default (create at the destination) |

A machine account with read-only access gets Bitwarden's refusal (shown as is).

### Dashboard

`<web app>/#/sm/<organization>/projects/<project>/secrets` (the organization from the stored session; `#/sm` before the first
sign-in). The path follows the web app's routes; it wasn't checked against a live account.

### Tests

- `BwsTest`: the SDK's vectors for `derive_shareable_key` (with and without info), the access token (ID, secret, derived key,
  optional padding; version 1, a missing key, a missing version, a bad ID, a short key and non-base64 refused without repeating the
  token), the SDK's login `encrypted_payload` and its encrypted secret (key, value and note "TEST"), a tampered MAC; the grammar.
- `MockBws`: a self-hosted layout speaking the login, projects, sync (with `lastSyncedDate`), create, update and delete, with
  real encryption. Its organization, key and one secret are the SDK's test vector, served as recorded. `BwsPlatformTest`:
  registration and URLs, sign-in with the SDK's token (nothing of the token's key sent, the session without the access token),
  projects and secrets decrypted (the SDK's secret in *(no project)*), projects by ID / name / case, a generated token, missing,
  refused and malformed tokens, Sign Out, re-login on a 401 and on expiry, sync reuse and `lastSyncedDate`, writes encrypted as
  type 2, refusals before any request, read-only projects, move with and without overwrite, duplicate keys, the dashboard link,
  launches.
- `VarlockBwsPlatformTest` and `VarlockTest` for `bitwarden()`; `VarlockEditorPlatformTest` for the plugin's editor support.
- `BitwardenSecretsManagerIntegrationTest` (opt-in, `OptionalAccountTests`): with `ENVBRIDGE_IT_BWS_ACCESS_TOKEN` and
  `ENVBRIDGE_IT_BWS_PROJECT` (optionally `ENVBRIDGE_IT_BWS_SERVER_URL`, `…_API_URL`, `…_IDENTITY_URL`) it lists the project and
  creates, reads, renames, resolves (also by ID) and deletes a secret on a real account; it skips otherwise.

### Known limits and unverified assumptions

- Checked against the SDK's sources and test vectors and a mock, not a live Bitwarden account (the opt-in test exists for that).
  Vaultwarden doesn't implement Secrets Manager.
- The sync endpoint's `hasChanges = false` answer is assumed to carry no secrets (the SDK treats it so).
- Secrets in several projects (the API allows a list) are shown in the first; a move sets one project.
- Creating or deleting projects, and machine-account management, aren't supported.

## Eighth provider: Cloudflare (Secrets Store and Workers secrets)

Cloudflare keeps secrets in two places: the account's **Secrets Store** (account-level secrets, bound into Workers, AI Gateway
and other services by `secrets_store_secrets` bindings) and **Workers secrets** (`secret_text` bindings of one Worker script,
what `wrangler secret put` writes). Unlike every other provider, Cloudflare is **write-only**: its API says which secrets exist
(Secrets Store: name, ID, scopes, comment, status, created and modified; Workers: name and type) and accepts new values, but
**never returns a value**. Values only reach a Worker at runtime, through its bindings (`await env.MY_SECRET.get()` for a store
secret, `env.MY_SECRET` for a Workers secret). So EnvBridge treats Cloudflare as a place secrets are **pushed to and listed
from**, never read from.

### The plan (five PRs, all done)

1. **Provider and tool window** (this PR, done): an API-token connection; accounts, stores, Workers and secret names in the
   tool window; New / Edit (set a value) / Delete, scopes and comments of store secrets; resolution skips Cloudflare.
2. **Sync to Cloudflare…** (done, see "Sync to Cloudflare" below): push secrets from any value-reading provider (or a `.env`
   file) into a Secrets Store or a Worker's secrets, with a diff dialog by name (*add*, *overwrite* unticked, *only in Cloudflare*
   unticked and confirmed before deleting). Values are read fresh from the source and go only into request bodies. This is also
   where copying *into* Cloudflare from another provider lands (*Paste* onto a Cloudflare store or Worker opens the dialog).
3. **Wrangler editor support** (done, see "Wrangler files" below): in `wrangler.toml` / `wrangler.json(c)`, completion of
   `store_id` and `secret_name` in `secrets_store_secrets` bindings and of `secrets.required` names; an inspection for a binding
   whose secret doesn't exist in the store, an unknown store ID and a required secret the Worker doesn't have, with quick-fixes
   *Create secret in Cloudflare…* (the New Secret dialog prefilled) and *Sync to Cloudflare…* (PR 2's dialog); navigation to the
   tool window and a gutter icon on the Worker's `name`. No per-project Cloudflare connection: every Cloudflare connection is
   used, narrowed by the file's `account_id`.
4. **Local dev bridge** (done, see "Local dev bridge" below): `wrangler dev` / `wrangler pages dev` and Vite with
   `@cloudflare/vite-plugin` launched from a run configuration get secret-manager values through their process environment (no
   file); *Fill .dev.vars from Secret Manager…* writes references into `.env.<env>` (preferred) or plain values into
   `.dev.vars.<env>` (owner-only, `.gitignore` offered); *Seed Local Secrets Store…* runs the project's own
   `wrangler secrets-store secret create` (local, value on stdin); an inspection for `secrets.required` names a `.dev.vars` file
   lacks.
5. **`wrangler login` method** (done, see "Sign-in: Wrangler login" below): a second auth method that gets a token from
   `wrangler auth token --json` (the Wrangler CLI's OAuth session; argv names no secret, stdout parsed in memory, never logged),
   implementing `CloudflareCredentials` so the client doesn't change. The token is kept in memory for a few minutes and fetched
   again when Cloudflare refuses it; never stored.

### Model mapping

| EnvBridge | Cloudflare |
|---|---|
| Connection | An API token (and optionally one account ID) against `https://api.cloudflare.com/client/v4` |
| Project | An account (ID = account ID, name = account name) |
| Environment | A Secrets Store, slug `store:<store ID>` (*Secrets Store &lt;name&gt;*), or a Worker script, slug `worker:<script>` (*Worker &lt;script&gt;*) |
| Folder | None |
| Secret | A store secret or a Worker's secret binding: the name is the key, **the value is always hidden and empty** (`valueHidden`); a store secret's comment is the comment, its scopes are tags (`#workers`, none: inherits the store's), status and dates go into the description; a Worker's `secret_key` binding is tagged `#secret_key` |

`switchesEnvironments = false` (stores and Workers are account structure). `SecretProvider.readsValues = false`, a new SPI flag
(default true) with these effects, all generic so a later write-only provider gets them too:

- **Resolution skips it.** `LaunchSecretResolver.plan` passes the write-only schemes to `EnvResolution.plan`, which puts any
  variable whose value starts with such a scheme (even a malformed one) into `Plan.skipped` instead of `references`. Skipped
  variables are **not passed on** (not even as the literal reference text), nothing is fetched, and the result gets one warning
  per variable: "`NAME`: values can't be read from Cloudflare (it only stores them); left out". Run configurations, `.env` files,
  terminals, the run configuration preview and data sources all go through this one plan, so all skip the same way. varlock has
  no Cloudflare function, so nothing reaches it.
- **No binding.** The *This Project* connection list leaves write-only connections out, and `SecretBindingService.boundProvider`
  never returns one (even from stale settings), so the keys index, completion, terminals' default scope import, *Extract Value to
  Secret Manager…* and *Move File to Secret Manager…* never target Cloudflare (those would replace local values with references
  that can't be read back).
- **No moves or copies out.** The tool window disables Cut / Copy on write-only secrets; `CloudflareClient.moveSecrets` /
  `copySecrets` refuse with CONFIGURATION anyway (there is no value to move). Copies *into* Cloudflare go through *Sync to
  Cloudflare…* (below).
- **Edit sets a value.** *Edit Secret…* is enabled for hidden values of a write-only provider; the dialog says the value is never
  shown and that an empty field keeps it (store secrets: the comment and scopes change alone; Workers secrets: a value is
  required, they have no comment).

### References: `cloudflare://`

```
cloudflare://store/<store>/<NAME>      a Secrets Store secret (the store by ID or name)
cloudflare://worker/<script>/<NAME>    a Worker's secret
cloudflare://store/<store>/*           every secret of a store (also skipped)
...?account=<account ID>&connection=<name>
```

They exist for *Copy Reference* and PR 3, and **never resolve to a value**. One scheme for both kinds because a provider has one
scheme (`cfss://` / `cfw://` were considered; two schemes would mean two providers and two connections with one token).
`boundReference` is null (nothing is bound) and the grammar offers no completion inside references (PR 3 completes names where
Wrangler uses them).

### API (v4, `Authorization: Bearer <token>`)

Every answer is the envelope `{success, errors: [{code, message}], messages, result, result_info}`; a non-2xx status *or*
`success: false` is a failure. Checked against the official TypeScript SDK `cloudflare` 7.5.0 (npm), which is generated from
Cloudflare's OpenAPI spec, and against the Secrets Store docs pages (developers.cloudflare.com/secrets-store/manage-secrets/how-to/,
…/access-control/, …/integrations/workers/); the API reference pages under developers.cloudflare.com/api/ couldn't be fetched
from the build environment.

| Purpose | Call |
|---|---|
| Check a user-owned token | `GET /user/tokens/verify` → `result {id, status: active|disabled|expired, expires_on}` |
| Check an account-owned token | `GET /accounts/{account_id}/tokens/verify` (tried when the user check fails and an account ID is set) |
| Accounts | `GET /accounts?page&per_page` → `result[] {id, name}` |
| Stores | `GET /accounts/{a}/secrets_store/stores?page&per_page` → `result[] {id, name, created, modified}` |
| Store secrets | `GET /accounts/{a}/secrets_store/stores/{s}/secrets?page&per_page` → `result[] {id, name, comment, scopes (null: the store's), status, store_id, created, modified}` |
| Create | `POST …/stores/{s}/secrets` with a **list** `[{name, value, comment?, scopes?}]` (omitting `scopes` inherits the store's) |
| Change | `PATCH …/secrets/{id}` `{value?, comment?, scopes? (null: inherit again)}` |
| Rename (no such call) | `POST …/secrets/{id}/duplicate` `{name, comment, scopes}` keeps the value, then `DELETE` the old one |
| Delete | `DELETE …/secrets/{id}` |
| Worker scripts | `GET /accounts/{a}/workers/scripts` → `result[] {id (= the script name), modified_on}` (not paginated) |
| Worker secrets | `GET /accounts/{a}/workers/scripts/{name}/secrets` → `result[] {name, type: secret_text|secret_key}` |
| Put a Worker secret | `PUT …/scripts/{name}/secrets` `{name, text, type: "secret_text"}` (deploys a new version of the Worker) |
| Delete a Worker secret | `DELETE …/scripts/{name}/secrets/{secret}` (`?url_encoded=true` when the name had to be percent-encoded) |
| Bulk Worker secrets (sync) | `PATCH …/scripts/{name}/secrets-bulk` `{secrets: {NAME: {name, text, type: "secret_text"} | null}}`: a JSON merge patch (null deletes, absent stays), one new Worker version; sent in chunks of 100 (a limit the SDK doesn't state; kept as a safe size) |

**Pagination**: `page` / `per_page` (50); pages are read until one is empty or shorter than `result_info.per_page`, or
`result_info.total_pages` is reached, at most 40 pages. **Errors**: 401 → AUTH_REQUIRED, 403 → FORBIDDEN (with the permissions
needed), 404 → NOT_FOUND, 429 → SERVER (with `Retry-After`), other 3xx/4xx → CONFIGURATION, 5xx and `success: false` → SERVER. Only
`errors[].message (code)` is shown, capped at 300 characters, with every value sent in that request masked out (in case an error
ever echoes it); no body is logged. `CloudflareHttp` is the JDK HttpClient set up like `DopplerHttp` (IDE proxy and certificates,
no redirects, HTTP/1.1, 10 s / 30 s).

### Sign-in

Two methods. `api-token`: the token is the connection's secret option (`CredentialVault` slot `option.apiToken`, PasswordSafe),
entered in the connection dialog's password field, never in settings XML, URLs, argv or logs. *Account ID* is optional (only that
account; required for an account-owned token, which is verified under it). Sign In verifies the token (status must be `active`)
and that it sees at least one account; the account text is "API token `<id prefix>`… (*account* or N accounts)". Sign Out forgets
the token (it isn't revoked: it is the user's). Permissions, shown in the method's description and the error of every 403:
**Account › Secrets Store Read** and **Account › Workers Scripts Read** to list, **Edit** on each to write. A token missing one of
them still lists the other (the listing note says what couldn't be read). `CloudflareCredentials` is where the token comes from
(`PastedToken` or `WranglerLogin`, below); the client is the same for both.

### Sign-in: Wrangler login (PR 5)

Method `wrangler-login` (`WranglerLogin` implements `CloudflareCredentials`; `WranglerCli` runs Wrangler). Checked against the
npm `wrangler` package (`wrangler-dist/cli.js`) of 4.171.0 (latest, 2026-12-03), 4.57.0 and older releases, and the docs pages
developers.cloudflare.com/workers/wrangler/commands/general/ (`auth token`, `login`, `logout`), …/fundamentals/api/get-started/
token-formats/ and …/workers/wrangler/profiles/:

- **`wrangler auth token [--json]`** exists since **4.57.0** (2026-01-07; 4.56.0 doesn't have it). With `--json` it prints one
  JSON object (`JSON.stringify(…, null, 4)` in 4.171, `2` in 4.57) and no banner: `{"type": "oauth", "token": "…"}` for a
  `wrangler login` session; `api_token` / `api_key` when `CLOUDFLARE_API_TOKEN`, or `CLOUDFLARE_API_KEY` + `CLOUDFLARE_EMAIL`
  (and their deprecated `CF_` names) are set, which take precedence. The OAuth token is read from the stored session and, when
  its stored expiry has passed, **refreshed first** with the refresh token (written back); if there is no session or the refresh
  fails (also when the auth server is unreachable) it fails with "Not logged in. Please run \`wrangler login\` to authenticate."
  (exit code 1, on stderr). OAuth access tokens start with `cfoat_` (docs). Their lifetime is the server's `expires_in`, which
  Wrangler stores; it isn't printed, and wasn't measurable here (no live login).
- **Storage**: Wrangler keeps the session in `default.toml` under its global config directory (`~/.wrangler/config/` when that
  legacy directory exists, else the XDG config path `…/.wrangler/config/`), or encrypted with a key in the OS keychain
  (`wrangler login --use-keyring`). EnvBridge never reads it: only the command.
- **Profiles** (Wrangler 2026-07+): a named login can be activated per directory; the nearest activated ancestor of the working
  directory wins, else the default profile of `wrangler login`. EnvBridge runs Wrangler in an empty directory of its own
  (`<IDE system dir>/envbridge-wrangler`), so the default profile is used and no project's `.env` or profile is picked up.
  Choosing a named profile (`--profile`) isn't offered yet.
- **Default scopes** (`DefaultScopes` in Wrangler; requested when `wrangler login` gets no `--scopes`): include `account:read`,
  `user:read`, `workers_scripts:write` (always) and `secrets_store:write` (since **4.4.0**; 4.0–4.3 lack it). That is what
  EnvBridge needs (accounts, Workers scripts and their secrets, Secrets Store read and write). A login made with
  `--scopes` lacking them fails with 403, whose error names the scopes and says to run `wrangler login` again without `--scopes`.
  EnvBridge never passes `--scopes` itself: that would narrow the user's CLI login.
- **`wrangler login`** starts a callback server on `localhost:8976`, opens the system browser and gives up after 2 minutes;
  `wrangler logout` revokes the refresh token and deletes the stored session (of the default profile).

How EnvBridge uses it:

- **Which Wrangler**: the connection's *Wrangler path* (absolute, checked to be a file), else `wrangler` (`wrangler.cmd` /
  `.exe` on Windows) on the IDE's shell PATH (absolute entries only, no `node_modules/.bin` entry) or in the usual global install
  directories (Homebrew, `/usr/local/bin`, `~/.npm-global/bin`, Volta, Bun, pnpm, `%APPDATA%\npm`). **Never** the project's
  `node_modules/.bin/wrangler` (connections are application-wide and sign-in hands the program the user's Cloudflare login, so a
  repository must not choose it; PR 4's local seeding uses the project's Wrangler, behind the trusted-project gate, because it
  runs project tooling on purpose) and never `npx` (it may download and run a package).
- **Running it**: `ProcessBuilder`, no shell, argv fixed (`auth token --json`, `login`, `logout`), stdin closed, the IDE's shell
  environment (so `node` is found) **without** `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_API_KEY`, `CLOUDFLARE_EMAIL`, their `CF_`
  forms, `WRANGLER_OUTPUT_FILE_PATH` / `_DIRECTORY` and `WRANGLER_LOG`, plus `WRANGLER_SEND_METRICS=false`, `NO_COLOR=1`.
  Timeouts: 60 s (`auth token`, `logout`), 180 s (`login`); `login` is cancellable from the progress.
- **Output** (untrusted): stdout is read fully on its own thread, at most 64 KiB (more is refused), the text from the first `{`
  to the last `}` parsed; it must be an object with `type: "oauth"` and a `token` of 16–4096 token characters
  (`[A-Za-z0-9._~+/=-]`), else refused with a message that never repeats the output. Errors show Wrangler's last three stderr lines,
  escape sequences removed, `cfoat_…` and any 40+ character token-like word masked, capped at 300 characters.
- **Token handling**: in memory only (a map per connection), reused for 5 minutes, never logged, never in argv, URLs or
  settings. PasswordSafe keeps only the "signed in" marker in the session slot (as the AWS profile and 1Password desktop methods),
  so background features (the Wrangler editor's names) don't run Wrangler for a connection nobody signed in to.
- **Refresh**: `CloudflareHttp` takes an optional `renew` hook. When Cloudflare refuses the token (HTTP 401, or 403 with code
  10000 / 9109), the hook is asked for a new one and the request is sent once more (Cloudflare didn't act on it). `WranglerLogin`
  answers with a token another thread already fetched, else runs `wrangler auth token` again, unless the refused token was
  fetched less than 30 s ago (then the 403 is a missing permission, and Wrangler isn't run again for nothing).
- **Sign In**: `wrangler auth token`; on "Not logged in" the user is asked (`SignInInteraction.confirm`, *Run wrangler login*;
  headless interactions decline) before `wrangler login` runs, then `auth token` again. The token is checked by listing accounts
  (`/user/tokens/verify` is for API tokens only); none visible → CONFIGURATION with the scopes hint. Account text "Wrangler login
  (*account* or N accounts)". *Account ID* narrows to one account as for API tokens.
- **Sign Out** forgets the marker and the token. `SecretsClient.signOutOffer` (new SPI, default null) lets it offer more that
  reaches outside the IDE: `SignInHelper` shows a notification with *Run wrangler logout*, run only on that click.

### Writes

All through `SecretsService`, so *Read-only* refuses them before any request and the prod guard asks in the dialogs. The prod
guard matches `kind:name` environments by the tokens of their name too (`worker:prod-api` and the `worker:api-production` that
an `[env.production]` block names `<name>-<env>` both match `prod*`), since Cloudflare environments aren't named after stages. **Changing a Worker's secret deploys a new version of that Worker**, which the method's description
says.

- Names: not empty, no whitespace (Cloudflare's rule for store secrets). Values: not empty, at most 64 KiB.
- **New Secret…**: refused for an existing name ("edit it instead"); store secrets with comment and scopes in one request
  (`createSecret(…, metadata)`); Workers secrets refuse a comment.
- **Edit Secret…**: an empty value keeps a store secret's value (comment-only `PATCH`; nothing at all to change is refused);
  Workers need the new value; `secret_key` bindings are refused (Wrangler manages them). Rename: store = duplicate + delete,
  Workers = put under the new name + delete; a failed delete after the copy says both exist.
- **Scopes** (store secrets): `metadataEditor` offers Cloudflare's scopes (`workers`, `ai_gateway`, `dex`, `access`, `containers`,
  `websearch`) as tag choices; none selected sends `scopes: null` (inherit the store's) rather than `[]`, which would make the
  secret unusable.
- **Delete…**: by ID (store) or name (Workers). Moves and copies: refused (above).

### Sync to Cloudflare (PR 2)

*Sync to Cloudflare…* pushes values from a readable source into one store or Worker. Code: `CloudflareSync` (diff, mapping,
`run`), `CloudflareSyncWriter` (the requests), `CloudflareSyncSources` (`ProviderSyncSource`, `DotEnvSyncSource`),
`SyncToCloudflareDialog`, `SyncDotEnvToCloudflareAction` and the tool window's *Sync to Cloudflare…* / *Paste*.

- **Sources** (`CloudflareSync.SyncSource`: `keys()` when the dialog opens, `values(keys)` only when the sync runs):
  - an environment or folder of a provider with `readsValues` (tool window, on the environment or folder node), or **selected
    secrets** (the same, limited to their keys; then nothing only in Cloudflare is offered for deleting). Keys come from the
    (cached) listing; values from a fresh listing at sync time. Hidden values (`valueHidden`) can't be synced and say so.
  - a **`.env` file** (editor / project view; not templates or defaults files, as *Move File to Secret Manager…*): parsed like a
    launch (`DotEnv.parse` with binding comments), plain values as they are, single references resolved through
    `LaunchSecretResolver` at sync time, with the environment the file's name stands for (`.env.production` → `prod`, as
    `EnvFileReferences` does). Scope imports, unparsable references, write-only references and empty values are rows that can't
    be synced. The document text is read again at sync time, so an edit after the comparison counts.
- **Target**: connection → account → store or Worker (the account's environments). The target's label is `store:<name>` or
  `worker:<script>`; the prod guard checks both the slug and the label.
- **Diff by name** (`CloudflareSync.diff`): names mapped first (`NameMapping`: strip a prefix when the key is longer than it,
  case keep / UPPER / lower, then add a prefix), compared exactly. *Add* (ticked), *Overwrite* (unticked; the value in Cloudflare
  is unknown), *Only in Cloudflare* (unticked; only for complete sources). Rows that can't be synced, never ticked, say why: the
  source can't give the value, the name is empty or has whitespace, several keys map to one name, or the target is a Worker's
  `secret_key` binding (Wrangler's). The dialog keeps the user's ticks while the mapping changes. No value is ever in the dialog.
- **Run** (`CloudflareSync.run`, the dialog asks the confirmations on the EDT first): *Read-only* refuses before anything is
  read or sent; ticked deletions need a second confirmation; a production target needs the prod guard's. Then the values are read
  (once, kept in a local variable for this call only) and written through `SecretsService.write` (the same *Read-only* /
  pinned-version checks as every write, and the cache is forgotten afterwards). The writer re-lists the target first: an *add*
  whose name exists by now is not overwritten, an *overwrite* whose secret is gone fails ("compare again"), a deletion of a gone
  secret counts as done.
  - **Store**: new secrets in `POST …/secrets` batches of 50 with the dialog's comment and scopes (default `workers`; none ticked:
    inherit the store's). A refused batch is retried one secret at a time for the names still missing (one bad name doesn't fail
    the rest); a batch that failed on the network is reported as "may or may not have been created", not retried. Overwrites
    are a value-only `PATCH` each (comment and scopes stay); deletions by ID. The store's bulk delete (`DELETE …/secrets`) is
    never used.
  - **Worker**: all changes in one `secrets-bulk` merge patch per 100 operations, so the Worker gets one new version; a refused
    bulk request falls back to `PUT` / `DELETE` per secret to tell which one Cloudflare refuses (network failures are reported,
    not retried).
- **Report**: one outcome per row; the notification gives counts and `NAME: reason` for failures. Reasons are Cloudflare's
  messages (or the plugin's) with every value of the sync masked out; values never reach logs, notifications, exceptions, URLs,
  settings or undo (nothing is written to the editor).

### Wrangler files (PR 3)

Code: `cloudflare/wrangler/` — `WranglerModel` (language-neutral model), `WranglerParsers` (`TomlWranglerParser`,
`JsonWranglerParser`), `CloudflareIndex` (the names), `WranglerEditor` (completion, inspection, quick-fixes, navigation, gutter).

- **Files**: `wrangler.toml`, `wrangler.json`, `wrangler.jsonc` by name (`.jsonc` is the IDE's JSON language). A parser turns the
  PSI into a small tree (`WNode`: objects, arrays, strings with their elements; TOML tables, `[[array tables]]`, dotted keys and
  inline tables merged as TOML defines them), and `WranglerModel.interpret` reads, for the top level and each `env.<name>`: the
  Worker's script name (an environment's own `name`, else `<name>-<env>`, Wrangler's naming for non-service environments), its
  `secrets.required` strings, its `secrets_store_secrets` bindings and `account_id` (an environment's, else the top level's). The
  model is cached per file (`CachedValuesManager`, PSI modification). The TOML plugin is bundled with most IDEs but not all, so the
  parsers are registered through the `cz.xprees.secrets.wranglerParser` extension point from `secrets-toml.xml` (optional
  `org.toml.lang`) and `secrets-json.xml` (optional `com.intellij.modules.json`), as are the per-language gutter providers;
  completion, the inspection and the goto handler are language-neutral and do nothing outside Wrangler files.
- **`secrets.required`** exists in current Wrangler (changelog 2026-03-24, *Configuration › Secrets*): `{"secrets": {"required":
  [...]}}` / `[secrets] required = [...]`, per environment; `wrangler deploy` fails when one isn't set on the Worker. So it gets
  completion, the missing-secret warning and the fixes too.
- **Names** (`CloudflareIndex`, project service, like `KeysIndex`): every Cloudflare connection with a token (a Cloudflare
  connection is never the project binding), its accounts, their stores with their secret names, and their Workers' script names,
  all through `SecretsService`'s memory-only cache, loaded on a pooled thread, reloaded when connections change or the snapshot is
  older than `KeysIndex.refreshIntervalMs()`, and after a quick-fix wrote. A Worker's secret names are read only when an editor
  asks for that Worker, once at a time, and only for a script the account listed. Editor features use what is loaded and never
  wait; a load that changes anything restarts highlighting. `CloudflareClient.unreadable` records the listings a token was refused
  (403), so the editor can tell "no such store" from "couldn't look".
- **Security**: store IDs, secret names and Worker names in a Wrangler file are untrusted; they are only compared with names the
  user's own connections listed, so they never reach a URL, header or body, and no request goes anywhere but the connection's API
  address. `account_id` only narrows which listed accounts are compared. Values: none are shown (there are none to read); *Create
  secret…* types the value into the New Secret dialog's password field and *Sync to Cloudflare…* reads values only when the sync
  runs, as in PR 2.
- **Inspection** (`EnvBridgeWranglerSecrets`, warning): a `secret_name` its store (by `store_id`) doesn't have, when that store's
  names could be listed; a `store_id` none of the file's accounts has, only when every one of them listed its stores; a
  `secrets.required` name that the Worker (found by script name; quiet when no account has that Worker, e.g. before its first
  deploy) doesn't have, once its names are loaded. Nothing without a connection, an account matching `account_id`, or permission.
- **Quick-fixes**: *Create secret &lt;name&gt; in Cloudflare (&lt;store or worker&gt;)…* opens `NewSecretDialog` for that store or
  Worker with the name filled in, then selects the new secret in the tool window. *Sync to Cloudflare (&lt;target&gt;)…* opens
  `SyncToCloudflareDialog` with that target preselected; the source is chosen from the `.dev.vars*` and `.env*` files next to the
  Wrangler file (not templates or defaults files) and the project's bound environment (a popup when there are several; a
  notification when there are none).
- **Completion**: `store_id` → store IDs (tail: the store's name, type: the account; the name is also a lookup string),
  `secret_name` → the names in the binding's store (in every store when `store_id` is unknown), `secrets.required` → the
  Worker's secret names not yet listed, `name` → the account's Worker scripts. Only inside string literals.
- **Navigation**: `WranglerGotoDeclarationHandler` returns a `ToolWindowTarget` (a `FakePsiElement` whose `navigate` calls
  `SecretsToolWindowFactory.select`) for a known store, store secret, required name of a known Worker, or the Worker's `name`. The
  gutter icon on `name` (TOML and JSON) says "Worker api in Cloudflare (Acme): 2 secrets" and selects the Worker on click.
- **Not done**: Workers for Platforms, service environments
  (`legacy_env = false`), a per-project choice of Cloudflare connection, and `wrangler.toml` without the TOML plugin.

### Local dev bridge (PR 4)

Code: `WranglerLocalDev` (Wrangler's rules, quoting, merging, private writes, `GitIgnore`), `WranglerLaunch` (the launch
adjustment), `DevVarsFill`, `LocalSecretsStoreSeed`, `WranglerLocalDevEditor` (inspection, quick-fix, actions) and
`WranglerLocalDevDialogs`; `DotenvTools` knows `wrangler`.

**How a local Worker gets its secrets** (verified in Wrangler 4.171.0's `wrangler-dist/cli.js`, `getVarsForDev` / `loadDotEnv`
from `dev-helpers/src/dev-vars.ts`; `@cloudflare/vite-plugin` 1.72.1 calls the same code through `unstable_getVarsForDev`; and the
docs page developers.cloudflare.com/workers/local-development/environment-variables/):

1. Next to the Wrangler file, `.dev.vars.<env>` (with `--env` / `CLOUDFLARE_ENV`) else `.dev.vars`. If one exists, **only that
   file** is read: no `.env` file, no process environment.
2. Otherwise, unless `CLOUDFLARE_LOAD_DEV_VARS_FROM_DOT_ENV=false`: `.env`, `.env.local`, `.env.<env>`, `.env.<env>.local`, merged.
3. The **process environment** goes on top (dotenv-expand, process wins) when the Worker declares `secrets` (then only the
   `secrets.required` names, and existing `vars`, are kept) or `CLOUDFLARE_INCLUDE_PROCESS_ENV=true` (every process variable
   becomes a local binding).

**Launches** (`WranglerLaunch`, from `SecretsProgramRunner` after resolution, in the in-memory copy of the configuration): a
`wrangler dev` / `wrangler pages dev` command (npm script, Node.js, shell, any package runner, with `--config` / `-c` and `--env` /
`-e`), or a Vite launch of a package that depends on `@cloudflare/vite-plugin` (environment from `CLOUDFLARE_ENV`). The Wrangler
file is found as Wrangler finds it (every directory up for `wrangler.json`, then `.jsonc`, then `.toml`, not above the project).
Values from secret managers are already in the launch's environment, so:

- the Worker declares `secrets` (top level or the environment's): nothing to change, Wrangler takes the required names;
- no `secrets`: `CLOUDFLARE_INCLUDE_PROCESS_ENV=true` is added to the copy (the launch summary says so). A value the user set
  for it stands; anything but `true` gets a warning naming the variables that won't arrive;
- a `.dev.vars` file Wrangler would read: a warning (names only) that it shuts the process environment out; nothing is changed or
  written. `CLOUDFLARE_LOAD_DEV_VARS_FROM_DOT_ENV=false` is only noted.

References in `.env` / `.env.local` / `.env.<env>(.local)` are resolved at launch like other tools' dotenv files
(`EnvFileReferences`; the mode is safe-checked), so a reference file is enough for a launch. Nothing is written to disk on launch.

**Fill .dev.vars from Secret Manager…** (editor and project view on a Wrangler or `.dev.vars` file; the inspection's quick-fix):
names from `secrets.required` of the chosen environment (every key of the bound environment when it has none), values
from the bound value-reading provider (`LocalDevSource` wraps `ProviderSyncSource`). Keys load on a pooled thread, values only
when *OK* runs, under a progress dialog. Rows: *Add* (ticked) and *Overwrite* (exists in the file, **unticked**); a name the
secret manager lacks can't be ticked. Two modes:

- **References in `.env.<env>`** (default, preferred): `NAME=infisical://…` with an explicit environment where the Worker
  environment is named; no value is read; written through the document (undoable) like other `.env` edits. Not offered while a
  `.dev.vars` file exists (Wrangler would then ignore `.env`).
- **Plain values in `.dev.vars.<env>`**: a confirmation that the values land unencrypted on disk; the production guard
  (`ProdGuard`, when the bound environment is production-like); values quoted so `dotenv` reads them back exactly (a value with
  `\r` or every quote kind is refused for that row); merged into the file (other lines kept); written with `writePrivate`
  (a new `rw-------` file next to it, then an atomic move, never through the document, so not in undo); the VFS refreshed. If the
  file isn't git-ignored, adding `.dev.vars*` to the repository's `.gitignore` is offered (ticked) and done through the document.

*Read-only* does not block either mode (local file writes, as for the existing `.env` actions). The notification gives counts
and names, never values.

**Seed Local Secrets Store…** (Wrangler files with `secrets_store_secrets`): one row per binding (store ID and secret name
checked against Wrangler's rules; the name must be a key of the bound environment). It runs the project's own
`node_modules/.bin/wrangler secrets-store secret create <store-id> --name=<NAME> --scopes=workers --config=<file>` (no
`--remote`: local is Wrangler's default) in the Wrangler file's directory, **the value on stdin** (Wrangler reads stdin when it
isn't a TTY and trims trailing whitespace, so such values are refused up front), `WRANGLER_SEND_METRICS=false`, 120 s timeout,
output capped and only its last lines kept, masked, for a failure. Miniflare's admin `create` is a put by name, so seeding again
overwrites. Refused in an untrusted project (it runs project code) and without a local `wrangler`. The local state
(`.wrangler/state`, unencrypted, per Cloudflare) gets the `.gitignore` offer for `.wrangler/`. Writing the state directory
directly was rejected: its layout is Miniflare's internal format.

**Inspection** `EnvBridgeWranglerDevVars`: for each Worker environment with `secrets.required`, if the `.dev.vars` file Wrangler
would read exists, each required name it lacks is a warning on the name, fixed by *Fill .dev.vars from secret manager*. No
`.dev.vars` file, no warning (values may come from `.env` or the launch). Reads only the file next to the Wrangler file.

**Not done / limits**: terminal launches aren't adjusted (set `CLOUDFLARE_INCLUDE_PROCESS_ENV` or declare `secrets`);
`CLOUDFLARE_INCLUDE_PROCESS_ENV` exposes the whole process environment to the local Worker; injected names outside
`secrets.required` are dropped by Wrangler silently; `--env-file` isn't followed; the launch reads the Wrangler file's committed
PSI; Windows has no POSIX permissions (the directory's ACL applies) and `wrangler.cmd` is untested; the `.gitignore` check reads
`.gitignore` files only (no global excludes or `.git/info/exclude`); Local History may keep an earlier `.dev.vars` content.

### Dashboard

`https://dash.cloudflare.com/<account>/secrets-store` for a store, `…/<account>/workers/services/view/<script>/production/settings`
for a Worker (paths from the dashboard's routes, not verified against a live account).

### Tests

- `CloudflareTest` (plain JUnit, `MockCloudflare`): token verification with the token only in the header, pagination over several
  pages, listings without values, envelope errors (404, `success: false`, 403 with the permissions hint), a value echoed in an
  error masked, values only in bodies, store writes (create with scopes, patch, inherit, duplicate, delete), the grammar, and
  `EnvResolution` skipping write-only references (malformed ones too) with warnings.
- `CloudflarePlatformTest`: registration and auth options, sign-in (user and account tokens, expired, missing), listings through
  `SecretsService` (stores by ID and name, Workers, metadata), a token without Secrets Store access, store writes (create with
  scopes, comment-only edit, value, scopes back to inherited, rename, delete), Workers writes (put, rename, empty value and comment
  refused, `secret_key` refused), *Read-only* with no request sent, move / copy refused, launches leaving references out without
  any request, never the bound provider, the prod guard, dashboard links.
- `CloudflareSyncTest` (plain JUnit): name mapping, the diff (add / overwrite / only in Cloudflare, problems never ticked),
  store batches with scopes and value-only overwrites, a refused batch retried one by one, the target re-checked at write time,
  echoed values masked, one Worker bulk request (one version), the per-secret fallback.
- `CloudflareSyncPlatformTest`: adds by default and overwrites only when ticked, deletions only when ticked and confirmed, a
  Worker's mapped names in one version, a partial failure reported per row without values, *Read-only* refusing before any read
  or request, the production confirmation, an Infisical environment (and a selection) as the source, a `.env.production` file
  (plain values, a reference read from `prod`, rows that can't be synced, an edit after the comparison).
- `WranglerPlatformTest`: the model of TOML and JSONC files (tables, array tables, inline tables, environments, `<name>-<env>`),
  the inspection in both (missing store secret, unknown store, required secret not set; quiet without a connection, without
  Secrets Store permission, and for another `account_id`), quick-fixes offered for store and Worker targets, completion of
  `store_id`, `secret_name` and `secrets.required`, navigation targets, the gutter icon's count, the sync sources beside the
  file, and no request for names a file makes up.
- `WranglerLocalDevTest` (plain JUnit): `wrangler dev` detection (`--env`, `CLOUDFLARE_ENV`, `--config`), quoting read back by
  dotenv, merging, `.gitignore` patterns and lookup, owner-only writes, the launch adjustment (each case, no value in warnings),
  seeding commands with names only.
- `WranglerLocalDevPlatformTest`: a `wrangler dev` launch gets values through its environment with no file written (with and
  without `secrets`), the `.dev.vars` warning, the Vite plugin target; the fill with values (diff, add vs. overwrite only when
  ticked, owner-only, `.gitignore` offered once, declined confirmation writes nothing) and with references (explicit environment);
  the production prompt; the inspection and its quick-fix; seeding (value only on stdin, masked failure, no `wrangler`, a fake
  `wrangler` script checking argv and stdin).
- `WranglerLoginPlatformTest` (`FakeWrangler`, a shell script answering `auth token --json`, `login` and `logout` from state
  files and logging argv and environment): the method's options, sign-in with fixed argv in a clean environment (credential
  variables removed, metrics off, EnvBridge's own empty directory) and only the marker in the password storage, the token only in
  the `Authorization` header and reused from memory, refetched after the TTL, the account option, not logged in → the question →
  `wrangler login` → retry (declined and headless: no login), a failed login with tokens masked, a refused (401) token renewed
  once and the request sent again, a fresh token refused with 403 not renewed, a session Wrangler can't renew, malformed /
  oversized / `api_token` / bad-token output refused without repeating it (a banner line tolerated), the binary from settings,
  else PATH, never `node_modules/.bin` or relative entries, Sign Out forgetting the token and offering `wrangler logout` only,
  a hanging Wrangler timing out.
- `CloudflareIntegrationTest` (opt-in, `OptionalAccountTests`): with `ENVBRIDGE_IT_CF_API_TOKEN` and `ENVBRIDGE_IT_CF_ACCOUNT_ID`
  (optionally `ENVBRIDGE_IT_CF_WORKER`, a throwaway Worker) it signs in, lists, creates, changes and deletes a store secret (and a
  Worker secret) on a real account; it skips otherwise.

### Known limits and unverified assumptions

- Tested against the SDK's types and a mock, not a live account (the opt-in test exists for that).
- Whether `GET /accounts` lists the account of an account-owned token (if refused, the *Account ID* option is used as is).
- Secrets Store is in beta (one store per account, 100 secrets); the client doesn't assume either limit.
- Workers for Platforms (dispatch namespaces) and Pages secrets aren't covered.
- `secrets-bulk` (shape from the SDK) and the store's list `POST` haven't been tried on a live account; whether a refused list
  `POST` creates none of its secrets is assumed (the retry re-lists first, so a partly applied batch is reported, not duplicated).
- Sync compares names only; it can't tell whether an existing value is already the same.
- The tool window hides Cloudflare like any other connection while *Only use the bound project* is on (use *Show All*).
- Wrangler login: not tried against a live login. Unverified: the OAuth token's lifetime, whether an expired OAuth token gets
  401 or 403 (both are handled), and Wrangler on Windows (`wrangler.cmd` is started through `cmd.exe` by the JDK; argv is fixed,
  so nothing of the user's or a repository's reaches it). Named auth profiles and the device flow (`wrangler login --device`, for
  remote machines) aren't offered; Wrangler opens the browser itself, so a missing browser shows as Wrangler's timeout.

## Threat model (summary)

| Threat | Mitigation |
|---|---|
| Tokens leaked from settings files or backups | Only PasswordSafe. XML settings hold IDs and URLs. |
| Secret values persisted by the IDE | Run configurations are cloned in memory; nothing goes into `workspace.xml`, `.run` files or caches; no disk cache. |
| Malicious repository redirects credentials (`domain` in `.infisical.yaml`) | Unknown instances need explicit trust; tokens are only sent to their own connection's base URL. |
| Login CSRF / forged callback on the loopback port | JSON-only POST (forces preflight), strict `Origin` check, single-use short-lived server, token validated against the instance; `state` + PKCE for OAuth. |
| Secrets in logs | Values never logged; `SecretValue.toString()` is masked; HTTP errors are logged without bodies. |
| Secrets on screen or in clipboard | Masked by default, auto-hide on reveal, clipboard auto-clear (also from the IDE's clipboard history; OS clipboard managers aren't covered, see the tool window), console masking (M3). Console masking is best effort: values are registered before the process starts, multi-line values line by line, JSON-escaped and URL-encoded forms too, but a value split across output chunks, other encodings and saved console logs are not caught. |
| Plaintext transport | `https://` required, except loopback, for base URLs and for address options such as Bitwarden Secrets Manager's *Identity URL* / *API URL* (checked when entered and again before each request). The IDE's proxy and certificate settings apply (self-hosted CAs). |
| A repository choosing the CLI that gets credentials (`bw`, `op`, `aws`) | Only absolute PATH entries are searched (a relative one resolves against the IDE's working directory, the project after `idea .`), never a `node_modules/.bin` entry, and a configured path must be absolute; the tools run in a working directory of EnvBridge's own (`bw`: its data directory; `op`, `aws`: the user's home), never the project. |
| Sign Out undone in the background | A per-connection "signed out" marker (Vault token / AppRole / userpass / LDAP, Infisical machine identity) keeps a stored secret from signing in again until an explicit Sign In; values a read fetched while the connection was signed out are not cached (per-connection cache generation). |
| Another open project's terminal taking *New Terminal Tab with Secrets* values | The offer is keyed by the project and a one-time token, taken once by that project's next tab, withdrawn when the tab can't be opened or after 30 s; success is reported only once the tab's shell took it. |
| Forged browser sign-in callback naming another account | The account shown comes from the instance for the accepted token (`/api/v1/user`), never from the unauthenticated callback body; on shared hosts OAuth is recommended. |
| Accidental production use | Prod guard (M3) for launches and for creating secrets in production-like environments; no edits or deletes. |
| Bitwarden master password or vault key exposed | The master password is asked for in a password dialog, handled as a char array, wiped after derivation and never stored; only the decrypted user key and tokens are kept, in PasswordSafe (as Bitwarden's "stay unlocked"), and removed on Sign Out; the decrypted vault lives in memory only. KDF parameters from the server are bounded. |
| Bitwarden Secrets Manager access token or organization key exposed | The access token lives in PasswordSafe only; only its ID and client secret are sent (to the identity server), its encryption key never leaves the IDE; parse errors never repeat it. The session (JWT and decrypted organization key) is in PasswordSafe, decrypted secrets in memory only; Sign Out removes all of it. |
| Tampered or downgraded Bitwarden ciphertext | The HMAC is checked in constant time before decryption; EncString type 0 (no MAC) and unknown types are refused; writes are always type 2 with a fresh IV. |
| Secrets on child process command lines (1Password CLI) | Tokens go only into the child's environment; values written go on stdin as item JSON (never `field=value` assignments); argv carries names and flags only; inherited `OP_*` credentials are removed. |
| AWS credentials leaking through signing or the CLI | The secret access key only computes the SigV4 signature and is never sent; `aws configure export-credentials` gets only the profile name on argv, its stdout (credentials) is parsed in memory and never logged; profile credentials are read at use time, never copied to settings or PasswordSafe. |
| A concurrent change to an AWS secret silently overwritten by a read-modify-write | Writes go to a version that isn't current yet and become current only through `UpdateSecretVersionStage` with `RemoveFromVersionId` = the version read; AWS refuses the move if anything else became current meanwhile. |
| IAM Identity Center tokens leaking | Access and refresh tokens and the client secret live in PasswordSafe only, go only to AWS's OIDC and portal endpoints of the configured region (request bodies, the `x-amz-sso_bearer_token` header), never into URLs, logs or messages; role credentials stay in memory; sign-out logs out on the portal. The device code is phishing-resistant as for Doppler: the IDE shows the code it asked for, only an `https` verification address is opened. |
| Cloudflare API token or values exposed | The token lives in PasswordSafe only and goes only in the `Authorization` header to the connection's API address; values go only into request bodies (Cloudflare never returns them); error texts carry only Cloudflare's `errors[].message` with the written value masked out. A write-only reference is never passed to a process, not even as its text. |
| Wrangler login token exposed, or a repository choosing the program that gets it | The OAuth token comes from `wrangler auth token --json` run without a shell, with fixed argv, closed stdin, credential variables removed and an empty working directory of EnvBridge's own; stdout is capped, parsed in memory, validated and never logged; the token lives in memory only (PasswordSafe holds a "signed in" marker) and goes only in the `Authorization` header. The binary is the connection's configured path or a global `wrangler`, never a project's `node_modules/.bin` or `npx`. `wrangler login` / `logout` run only after the user agrees. |
| Values for `wrangler dev` left on disk or committed | Launches pass values only through the process environment (in memory). Plain values go into `.dev.vars` only by an explicit action with a confirmation and the production guard, written owner-only by an atomic move, with a `.gitignore` entry offered; references in `.env` are preferred. Seeding the local store sends each value on `wrangler`'s stdin, never argv, and needs a trusted project. |
| Phishing of a device-code style sign-in (Doppler) | The IDE shows the code it asked for and tells the user to approve only if the browser shows the same one; the polling code never leaves the IDE except to Doppler, in a request body; only an `https` sign-in address is opened. |
| Secret values copied into a committed `.env.example` | *Update .env.example* and the template fix write `KEY=` only, *Create .env from Template…* writes references (binding comments); no template feature reads a secret's value. Templates get no plaintext-secret warnings or binding intentions, so nothing suggests putting a reference or value there. |
| Database password committed in `.idea/dataSources.xml` | The data source authentication saves only references for the password; a plain value is refused in the dialog and never written. A plain password from an earlier version is never shown, still connects with a warning, and is replaced or removed from the dialog. |
| Repository commits a symbolic link where EnvBridge writes or merges a file (`.env -> .git/config`, `.dev.vars -> ~/.aws/credentials`) | `SafeProjectFiles` refuses a linked file, or one whose folder links out of the project, before reading or writing it; the link is left alone and the user is told. |
| Untrusted repository steers resolution (committed `.idea/workspace.xml` with terminal references, "only use the bound project" off, an empty production list; run configurations, `.env` files, data sources) | Nothing is resolved for a project that isn't trusted (`ProjectTrust`): launches, terminals, `.dev.vars`, seeding, editor reveals and the background key listings. Project state lives in the IDE's product workspace file, which a repository can't commit; old `workspace.xml` state is imported once, only in a trusted project. The project's production list only adds to the global pattern. |
| Untrusted repository ships run configurations with references | Running a configuration hands the referenced secrets to its code, as running it with any environment would. References are visible in the run configuration, and the IDE's Trusted Projects mode keeps untrusted projects from running anything. |

## Milestones

- **M1 (foundation, done)**: repository and CI, provider interface, Infisical client, the three sign-in methods, settings, project
  binding (`.infisical.yaml`), tool window (browse, reveal, copy, run configuration preview), `infisical://` references and scope
  imports, injection for JVM / Gradle / Maven and other configurations with standard environment variables, fail closed.
- **M2** (done): Node.js / npm / Bun, Python, Go, Docker and Compose, `.env` files with references, terminal.
- **M3** (done): editor integration, console masking, status bar, prod guard, *Run with environment…*, environment comparison,
  local overrides.
- **M4** (done): Rider .NET and appsettings, database data sources.
