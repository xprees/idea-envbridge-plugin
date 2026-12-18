# EnvBridge

Secrets from your secret manager in the IDE's environment variables, without `.env` files. Works with **Infisical**,
**HashiCorp Vault**, **OpenBao**, **1Password**, **Bitwarden** (and **Vaultwarden**), **Bitwarden Secrets Manager**, **Doppler** and
**AWS Secrets Manager**, and lists and writes **Cloudflare** Secrets Store and Workers secrets (write-only).

<!-- Plugin description -->
<p><b>Unofficial integration</b>, not affiliated with, endorsed by or sponsored by Infisical Inc., HashiCorp (an IBM company),
the OpenBao project, AgileBits Inc. (1Password), Bitwarden Inc., the Vaultwarden project, Doppler Inc., Amazon Web Services, Inc. or Cloudflare, Inc.
"Infisical", "HashiCorp Vault", "OpenBao", "1Password", "Bitwarden", "Bitwarden Secrets Manager", "Doppler", "AWS", "AWS Secrets Manager" and "Cloudflare" are trademarks of their owners and are used only to say which
services this plugin works with.</p>

<p>Use your <b>Infisical</b> secrets in IntelliJ IDEA, WebStorm, PyCharm, GoLand, Rider and the other JetBrains IDEs, so you can run
and test locally <b>without keeping secrets in <code>.env</code> files</b>. Values are fetched when a run configuration starts and
handed to the process in memory. Nothing is written to disk.</p>

<ul>
  <li><b>Reference secrets in the environment variables you already use</b>: in a run configuration's <i>Environment variables</i>,
      set <code>DB_PASSWORD=infisical://DB_PASSWORD</code>, or <code>INFISICAL=infisical://*</code> to import a whole folder.
      Only the reference is stored, so <code>.run</code> files can be shared safely</li>
  <li>Works with <b>Application, JUnit, TestNG, Spring Boot, Kotlin, Gradle, Maven, Node.js, npm/pnpm/Yarn/Bun scripts, Python
      (pytest, Django, FastAPI, Flask), Go</b> and <b>Docker</b> (image, Dockerfile, <b>Docker Compose</b>) run configurations, for
      Run, Debug, Coverage and Profile</li>
  <li><b><code>.env</code> files with references</b>: keep a committed <code>.env</code> that holds <code>infisical://</code>
      references instead of secrets: attach it to the run configuration, or let Nuxt, Vite and Next.js read it as usual. Or bind a
      variable with a comment, <code>API_URL=http://localhost:8090 # infisical://prod:API_URL</code>: tools outside the IDE read
      the plain value, launches from the IDE get the secret, and the editor shows its masked value. Plaintext secrets in
      <code>.env</code> files are marked, and Alt+Enter binds them</li>
  <li><b>Terminal</b>: <i>New Terminal Tab with Secrets</i> opens a tab with the secrets; <i>Load Secrets
      into This Terminal</i> sets them in the current tab, in its shell's syntax (PowerShell, cmd, bash, zsh, fish, Git Bash,
      WSL), without showing them or leaving them in the history; opt in to give every new tab of the project the secrets</li>
  <li><b>In the editor</b>, in every language: completion of secret keys where code reads environment variables
      (<code>System.getenv("…")</code>, <code>process.env.…</code>, <code>os.environ["…"]</code>, <code>os.Getenv("…")</code>,
      <code>${…}</code>, …) and after <code>infisical://</code>; a masked hint with the environment; a key icon in the gutter to
      reveal, copy or locally override the value; a tooltip with the environments that define the key; a warning when a secret
      is missing in the bound environment</li>
  <li><b>Environments at a glance</b>: the bound environment in the status bar with a switcher, <i>Run with Infisical
      Environment…</i> to run a configuration once against another environment, a <b>prod guard</b> that asks before secrets from
      production-like environments reach a process, and a key-by-key <b>comparison</b> of two environments</li>
  <li>Injected values are <b>masked in Run and Debug consoles</b> (best effort); <b>local overrides</b> (kept in the IDE's password storage)
      replace a secret for you only</li>
  <li><b>Rider / .NET</b>: <i>.NET Project</i> and <i>.NET Executable</i> run configurations, ASP.NET Core included; in
      <code>appsettings*.json</code> the settings an Infisical secret overrides (<code>ConnectionStrings:Default</code> ⇄
      <code>ConnectionStrings__Default</code>) are marked, and plaintext secrets are reported</li>
  <li><b>Database data sources</b> (DataGrip and the Database tools): an <i>Infisical</i> authentication option whose user and
      password are <code>infisical://</code> references, resolved when the connection opens</li>
  <li><b>Fail closed</b>: if a secret can't be loaded, the launch stops with <i>Sign in</i>, <i>Retry</i> and <i>Run without secrets once</i></li>
  <li><b>Secrets tool window</b>: browse projects, environments, folders and secrets. Values stay masked; <i>Reveal</i> hides them
      again after a few seconds, and copied values are cleared from the clipboard after a while. Copy a ready-made
      <code>infisical://</code> reference, preview what a run configuration would receive (dry run), and create secrets
      (<i>New Secret…</i>). Double-click an environment to switch the project to it (another project asks first, production
      too); create, rename and delete environments where the secret manager allows it</li>
  <li><b>Any instance</b>: Infisical Cloud US, EU, dedicated or self-hosted (base URL per connection; the IDE's proxy and certificate
      settings apply)</li>
  <li><b>Sign in through the system browser</b> (like the Infisical CLI), with a read-only <b>OAuth application</b> (PKCE), or with a
      <b>machine identity</b>. Tokens and client secrets are kept only in the IDE's password storage</li>
  <li><b>HashiCorp Vault and OpenBao</b> (KV version 1 and 2, namespaces, or environments in paths such as
      <code>secret/myapp/dev</code>): <code>DB_PASSWORD=vault://secret/app/db#password</code>, or
      <code>vault://secret/app/db#*</code> for every field of a secret, or <code>vault://./db#password</code> in the selected environment. Sign in with <b>OIDC in the system browser</b> (like
      <code>vault login -method=oidc</code>), a token (or the Vault CLI's <code>~/.vault-token</code>), AppRole, userpass or LDAP.
      Create, edit, move and delete fields too; a secret's KV v2 <code>custom_metadata</code> is shown on hover and edited as its
      description and tags</li>
  <li><b>1Password</b>: your existing <code>op://vault/item/field</code> secret references work as they are, plus
      <code>op://vault/item/*</code> for every field of an item. Access through the <b>1Password app</b> (the 1Password CLI asks
      the app to approve, with Touch ID, Windows Hello or your system password: nothing to paste), a <b>service account</b>
      token or a <b>1Password Connect</b> server. New, edited, moved and deleted secrets are fields of items (a new secret at a
      vault's root is a new password item); values reach the CLI only on its standard input, never its command line. Item tags
      are shown, and <i>Only items tagged</i> narrows a connection to the items you work with</li>
  <li><b>Bitwarden</b> (bitwarden.com US and EU, self-hosted, and <b>Vaultwarden</b>): <code>DB_PASSWORD=bw://Work/Database/password</code>,
      a folder or collection, an item and a field (<code>username</code>, <code>password</code>, <code>totp</code> as the current
      code, <code>uri</code>, <code>notes</code> or a custom field), or <code>bw://Work/Database/*</code> for every value of an
      item. Sign in with your email and master password (two-step login with an authenticator app or email code), a personal API
      key, or single sign-on in the browser. The vault is decrypted in the IDE (no Bitwarden CLI needed), or read through the
      <b>Bitwarden CLI</b> if you prefer; the <b>master password is never stored</b>. Create, edit, move and delete values of items; items themselves are never deleted</li>
  <li><b>Bitwarden Secrets Manager</b> (US and EU cloud, self-hosted): <code>DB_PASSWORD=bws://DB_PASSWORD</code> from the bound
      project, <code>bws://Backend/DB_PASSWORD</code> from another, or <code>bws://*</code> for every secret of a project. Signs in
      as a <b>machine account</b> with its access token (kept in the IDE's password storage) and decrypts in the IDE, as
      Bitwarden's SDK does. Create, edit, rename, move and delete secrets</li>
  <li><b>Doppler</b>: <code>DB_PASSWORD=doppler://DB_PASSWORD</code> from the bound config, <code>doppler://prd:DB_PASSWORD</code>
      from another, or <code>doppler://*</code> for every secret of a config. Sign in <b>through the system browser</b> (like
      <code>doppler login</code>) or with a personal, service account or service token; reads the CLI's <code>doppler.yaml</code>.
      Create, edit, move and delete secrets, and create branch configs</li>
  <li><b>AWS Secrets Manager</b>: a secret named <code>myapp/dev</code> holding key/value JSON is environment <code>dev</code> of
      <code>myapp</code>: <code>DB_PASSWORD=aws-sm://myapp/dev#DB_PASSWORD</code>, <code>aws-sm://myapp/dev#*</code> for every key,
      or <code>aws-sm://#DB_PASSWORD</code> for the bound secret, following the selected environment; other naming schemes
      (<code>prod/myapp</code>) through a <b>name layout</b>. Sign in with <b>IAM Identity Center</b> in the browser (no AWS CLI
      needed), an access key, an <b>AWS profile</b> (SSO and role profiles through the AWS CLI) or the IDE's environment variables.
      Create, edit, rename, move and delete keys with check-and-set writes; descriptions, tags and rotation shown, <i>Rotate
      Now</i>; secrets read in batches to keep billed requests down; AWS secrets themselves are never deleted. No AWS SDK: requests
      are signed by the plugin</li>
  <li><b>Cloudflare</b> (write-only): the tool window lists your accounts' <b>Secrets Store</b> secrets (names, scopes, comments)
      and <b>Workers secrets</b>, and creates, edits (sets a new value), rescopes and deletes them, signed in with an API token
      kept in the IDE's password storage or with your <code>wrangler login</code> (browser sign-in, token in memory only). Cloudflare never returns values, so <code>cloudflare://</code> references are left out of launches
      with a warning. <i>Sync to Cloudflare…</i> pushes values from any other provider or a <code>.env</code> file into a store or
      Worker, after a comparison by name. In <code>wrangler.toml</code> / <code>wrangler.json(c)</code>: completion of
      <code>store_id</code>, <code>secret_name</code> and <code>secrets.required</code>, warnings for names Cloudflare doesn't
      have (with <i>Create secret…</i> and <i>Sync to Cloudflare…</i> fixes), Ctrl+click to the tool window. For
      <code>wrangler dev</code> and the Cloudflare Vite plugin: values from your secret manager through the launch's environment
      (no file), <i>Fill .dev.vars from Secret Manager…</i> (references in <code>.env</code>, or owner-only plain values in
      <code>.dev.vars</code>) and <i>Seed Local Secrets Store…</i></li>
  <li>Reads the Infisical CLI's <code>.infisical.yaml</code> / <code>.infisical.json</code> (project, environment, Git branch
      mapping, folder), so the plugin and <code>infisical run</code> pick the same environment</li>
</ul>

<p>Settings: <i>Settings › Tools › EnvBridge</i>. The plugin only reads secrets, except when you change one yourself
(<i>New Secret…</i>, <i>Edit Secret…</i>, <i>Move…</i>, <i>Delete…</i>, <i>Extract Value to Secret Manager…</i>, <i>Move File to Secret Manager…</i>, <i>Sync to Cloudflare…</i>; Infisical, Vault and OpenBao, 1Password, Bitwarden, Bitwarden Secrets Manager, Doppler, AWS Secrets Manager, Cloudflare).
<i>Read-only</i> in the settings turns all writing off.</p>
<!-- Plugin description end -->

Works in JetBrains IDEs based on the IntelliJ Platform **2026.1 and newer**. The plugin is built and tested against the oldest
supported IDE (`platformVersion` in `gradle.properties`) and verified against the latest IntelliJ IDEA, WebStorm, PyCharm, GoLand,
Rider and DataGrip in CI. It declares no upper build limit.

> **Status: all milestones of the [design](docs/DESIGN.md) are implemented (M1–M4).** Feedback and issues welcome.

## Quick start

1. *Settings › Tools › EnvBridge › Connections › +*: pick **Infisical Cloud (US)**, **(EU)** or enter your instance's
   URL, and choose a sign-in method (see [Signing in](#signing-in)). Then **Sign In**.
2. Tell the IDE which Infisical project to use. Either run `infisical init` in the project (the plugin reads `.infisical.yaml`),
   or pick the project and environment under *This Project* in the same settings page.
3. In a run configuration, open *Environment variables* and add references:

   ```
   DB_PASSWORD=infisical://DB_PASSWORD
   STRIPE_KEY=infisical://prod:payments/STRIPE_KEY
   INFISICAL=infisical://*
   ```

4. Run or debug it. The variables arrive in the process as real values. The *Secrets* tool window (right side) shows what's
   available, and its *Run Configuration Preview* shows what a configuration would receive.

## References

A reference is the value of an environment variable:

| Reference | Means |
|---|---|
| `infisical://KEY` | `KEY` from the root folder of the bound environment |
| `infisical://workers/KEY` | `KEY` from folder `/workers` of the bound environment |
| `infisical://prod:KEY` | `KEY` from the root folder of environment `prod` |
| `infisical://prod:backend/api/KEY` | `KEY` from folder `/backend/api` of `prod` |
| `infisical://*` | every secret of the root folder of the bound environment. The variable's own name is only a label and is not passed on |
| `infisical://staging:backend/**` | every secret of `/backend` in `staging`, subfolders included |
| `infisical://KEY?project=<id>&connection=<name>` | another project or connection (`?env=` and `?path=` are accepted too) |

Folders are absolute from the environment's root, so a reference alone says which secret it is; only the environment comes from
the binding unless written before a colon. The folder in *This Project* is a default for new secrets and the tool window, not for
references. A reference written the old way (`infisical://prod/KEY`, environment first) now names folder `/prod`; a launch with it
stops and says to write `infisical://prod:KEY`.

- **Precedence**: values typed into the run configuration win over references, and references win over whole-folder imports.
  Among imports, later ones win.
- Secret imports and `${…}` references inside Infisical are resolved like the Infisical CLI resolves them (folder secrets win over
  imported ones). Personal overrides are applied.
- The environment comes from (highest first): the reference → `ENVBRIDGE_ENVIRONMENT` (or the older `INFISICAL_ENVIRONMENT`) set on the run configuration → the
  environment picked in the IDE → `.infisical.yaml`'s Git branch mapping → its default environment → `dev`.

## Where references work

| Where | How |
|---|---|
| Run configurations: Application, JUnit, TestNG, Spring Boot, Kotlin, shell scripts, … | *Environment variables* of the configuration |
| Gradle, Maven | *Environment variables* of the run configuration (Maven: or the project's Maven runner settings) |
| Node.js, npm / pnpm / Yarn / Bun scripts | *Environment variables*; Bun and Deno work as interpreters / package managers of these configurations |
| Python: scripts, modules, pytest, Django, FastAPI, Flask | *Environment variables* |
| Go: Go Build, Go Test | *Environment* |
| Docker Image, Dockerfile, Docker Compose | *Environment variables* of the Docker run configuration. They become the container's environment, or for Compose the environment of `docker compose`, so `${VAR}` interpolation and `environment: [VAR]` pass-through pick them up. Nothing is written to disk |
| `.env` files | Any run configuration that loads env files (also the *Environment file* field of Node.js and npm): when an attached `.env` contains references, the plugin reads it, resolves the references and passes all its variables. Node.js and npm launches also resolve references in the `.env` files the tool reads by itself: those keep process variables over the file (only references are passed; the tool reads the other values itself). Which files follows the tool (with *Layered .env files* off), read from the npm script in `package.json` (scripts it runs in turn included, plus the configuration's arguments after `--`) or the Node.js file and its arguments: **Vite** `.env`, `.env.local`, `.env.[mode]`, `.env.[mode].local` (mode from `--mode`, else development for `vite` / `vite dev` / `vite serve`, production for `vite build` / `vite preview`); **Next.js** `.env`, `.env.[mode]`, `.env.local`, `.env.[mode].local` (`next dev` development, `next build` / `next start` production, `NODE_ENV=test` test without `.env.local`); **Nuxt** the `--dotenv <file>`, else `.env`; **Create React App** like Next.js (`react-scripts start` / `build` / `test`); **dotenv-flow** (`node -r dotenv-flow/config …`, or a `node` script of a package depending on it) `.env.defaults`, `.env`, `.env.local` (not in test), `.env.[NODE_ENV]`, `.env.[NODE_ENV].local`; **Wrangler** (`wrangler dev`, `wrangler pages dev`) `.env`, `.env.local`, `.env.[env]`, `.env.[env].local` (env from `--env`, else `CLOUDFLARE_ENV`). Other commands: `.env` and `.env.local`. References in such a mode file follow its name (`.env.production` reads `prod`, see below). Values set on the configuration still win. **Binding comments**: `KEY= # infisical://KEY` or `KEY=local-fallback # infisical://prod:KEY` keeps the file valid for tools outside the IDE (they read the plain value) while IDE launches get the secret. An inspection marks plaintext values of secrets in `.env` files; Alt+Enter binds them (clearing the value or keeping it as a local fallback), and *Bind to Secret* binds an empty `KEY=` line |
| Decorators in `.env` files (env-spec) | Comments such as `# @required @sensitive @type=string(startsWith=sk-)` above a variable (or after it: `KEY= # @required`), as in varlock's `.env.schema`, work in every `.env` file a launch reads. **`@required`** (or the header's `@defaultRequired=true` / `infer`; `@optional` overrides): a launch whose value ends up empty or unset is stopped, naming the variables. **`@sensitive`** (or `@defaultSensitive`; `@public` overrides): the value is masked in the console like a secret. **`@internal`**: checked, but not passed to the process. **`@type`** (`string(startsWith=, endsWith=, matches=regex(…), minLength=, maxLength=)`, `enum(a, b)`, `number`, `integer`, `port`, `url`, `boolean`, `email`, `uuid`): a value that doesn't fit is reported by name when the launch starts (the launch goes on). Launches of configurations whose files use none of these are unchanged; *Settings › Tools › EnvBridge › Apply env-spec decorators of .env files at launch* (on) turns it off. A `.env.schema` next to the files adds its decorators |
| Layered `.env` files | *Settings › Tools › EnvBridge › Layered .env files* (off by default): launches read `.env.schema` < `.env` < `.env.local` < `.env.[environment]` < `.env.[environment].local` (later ones win) from the program's directory (Node.js, npm) and next to an attached `.env`, `[environment]` being the launch's environment (status bar, `ENVBRIDGE_ENVIRONMENT`, *Run with environment…*), and pass all their variables, references resolved. From `.env.schema` only plain values count (defaults); `KEY=` and function calls there are left out. The environment's other names count too (see the next row): with `dev` selected, `.env.schema` < `.env` < `.env.local` < `.env.development` < `.env.dev` < `.env.development.local` < `.env.dev.local`, so `.local` files win over shared ones and, among each, the environment's own name wins |
| `.env` templates (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`, also `example.env` and `.env.local.example`) | Never read at launch (unless you attach one to a configuration yourself). When a launch EnvBridge handles has a template next to its `.env` files (the program's directory, an attached file's directory), keys the template lists **without a value** (`KEY=`, or marked `# @required`) that nothing sets (no secret, `.env` file, value on the configuration, local override or variable of the IDE's environment) are named in a warning and in the console summary; the launch goes on. Keys with a placeholder value (`PORT=3000`) or `# @optional` are optional |
| Environment names in file names | Built-in aliases `dev` ↔ `development`, `prod` ↔ `production`, `stage` ↔ `staging`, `test` ↔ `testing`, in both directions (environment `production` also reads `.env.prod`). *Settings › Tools › EnvBridge › This Project › .env file names of environments* replaces them per environment (`prod` → `live, production`; `dev` → `dev` turns the aliases of `dev` off); the environment's own name always comes first and wins, then the listed names in order. **References in `.env.production`** (or `.env.prod.local`, `production.env`, any `.env.<name>` whose name belongs to an environment of the bound project) without an environment read that environment, in the editor (hints, hover, the missing-secret inspection, completion, *Bind* / *Extract*) and at launch whenever the file is read, as if they said `?env=prod`; the production guard asks as usual. `.env`, `.env.local`, the defaults files `.env.schema` and `.env.defaults`, and templates (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`) follow the selected environment, as does a name no environment claims (`.env.qa` without a `qa` environment) |
| Rider: .NET Project, .NET Executable (ASP.NET Core included) | *Environment variables* of the configuration. *Launch profile* configurations take their variables from `launchSettings.json`, which the plugin can't intercept: use a .NET Project configuration with references instead |
| Database data sources | *Data Source › Authentication: EnvBridge secrets*: the password as a reference (the "…" buttons pick one from the bound environment), the user as a reference or a plain name; references are resolved when a connection opens and the values are never stored. Both fields are saved in the shared `.idea/dataSources.xml`, so a plain password is refused (marked in the dialog and not saved); for a plain password use the IDE's own *User & Password* authentication, which keeps it in the IDE's password storage. A plain password saved by an earlier version still connects, with a warning, and is never shown; replace it with a reference or remove it from the dialog |
| Terminal | **New Terminal Tab with Secrets** (next to the terminal's **+**, or *Tools* menu) opens one tab with the secrets, in any shell (PowerShell, cmd, bash, zsh). To give every new tab secrets: *Settings › Tools › EnvBridge › Terminal*, opt in and list what tabs get (a scope import or `NAME=infisical://KEY`, one per line; left empty, every secret of the bound environment, written for the bound secret manager: `infisical://*`, `vault://#*`, …). **Load Secrets into This Terminal** puts them into the shell of the current tab instead, in that shell's own syntax, decided from the tab's shell: PowerShell, cmd, bash / zsh / sh (also Git Bash and WSL on Windows) or fish. The values go through a short-lived owner-only file the shell loads and deletes, so they appear neither on screen nor in the shell history. Typing `export KEY=infisical://…` yourself does nothing: nothing resolves references inside a running shell. As for launches, nothing is fetched for a project you haven't trusted (Trusted Projects) |

## varlock compatibility mode

*Settings › Tools › EnvBridge › varlock compatibility mode* (off by default) reads `.env` files the way
[varlock](https://github.com/dmno-dev/varlock) (1.25.0) does, for projects that already describe their configuration in a
`.env.schema`. Nothing of varlock runs: no Node.js, no varlock CLI, no varlock plugins. EnvBridge resolves the values itself,
through the connections you are signed in to.

### Resolving varlock values at launch

With the mode on, a launch reads the layered files (`.env.schema` < `.env` < `.env.local` < `.env.[env]` < `.env.[env].local`, as
with *Layered .env files*, which the mode implies) and evaluates item values:

| In the file | What EnvBridge does |
|---|---|
| `infisical()`, `infisical("KEY")`, `infisical("KEY", "/path")`, `infisical(id, "KEY")`, `allowMissing=true` | Reads the secret through an Infisical connection, in the project and environment of `@initInfisical(projectId=…, environment=…, secretPath=…)` (else the project's binding). With two arguments the first is an instance only when an `@initInfisical(id=…)` declares it, else it is the name and the second the folder |
| `vaultSecret("secret/db#password")`, `vaultSecret("secret/db", key="PORT")`, `vaultSecret("secret/db")` (the item's name is the field), `vaultSecret()` with `defaultPath`, `raw=true` (every field as a JSON object) | Reads through a Vault / OpenBao connection: the first path segment is the mount. `@initHcpVault(url=…, namespace=…, defaultPath=…, pathPrefix=…)` are honoured |
| `op(op://vault/item/field)`, `op(id, op://…)`, `allowMissing=true` | The `op://` reference itself, through a 1Password connection; `@initOp(connectHost=…)` picks your Connect connection with that URL, `account=` prefers a connection with that account. `?attribute=otp` and other attributes are refused with a message |
| `doppler()`, `doppler("KEY")`, `doppler(id, "KEY")` | `@initDoppler(project=…, config=…)` give the project and config |
| `awsSecret()` (the item's name), `awsSecret("name")`, `awsSecret("name#key")`, `awsSecret("name#db.host")` (nested JSON), `awsSecret("name", key="k")`, `awsSecret(id, "name")` | AWS Secrets Manager, by the secret's exact name (also with a *Name layout* on the connection); `namePrefix` of `@initAws` is prepended, `region=` picks the connection of that region. Without a key: the secret's plain string, or its JSON |
| `bwp("item")`, `bwp("item", field=username)`, `bwp(id, "item")` | A field of a Bitwarden / Vaultwarden vault item through a Bitwarden connection (`@initBwp(…)`), as the plugin reads it with `bw get item`: the item is its ID, or what bw's search finds by name, username, URI host or notes **anywhere in the vault** (several matches stop the launch, naming them). `field=` is `password` (the default), `username`, `notes`, `uri` (the first), `totp` (the **stored seed** or `otpauth://` URI, not a code, as varlock gives it) or a custom field by name, ignoring case |
| `bitwarden("<secret id>")`, `bitwarden(id, "<secret id>")` | A Bitwarden Secrets Manager secret by its ID (a UUID), in any project the machine account of your Secrets Manager connection can read. `@initBitwarden(apiUrl=…, identityUrl=…)` picks the connection with those addresses; the header's `accessToken=` is never read |
| `$NAME`, `${NAME}`, `${NAME:-default}`, `"text ${A} $B"`, `ref(NAME)` | Interpolation and references to other items (or values set on the run configuration). Single-quoted values are taken literally, `\$` isn't expanded |
| `concat(…)`, `fallback(…)`, `forEnv(…)`, `eq`, `if`, `ifs`, `not`, `and`, `or`, `isEmpty`, `cache(x)` (just `x`) | Evaluated as varlock does |
| `@currentEnv=$APP_ENV` | The environment of the launch (which `.env.[env]` files are read, what `forEnv(…)` sees): *Run with environment…* first, then the item `@currentEnv` names (its value on the run configuration, else in `.env.schema` / `.env` / `.env.local`), then EnvBridge's selected environment |
| `@import(./other.env, pick=[A, B], omit=[C], allowMissing=true, enabled=forEnv(dev))` | Adds that file's items below the importing file's. Only files inside the project: an absolute path or `../` out of it is refused |

**Refused, always**: `exec(…)` and `$(command)` (no command runs from an env file), `keychain(…)`, `varlock(…)` (local
encryption), `generateOtp(…)`, `vaultToken()` (EnvBridge never hands its sign-in token to a process). **Not supported**:
`awsParam(…)` (AWS Systems Manager Parameter Store: keep the value in Secrets Manager and use `awsSecret(…)`), `@setValuesBulk(…)`
with `infisicalBulk()`, `dopplerBulk()` or `opLoadEnvironment()` (give each variable its own function, or import a whole folder or
config with an EnvBridge reference such as `INFISICAL=infisical://*` / `DOPPLER=doppler://*`), and other functions (`random…`,
`remap`, plugin functions of other secret managers, …). Each stops the launch before anything is fetched with a message saying
why; the notification names the variable and the function (never a value) and opens the file. `@plugin(…)` is ignored: plugins
are never loaded. Function shapes follow the plugins as published: `@varlock/1password-plugin` 2.0.7, `infisical-plugin` 2.1.3,
`hashicorp-vault-plugin` 2.1.2, `doppler-plugin` 2.0.2, `aws-secrets-plugin` 1.3.0 and `bitwarden-plugin` 2.0.3 (`bwp()` and `bitwarden()`).
`allowMissing=true` exists only for
`infisical()` and `op()`, as in varlock. Plugin data types (`@type=dopplerServiceToken`, `awsAccessKey`, `bwSessionToken`, `bitwardenAccessToken`, `opServiceAccountToken`,
…) are checked as the plugins check them and make a variable sensitive and internal where the plugin says so.

**Instances and connections.** `@initInfisical(siteUrl=…)`, `@initHcpVault(url=…)`, `@initOp(connectHost=…)` and
`@initBitwarden(apiUrl=…, identityUrl=…)` choose the connection with that URL (`@initAws(region=…)` one with that region); a launch fails when you have none, EnvBridge never connects to a server you
didn't add. Otherwise an instance with an ID (`@initHcpVault(id=prod, …)`, `vaultSecret(prod, …)`) uses your connection of that
provider named like it (`prod`), and an instance without an ID the project's binding (`@initBwp` names no server: `bw` keeps its own, so
its instances always work this way). **Credentials in `@init…`**
(`clientSecret=`, `token=`, `secretId=`, `serviceToken=`, `sessionToken=`, `masterPassword=`, `accessToken=`, …) are never read; written inline, they get a warning. Items only
credentials refer to (`INFISICAL_CLIENT_SECRET=`) aren't required.

Resolved values are secrets like any other: masked in the console (also a secret inside a `concat(…)`), listed in the launch
summary, subject to the production guard and to local overrides. `@required`, `@sensitive`, `@internal` and `@type` apply to the
resolved values, with varlock's defaults for files without `@defaultRequired` / `@defaultSensitive` (required and sensitive).
Values set on the run configuration win over the files. EnvBridge references (`infisical://KEY`, binding comments) keep working
in the same files.

In `.env` files the editor understands these functions too: masked hints, hover and *Secret missing* work on `infisical()`,
`vaultSecret(…)`, `doppler(…)` and `awsSecret(…)` with plain arguments (not on `bwp(…)`, which searches the vault rather than naming
an item's place, nor on `bitwarden(…)`, which names a secret by its ID); *Extract Value to Secret Manager…* and *Bind to Secret…*
(when clearing the value) write `KEY=infisical()` instead of a binding comment (for a Bitwarden value `bwp("item")` or
`bwp("item", field="f")`, named by the item's name; a `totp` value stays a reference, since `bwp()` would give the seed); renaming or moving a secret rewrites the
functions that read it (`infisical("OLD")` → `infisical("NEW")`).

## In the editor

| Feature | Where |
|---|---|
| Folders | References name their folder: `infisical://workers/KEY` (a bare `infisical://KEY` is the root). After `infisical://`, completion lists the keys of every folder, each with its folder, and inserts `workers/KEY` for other folders; after `infisical://workers/` it lists that folder; masked hints show the folder (`dev:/workers ••••••`); a launch that misses a key names the folders that have it |
| Completion of secret keys | Inside `System.getenv("…")`, `process.env.…`, `Bun.env.…`, `import.meta.env.…`, `os.environ["…"]`, `os.getenv("…")`, `os.Getenv("…")`, `Environment.GetEnvironmentVariable("…")`, `ENV["…"]`, `env("…")`, `${…}` and after `infisical://`, in any file. Keys that exist only in other environments are shown struck out. Inside `op://` references: the vault, then the item, then its fields (`op://Dev/Database/`); inside `vault://` references: the mount, path segments and, after `#`, the secret's fields (`vault://secret/myapp/db#`), also in the short forms `vault://#` and `vault://./db#`; inside `bw://` references: folders and collections, then items, then their values (`bw://Work/Database/`). In `.env` files the schemes themselves: typing the `#` of a binding comment (`KEY= # `) offers `infisical://`, `doppler://`, `vault://`, `op://` and the others whose values can be read, the bound provider first (Ctrl+Space also offers them as the value, `KEY=`), and accepting one goes on to its keys. Names and keys of what the editor knows (see *Keeping up to date*), never values |
| Key icon in the gutter | Click to reveal the value briefly; menu: copy (the clipboard is cleared again), override locally, show in the tool window (selects the secret) |
| Masked hint (`dev ••••••`) | After code that reads a secret and on references in `.env` files; click it to open the secret in the Secrets tool window |
| `.env` intentions | *Bind to Secret…* (choose from every folder of the bound environment, root included, same and similar names first; a key from another folder is written as `infisical://folder/KEY`; clear the value or keep it as a local fallback) and *Extract Value to Secret Manager…* (creates the secret from the value, then binds the line and clears it) |
| *Move File to Secret Manager…* | Editor and project view context menu of a `.env` file (not templates such as `.env.example`, `.env.sample`, `.env.template`, `.env.dist`, nor the defaults files `.env.schema` and `.env.defaults`): every plaintext value (not references, bindings or empty values) goes to the bound project. The environment is the one the file name names (`.env.production` → `prod`, with the aliases dev↔development, prod↔production, stage↔staging, test↔testing or the project's *.env file names of environments* table, the same rule as the editor and launches), else the selected one; environment and folder can be changed. A preview lists each key as *Create*, *Overwrite* (a different value exists; only when ticked) or *Skip write* (same value), values masked unless *Show values* is ticked. The moved lines then get a reference, as *Extract Value to Secret Manager…* writes it, in one undoable change; a key whose write failed (or waits for approval) keeps its value and is reported. Not while *Read-only*; asks before a production environment |
| *Compare .env Files…* | Context menu of a `.env` file or a directory with them, and the Secrets tool window toolbar next to *Compare Environments…*: a table of keys × the directory's `.env*` files (`.env`, `.env.local`, the others, templates last and marked) telling for each whether it is a reference (shown), plaintext (never shown), empty or missing. *Only keys that differ* hides keys every file has in the same form |
| `.env` templates | Templates are committed, so they get no plaintext-secret warnings and no *Bind* / *Extract* intentions. Two inspections mark required template keys that neither the bound environment nor the `.env` files next to the template provide, and keys of those `.env` files the template doesn't list (quick fix: add `KEY=`). **Update .env.example** (right-click a `.env` file, or *Tools*) adds the keys of the `.env` files and of the bound environment's secrets to the template, creating `.env.example` if there is none: values blank, existing comments, order, placeholders and keys kept. **Create .env from Template…** (right-click a template) creates `.env` or `.env.local` (asks before replacing one) with each key that is a secret of the bound environment bound to it (`KEY= # infisical://KEY`) and the template's placeholders elsewhere. No secret value is ever written to a file |
| env-spec decorators | In `.env` files that use decorators: completion of decorator names after `# @`; the inspection *env-spec decorators in .env files* reports malformed decorator comments, unknown or misspelled decorators (quick fix), header-only decorators on a variable and the other way round, repeated ones, `@required` with `@optional`, invalid `@type` values and plain values that don't fit their `@type` |
| Editing secrets | *Edit Secret…* in the tool window: change the value (filled in masked, *Show* reveals it), the comment and the key of a secret defined in that folder. Changing the key renames the secret (refused when that name is taken in the folder; the value is kept unless you change it), and *Update references in this project* (on by default) rewrites run configurations, `.env` files and the terminal's references to the new name, undoable with Edit › Undo. References that name no environment follow the selected one, so they are left as they are (the rename applies to one environment); the notification offers *Update Those Too*. Same permissions, prod guard and change requests as creating |
| Moving secrets | *Move…*, Cut / Paste (the IDE's shortcuts) and drag and drop onto a folder or environment in the tool window, always through a confirmation where destination folder (with completion), environment and overwriting can be changed. Value, comment, tags and metadata are copied first; the originals are removed only after that worked |
| Tags, rotation and metadata | Shown after a secret's name and in its tooltip. **Infisical**: tags, a *rotated* badge on secrets a secret rotation manages (hover for the rotation's name and schedule), reminders; *Edit Secret…* and *New Secret…* pick tags from the project's tags; *Rotate Now…* on a rotated secret runs its secret rotation (confirmation, prod guard, not while *Read-only*; needs the Secret Rotation *Rotate Secrets* permission). A rotated secret's value and key aren't edited from the IDE (Infisical refuses it), its comment and tags are. **Vault/OpenBao** (KV v2): the secret path's `custom_metadata`, read only when you hover or open *Edit Secret…*, edited there as a description and `key=value` lines. **1Password**: item tags. **AWS**: an environment's description, tags and rotation |
| Deleting secrets | *Delete…* (or the Delete key): type the key to confirm (*Copy Name* copies it), or the number of secrets for several |
| Read-only | *Settings › Tools › EnvBridge › Read-only*: this IDE never creates or changes secrets and environments; the write actions are turned off and every write is refused before it is sent. Reading and injecting are unaffected |
| Switching environments | Double-click an environment in the tool window (or *Use This Environment* in its context menu) to bind the project to it: references, run configurations and terminals then read it. In the bound project it switches right away; another project or connection asks *Bind this project to …?* first, and a production environment asks first either way (as in the status bar). The environment in use is bold and marked *in use* |
| Creating environments | *New Environment…* in the tool window, or New / Alt+Insert with a project selected (a project has no folder for secrets): name and slug. Infisical, Doppler (branch configs), AWS Secrets Manager and Vault with an environment layout; the action isn't offered elsewhere. Same permissions as creating secrets |
| Editing environments | *Edit Environment…* (context menu, F4 or Shift+F6 on an environment): name and slug, for Infisical and Doppler (a config has only its name). A new slug breaks what names the old one (references, other machines' bindings, run configurations, CI), which the dialog says; this project's binding follows. *Delete Environment…*: type the slug to confirm, production asks again, and the environment in use can't be deleted (switch first). Not for AWS or Vault, whose environments are part of every secret's name or path. *Read-only* turns all of these off |
| Creating secrets | *New Secret…* in the tool window and *Extract Value to Secret Manager…* in `.env` files: key, value, comment, environment and folder. Needs browser sign-in or a machine identity with write permission (OAuth applications are read-only). A folder with a change policy gets a change request instead |
| Tooltip | The environments that define the key, and its comment. Values are never shown unless you ask |
| Keeping up to date | What completion, hints and tooltips know is read in the background, keys only, and refreshed every 10 minutes (or the cache time, if you set it longer) and when the binding changes; it reuses what the tool window just read. *Refresh* in the tool window reloads it. Vault/OpenBao, 1Password and Bitwarden index only the bound folder (secret path or item; with an environment layout, Vault also each environment's own path), and Doppler only root configs plus the bound one, to save requests (see their sections) |
| Masked hint | `dev ••••••` after code that reads a secret (Settings › Editor › Inlay Hints › EnvBridge) |
| Inspection *Secret missing in the bound environment* | An `infisical://KEY` whose key doesn't exist, or a variable other environments define but the bound one doesn't. Quick fix: switch environment |
| Status bar | `Infisical: dev`, click to switch. Production-like environments show a warning icon |
| *Run › Run with Secrets Environment…* | Runs the selected configuration once against another environment |
| Prod guard | Asks before a launch or terminal uses secrets from production environments, and before secrets there are created or changed. Production is whatever matches the name pattern `prod*, production*, prd*, live*` (*General*; `prd` is Doppler's production config) plus the project's own picks (*This Project › Production environments*, e.g. `main, eu-live`); the project's list adds to the pattern, never replaces it. Binding the project to a production environment asks too, wherever it happens (tool window, status bar, quick-fix, *Apply* in *This Project*). *Ask before secrets from production environments are used or changed* turns the prompt off; production stays marked |
| Console masking | Best effort: values handed to a running process are replaced by `••••••` in its Run / Debug console from its first line of output (values of at least 4 characters). Each line of a multi-line value (a PEM key) and the JSON-escaped and URL-encoded forms of a value are masked too. Not caught: a value split across output chunks, other encodings (base64, hex, …) and console output saved to a file. Don't rely on it to keep a program from printing its secrets |
| Local overrides | Your own value for a secret, for this project on this computer, kept in the IDE's password storage |
| `appsettings*.json` | Settings an Infisical secret overrides at run time get a key icon and tooltip; the inspection *Plaintext secret in appsettings* reports values Infisical provides (quick fix: clear the value) |
| Bound project only | With a project bound (and *Only use the bound project*, default on), the tool window shows only that project and references to other projects or connections are refused |

## varlock compatibility mode

For projects that use [varlock](https://varlock.dev)'s `.env.schema` (env-spec, varlock 1.25.0). Off by default: *Settings › Tools ›
EnvBridge › varlock compatibility mode*. EnvBridge is not affiliated with varlock and never runs varlock, its plugins or the
functions in your files.

### In the editor

Active in `.env.schema` files, in the `.env` files next to one (`.env`, `.env.local`, `.env.[environment]`, …), and in `.env` files
that use decorators or function values; other `.env` files are left alone. It works on top of whatever handles `.env` files in
your IDE (plain text, or a DotEnv plugin, whose colours and commenting stay).

| Feature | What it does |
|---|---|
| Highlighting | Decorators, function calls, `$KEY` / `${KEY}` / `ref(KEY)` references, `@type` names and options, argument names, `true` / `false` / `infer` and `@import` paths; in files no plugin highlights (`.env.schema` as plain text) also keys and comments. Colours: *Settings › Editor › Color Scheme › varlock (EnvBridge)* |
| Completion | Root decorators (`@currentEnv`, `@defaultRequired`, `@import(…)`, `@plugin(…)`, `@initOp(…)`, …) in the header and item decorators (`@required`, `@sensitive`, `@type=…`, …) at variables, each with its `(` or `=`; `@type=` names (also the plugins' types, such as `dopplerServiceToken`) and their options (`string(startsWith=…)`); parameter names inside `@initDoppler(…)`, `@initAws(…)` and the other plugins' `@init…`; decorator values (`true`, `false`, `infer`, `forEnv(…)`); functions in values (`ref`, `concat`, `fallback`, `remap`, `forEnv`, `regex`, `exec`, `cache`, …, and the plugins' `op`, `infisical`, `vaultSecret`, `doppler`, `awsSecret`, …); the allowed values after `KEY=` when the variable's `@type` is an `enum(…)` (also declared in `.env.schema` when you edit `.env`); variable names of all the layered files after `$`, `${` and in `ref(…)` |
| Checks | The inspection *varlock rules in .env files*: deprecated decorators with their replacement (`@redactLogs` → `@redact` has a fix), unknown functions (with a suggestion), `op()` / `infisical()` / `vaultSecret()` / `doppler()` / `awsSecret()` without their plugin in the header (`@plugin(…)` or `@initOp` / `@initInfisical` / `@initHcpVault` / `@initDoppler` / `@initAws`), `$KEY` and `ref(KEY)` to variables no layered file defines, `@currentEnv` naming a missing variable, `@import` of a missing file (unless `allowMissing=true`), and values that don't fit a `@type` declared in another file, such as an invalid enum value in `.env`. Root decorators on variables (and the other way round), `@required` with `@optional` and type mismatches in the same file are reported by *env-spec decorators in .env files* |
| Documentation | Quick documentation (Ctrl+Q / F1) and hover on decorators and functions: what they do, with a link to varlock's documentation |
| Navigation | Ctrl+click (Go to Declaration) on `$KEY`, `${KEY}` or `ref(KEY)` goes to the variable in `.env.schema` and the other layered files; on `@import(./.env.shared)` to that file |
| Comments | Enter at the end of a `#` comment line continues the comment, so decorator blocks are written line by line |

## Signing in

| Method | Use when | Setup |
|---|---|---|
| **Browser sign-in** | You have an Infisical account (default) | None. The plugin opens `<instance>/login` in your browser and receives the session on a one-time `127.0.0.1` port, as `infisical login` does |
| **OAuth application** | Your organization wants least-privilege, read-only tokens | An org admin creates an OAuth application (*Organization Settings › OAuth Applications*) with the redirect URI `http://127.0.0.1:51327/callback` (or your chosen port) and shares the client ID and secret. The token can only read secrets (`secrets:read`). Such tokens may not be allowed to list projects; bind the project ID through `.infisical.yaml` or the settings |
| **Machine identity** | No browser, or a dedicated identity | A machine identity with Universal Auth: client ID and client secret (and optionally the organization slug) |

### HashiCorp Vault and OpenBao

One provider covers both (same API). In EnvBridge terms a **KV mount** (version 1 or 2) is a project, a **namespace** is an environment
(`root` without one), a **secret path** is a folder and the secret's **fields** are its keys. References name the mount and path the
way `vault kv get secret/app/db` does:

```
DB_PASSWORD=vault://secret/app/db#password
VAULT=vault://secret/app/db#*                          every field of secret/app/db
VAULT=vault://secret/app#**                            every field of every secret below secret/app
TEAM_DB=vault://secret/app/db#password?namespace=team-a
```

| Method | Setup |
|---|---|
| **OIDC (browser)** | The OIDC auth method's role must allow the redirect URI `http://localhost:8250/oidc/callback` (the Vault CLI's; the port can be changed). Role and auth mount path are optional |
| **Token** | Paste a token, or leave it empty to use the Vault CLI's `~/.vault-token`. EnvBridge never revokes such a token on sign-out |
| **AppRole** | Role ID, and the secret ID (kept in the password storage) |
| **Userpass / LDAP** | Username, and the password (kept in the password storage) |

Every method also takes a **namespace** (where to sign in; the default environment), **more namespaces** to show, and the **KV
mounts**, needed only when the token may not list secret engines. Renewable tokens are renewed before they expire; AppRole,
userpass and LDAP sign in again by themselves; OIDC asks you to sign in again.

**KV version 1 and 2** mounts both work, for reading, injecting and writing. EnvBridge finds a mount's version the way the
Vault CLI does (it asks the server once per mount and remembers it for a few minutes), so nothing needs to be configured.

**Environments in paths (environment layout).** Open-source Vault and OpenBao have no namespaces, so most teams put the
environment into the path: `secret/myapp/dev/db`, `secret/myapp/prod/db`. Set the connection's **Environment layout** to say
where, with `{project}` and `{env}` as whole path segments: `{project}/{env}` (`secret/myapp/dev/db`), `{env}/{project}`
(`secret/dev/myapp/db`), `{env}` (a mount per application) or with fixed segments (`apps/{project}/{env}`). Then a project is the
mount plus the application (`secret/myapp`), its environments are the paths found at `{env}`, and the status bar switcher, the
production guard, *Compare environments* and *Run with environment…* work as with Infisical. Empty (the default) keeps
namespaces as environments, so existing connections and references are unchanged. With a layout everything is read in the
connection's namespace. A short reference follows the selected environment:

```
DB_PASSWORD=vault://./db#password            secret/myapp/<selected environment>/db
MODE=vault://#MODE                           the environment's own path, secret/myapp/<selected environment>
PROD_DB=vault://./db#password?env=prod       always prod
DB_PASSWORD=vault://secret/myapp/dev/db#password   a full path still means exactly that secret
```

Editor hints (hover, inlay hints, the missing-secret inspection, completion) know both forms: a full path that follows the layout
is shown as the environment and folder it reads.

`./` (or nothing before `#`) means "in the bound project and the selected environment", so `ENVBRIDGE_ENVIRONMENT` and
*Run with environment…* switch these references too, and *Copy Reference* writes them for the bound project. *New Environment…*
writes nothing to Vault: the environment shows until you add its first secret, which creates its path. Renames and moves update
full references by their path and short ones like other references that follow the selected environment.

**Writing**: *New Secret…*, *Edit Secret…*, *Move…* and *Delete…* change one field of a secret (the secret path is the folder; at
least one path segment below the mount). Each write reads the secret, changes the field and writes the whole secret back, so the
other fields keep their values and types. Moves work between secrets, mounts (also between KV versions) and namespaces; a field
is written to its new place before it is removed from the old one, and a name already taken there stops the move before anything
is written. The token's policy decides what is allowed. Namespaces themselves are not created from the IDE (environments of an
environment layout are, see above).

- **KV v2**: the write is a new version with check-and-set, so a change someone made meanwhile is refused instead of
  overwritten. Removing a secret's last field deletes its latest version, which Vault can restore.
- **KV v1** has no versions and no check-and-set: **a change someone else makes to the same secret between EnvBridge's read and
  its write (a fraction of a second) is overwritten, and can't be detected.** Removing a secret's last field deletes the secret
  for good (KV v1 keeps no history).

**Description and metadata** (KV v2): hovering over a secret path or one of its fields in the tool window reads its
`custom_metadata` (one request, only then; never while listing) and shows the key `description` as its description and the
other keys as tags. *Edit Secret…* edits them (they apply to the whole path, shared by its fields): saved with
`POST <mount>/metadata/<path>`, which the token's policy must allow (`update` on `<mount>/metadata/<path>`, `read` to show it).
If it doesn't, the value is still saved and you are told the metadata wasn't. Changing only the metadata writes no new version
of the secret. KV v1 has no metadata.

**Editor features** (completion, hints, tooltips, the missing-secret inspection) know the fields of the **bound folder**
(*Settings › Tools › EnvBridge › This Project › Folder*, e.g. `/app/db`) and of the secrets below it, read in the background with
a couple of requests. Fields of other secrets aren't suggested and aren't reported as missing; references to them still resolve
when you run. With the folder left at `/`, the whole mount is read (one request per folder and secret, up to 500 secrets), as
before.

### 1Password

A **vault** is a project, an **item** is a folder and the item's **fields** are its keys. 1Password has no environments, so every
vault has one, `default`. References are 1Password's own [secret references](https://developer.1password.com/docs/cli/secret-reference-syntax/),
so the ones you already use with `op run` or `op inject` work unchanged:

```
DB_PASSWORD=op://Private/Database/password
API_KEY=op://Dev/AWS Keys/prod creds/secret access key      a field in a section ("prod creds")
OP=op://Dev/Stripe/*                                          every field of the item (EnvBridge extension)
OP=op://Dev/**                                                every field of every item in the vault (at most 100 items)
WORK_DB=op://Private/Database/password?connection=Work
```

- Vault, item, section and field may be names or IDs. Names are written as they are, spaces included (as 1Password writes them);
  other special characters can be percent-encoded (`%3A`); a name with a `/` must be given by its ID, as in 1Password.
- The section may be left out: `op://Dev/Database/api key` finds the field in any section, top-level fields first. Fields are
  matched by label (case-sensitive); empty fields are skipped.
- `?attribute=` other than `value` (`otp`, `type`, …) and `?ssh-format=` are not supported and say so.
- Items that share a title, or whose title contains `/`, are shown and addressed by their IDs.
- With *Only use the bound project*, a reference may name the bound vault by its name or its ID. Hints, tooltips and the
  missing-secret inspection accept both too (a name also in other letter case, when no other vault has it).
- Field labels with spaces are recognized in the editor when the reference is quoted (`"op://Private/Stripe/api key"`) or is
  the whole value of a `KEY=` line (`API_KEY=op://Private/Stripe/api key # comment`); elsewhere a space ends the reference.

| Method | Setup |
|---|---|
| **1Password app (through the CLI)** (default) | Install the [1Password CLI](https://developer.1password.com/docs/cli/get-started/) and turn on *Settings › Developer › Integrate with 1Password CLI* in the 1Password app. **Sign In** makes the app ask you to approve; no password or token is entered in the IDE. Optional: the account (shorthand, sign-in address or ID, when you have several) and the path to `op` if it isn't found on `PATH` or in the usual install locations. Sign-out stops EnvBridge from running `op` in the background |
| **Service account (through the CLI)** | A [service account](https://developer.1password.com/docs/service-accounts/) token, kept in the IDE's password storage and given to `op` only in the environment variable `OP_SERVICE_ACCOUNT_TOKEN`, never on its command line. Sign-out forgets the token |
| **1Password Connect server** | The server's address (`http://localhost:8080` for one on your machine) and an access token, kept in the password storage. Sign-out forgets the token |

**Tags**: an item's tags are shown on the item and its fields (read-only). The connection option **Only items tagged**
(comma-separated, e.g. `dev, payments`; a tag includes its nested tags, so `env` matches `env/dev`) shows only items with one of
these tags in the tool window, whole-vault imports (`op://Dev/**`) and completion; references naming an item still work
whatever its tags.

`op` takes about half a second per call: a whole-item import is one call, a whole-vault import one call per item, and later
whole-vault imports only one call per item that changed since (1Password counts every change in the item's version). Values are
cached in memory like any other secrets.

**Editor features** (completion, hints, tooltips) know the fields of the **bound item** (*This Project › Folder*, e.g.
`/Database`): one `op item get` or Connect request every 10 minutes, which keeps a service account well within its hourly limit.
Other items' fields aren't suggested; references to them still resolve when you run. With the folder left at `/`, every item of
the vault is indexed: one listing, plus one read per item that changed.

**Open in Dashboard** (CLI methods): an item, or a field of it, opens through its 1Password private link
(`https://start.1password.com/open/i?…`, as *Copy Private Link* in the 1Password app makes), in the 1Password app or on the web;
a vault opens your account's web app. EnvBridge learns the account with `op whoami` when you sign in or the vaults are listed.
Connect servers have no account to open, so there is no link for them.

**Writing** (tool window *New Secret… / Edit Secret… / Move… / Delete…*, `.env` *Extract value to …*; off with *Read-only*):

| Action | In an item (`/Database`, or a section `/Database/Extra`) | At the vault's root (`/`) |
|---|---|---|
| New secret | Adds a concealed field with that label (to the section, if given). Refused if the item already has a field with that label. A comment is added to the item's notes as `KEY: comment` | Creates a **Password** item titled with the key, the value in its `password` field (`op://Dev/KEY/password`), the comment as its notes. Refused if an item with that title exists |
| Edit | Changes the field's value. Fields have no comments: the item's **notes** are shown as the comment, and editing it changes them. A new key changes the field's label (refused if another field of the item has it, and for built-in fields such as a login's username or password) | — |
| Delete | Removes the field (a built-in one, such as a login's password, is emptied instead). **Items are never deleted** | — |
| Move | Copies the fields into the destination item, then removes them from the source item; if that fails, you are told which now exist in both. Without *Overwrite*, a field already in the destination stops the move before anything changes | Not a destination: choose an item |

Each write reads the item and saves it whole. With Connect, the item's version is sent along: if it changed meanwhile, the save
is refused ("refresh and try again"). Through the CLI, values are handed to `op item create` / `op item edit` as the item's JSON
on standard input, never as `field=value` arguments (which other processes could read); this needs an `op` that accepts piped
item JSON. EnvBridge checks that the change took effect and says so if it didn't.

### Bitwarden and Vaultwarden

The whole vault is one project (`vault`) with one environment (`default`). **Folders** and **collections** are folders, an
**item** is a folder inside them, and the item's values are its keys. Presets: **Bitwarden (US)** `https://vault.bitwarden.com`
and **Bitwarden (EU)** `https://vault.bitwarden.eu`; for a self-hosted Bitwarden or a **Vaultwarden** server, enter its address
(`https://vault.example.com`; the API is expected under `/api` and `/identity`, as both serve it).

| Reference | Means |
|---|---|
| `bw://Database/password` | the password of item *Database*, which is in no folder (or any item, by its ID) |
| `bw://Work/Database/password` | the password of item *Database* in folder *Work* |
| `bw://Work/Prod/Database/username` | in the nested folder *Work/Prod* |
| `bw://Engineering/Shared DB/API_KEY` | custom field *API_KEY* of an organization item in collection *Engineering* |
| `bw://Work/Database/totp` | the current one-time code, computed from the item's authenticator key (also `otpauth://` keys) |
| `bw://Work/Database/uri`, `…/notes` | the item's first URI, its notes |
| `bw://<item ID>/password` | an item by its ID, wherever it is |
| `bw://Work/Database/*` | every value of the item: username, password, TOTP code, URI, notes and custom fields |
| `bw://Work/**`, `bw://**` | every value of every item in the folder and its subfolders, or in the whole vault |
| `bw://Work/Database/password?connection=Personal` | another connection |

- Folders, collections and items are names or IDs. Names are written as they are, spaces included; other special characters can
  be percent-encoded. Nested folders and collections (`Work/Prod`, Bitwarden's own nesting) are separate segments.
- A name that matches several folders, collections or items (Bitwarden allows that), or several custom fields of an item, is
  refused and the message lists the candidates by name and ID: use the ID. Items whose names clash are shown by their IDs.
- Values: `username`, `password`, `totp`, `uri` and `notes`, then **custom fields** by name (text, hidden and boolean; linked
  fields have no value of their own and are skipped). Login-only names on other kinds of items (secure notes, cards) name custom
  fields. Values an organization hides from you (*Hide password*) are listed masked and can't be revealed or copied in the tool
  window; launches still receive them, as the Bitwarden clients autofill them.
- The vault is read with one sync per launch (and for the tool window), decrypted in the IDE and kept in memory only; the next
  read checks the vault's revision first and syncs again only when something changed.

| Method | Setup |
|---|---|
| **Email and master password** (default) | Your account's email. **Sign In** asks for the master password in a password dialog, then for a two-step login code if your account uses one (authenticator app or email; with several, you choose; with email, Bitwarden sends the code). A new-device verification code is asked for when Bitwarden asks for one |
| **Personal API key and master password** | *Account settings › Security › Keys › View API key*: `client_id` (`user.…`) and `client_secret`, kept in the IDE's password storage. The API key skips two-step login; the master password is still needed to decrypt the vault |
| **Single sign-on (browser)** | The organization's SSO identifier (optional). Opens your web vault's SSO page in the system browser, which redirects back to `http://localhost:8065`–`8070`, then asks for the master password. Needs a server and organization with SSO; accounts without a master password (trusted devices, Key Connector) aren't supported |
| **Bitwarden CLI: email + password** | Like *Email and master password*, but through the [Bitwarden CLI](https://bitwarden.com/help/cli/) (`npm install -g @bitwarden/cli`, Homebrew, snap, Chocolatey…), found on `PATH` or in the usual install locations, or its path. Two-step login codes are asked for the same way |
| **Bitwarden CLI: API key** | Like *Personal API key and master password*, through the Bitwarden CLI: `client_id` and `client_secret`, kept in the IDE's password storage and handed to `bw` only in its environment (`BW_CLIENTID`, `BW_CLIENTSECRET`), then `bw unlock` with the master password |
| **Bitwarden CLI: SSO** | Single sign-on in the browser `bw login --sso` opens (SSO identifier optional), then `bw unlock` with the master password |

**The master password is never stored.** It is asked for in a password dialog each time you sign in, the keys are derived from
it (PBKDF2 or Argon2id, as the account is set up) and the password is wiped from memory. After the vault is unlocked, the
decrypted vault key (64 bytes) is kept in the IDE's password storage together with the access and refresh tokens, as this
connection's session: like Bitwarden's own "stay unlocked" option, restarting the IDE doesn't ask again. **Sign Out** removes it
all. When the session expires and can't be renewed, sign in again.

**Lock the vault** (built-in methods only) keeps the vault key out of the password storage, for when someone who can read your
keychain (or the IDE's KeePass file) shouldn't get the whole vault:

| Value | The vault key |
|---|---|
| `never` (default; also empty) | Stored with the session, as described above |
| `restart` | Kept in memory only: the vault locks when the IDE closes |
| minutes, e.g. `15` (1–1440) | Kept in memory only, and wiped once the vault wasn't used for that long (every read, launch or write counts as use); the decrypted vault in memory is forgotten with it |

The tokens, account ID and email are still stored, so a locked vault needs only the master password: reads fail with *The
Bitwarden vault (…) is locked; sign in to unlock it*, and **Sign In** then asks for the master password alone (no two-step
login code, no new sign-in), derives the master key with the account's KDF and decrypts the account's vault key from the
server again. If the stored tokens no longer work, it signs in fully. Changing the option keeps the session and applies at its
next use: a session stored with the key is rewritten without it (and with `never` again, with it). Sign Out also wipes the key
from memory. With the **Bitwarden CLI**, the master password is handed
to `bw login` / `bw unlock` only in an environment variable of that one process (`--passwordenv`), and the session key `bw`
returns (`BW_SESSION`) is what is kept in the password storage; Sign Out also logs `bw` out and deletes its data directory.

**The Bitwarden CLI methods** give each connection its own `bw` data directory under the IDE's system directory, so your own
`bw` login and server setting are never touched. They need an `https://` server address (`bw` refuses plain `http://`); for a
server with its own certificate authority, start the IDE with `NODE_EXTRA_CA_CERTS` pointing to its certificate. They are
**slower** than the built-in client: each `bw` call takes about a second, and a vault read more than 10 seconds old syncs again
(the built-in client checks the vault's revision date instead). **Password hashing**: when an account still uses fewer than
600,000 PBKDF2 rounds (older accounts), `bw` permanently raises it to 600,000 while signing in. Your master password and vault
stay the same, but your other devices are logged out and sign in again with the same password. EnvBridge reads the account's
settings first and asks before letting `bw` do that (Cancel stops the sign-in); the built-in methods never change them on their
own.

**Upgrading weak password hashing** (built-in methods): EnvBridge never changes an account's password hashing by itself. When an
account uses fewer than 600,000 PBKDF2 rounds, a notification after signing in, and the first time a connection is used in an
IDE session, says "weaker password hashing (N rounds)" and offers **Upgrade security…** and *Don't ask again for this connection*
(remembered in the settings). The upgrade does what the web vault's *Encryption key settings* do: it explains the effects (the
master password and the vault stay the same; other devices are logged out and sign in again with the same password) and asks
to confirm, asks for the master password, derives the new master key with 600,000 rounds, re-encrypts the same vault key with
it, checks locally that the result decrypts to the same key, sends it to the server, and signs in again.

**Writing** (tool window *New Secret… / Edit Secret… / Move… / Delete…*, `.env` *Extract value to …*; off with *Read-only*):

| Action | In an item (`/Work/Database`) | In a folder or collection (`/Work`), or at the root (`/`) |
|---|---|---|
| New secret | Adds a hidden custom field with that name, or fills an empty `username`, `password`, `totp`, `uri` or `notes`. Refused if the item already has it. A comment is added to the item's notes as `KEY: comment` | Creates a **login** item named with the key, the value as its password (`bw://Work/KEY/password`), the comment as its notes; in a collection, the item belongs to the collection's organization. Refused if an item with that name is there |
| Edit | Changes the value. Values have no comments: the item's **notes** are shown as the comment, and editing it changes them. A new key renames a custom field (refused for built-in values, and when the item has that name already) | — |
| Delete | Removes the custom field, or empties a built-in value. **Items are never deleted** | — |
| Move | Copies the values into the destination item (the stored TOTP key, not its code), then removes them from the source item; without *Overwrite*, a value already in the destination stops the move before anything changes | Not a destination: choose an item |

Each write reads the item, changes only what you changed (every other field, URI, password history entry and attachment stays
as it is; a replaced password, and a hidden custom field that is replaced or removed as `name: old value`, go into the item's
password history, which keeps the newest five entries, as the Bitwarden apps do) and saves it whole, encrypted (AES-256-CBC with
HMAC-SHA256) with the item's own key or the vault's. If the item changed in Bitwarden since it was read, the save is refused
("refresh and try again").

**Open in Dashboard**: opens the item in your web vault.

### Bitwarden Secrets Manager

[Bitwarden Secrets Manager](https://bitwarden.com/products/secrets-manager/) is separate from the Bitwarden password vault above:
an organization's secrets, grouped in **projects**, read by **machine accounts**. Each project is an EnvBridge project with one
environment (`default`): Secrets Manager has no environments (teams usually keep a project per environment, `Backend prod`,
`Backend dev`, and bind the one they work with). A project's secrets are its keys; there are no folders. Presets:
**Bitwarden cloud (US)** `https://vault.bitwarden.com` and **(EU)** `https://vault.bitwarden.eu`; for a self-hosted server enter
its address (identity and API under `/identity` and `/api`), or set the **Identity URL** and **API URL** options (`https://`;
plain `http://` only for `localhost`).

| Reference | Means |
|---|---|
| `bws://DB_PASSWORD` | secret `DB_PASSWORD` of the bound project |
| `bws://Backend/DB_PASSWORD` | of project *Backend* (its name or its ID) |
| `bws://Backend/*`, `bws://*` | every secret of the project |
| `bws://Backend/team%2Fdb` | a key with a `/` (or a leading or trailing space, `%`, `?`, `#`) is percent-encoded |
| `bws://Backend/DB_PASSWORD?connection=CI` | another connection |

- Projects are named by ID, by name, or by name ignoring case when that names one project; a name several projects share is
  refused with their IDs. Secrets a machine account was given without a project appear in a project *(no project)* (`bws://-/KEY`).
- Secrets Manager allows two secrets with the same key in a project: the oldest is read, the tool window says so, and writes to
  that key are refused naming both IDs (rename one in Bitwarden).
- The secrets the machine account can read are read with one sync for every project (a launch syncs once); later reads ask the
  server for changes since the last sync and reuse what they have when nothing changed.

| Method | Setup |
|---|---|
| **Machine account access token** | *Secrets Manager › Machine accounts › (account) › Access tokens › Create access token*. Paste the token (`0.<id>.<secret>:<key>`); give the machine account *Can read* (or *Can read, write*) on the projects |

**The access token is kept only in the IDE's password storage**, never in settings files, logs or command lines. It signs in
with OAuth client credentials; the identity server answers with an access token and the organization's key, encrypted with a key
derived from the access token's own encryption key (which never leaves the IDE). Values are decrypted in the IDE with the
organization's key, after checking each one's HMAC. The server's token and the decrypted organization key are kept in the
password storage as the connection's session; when the session expires the access token signs in again. **Sign Out** removes
the session and the access token.

**Writing** (off with *Read-only*): *New Secret…* creates a secret in the project (the comment is its note); *Edit Secret…*
changes the value and the note, and a new key renames it; *Move…* to another project changes the secret's project, so it keeps
its ID (with *Overwrite*, the destination's secret with that key is deleted); *Delete…* deletes the secret. Key, value and note
are encrypted with the organization's key (AES-256-CBC with HMAC-SHA256) before they are sent. A machine account that may only
read a project gets Bitwarden's refusal.

**Open in Dashboard**: the project's secrets in the web app (`#/sm/<organization>/projects/<project>/secrets`).

### Doppler

A Doppler **project** is a project and a **config** is an environment: `dev`, `dev_personal`, `stg`, `prd` and branch configs
such as `dev_feature` (shown as *dev_feature (branch of dev)*). Doppler has no folders. Values are Doppler's computed ones, so
Doppler references (`${DB_HOST}`) are resolved as `doppler run` resolves them.

```
DB_PASSWORD=doppler://DB_PASSWORD                    from the bound config
PRD_PASSWORD=doppler://prd:DB_PASSWORD               from config prd
DOPPLER=doppler://dev_personal:*                     every secret of config dev_personal
WEB_URL=doppler://PUBLIC_URL?project=web&connection=Work
```

- A folder in a reference (`doppler://app/KEY`) is refused: Doppler has none.
- Doppler's own `DOPPLER_PROJECT`, `DOPPLER_CONFIG` and `DOPPLER_ENVIRONMENT` are not injected (`doppler run` sets them).
- The CLI's `doppler.yaml` (`setup:` with `project` and `config`, or a list of them with a `path` per directory) binds the
  project and config, as `doppler setup` does. The CLI's own `~/.doppler/.doppler.yaml`, which holds its tokens, is never read.
- **Writes**: *New Secret…*, *Edit Secret…* (value, note and name; a note is shared by all configs of the project and follows a
  renamed secret to its new name), *Move…* to another
  config (copies the raw value, then deletes the original; a secret that can't be deleted stays in both and is reported),
  *Delete…*, and *New Environment…*, which creates a branch config: name it after its environment, `dev_feature` or
  `dev-feature`. Names must be uppercase letters, digits and underscores. *Read-only* turns all of it off.

| Method | Setup |
|---|---|
| **Browser sign-in** (default) | None. **Sign In** opens Doppler in your browser and shows a code in the IDE; approve in the browser if it shows the same code, as with `doppler login`. The token is kept in the IDE's password storage and revoked on sign-out |
| **Token** | A personal token (`dp.pt.…`), a service account token (`dp.sa.…`) or a service token (`dp.st.…`), kept in the password storage. A service token reads one config, so only that project and config are offered. Sign-out forgets the token but doesn't revoke it |

Editor features (completion, tooltips' "defined in", the missing-secret inspection) read the root configs (`dev`, `stg`, `prd`) and
the bound config, not the other branch and personal configs; the status bar and *Run with Secrets Environment…* still offer every config.

Doppler is a hosted service: the API address is `https://api.doppler.com` (it can be changed, e.g. for a proxy in front of it).
"Open in dashboard" opens the config in the Doppler dashboard. Doppler can't be self-hosted, so this integration is tested
against a mock of its API only, not a live account.

### AWS Secrets Manager

A connection is an AWS account in one **region**: pick the region's endpoint (`https://secretsmanager.eu-west-1.amazonaws.com`)
or type another one (a VPC endpoint, or LocalStack's `http://localhost:4566` with the *Region* option set). EnvBridge follows the
common convention of **one secret per application and environment holding key/value JSON**: the last segment of a secret's name
is the **environment**, everything before it the **project** (the name prefix), and the JSON object's top-level fields are the
keys. `myapp/dev` → project `myapp`, environment `dev`; `team/myapp/prod` → `team/myapp`, `prod`. Names without `/` are listed
under *(no prefix)*. There are no folders.

**Name layout** (optional, per connection): if your secrets are named differently, describe the names with `{project}` and
`{env}`, each exactly once: `{env}/{project}` for `prod/myapp`, `acme/{env}/{project}` for `acme/prod/myapp`, `{project}-{env}`
for `myapp-prod`. The default is `{project}/{env}`. The text around the placeholders must match exactly; `{env}` never contains
`/`, `{project}` may span several segments, and where a name could be split two ways the environment is the shortest part
(`{env}/{project}`: the first segment; `{project}-{env}`: the text after the last `-`). Names that don't follow the layout are
**not shown**; the connection says how many were left out. Fixed text at the start (`acme/`) is used as a server-side filter.
New environments are named by the layout. **References don't change with the layout**: `aws-sm://myapp/prod#KEY` always means
project `myapp`, environment `prod`, whatever the secret's name in AWS.

```
DB_PASSWORD=aws-sm://myapp/dev#DB_PASSWORD             key DB_PASSWORD of secret myapp/dev
AWS=aws-sm://myapp/dev#*                               every key of myapp/dev
DB_PASSWORD=aws-sm://#DB_PASSWORD                      the bound secret (bound prefix, selected environment)
PROD_PASSWORD=aws-sm://#DB_PASSWORD?env=prod           the bound prefix, environment prod
EU_PASSWORD=aws-sm://myapp/prod#DB_PASSWORD?connection=EU
OLD_PASSWORD=aws-sm://myapp/dev#DB_PASSWORD?versionStage=AWSPREVIOUS   the version before the current one
PINNED=aws-sm://myapp/dev#DB_PASSWORD?versionId=<version id>           one version by its ID
```

- Values that aren't strings (numbers, booleans, nested objects) are passed as their JSON text. A secret holding a **plain
  string** instead of JSON is one key named after its name's last segment (`aws-sm://myapp/STRIPE_KEY#STRIPE_KEY`). **Binary**
  secrets (`SecretBinary`) are read as text when they are valid UTF-8 (as varlock reads them) and refused otherwise; EnvBridge
  doesn't write binary secrets.
- **Versions**: `?versionStage=<label>` (such as `AWSPREVIOUS`, or your own staging label) or `?versionId=<id>` reads that version
  instead of the current one (`AWSCURRENT`, the default); not both at once. Pinned references only read: edits, moves and
  rotations always work on the current version, and editor hints don't flag a pinned reference's key as missing, since they only
  know the current keys. Each pinned reference is one `GetSecretValue` request (it isn't batched).
- A connection is one region; for a secret in another region, add a connection for it and name it with `?connection=`.
- *Secret name prefix* (optional) lists only secrets whose names start with it, for large accounts (combined with the name
  layout's fixed start, if any).
- **Descriptions, tags and rotation**: a secret's description is the comment of all its keys; changing a key's comment in *Edit
  Secret…* changes the secret's description (for every key of it; no new version is made). The tool window shows each
  environment's description, tags and automatic rotation (on/off, last and next rotation) as a tooltip, and *Rotate Now…* (in the
  environment's context menu, only where rotation is on) starts a rotation with the secret's rotation settings, after a
  confirmation (and the production guard's).
- **Fewer billed requests**: Secrets Manager bills API calls. Secrets needed together (a launch's references, the environments
  read for completion) are read up to 20 at a time with `BatchGetSecretValue`; values are kept in memory with their version, so
  browsing and completion re-read only secrets whose version changed since the last listing. Launches always read current values.
  If `BatchGetSecretValue` isn't allowed, EnvBridge reads one by one with `GetSecretValue` (and doesn't try the batch again for an
  hour).

| Method | Setup |
|---|---|
| **Access key** (default) | Access key ID, secret access key and, for temporary credentials, the session token. All three are kept in the IDE's password storage. Sign-out forgets them; the key itself isn't deactivated |
| **AWS profile** | A profile name from `~/.aws/credentials` / `~/.aws/config` (default `default`), read when needed and never copied. Profiles with static keys work as they are; **IAM Identity Center (SSO)**, role and `credential_process` profiles get temporary credentials from the AWS CLI v2 (`aws configure export-credentials`, kept in memory only): run `aws sso login --profile <name>` first when the SSO session has expired |
| **IAM Identity Center (SSO)** | Sign in in the browser without the AWS CLI: enter the SSO start URL (`https://my-company.awsapps.com/start`), the SSO region, and the account ID and role name. Leave the account ID and role name empty to pick them: when you can use several, *Sign In* shows a searchable list of your accounts (name, ID and email) and then of the chosen account's roles, and remembers the choice in the connection's settings (the only account or role is used without asking). **Choose…** next to the account ID in the connection's settings does the same at any time (signing in first in the browser if needed) and fills both fields; that is also how you **switch** account or role later (or clear both fields and sign in again). Switching keeps the sign-in. *Sign In* opens AWS's confirmation page and shows a code to compare with the one there. The session tokens are kept in the IDE's password storage and renewed automatically; the short-lived role credentials stay in memory. When the session can't be renewed, sign in again. Sign-out logs out of the AWS access portal and forgets everything |
| **Environment variables** | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN` of the IDE's process |

**Writing**: *New Secret…* adds a key to the environment's secret (creating the secret if it doesn't exist), *Edit Secret…*
changes a value or renames a key, *Move…* / *Copy* move keys between environments and prefixes, *Delete…* removes a key (the
last one leaves `{}`), and *New Environment…* creates the secret `<prefix>/<name>` holding `{}`. **AWS secrets are never
deleted.** Every write reads the secret, writes a new version that isn't current yet, and makes it current only if nobody changed
the secret meanwhile (AWS's `UpdateSecretVersionStage` with `RemoveFromVersionId`); otherwise nothing changes and you are asked to
refresh (this also happens when a rotation finishes during the write). Plain-string secrets can change their value but are never
converted to JSON. A new key's comment becomes the secret's description only when it creates the secret or the secret has none.

**IAM permissions**: reading needs `secretsmanager:ListSecrets`, `GetSecretValue` and (recommended, for fewer requests)
`BatchGetSecretValue`, which AWS only allows together with `GetSecretValue` on each secret. Writing needs `PutSecretValue`,
`UpdateSecretVersionStage`, `CreateSecret` (new environments), `DescribeSecret` and `UpdateSecret` (descriptions); *Rotate Now*
needs `RotateSecret` (and the rotation function's own permissions).

"Open in dashboard" opens the secret in the AWS console of its region. Requests are signed with AWS Signature Version 4 by the
plugin itself (no AWS SDK). Tested against LocalStack and a signature-checking mock, not a live AWS account.

### Cloudflare

Cloudflare is **write-only**: its API tells which secrets exist but never returns a value (values reach a Worker only through its
bindings at runtime). EnvBridge therefore **lists and writes** Cloudflare secrets but never reads them. In the tool window an
**account** is a project, and each **Secrets Store** (*Secrets Store &lt;name&gt;*) and each **Worker** (*Worker &lt;script&gt;*)
is an environment of it.

| Reference | Means |
|---|---|
| `cloudflare://store/<store>/DB_PASSWORD?account=<id>` | a Secrets Store secret (the store by ID or name) |
| `cloudflare://worker/api/STRIPE_KEY?account=<id>` | a secret of Worker `api` |

- References name a secret (*Copy Reference*) but **never resolve**: a run configuration, `.env` file or terminal variable holding
  one is left out (not passed on, not even as text), with a warning "values can't be read from Cloudflare". A project can't be
  bound to a Cloudflare connection, and secrets can't be moved or copied out of Cloudflare (there is no value to move).
- **Writes** (off with *Read-only*; the production guard asks for `worker:prod*` and the like): *New Secret…*; *Edit Secret…*
  sets a new value (the current one is never shown: an empty field keeps a store secret's value, so its comment and scopes can
  change alone; a Worker secret needs the value); store secrets' **scopes** (*workers*, *ai_gateway*, …; none: the store's) and
  comments; renames (a store secret is duplicated, keeping its value, then the old one deleted); *Delete…*. **Changing a Worker's
  secret deploys a new version of the Worker**, as `wrangler secret put` does.

| Method | Setup |
|---|---|
| **API token** | *My Profile › API Tokens › Create Token* (or the account's API tokens) with **Account › Secrets Store Read** and **Account › Workers Scripts Read** (**Edit** on each to write). Paste it into the connection's password field; optionally set the **Account ID** (required for an account-owned token). Kept only in the IDE's password storage; Sign In checks it with Cloudflare, Sign Out forgets it |
| **Wrangler login** | Reuses the browser login of the Wrangler CLI instead of a pasted token. Needs **Wrangler 4.57.0 or later** installed globally (`npm install -g wrangler`; found on your shell's PATH or in the usual install directories) or its full path in **Wrangler path**; a project's `node_modules/.bin/wrangler` is never used for signing in. Sign In runs `wrangler auth token --json`; if Wrangler isn't logged in, EnvBridge asks, then runs `wrangler login`, which opens your browser. The token Wrangler prints (refreshed by Wrangler when it expires) is kept **in memory only** and fetched again after a few minutes or when Cloudflare refuses it. **Scopes**: Wrangler's default login (4.4.0 and later) includes `account:read`, `secrets_store:write` and `workers_scripts:write`, which is what EnvBridge needs; if you ran `wrangler login --scopes …` with fewer, run `wrangler login` again without `--scopes`. Sign Out forgets the token and then offers to run `wrangler logout` (which logs your CLI out too); it is never run without your click |

**Sync to Cloudflare…** pushes values into a Secrets Store or a Worker's secrets from anywhere EnvBridge can read them: an
environment, folder or selected secrets of another provider (tool window context menu; *Paste* of copied secrets onto a Cloudflare
store or Worker opens it too), or a `.env` file (editor and project view context menu; plain values, and references resolved as
a launch resolves them, `.env.production` reading `prod`). Pick the connection, account and store or Worker; since Cloudflare
has no values to compare, the dialog compares **names**:

- **Add**: missing in Cloudflare, ticked.
- **Overwrite**: exists in Cloudflare (its value is unknown), **unticked** until you tick it.
- **Only in Cloudflare**: **unticked**; ticked ones are deleted only after a second confirmation.

Names can be mapped (strip a prefix, add one, UPPER or lower case); new store secrets get a comment and scopes (*workers* by
default; none: the store's). Values are **never shown**: they are read from the source only when *Sync* runs, go only into
request bodies, and are dropped afterwards. A Worker gets all changes in one `secrets-bulk` request (one new version); store
secrets are created in batches. Each row reports its own outcome (one refusal doesn't stop the others) in a notification with
counts and the names that failed. *Read-only* refuses the sync, and a production-looking target (`worker:prod-api`,
`store:prod…`) is confirmed first.

**Wrangler files** (`wrangler.toml`, `wrangler.json`, `wrangler.jsonc`, the top level and `[env.<name>]`), using the names of
every Cloudflare connection (limited to the file's `account_id` when it has one):

- **Secrets Store bindings** (`secrets_store_secrets = [{ binding, store_id, secret_name }]`): completion of `store_id` (with
  the store's name) and `secret_name` (the names in that store); a warning for a `secret_name` the store doesn't have and for a
  `store_id` no account has.
- **`secrets.required`** (the Worker's required secret names): completion from the secrets the Worker has in Cloudflare, and a
  warning for a name that isn't set on the Worker (an environment's Worker is its `name`, else `<name>-<env>`, as Wrangler names
  it).
- **Quick-fixes**: *Create secret in Cloudflare…* (the New Secret dialog with the name and store or Worker filled in; you type
  the value) and *Sync to Cloudflare…* (the sync dialog aimed at that store or Worker, with values from the `.dev.vars` / `.env`
  files next to the Wrangler file or the bound environment).
- **Navigation**: Ctrl+click (*Go to Declaration*) on a `store_id`, `secret_name`, required name or the Worker's `name` selects it
  in the Secrets tool window; a gutter icon on `name` says how many secrets that Worker has.

Nothing is checked without a Cloudflare connection (or where the token may not list stores or Workers). The editor only uses
names listed in the background from your own connections (cached like the rest of EnvBridge), never sends a request for what a
Wrangler file says, and never shows a value (Cloudflare has none to give).

**Local development** (`wrangler dev`, `wrangler pages dev`, and Vite with `@cloudflare/vite-plugin`). Wrangler reads a
`.dev.vars` file next to the Wrangler file if there is one (`.dev.vars.<env>` first) and then **nothing else**; otherwise it
merges `.env`, `.env.local`, `.env.<env>`, `.env.<env>.local`, and takes the process environment on top when the Worker declares
`secrets` (only the `secrets.required` names) or `CLOUDFLARE_INCLUDE_PROCESS_ENV=true`. So:

- **Run configurations** (npm script, Node.js, shell) bound to a secret manager pass the values in the process environment,
  nothing written to disk. When the Worker has no `secrets` block, EnvBridge adds `CLOUDFLARE_INCLUDE_PROCESS_ENV=true` to the
  launch (in memory; note that Wrangler then exposes every variable of the process to the local Worker). References in the `.env`
  files Wrangler reads are resolved at launch. If a `.dev.vars` file exists, the launch warns that it shuts these values out.
  Terminal launches aren't changed: declare `secrets` or set `CLOUDFLARE_INCLUDE_PROCESS_ENV=true` yourself.
- **Fill .dev.vars from Secret Manager…** (right-click a Wrangler or `.dev.vars` file, or the quick-fix below): the names of
  `secrets.required` (or every key of the bound environment), compared with the file: missing names are added (ticked), names
  already there are overwritten only when ticked. **References in `.env.<env>`** (the default and preferred: no value on disk,
  resolved at launch), or **plain values in `.dev.vars.<env>`**: confirmed first (and again for a production environment), written
  readable by you only, and adding `.dev.vars*` to `.gitignore` is offered when the file isn't ignored. Values are read only when
  you press *OK*, never shown or logged. *Read-only* doesn't apply (local files, as for the other `.env` actions).
- **Seed Local Secrets Store…** (right-click a Wrangler file with `secrets_store_secrets`): runs the project's own
  `wrangler secrets-store secret create <store> --name=<secret>` (local, not `--remote`) for each ticked binding, the value from
  the bound environment on its stdin (never the command line). Needs `wrangler` in `node_modules` and a trusted project. The
  local store (`.wrangler/state`) is unencrypted; adding `.wrangler/` to `.gitignore` is offered.
- **Inspection**: in the Wrangler file, a warning for each `secrets.required` name the `.dev.vars` file lacks, with *Fill .dev.vars
  from secret manager* as the fix (nothing without a `.dev.vars` file).

The API address is `https://api.cloudflare.com/client/v4`. Planned next: signing in through `wrangler login`. Tested against a mock of the API; an opt-in test runs against a real account.

## Security

- **Credentials** (session tokens, refresh tokens, client secrets) are stored only in the IDE's password storage (system keychain,
  KeePass or the master-password protected store, per *Settings › Appearance & Behavior › System Settings › Passwords*). Settings
  files hold IDs and URLs only.
- **Secret values** never touch the disk: they are fetched for each launch, put into an in-memory copy of the run configuration
  (the configuration itself is never changed, so nothing reaches `workspace.xml`) and cached in memory only, for browsing (5
  minutes by default, cleared on sign-out; a read still in flight at sign-out doesn't put its values back). They are not logged.
- **Sign Out** sticks: for Vault / OpenBao (token, AppRole, userpass, LDAP) and Infisical machine identities, whose stored secret
  could sign in again on its own, the secret stays in the password storage (so *Sign In* needs no retyping), but nothing signs in
  again, in the background or otherwise, until you click *Sign In*.
- **Clipboard**: copied values are cleared after the configured delay, from the clipboard and from the IDE's clipboard history
  (*Paste from History*). Clipboard managers and the operating system's own clipboard history (Windows' Win+V, …) may keep a copy:
  Java can't mark the value as concealed for them.
- **Command-line tools** (`bw`, `op`, `aws`, `wrangler`): looked up only in absolute PATH entries (never relative ones nor a
  project's `node_modules/.bin`) or at a configured absolute path, and run in a directory of EnvBridge's own, never the project.
- ***New Terminal Tab with Secrets***: the values go only to the next terminal tab of the same project, within 30 seconds; if
  the tab can't be opened they are dropped.
- **Variables that run code**: a scope import (`infisical://*`, the default of new terminal tabs) passes every name a secret
  manager holds, so whoever can write to the environment would choose them. Names that make programs run code or load
  libraries (`NODE_OPTIONS`, `BASH_ENV`, `PROMPT_COMMAND`, `PS1`, `PATH`, `LD_*`, `DYLD_*`, `BASH_FUNC_*`, `JAVA_TOOL_OPTIONS`,
  `PYTHONSTARTUP`, `PYTHONPATH`, `PERL5OPT`, `RUBYOPT`, `DOTNET_STARTUP_HOOKS`, `GIT_SSH_COMMAND`, `GIT_CONFIG*`, `EDITOR`,
  `npm_config_*` and more) are left out of scope imports with a warning. A reference by name (`NODE_OPTIONS=infisical://…`) is
  your own choice and passes; *Settings › Tools › EnvBridge › Allow from whole-environment imports* lets listed names through.
- **Instances**: `https://` is required (plain `http://` only for `localhost`). Requests don't follow redirects, so a token can't
  be redirected to another host. A `domain` in a project file only *selects* among the connections you created; it never makes the
  plugin send credentials to a new server.
- **Browser sign-in callback**: bound to `127.0.0.1` only, single use, short-lived. It accepts only a JSON `POST` from the
  instance's own origin (checked on the CORS preflight and on the request) and a loopback `Host` (DNS-rebinding protection). The
  token is validated against the instance before it is stored, and the account shown is the one the instance tells for it. The
  Infisical CLI's callback carries no secret of its own, so another user of a shared computer could race in their own session:
  there, prefer OAuth, which uses PKCE (S256) and `state`.
- **1Password CLI**: `op` is run as a child process with `--format json` and no input. A service account token reaches it only
  through its environment (`OP_SERVICE_ACCOUNT_TOKEN`), never through its command line, which other processes can read;
  inherited `OP_SESSION_*`, `OP_CONNECT_*` and `OP_SERVICE_ACCOUNT_TOKEN` variables are removed first. Its output is not logged;
  its error text is shown shortened.
- **Bitwarden**: the master password is never stored; it is asked for in a password dialog, used to derive the keys and wiped.
  The decrypted vault key and the tokens are kept in the IDE's password storage only (Sign Out removes them), never in settings,
  logs, URLs or messages; with *Lock the vault* set to `restart` or minutes, the vault key is kept in memory only and wiped when
  the vault locks; the decrypted vault is kept in memory only. Every encrypted value's HMAC is checked, in constant time,
  before it is decrypted; values encrypted without one (AES-CBC type 0) or in an unknown way are refused. The SSO callback is bound
  to the loopback interface, single use, with PKCE (S256) and a `state` check. With the Bitwarden CLI, neither the master
  password, the API key nor `BW_SESSION` is ever on `bw`'s command line: they reach it only in its environment (the password
  under a random variable name, for `--passwordenv`), inherited `BW_*` variables are removed, values written go to `bw` on
  stdin, and `bw` runs with its own data directory (`BITWARDENCLI_APPDATA_DIR`) per connection.
- **Bitwarden Secrets Manager**: the access token is kept in the IDE's password storage only, never in settings, logs, URLs or
  messages (parse errors never repeat it). Its encryption key never leaves the IDE: only the access token's ID and client secret
  are sent, to sign in. Values are decrypted in the IDE after a constant-time HMAC check; writes are encrypted as type 2
  (AES-256-CBC with HMAC-SHA256). Sign Out removes the session, the organization key and the access token.
- **AWS**: the secret access key only computes each request's signature and is never sent. Profile credentials stay in the
  AWS files and are read when needed; the AWS CLI gets only the profile name on its command line, and the temporary credentials it
  prints are kept in memory, never logged. IAM Identity Center tokens (and the client registration) are kept in the IDE's password
  storage only and sent only to AWS's sign-in and portal endpoints of the configured region, in request bodies or the
  `x-amz-sso_bearer_token` header (never in a URL); the role credentials are kept in memory.
- See [SECURITY.md](SECURITY.md) for reporting vulnerabilities, and the [threat model](docs/DESIGN.md#threat-model-summary).

## Building

```shell
./gradlew build          # compile, test, build the plugin ZIP
./gradlew runIde         # a sandbox IDE with the plugin
./gradlew verifyPlugin   # the JetBrains Plugin Verifier against the IDEs in gradle.properties
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the project layout and conventions.

## License and trademarks

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).

This is an independent, unofficial project. It is not affiliated with, endorsed by or sponsored by Infisical Inc., HashiCorp (an
IBM company), the OpenBao project, AgileBits Inc., Bitwarden Inc., the Vaultwarden project, Doppler Inc. or Amazon Web Services, Inc. "Infisical" and the Infisical logo are trademarks of Infisical Inc.;
"HashiCorp" and "Vault" are trademarks of HashiCorp; "OpenBao" is a trademark of the Linux Foundation; "1Password" is a trademark
of AgileBits Inc.; "Bitwarden" and "Bitwarden Secrets Manager" are trademarks of Bitwarden Inc.; "Doppler" is a trademark of Doppler Inc.; "AWS" and "AWS Secrets Manager" are trademarks of Amazon.com, Inc. or its affiliates. This plugin uses none of their logos or other brand assets, and it contains none of their source code. It talks
to their documented APIs, runs the 1Password CLI and AWS CLI the user installed, and reimplements documented behaviour of their CLIs
(Infisical's browser sign-in callback and `.infisical.yaml`, Vault's OIDC redirect URI and `~/.vault-token`, 1Password's secret
reference syntax, Bitwarden's documented vault encryption and sign-in protocol and its Secrets Manager SDK's access token protocol, Doppler's `doppler login` flow and `doppler.yaml`).
