# Changelog

## [Unreleased]

## [2026.3.46] - 2026-12-11

### Added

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

[Unreleased]: https://github.com/xprees/idea-infisical-plugin/compare/2026.3.46...HEAD
[2026.3.46]: https://github.com/xprees/idea-infisical-plugin/commits/2026.3.46
