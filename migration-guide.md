# Migrating from rpc v2 to v3

v3 is a breaking release. The v2.x branch is still maintained if you are not ready to move.

The main new feature: rpc can now run a profile itself, either from a local file or exported from RPS/Console over HTTPS, instead of relaying every WSMAN call through RPS. This is much faster. The existing `wss://` RPS flow still works.

v3 also brings a lot more that will be covered in the docs, including `rpc status` for activation readiness checks, `rpc diagnostics` (CIRA, CSME, WSMAN and a full support bundle), device discovery and registration with Console (`amtinfo --sync`), TLS tunneling through RPS on by default, table and colored output, and public Go packages under `pkg/` for building rpc into your own tools. This guide only covers what you need to change when upgrading.

## What changed

1. **Flag syntax is strict.** Long flags use `--`, short flags use `-`. `-local` becomes `--local` (or `-l`), `-json` becomes `--json` (or `-j`).
2. **`configv2` is gone; it's called a profile now.** Pass the file with `--profile`. `-configencryptionkey` is now `--key` (`-k`, or `CONFIG_ENCRYPTION_KEY`). A value with a `/` or `\` or a `.yaml`, `.yml`, `.json`, `.enc` or `.bin` extension is read as a file; anything else is treated as an RPS profile name.
3. **"config" now means rpc's own settings.** There is no `--config` flag. A `config.yaml` in the working directory is loaded automatically and any CLI flag can be set there (see the sample [config.yaml](./config.yaml)). Delete it if you don't want values picked up.
4. **One AMT password flag.** v2's `-password` is now `--password` (or `AMT_PASSWORD`) and also replaces the ACM-only `-amtPassword`.

## Examples

| v2 | v3 |
| --- | --- |
| `rpc activate -local -configv2 profile.yaml -configencryptionkey <key>` | `rpc activate --profile ./profile.yaml --key <key>` |
| `rpc activate -local -ccm -password <password>` | `rpc activate --local --ccm --password <password>` |
| `rpc activate -u wss://<rps>/activate -profile <name>` | `rpc activate -u wss://<rps>/activate --profile <name>` |
| `rpc amtinfo -json` | `rpc amtinfo --json` |

New in v3, activate from a profile exported by RPS or Console:

```bash
rpc activate -u "https://<server>/api/v1/admin/profiles/export/<profile>?domainName=<domain>" \
  --auth-username <user> --auth-password <password>
```

Use `--auth-token` instead of username/password if you already have a token, and add `-n` if the server uses a self-signed certificate. Run `rpc <command> --help` for the full flag list.
