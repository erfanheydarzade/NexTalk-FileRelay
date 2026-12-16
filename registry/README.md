# registry/

Everything `nextalk transport install filerelay` needs, published next to the
release.

| File | What it is | Who writes it |
|---|---|---|
| `extension.json` | The signed install descriptor: id, version, capabilities, permissions, and every artifact with its SHA-256. | The release workflow, from the built `.ntx` bundles. |
| `extension.json.sig` | base64 ed25519 signature over the exact bytes of `extension.json`. | The release workflow, with `NTXREG_SIGNING_KEY`. |
| `publishers.json` | The publisher's **public** key, so a user can verify the fingerprint out of band and run `nextalk registry trust nextalk --key <base64>`. | A maintainer, once, after `nextalk registry keygen nextalk`. |

`extension.json` is generated, never hand-edited: `tools/registry.mjs build`
reads each package's own `manifest.json` out of the `.ntx` zip, so the
descriptor cannot drift from the bytes it points at. The installer refuses a
package that does not match the signed descriptor.

Note that this repository ships two packages under one logical extension: the
native `filerelay` and the browser `filerelay` (which has its own version). The
descriptor records the browser package's identity as a per-artifact override,
so both install from the same name.

Until a signing key is configured, `publishers.json` has an empty `keys` array
and the release workflow skips the descriptor with a warning. Easy install then
fails with a clear "publisher not trusted" / "descriptor not found" message
instead of installing something unverified.

Standard, trust model and client stories:
`NexTalk/docs/extension-registry.md`.
