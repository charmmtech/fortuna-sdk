# Releasing

Every package is released on its own by pushing a tag. `.github/workflows/release.yml` tests the
package, checks the tag matches the manifest version, and publishes it.

| Package | Bump version in | Tag | Goes to |
|---|---|---|---|
| Go library | (nothing) | `go/v0.1.0` | Go module proxy |
| CLI | (nothing) | `cli/v0.1.0` | GitHub release (binaries) and `go install` |
| TypeScript | `typescript/package.json` | `typescript-v0.1.0` | npm `@charmmtech/fortuna` |
| Python | `python/pyproject.toml` | `python-v0.1.0` | PyPI `charmmtech-fortuna` |
| Rust | `rust/Cargo.toml` | `rust-v0.1.0` | crates.io `charmmtech-fortuna` |
| Dart | `dart/pubspec.yaml` (+ `CHANGELOG.md`) | `dart-v0.1.0` | pub.dev `charmmtech_fortuna` |

```sh
git tag typescript-v0.1.1 && git push origin typescript-v0.1.1
```

No registry tokens are stored in GitHub: npm, PyPI, crates.io and pub.dev trust this repository's
`release.yml` workflow through GitHub OIDC ("trusted publishing").

## One-time setup

1. **GitHub.** Create `charmmtech/fortuna-sdk` as a **public** repository and push `main`.
   Add an environment named `release` (Settings → Environments). Optional: add yourself as a
   required reviewer so every publish waits for your approval.

2. **Go** needs nothing: the module proxy fetches public tags.

3. **PyPI.** On pypi.org → Your account → Publishing → *Add a new pending publisher*:
   project `charmmtech-fortuna`, owner `charmmtech`, repository `fortuna-sdk`, workflow
   `release.yml`, environment `release`. The first tag creates the project.

4. **npm.** Create the `charmmtech` organization on npmjs.com (free for public packages).
   npm only lets you add a trusted publisher to a package that exists, so publish 0.1.0 once
   from your machine:
   ```sh
   cd typescript && npm login && npm ci && npm test && npm publish --access public
   ```
   Then on the package's Settings → Trusted publisher → GitHub Actions: organization
   `charmmtech`, repository `fortuna-sdk`, workflow `release.yml`, environment `release`.
   Later versions publish from CI with provenance.

5. **crates.io.** Log in with GitHub, create an API token, and publish 0.1.0 once:
   ```sh
   cd rust && cargo login && cargo publish
   ```
   Then on the crate's Settings → Trusted Publishing: repository `charmmtech/fortuna-sdk`,
   workflow `release.yml`, environment `release`. Delete the API token afterwards.

6. **pub.dev.** The first version must be published by hand:
   ```sh
   cd dart && dart pub publish
   ```
   Then on the package's Admin tab → Automated publishing → *Enable publishing from GitHub
   Actions*: repository `charmmtech/fortuna-sdk`, tag pattern `dart-v{{version}}`, and
   require environment `release`. Optional: create a verified publisher for your domain and
   transfer the package to it, so pub.dev shows the domain instead of a personal account.

## First release order

The CLI module requires the published Go library, so release the Go library first:

```sh
git tag go/v0.1.0 && git push origin go/v0.1.0
# after the Go job is green:
cd cli && GOWORK=off go mod tidy && cd ..   # records the library's checksum in cli/go.sum
git commit -am "chore(cli): require published fortuna-sdk/go v0.1.0" && git push
git tag cli/v0.1.0 && git push origin cli/v0.1.0
```

Then `python-v0.1.0` (CI), and npm, crates.io and pub.dev by hand as above. After that, every
release of every package is just a tag.

Finally, in the `fortuna` service run `GOWORK=off go mod tidy` and commit `go.sum`, so its
Docker build can fetch the published modules.

## Changing the algorithm

Never change `fortuna-v1` behaviour: receipts already published must keep verifying. A change in
results is a new version (`fortuna-v2`) with its own vectors, supported side by side.
