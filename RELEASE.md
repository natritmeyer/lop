# Releasing

Releases are driven by tags matching `vX.X.X` (for example `v1.2.3`). Pushing
such a tag runs the `Release` GitHub Actions workflow, which builds the
universal binary, publishes the GitHub release, and generates the Homebrew
formula. The version in `Info.plist` must match the tag; the workflow fails if
it does not.

## Preparing the release

1. Decide the new version, for example `1.2.3`.
2. Update both version keys in `Info.plist`:

   ```xml
   <key>CFBundleShortVersionString</key>
   <string>1.2.3</string>
   <key>CFBundleVersion</key>
   <string>1.2.3</string>
   ```

3. Commit and push the version bump:

   ```sh
   git add Info.plist
   git commit -m "Release v1.2.3"
   git push origin main
   ```

## Tagging

Create an annotated tag on the version-bump commit and push it:

```sh
git tag -a v1.2.3 -m "lop v1.2.3"
git push origin v1.2.3
```

The tag must match `vX.X.X` exactly; suffixes such as `-rc1` or versions such
as `v1.2` are rejected.

## What the workflow does

`.github/workflows/release.yml` runs on the tag push and:

1. Validates the tag format and checks that `CFBundleShortVersionString` and
   `CFBundleVersion` both match the tag version.
2. Builds the universal `arm64` + `x86_64` binary with `make universal`.
3. Verifies that `./lop --version` reports the tag version.
4. Packages `lop-X.X.X-macos-universal.tar.gz` and a `.sha256` checksum.
5. Creates the GitHub release for the tag with generated notes and uploads the
   tarball and checksum.
6. Generates the Homebrew formula (`lop.rb`) and uploads it as the
   `lop-homebrew-formula` workflow artifact.

## Updating the Homebrew tap

1. Open the completed run under **Actions → Release**.
2. Download the `lop-homebrew-formula` artifact.
3. Replace the contents of the tap's formula (for example `Formula/lop.rb`) with
   the downloaded `lop.rb`, or update its `url` and `sha256` values, then commit.

## If something goes wrong

The release and tag can be removed before retrying:

```sh
gh release delete v1.2.3 --yes
git push origin :refs/tags/v1.2.3
git tag -d v1.2.3
```

Fix the underlying issue (for example, a mismatched `Info.plist` version),
commit if needed, then tag again.

The workflow requires write access to repository contents (`contents: write`).
If release creation fails with a permission error, enable **Settings → Actions
→ General → Workflow permissions → Read and write permissions**.
