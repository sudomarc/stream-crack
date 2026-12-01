# Release process

Releases are automated from `main` after the unified GitHub Actions pipeline passes.

## Version policy

StreamCrack uses stable `MAJOR.MINOR.PATCH` SemVer tags. The workflow compares commits since the latest stable `vX.Y.Z` tag and applies the highest matching increment:

- `type(scope)!: ...` or a `BREAKING CHANGE:` footer increments **MAJOR**.
- `feat(scope): ...` increments **MINOR**.
- `fix(scope): ...`, `perf(scope): ...`, or `revert(scope): ...` increments **PATCH**.
- If a commit changes application or package source files without a recognized release prefix, it defaults to **PATCH**.
- Documentation-only, CI-only, and workflow-only changes do not create a release.

Use Conventional Commit prefixes in commit messages and pull request titles. This matters when the repository uses squash merging, because the pull request title becomes the release-relevant commit subject.

The workflow requires the latest stable Git tag and the `Cargo.toml` package version to match. It updates both `Cargo.toml` and the root package entry in `Cargo.lock`, commits the version, and creates the matching annotated tag. Do not manually bump the package version or create a release tag.

## Publication

For a release-worthy push to `main`, the workflow:

1. Runs shell validation, signed APT repository integration checks, Rust formatting, Clippy, tests, and a release build.
2. Calculates the next SemVer version, updates Cargo metadata, and creates the matching `vX.Y.Z` tag.
3. Builds the Debian package on Ubuntu 22.04 and publishes it as a GitHub Release asset.
4. Refreshes and signs the APT repository when `STREAMCRACK_GPG_PRIVATE_KEY` is configured.
5. Renders the website version from the `[package].version` value in `Cargo.toml`, then publishes `docs/` and the APT repository to the configured `gh-pages` branch.

If the APT signing secret is unavailable, the GitHub Release is still published, but the signed APT repository is left unchanged and the workflow emits a warning.

A manual `workflow_dispatch` runs the checks, refreshes the existing APT repository when signing is configured, and republishes Pages. It does not increment the application version.
