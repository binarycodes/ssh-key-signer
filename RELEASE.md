# Releasing

A release is one label and two reviews. Nothing is run locally, and nothing is pushed by hand.

## Steps

1. **Label a PR `prepare-release`** and give its description a `## Release summary` section: the paragraph that opens the release notes.
   - The `Release label` check validates both before the merge and shows the version and a preview of the notes in its run summary.
   - Merging runs **Prepare release**, which opens the release PR and comments its link on the labelled PR, or comments why it refused.
2. **Review and merge the release PR** (`release/X.Y.Z`, labelled `release-X.Y.Z`).
   - It bumps `server/pom.xml`, the common-lib property and `nfpm.yaml`, and adds the version's section to `CHANGELOG.md`.
   - Edit `CHANGELOG.md` on that branch to change the release notes; the tag message and the GitHub release are read from it.
   - Merging runs **Tag release**, which tags the merge commit `vX.Y.Z`.
3. **Approve the publish** on the **Release** run: *Review deployments*, tick `release`, *Approve and deploy*.
   - Before that, the run checks the tag against `server/pom.xml`, `nfpm.yaml` and `CHANGELOG.md`, and re-runs CI against the tagged commit.
   - After it, the run publishes the GPG-signed Go packages, the cosign-signed `docker.io/binarycodes/ssh-key-signer` image (amd64 and arm64), and then the GitHub release.

## Choosing the version

- The bare `prepare-release` label takes the bump the commits since the last tag imply ([Conventional Commits](https://www.conventionalcommits.org), read by git-cliff):
  - `feat` → minor
  - `!` or a `BREAKING CHANGE:` footer → major; below 1.0.0, minor
  - anything else → patch
- `prepare-release-major`, `-minor`, `-patch` or `-X.Y.Z` asks for a bump explicitly. One smaller than the commits imply is refused.
- PR titles become the changelog entries on squash merge: write them for the reader of the release notes.

## What refuses

- **Release label and Prepare release** (`tools/release-plan`):
  - more than one `prepare-release` label, or one of an unknown shape
  - no `## Release summary`, or an empty one
  - no commit since the last tag
  - an explicit bump below the implied one, or a version not above the current one
  - `release/X.Y.Z` or `vX.Y.Z` already exists
- **Tag release**: the label, `server/pom.xml` and `nfpm.yaml` disagree; `CHANGELOG.md` has no entry for the version; the tag exists.
- **Release**: the tag does not match `server/pom.xml` or `nfpm.yaml`; `CHANGELOG.md` has no entry; any CI check fails.

## Setup on GitHub

- The bot App installed on the repository with Contents, Pull requests, Issues and Workflows write, and its credentials as the secrets `CLOUDYHOME_BOT_CLIENT_ID` and `CLOUDYHOME_BOT_PRIVATE_KEY`.
  - It pushes the release branch and tag and opens the release PR: anything done with `GITHUB_TOKEN` starts no workflow.
  - Renovate runs with it too.
- The `release` environment with a required reviewer. Without the protection rule, the publish runs unapproved.
- The labels `prepare-release`, `prepare-release-major`, `-minor` and `-patch`; `release-X.Y.Z` labels are created by Prepare release.
- Branch protection on `main` requiring `All checks passed` and `Release label`.
- The publishing secrets: `GPG_PRIVATE_KEY`, `GPG_PASSPHRASE`, `DOCKERHUB_USERNAME`, `DOCKERHUB_TOKEN`, `COSIGN_PRIVATE_KEY`, `COSIGN_PASSWORD`.

## When something goes wrong

- **Merged without the label, or Prepare release refused**: fix the cause on `main`, then run **Prepare release** from the Actions tab with the bump and the summary as inputs.
  - The `summary` input is a single line: the paragraph alone, without the `## Release summary` heading.
- **A wrong release PR**: close it and delete its branch. `main` is untouched.
- **The release PR merged but was not tagged**: fix the cause on `main`, then run **Tag release** from the Actions tab; it tags `main`'s tip.
- **Release failed before publishing**: delete the tag (`git push --delete origin vX.Y.Z`), fix the cause on `main`, and run **Tag release** again.
- **Release failed while publishing**: fix the cause, then run **Release** from the Actions tab against the tag.
- **Rehearsal**: run **Release** from the Actions tab on a branch. It builds everything and publishes nothing.
