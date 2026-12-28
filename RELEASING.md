# Releasing pico-se050

How a version of pico-se050 is numbered, prepared and published.

## Version numbers

Versions follow [Semantic Versioning](https://semver.org/): `MAJOR.MINOR.PATCH`,
tagged as `vMAJOR.MINOR.PATCH` (for example `v0.1.0`). The public interface
is what `src/i2c_bus.h`, `src/se050_t1.h`, `src/se050_apdu.h`,
`src/se050_p256.h`, `src/se050_version.h` and
`port/pico/i2c_bus_pico.h` declare, and the CMake targets `pico_se050` and `pico_se050_i2c`.

While the version is 0.x:

- **MINOR** goes up for new commands or features, and for any change that
  breaks the public interface (a changed signature, struct field or error
  code). Such a change is listed under "Changed" in `CHANGELOG.md` with
  what a user has to do.
- **PATCH** goes up for fixes that keep the interface as it is.

From 1.0.0 on, a break of the interface means a new MAJOR version.

The version lives in one place in the code: the three
`PICO_SE050_VERSION_*` numbers in `src/se050_version.h`. `CMakeLists.txt`
and the release workflow read it from there, and an application can print
`PICO_SE050_VERSION_STRING`.

## What a release needs

A release is made from `main`, and only when:

1. CI is green on the commit to be tagged.
2. `make test` passes (plainly and with sanitizers), and the fuzzer has
   run for at least a minute without findings (CI does both on every
   commit, and the release workflow again on the tag).
3. `CHANGELOG.md` has a section for the version, with the date the tag
   is pushed, saying what was added, changed and fixed, and the known
   limitations.
4. Everything new that reaches a real chip has either run on a part,
   and `docs/se050.md` says so, or is unverified as `CONTRIBUTING.md`
   describes: out of the default build and listed in `docs/status.md`. Say in the
   changelog which parts and boards the release was tried on.
   Before 1.0.0, a change to code that is already in the default build
   may also be released before it has run on a part, when the
   changelog's "Known limitations" say so plainly. 1.0.0 may not.
5. Open security findings are either fixed or listed under "Known
   limitations".

## Steps

1. Open a pull request that:
   - sets the new version in `src/se050_version.h`;
   - moves the entries under `## [Unreleased]` in `CHANGELOG.md` to a new
     section `## [X.Y.Z] - YYYY-MM-DD`, and updates the links at the end of
     the file.

   Changing the version starts a rehearsal of the `release` workflow on
   the pull request: everything in step 4 except creating the release.
   What would be attached is the artifact `release-X.Y.Z` of that run.
2. Merge it once CI and the rehearsal are green. If the tag will be
   pushed on a later day, correct the date in `CHANGELOG.md` first.
3. Tag the merge commit on `main` and push the tag:

       git checkout main && git pull
       git tag -a vX.Y.Z -m "pico-se050 X.Y.Z"
       git push origin vX.Y.Z

   Without a computer: on GitHub, Actions, "release", "Run workflow",
   on `main`, with "Create the tag" ticked. The workflow then makes the
   tag itself, on the commit it has just tested, and goes on as in
   step 4. GitHub's own release form is no substitute: it creates the tag
   only when it publishes a release, and the workflow refuses a tag whose
   release is already published.
4. The tag starts the `release` workflow
   (`.github/workflows/release.yml`). It checks that the tag matches the
   version in `src/se050_version.h`, is on `main` and has a section in
   `CHANGELOG.md`, runs the jobs of CI (the tests, the fuzzer, the
   `pico_info`, `pico_scp03` and `pico_verify` examples for `pico` and `pico2`), and creates a **draft**
   GitHub release with the changelog section as its notes. It attaches a
   source archive and the examples' `.uf2` files, with a `SHA256SUMS`
   file.
5. Read the draft on GitHub (Releases), and publish it. Versions below
   1.0.0 are marked as pre-releases.

## When something goes wrong

The tag of a published release is never moved, deleted or reused. Until
the release is published, the version has not gone out, and the tag may
still be corrected:

- The workflow failed for a reason outside the code (a runner, a
  download): run it again from the Actions page. A second run replaces
  the draft of the first.
- The workflow failed, or the draft is wrong, and the fix is a change to
  the repository: merge the fix to `main`, delete the draft release (if
  there is one) and the tag, and tag the new commit on `main` with the
  same version:

      git push origin :refs/tags/vX.Y.Z
      git tag -d vX.Y.Z

  then step 3 again.
- The release is already published: leave it and its tag as they are,
  and fix the problem in the next PATCH version.

## Repository settings

Two settings on GitHub hold what the rules above only say, and are worth
turning on once:

- A tag ruleset for `v*` that restricts updates and deletions (Settings,
  Rules, Rulesets). With it, deleting a tag of an unpublished release as
  above needs someone who may bypass the ruleset.
- Immutable releases (in the repository's settings), so that a published
  release's tag and files cannot be changed afterwards.

To try the release workflow without a tag, start it by hand from the
Actions page ("Run workflow") and leave "Create the tag" off: it runs as
the rehearsal does.

## Security fixes

A fix for a problem reported privately (see `CONTRIBUTING.md`) goes out as
a PATCH release as soon as it is ready, and the changelog entry says what
was affected once the release is public.
