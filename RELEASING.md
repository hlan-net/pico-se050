# Releasing pico-se050

How a version of pico-se050 is numbered, prepared and published.

## Version numbers

Versions follow [Semantic Versioning](https://semver.org/): `MAJOR.MINOR.PATCH`,
tagged as `vMAJOR.MINOR.PATCH` (for example `v0.1.0`). The public interface
is what `src/i2c_bus.h`, `src/se050_t1.h`, `src/se050_apdu.h` and
`port/pico/i2c_bus_pico.h` declare, and the CMake targets `pico_se050` and
`pico_se050_i2c`.

While the version is 0.x:

- **MINOR** goes up for new commands or features, and for any change that
  breaks the public interface (a changed signature, struct field or error
  code). Such a change is listed under "Changed" in `CHANGELOG.md` with
  what a user has to do.
- **PATCH** goes up for fixes that keep the interface as it is.

From 1.0.0 on, a break of the interface means a new MAJOR version.

The version lives in one place in the code: `project(pico_se050 VERSION ...)`
in `CMakeLists.txt`.

## What a release needs

A release is made from `main`, and only when:

1. CI is green on the commit to be tagged.
2. `make test` passes (plainly and with sanitizers), and the fuzzer has
   run for at least a minute without findings (the release workflow does
   both again).
3. `CHANGELOG.md` has a section for the version, with the date, saying
   what was added, changed and fixed, and the known limitations.
4. Everything new that reaches a real chip has run on a part, as
   `CONTRIBUTING.md` requires, and `docs/se050.md` says so. Say in the
   changelog which parts and boards the release was tried on.
5. Open security findings are either fixed or listed under "Known
   limitations".

## Steps

1. Open a pull request that:
   - sets the new version in `CMakeLists.txt`;
   - moves the entries under `## [Unreleased]` in `CHANGELOG.md` to a new
     section `## [X.Y.Z] - YYYY-MM-DD`, and updates the links at the end of
     the file.
2. Merge it once CI is green.
3. Tag the merge commit on `main` and push the tag:

       git checkout main && git pull
       git tag -a vX.Y.Z -m "pico-se050 X.Y.Z"
       git push origin vX.Y.Z

4. The tag starts the `release` workflow
   (`.github/workflows/release.yml`). It checks that the tag matches the
   version in `CMakeLists.txt` and has a section in `CHANGELOG.md`, runs
   the tests and the fuzzer, builds the `pico_info` example for `pico`
   and `pico2`, and creates a **draft** GitHub release with the
   changelog section as its notes. It attaches a source archive and the
   example's `.uf2` files, with a `SHA256SUMS` file.
5. Read the draft on GitHub (Releases), and publish it. Versions below
   1.0.0 are marked as pre-releases.

A pushed tag is not moved or reused. If something is wrong after the tag
was pushed, delete the draft release and the tag only while the release
is still a draft; once published, fix it in the next PATCH version.

## Security fixes

A fix for a problem reported privately (see `CONTRIBUTING.md`) goes out as
a PATCH release as soon as it is ready, and the changelog entry says what
was affected once the release is public.
