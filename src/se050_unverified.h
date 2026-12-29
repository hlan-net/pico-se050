/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The header for UNVERIFIED commands: written from the sources and tested
 * against the model (test/fake_se050.c) only, and not run on a part. The
 * model is written from the same sources as the code, so the tests show
 * that the code does what it intends, not that the chip agrees.
 * CONTRIBUTING.md, "Verified and unverified", has the rules, and
 * docs/status.md a row for each command.
 *
 * THERE IS NONE NOW. The commands that were here have run on a part and are
 * in the default build: ReadObject, ReadType, ReadSize and GetTimestamp in
 * se050_apdu.h; the key commands, DeleteSecureObject, and generating a key
 * pair with a policy set in se050_p256.h. Both are included below, so code
 * written when they were here still builds. The next unverified command is
 * declared here and defined in se050_unverified.c.
 *
 * What is declared here is out of the default build: this header refuses to
 * compile, and se050_unverified.c compiles to nothing, unless
 * SE050_UNVERIFIED is defined (CMake: PICO_SE050_UNVERIFIED=ON, which also
 * adds the file).
 *
 * If you run such a command on a part, please report what the chip
 * answered, whether it worked or not: the "Ran on a part" issue form.
 */
#ifndef SE050_UNVERIFIED_H
#define SE050_UNVERIFIED_H

#ifndef SE050_UNVERIFIED
#error "se050_unverified.h: for commands that are not in the default build. Define SE050_UNVERIFIED (CMake: PICO_SE050_UNVERIFIED=ON) to build them; see docs/status.md."
#endif

#include "se050_apdu.h"
#include "se050_p256.h"

#endif
