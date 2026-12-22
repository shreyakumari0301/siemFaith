# Independent command_injection author — sealed brief

**Who:** someone other than the adapter’s author.
**Goal:** six variants + hand keys + adapter spec, frozen by hash **before**
the existing adapter is run once for mismatch report.

Allowed inputs: this directory only (`FORMAT.md` + `PACKET/`).
Forbidden: `poc/adapters/**`, existing `data/families/command_injection/**`
variants/keys, `poc/generic/**` source (format is documented in FORMAT.md).

Deliver under `OUT/` as specified in FORMAT.md. Stop after the freeze manifest.
Do not run the adapter.
