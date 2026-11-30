# Lexicons pinned for revisions 2026-11-12 and 2026-11-25

Copied unmodified from `bluesky-social/atproto` at commit `d4def6e9f521896ed8222f576d54923d00b5fbeb` (pull request #5187, "Atproto spaces"), `lexicons/com/atproto/{space,memberspace,managedspace,personalspace}/`. Each file is named after its NSID. They're used under that repository's MIT licence (`LICENSE-MIT.txt`, copied alongside).

This is the first reference commit whose space lexicons match the proposal's "Release 11/12" text (`bluesky-social/proposals` `2755e73a`, merged as #143). The `space`, `memberspace` and `managedspace` trees are unchanged from here through the pull request's head on 2026-11-13 (`3773efe0`).

The catalogue validator checks `lexicon`, `params` and `error` on lexicon-basis assertions against these files. `spec/revisions.json` records a digest over all of them, so a hand edit fails validation.

Revision 2026-11-25 (`bluesky-social/proposals` `1831b5db`, #146) pins these files too. At the pull request's head on 2026-11-25 (`355b7338`), the `space`, `memberspace`, `managedspace` and `personalspace` trees are byte-identical to this commit. The only spaces-related addition there is `com.atproto.server.reserveKemKey`, which the proposal text doesn't name.
