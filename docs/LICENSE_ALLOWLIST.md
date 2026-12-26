<!-- SPDX-License-Identifier: MPL-2.0 -->
# WCOS licence allow-list for third-party code

| | |
|---|---|
| Status | Starting policy set by the coordinator, Dec 15, 2026. Applies to crates and other third-party code. |
| Owner | Security & Trust |
| Canonical licensing rules | [CLEAN_ROOM_AND_IP_GUIDELINES.md](CLEAN_ROOM_AND_IP_GUIDELINES.md), which wins if the two differ; see also sections 4.6, 10 and 13 there, and [OPEN_SOURCE.md](OPEN_SOURCE.md) |

> **Not legal advice.** This is project policy. Get advice from qualified counsel before a public release.

## 1. Policy

- **Allowed:** MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Unicode-3.0, MPL-2.0, NCSA.
  NCSA was added by the coordinator on Dec 15, 2026 for all uses, as a permissive BSD-like licence.
- **Needs a Coordinator OK:** LGPL, CC0, and anything unusual.
- **Denied:** GPL or AGPL in statically linked userspace code, SSPL, and anything with no licence or an unknown one.

Notes:
- SPDX expressions: in an \`OR\` expression, the component is acceptable if one branch is allowed. In an \`AND\`
  expression, every part must be acceptable.
- "Needs a Coordinator OK" entries are listed in section 3 once approved, with the reason and scope of the OK.
- This list covers licence acceptance only. Notices, source offers and SBOM records still follow the clean-room
  guidelines (sections 4.6 and 10).

## 2. Vendored crates

Each vendored crate gets a row with its name, version, licence (SPDX) and SHA, meaning either the \`.crate\`
file's SHA-256 or the checksum recorded in \`Cargo.lock\`. Transitive dependencies are listed the same way.

| Crate | Version | Licence (SPDX) | SHA-256 (.crate or Cargo.lock checksum) | Direct or transitive |
|---|---|---|---|---|
| arbitrary | 1.5.0 | MIT OR Apache-2.0 | 3bc62ac97cc33321f50863d514c3bc38a453947a8f9e781137e47c7401020aed | Transitive (fuzz only) |
| block-buffer | 0.10.4 | MIT OR Apache-2.0 | 3078c7629b62d3f0439517fa394996acacc5cbc91c5a20d8c658e77abd503a71 | Transitive |
| cc | 1.14.0 | MIT OR Apache-2.0 | e2c83b047f9bcb5587644e37662f4d130495e397921920a78a9f7508bb9f9fc9 | Transitive (fuzz only) |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 | 4e7648175b45a9a48536d676f68d918270699102aa8dab5496df06904c914600 | Transitive |
| cpufeatures | 0.2.17 | MIT OR Apache-2.0 | 59ed5838eebb26a2bb2e58f6d5b5316989ae9d08bab10e0e6d103e656d1b0280 | Transitive |
| crypto-common | 0.1.7 | MIT OR Apache-2.0 | 78c8292055d1c1df0cce5d180393dc8cce0abec0a7102adb6c7b1eef6016d60a | Transitive |
| curve25519-dalek | 4.1.3 | BSD-3-Clause | 97fb8b7c4503de7d6ae7b42ab72a5a59857b4c937ec27a3d4539dba95b5ab2be | Transitive |
| curve25519-dalek-derive | 0.1.1 | MIT OR Apache-2.0 | f46882e17999c6cc590af592290432be3bce0428cb0d5f8b6715e4dc7b383eb3 | Transitive |
| digest | 0.10.7 | MIT OR Apache-2.0 | 9ed9a281f7bc9b7576e61468ba615a66a5c8cfdff42420a70aa82701a3b1e292 | Transitive |
| ed25519 | 2.2.3 | Apache-2.0 OR MIT | 115531babc129696a58c64a4fef0a8bf9e9698629fb97e9e40767d235cfbcd53 | Transitive |
| ed25519-dalek | 2.2.0 | BSD-3-Clause | 70e796c081cee67dc755e1a36a0a172b897fab85fc3f6bc48307991f64e4eca9 | Direct (verifier, fuzz) |
| fiat-crypto | 0.2.9 | MIT OR Apache-2.0 OR BSD-1-Clause | 28dea519a9695b9977216879a3ebfddf92f1c08c05d984f8996aecd6ecdc811d | Transitive (only with `--cfg curve25519_dalek_backend="fiat"`, which WCOS never sets); **stub**, see notes (Dec 16, 2026) |
| find-msvc-tools | 0.1.18 | MIT OR Apache-2.0 | 4bdf85a5bc8b49a7a104626cda0d7687a65acf630529b5486b88f92a0d1160c1 | Transitive (fuzz only) |
| generic-array | 0.14.7 | MIT | 85649ca51fd72272d7821adaf274ad91c288277713d9c18820d8499a7ff69e9a | Transitive |
| getrandom | 0.4.4 | MIT OR Apache-2.0 | 5f75376cdd048a779756122d303fbc591883b726d51683b0d6f681990d188f3f | Transitive (fuzz only; jobserver needs it on Windows only); **stub**, see notes (Dec 16, 2026) |
| jobserver | 0.1.35 | MIT OR Apache-2.0 | 1c00acbd29eabad4a2392fa0e921c874934dbbf4194312ad20f04a0ed67a3cb3 | Transitive (fuzz only) |
| libc | 0.2.191 | MIT OR Apache-2.0 | 65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a | Direct (verifier; constants only) |
| libfuzzer-sys | 0.4.13 | (MIT OR Apache-2.0) AND NCSA | a9fd2f41a1cba099f79a0b6b6c35656cf7c03351a7bae8ff0f28f25270f929d2 | Direct (fuzz only, not shipped) |
| proc-macro2 | 1.0.107 | MIT OR Apache-2.0 | 985e7ec9bb745e6ce6535b544d84d6cd6f7ad8bd711c398938ae983b91a766d9 | Transitive |
| quote | 1.0.47 | MIT OR Apache-2.0 | 1fbf4db142a473a8d80c26bbf18454ed458bf8d26c8219c331daecfdbd079001 | Transitive |
| r-efi | 7.2.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | 985ede7b27e96936c369ba18787c9178af0ef38d130792fc88e936242a7071c4 | Transitive (fuzz only; getrandom needs it on UEFI targets only); **stub**, see notes (Dec 16, 2026) |
| rustc_version | 0.4.1 | MIT OR Apache-2.0 | cfcb3a22ef46e85b45de6ee7e79d063319ebb6594faafcf1c225ea92ab6e9b92 | Transitive |
| semver | 1.0.28 | MIT OR Apache-2.0 | 8a7852d02fc848982e0c167ef163aaff9cd91dc640ba85e263cb1ce46fae51cd | Transitive |
| sha2 | 0.10.9 | MIT OR Apache-2.0 | a7507d819769d01a365ab707794a4084392c824f54a7a6a7862f8c3d0892b283 | Direct (verifier) |
| shlex | 2.0.1 | MIT OR Apache-2.0 | f8fadd59c855ef2080decdef8ff161eb6661b86933c9d82e5ba29dc602a55aba | Transitive (fuzz only) |
| signature | 2.2.0 | Apache-2.0 OR MIT | 77549399552de45a898a580c1b41d445bf730df867cc44e6c0233bbc4b8329de | Transitive |
| subtle | 2.6.1 | BSD-3-Clause | 13c2bddecc57b384dee18652358fb23172facb8a2c51ccc10d74c157bdea3292 | Transitive |
| syn | 2.0.119 | MIT OR Apache-2.0 | 872831b642d1a07999a962a351ed35b955ea2cfc8f3862091e2a240a84f17297 | Transitive |
| typenum | 1.20.1 | MIT OR Apache-2.0 | b6f5e870be6c3b371b77fe0ee0bafb859fa4964b4404c27de1d380043c4dda20 | Transitive |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 | a2c754d6c33795a1c324727428e5a7dedb5b06195f9890bdbcba760d3e246563 | Transitive |
| version_check | 0.9.5 | MIT OR Apache-2.0 | 0b928f33d975fc6ad9f86c8f283853ad26bdd5b10b7f1542aa2fa15e2289105a | Transitive |
| autocfg | 1.5.2 | Apache-2.0 OR MIT | 107d767ae7f210ff0fc54d5c3a5b82d419af40bac5d038cc0a8a85c1c9720d0c | Transitive (shell/native) |
| bitflags | 2.13.2 | MIT OR Apache-2.0 | 3ded4057c258ba199e2d26386d3af3780957ecaee6c4ef4041c6b4b8b97c0b06 | Transitive (shell/native) |
| cairo-rs | 0.21.5 | MIT | b01fe135c0bd16afe262b6dea349bd5ea30e6de50708cec639aae7c5c14cc7e4 | Transitive (shell/native) |
| cairo-sys-rs | 0.21.5 | MIT | 06c28280c6b12055b5e39e4554271ae4e6630b27c0da9148c4cf6485fc6d245c | Transitive (shell/native) |
| cc | 1.15.0 | MIT OR Apache-2.0 | 6bcc41d6ea6a5a81790848dd0b869637a838ca83a3947105d9d9e415cb25f915 | Transitive (shell/native) |
| cfg-expr | 0.20.11 | MIT OR Apache-2.0 | edd44d82755fb9210fb10d9daf8dd7e522da0efe1d5f263cffc5db07725663ff | Transitive (shell/native) |
| dlib | 0.5.3 | MIT | ab8ecd87370524b461f8557c119c405552c396ed91fc0a8eec68679eab26f94a | Transitive (shell/native) |
| downcast-rs | 1.2.1 | MIT OR Apache-2.0 | 75b325c5dbd37f80359721ad39aca5a29fb04c89279657cffdda8736d0c0b9d2 | Transitive (shell/native) |
| equivalent | 1.0.3 | Apache-2.0 OR MIT | 00d174d5400e5e8fd687ad1049e2f578285fa914201b1af7e8b112a4546bd826 | Transitive (shell/native) |
| errno | 0.3.15 | MIT OR Apache-2.0 | e35d6e78f4cebb90e51d543db8fe41528851d6deeef6ef21ebd4bfdc1e784776 | Transitive (shell/native); not compiled on Linux x86-64; **stub**, see notes (Dec 22, 2026) |
| field-offset | 0.3.6 | MIT OR Apache-2.0 | 38e2275cc4e4fc009b0669731a1e5ab7ebf11f469eaede2bab9309a5b4d6057f | Transitive (shell/native) |
| futures-channel | 0.3.34 | MIT OR Apache-2.0 | b1f9e3d69d39e4862ffed03ed071a76f9a13ba1d9109d355b0f0aa6b15e393c4 | Transitive (shell/native) |
| futures-core | 0.3.34 | MIT OR Apache-2.0 | 92d699e522242e69e3003b94ecc1f960f3a5e015aa7c5d7486e65ad01dd94f5e | Transitive (shell/native) |
| futures-executor | 0.3.34 | MIT OR Apache-2.0 | 031b47cf1a3c6cc8bc2fc76cd437f521619387907d469316e7c0bc278f1f5432 | Transitive (shell/native) |
| futures-io | 0.3.34 | MIT OR Apache-2.0 | 53c0fa8157de1303bfffdaa1cc2a673bfffb60102f76b0ef4441659124373fed | Transitive (shell/native) |
| futures-macro | 0.3.34 | MIT OR Apache-2.0 | 9fb9654ba8355388abeb8dcb4fc62f511300867002afc858860463bdd9fe0c44 | Transitive (shell/native) |
| futures-task | 0.3.34 | MIT OR Apache-2.0 | cd417de3d1d015fc3bfd2b1ea46dfc7bab72ef86f1cc7cc9c78e728b34a6d1fd | Transitive (shell/native) |
| futures-util | 0.3.34 | MIT OR Apache-2.0 | 0d50a92467f8ba5dd6e3ee5d4bd04d73ab2e4e1c44474a0674821dfce14b79bc | Transitive (shell/native) |
| gdk-pixbuf | 0.21.5 | MIT | debb0d39e3cdd84626edfd54d6e4a6ba2da9a0ef2e796e691c4e9f8646fda00c | Transitive (shell/native) |
| gdk-pixbuf-sys | 0.21.5 | MIT | bd95ad50b9a3d2551e25dd4f6892aff0b772fe5372d84514e9d0583af60a0ce7 | Transitive (shell/native) |
| gdk4 | 0.10.3 | MIT | 756564212bbe4a4ce05d88ffbd2582581ac6003832d0d32822d0825cca84bfbf | Transitive (shell/native) |
| gdk4-sys | 0.10.3 | MIT | a6d4e5b3ccf591826a4adcc83f5f57b4e59d1925cb4bf620b0d645f79498b034 | Transitive (shell/native) |
| gdk4-wayland | 0.10.3 | MIT | fcb81f3e1e7d9dac156e91a9dc81be33d8c99338975254ed93ca9f1de5cb3168 | Direct (shell/native) |
| gdk4-wayland-sys | 0.10.3 | MIT | d739aa4ae9a1abb15f01ab2d8b8dd14a7792104ffb60bbc09bb94d76b905cfeb | Transitive (shell/native) |
| gio | 0.21.5 | MIT | c5ff48bf600c68b476e61dc6b7c762f2f4eb91deef66583ba8bb815c30b5811a | Transitive (shell/native) |
| gio-sys | 0.21.5 | MIT | 0071fe88dba8e40086c8ff9bbb62622999f49628344b1d1bf490a48a29d80f22 | Transitive (shell/native) |
| gl | 0.14.0 | Apache-2.0 | a94edab108827d67608095e269cf862e60d920f144a5026d3dbcfd8b877fb404 | Transitive (shell/native); not compiled on Linux x86-64; **stub**, see notes (Dec 22, 2026) |
| gl_generator | 0.14.0 | Apache-2.0 | 1a95dfc23a2b4a9a2f5ab41d194f8bfda3cabec42af4e39f08c339eb2a0c124d | Transitive (shell/native); not compiled on Linux x86-64; **stub**, see notes (Dec 22, 2026) |
| glib | 0.21.5 | MIT | 16de123c2e6c90ce3b573b7330de19be649080ec612033d397d72da265f1bd8b | Transitive (shell/native) |
| glib-macros | 0.21.5 | MIT | cf59b675301228a696fe01c3073974643365080a76cc3ed5bc2cbc466ad87f17 | Transitive (shell/native) |
| glib-sys | 0.21.5 | MIT | 2d95e1a3a19ae464a7286e14af9a90683c64d70c02532d88d87ce95056af3e6c | Transitive (shell/native) |
| gobject-sys | 0.21.5 | MIT | 2dca35da0d19a18f4575f3cb99fe1c9e029a2941af5662f326f738a21edaf294 | Transitive (shell/native) |
| graphene-rs | 0.21.5 | MIT | 2730030ac9db663fd8bfe1e7093742c1cafb92db9c315c9417c29032341fe2f9 | Transitive (shell/native) |
| graphene-sys | 0.21.5 | MIT | 915e32091ea9ad241e4b044af62b7351c2d68aeb24f489a0d7f37a0fc484fd93 | Transitive (shell/native) |
| gsk4 | 0.10.3 | MIT | e755de9d8c5896c5beaa028b89e1969d067f1b9bf1511384ede971f5983aa153 | Transitive (shell/native) |
| gsk4-sys | 0.10.3 | MIT | 7ce91472391146f482065f1041876d8f869057b195b95399414caa163d72f4f7 | Transitive (shell/native) |
| gtk4 | 0.10.3 | MIT | acb21d53cfc6f7bfaf43549731c43b67ca47d87348d81c8cfc4dcdd44828e1a4 | Direct (shell/native) |
| gtk4-layer-shell | 0.7.1 | MIT | c1d422cce9367945916b7a5083eedf67b0a5380d326af1943a0b5cef9afb6e48 | Direct (shell/native) |
| gtk4-layer-shell-sys | 0.5.2 | MIT | e386481f3d83ab32e4ee457d9706d4ebbafa29ea013f9ae5066070713d2efacc | Transitive (shell/native) |
| gtk4-macros | 0.10.3 | MIT | 3ccfb5a14a3d941244815d5f8101fa12d4577b59cc47245778d8d907b0003e42 | Transitive (shell/native) |
| gtk4-sys | 0.10.3 | MIT | 842577fe5a1ee15d166cd3afe804ce0cab6173bc789ca32e21308834f20088dd | Transitive (shell/native) |
| hashbrown | 0.17.2 | MIT OR Apache-2.0 | 735eaa21a6a5ffb2e84362faaeb90c05ba8e19797ca30428478cb6ea3a4921bc | Transitive (shell/native) |
| heck | 0.5.0 | MIT OR Apache-2.0 | 2304e00983f87ffb38b55b444b5e3b60a884b5d30c0fca7d82fe33449bbe55ea | Transitive (shell/native) |
| indexmap | 2.15.0 | Apache-2.0 OR MIT | 79f7d9f3c5adb32b20c91a75e49ba642d67cf8a0c3df7432e685f2bfefa14b78 | Transitive (shell/native) |
| khronos_api | 3.1.0 | Apache-2.0 | e2db585e1d738fc771bf08a151420d3ed193d9d895a36df7f6f8a9456b911ddc | Transitive (shell/native); not compiled on Linux x86-64; **stub**, see notes (Dec 22, 2026) |
| libc | 0.2.192 | MIT OR Apache-2.0 | 8cccbe505377e09edd634cc071be482879f2a2c6e8503a71693da34dba924308 | Transitive (shell/native) |
| libloading | 0.8.9 | ISC | d7c4b02199fee7c5d21a5ae7d8cfa79a6ef5bb2fc834d6e9058e89c825efdc55 | Transitive (shell/native); includes two small prebuilt Windows DLLs, tests/nagisa32.dll and tests/nagisa64.dll, used only by its own Windows tests (tests/windows.rs), matching upstream, never built or run by us |
| linux-raw-sys | 0.12.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | 32a66949e030da00e8c7d4434b251670a91556f4144941d37452769c25d58a53 | Transitive (shell/native) |
| log | 0.4.35 | MIT OR Apache-2.0 | 5d15f86d12da44cd8d4ec3c73984537eb7f4cadcb9776a575a0a8a05ca11005c | Transitive (shell/native) |
| memchr | 2.8.4 | Unlicense OR MIT | 4566d79b1fa17cb1520b5ec00f8d8865b2121b8e2e27a6ebbac504f45d86eb36 | Transitive (shell/native) |
| memoffset | 0.9.1 | MIT | 488016bfae457b036d996092f6cb448677611ce4449e970ceaf42695203f218a | Transitive (shell/native) |
| pango | 0.21.5 | MIT | 52d1d85e2078077a065bb7fc072783d5bcd4e51b379f22d67107d0a16937eb69 | Transitive (shell/native) |
| pango-sys | 0.21.5 | MIT | b4f06627d36ed5ff303d2df65211fc2e52ba5b17bf18dd80ff3d9628d6e06cfd | Transitive (shell/native) |
| pin-project-lite | 0.2.19 | Apache-2.0 OR MIT | f120c8d5021b34abd2f2ffd7ee96687cbcd6c54a3e68d86b6169f4a5cd480ffe | Transitive (shell/native) |
| pkg-config | 0.3.34 | MIT OR Apache-2.0 | f6b464fbc74e149a392436b17d523f769e057cb6877f6a5c4618bc6f11800548 | Transitive (shell/native) |
| proc-macro-crate | 3.5.0 | MIT OR Apache-2.0 | e67ba7e9b2b56446f1d419b1d807906278ffa1a658a8a5d8a39dcb1f5a78614f | Transitive (shell/native) |
| quick-xml | 0.41.0 | MIT | e660451e55124f798a69a5af3f49ccfbefbd41910eefd25caf2393e1f3473ec1 | Transitive (shell/native) |
| rustix | 1.1.7 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | 78fc28619c8989d5a51b5e9d2aa50debdfbb0ede0659b117f31a1bf800072f51 | Transitive (shell/native) |
| scoped-tls | 1.0.1 | MIT OR Apache-2.0 | e1cf6437eb19a8f4a6cc0f7dca544973b0b78843adbfeb3683d1a94a0024a294 | Transitive (shell/native) |
| serde_core | 1.0.230 | MIT OR Apache-2.0 | 10d1b8f4d9b0d838d1d99669695e4f1624eee663c864b8082bf19e9ee97d9d28 | Transitive (shell/native) |
| serde_derive | 1.0.230 | MIT OR Apache-2.0 | b0ae7ca74a3d1f19b1f0505dd53c9be96d8f4b54175516764124da7422cfb85e | Transitive (shell/native); not compiled on Linux x86-64; **stub**, see notes (Dec 22, 2026) |
| serde_spanned | 1.1.3 | MIT OR Apache-2.0 | 9c187e0a369471c550af028cba56d4f4fa2a489ad28151ae95a4d340a2a8b782 | Transitive (shell/native) |
| slab | 0.4.12 | MIT | 0c790de23124f9ab44544d7ac05d60440adc586479ce501c1d6d7da3cd8c9cf5 | Transitive (shell/native) |
| smallvec | 1.16.7 | MIT OR Apache-2.0 | a45c9b37f353e2af7d6d19bee9af91fb0c46dec0cdf92fa014e882ee916cb56b | Transitive (shell/native) |
| syn | 3.0.10 | MIT OR Apache-2.0 | 4ae9ccbea3a7b0b09443036490c8f34a8b1b760fd345e5c0dae0aac718faea79 | Transitive (shell/native) |
| system-deps | 7.0.8 | MIT OR Apache-2.0 | 396a35feb67335377e0251fcbc1092fc85c484bd4e3a7a54319399da127796e7 | Transitive (shell/native) |
| target-lexicon | 0.13.5 | Apache-2.0 WITH LLVM-exception | adb6935a6f5c20170eeceb1a3835a49e12e19d792f6dd344ccc76a985ca5a6ca | Transitive (shell/native) |
| toml | 1.2.3+spec-1.1.0 | MIT OR Apache-2.0 | 26b1f26e9485c1fa43ee89fe76e9f3fb9e2e52bb227f8594b4d687496b83d073 | Transitive (shell/native) |
| toml_datetime | 1.1.3+spec-1.1.0 | MIT OR Apache-2.0 | 173f25c883cd2176a2d8212155638c0a60d484a9d84546d270866f40f56b6e49 | Transitive (shell/native) |
| toml_edit | 0.25.22+spec-1.1.0 | MIT OR Apache-2.0 | 6b9e2f174230a9e221833335599d494f42b5888d57ba05bad4ea1eea52708a79 | Transitive (shell/native) |
| toml_parser | 1.1.7+spec-1.1.0 | MIT OR Apache-2.0 | 0bb28d6e049a9766c3bd91a8326e6179f5b132dec87906bb97018ef7a2f3431a | Transitive (shell/native) |
| toml_writer | 1.2.0+spec-1.1.0 | MIT OR Apache-2.0 | 009dbb7700f11c55ef83aebbe4c0e9cf1f1ac0844bd8d6f00dc38f302026e13a | Transitive (shell/native) |
| version-compare | 0.2.2 | MIT | 0d4a1f349e2ec5ca1ec3dcaa1baae4dac542a45b9d7ea1778f88ab1ed96e48c9 | Transitive (shell/native) |
| wayland-backend | 0.3.17 | MIT | 38a91b4eaddff87b1cd1074985e3713da4af2c49742d1b356b2c01670a67a078 | Transitive (shell/native) |
| wayland-client | 0.31.15 | MIT | e3c36a0f861ad76d0901f2800b46321410d9f73f2ea88aac0650d86c32688073 | Direct (shell/native) |
| wayland-protocols | 0.32.12 | MIT | 563a85523cade2429938e790815fd7319062103b9f4a2dc806e9b53b95982d8f | Transitive (shell/native) |
| wayland-protocols-wlr | 0.3.12 | MIT | eb04e52f7836d7c7976c78ca0250d61e33873c34156a2a1fc9474828ec268234 | Direct (shell/native) |
| wayland-scanner | 0.31.11 | MIT | 338e30461b3a2b67d70eb30a6d89f8e0c93a833e07d2ae89085cd070c4a00ac0 | Transitive (shell/native) |
| wayland-sys | 0.31.11 | MIT | d8eab23fefc9e41f8e841df4a9c707e8a8c4ed26e944ef69297184de2785e3be | Transitive (shell/native) |
| windows-link | 0.101.0 | MIT OR Apache-2.0 | f4e57b2aae53a240c62b65069a63eaf8d5fa747f5d0d8e670c5210a98847bce4 | Transitive (shell/native); not compiled on Linux x86-64; **stub**, see notes (Dec 22, 2026) |
| windows-link | 0.2.1 | MIT OR Apache-2.0 | f0805222e57f7521d6a62e36fa9163bc891acd422f971defe97d64e70d0a4fe5 | Transitive (shell/native); not compiled on Linux x86-64; **stub**, see notes (Dec 22, 2026) |
| windows-sys | 0.101.0 | MIT OR Apache-2.0 | eed2df9f5f458664c87437f6758f0d93085b06433bf66b2b84c23c19f3d2012c | Transitive (shell/native); not compiled on Linux x86-64; **stub**, see notes (Dec 22, 2026) |
| windows-sys | 0.61.2 | MIT OR Apache-2.0 | ae137229bcbd6cdf0f7b80a31df61766145077ddf49416a728b02cb3921ff3fc | Transitive (shell/native); not compiled on Linux x86-64; **stub**, see notes (Dec 22, 2026) |
| winnow | 1.0.5 | MIT | 8c3b93199df0ab874cdf0c6a94f0a0dc3423fe41f1cafb62b8bd7b1deb277aef | Transitive (shell/native) |
| xml-rs | 0.8.29 | MIT | e450f9b2ed1dff33c94c12589a87338689467b9c4f5d8a5710bd09a847d2c8a7 | Transitive (shell/native); not compiled on Linux x86-64; **stub**, see notes (Dec 22, 2026) |

### Notes on the vendored set (Dec 15, 2026)

Vendored for the \`wcos-verify\` crate ([security/rust-verifier/](../security/rust-verifier/)) under
\`security/rust-verifier/vendor/\` with \`cargo vendor --versioned-dirs\`, from crates.io, resolved for Rust 1.85.1.
Licences were read from each vendored \`Cargo.toml\`; SHA-256 is the \`Cargo.lock\` checksum, which equals the
vendored \`.cargo-checksum.json\` package hash. Every licence is on the Allowed list or is an \`OR\` expression with an
allowed branch (fiat-crypto adds BSD-1-Clause, r-efi adds LGPL-2.1-or-later, both as alternatives); unicode-ident's
\`AND Unicode-3.0\` and libfuzzer-sys's \`AND NCSA\` parts are allowed.

- Changed from the earlier plan: no serde, serde_json or base64. The verifier has its own strict JSON reader and
  canonical base64 so it accepts exactly what the Python verifier accepts. ed25519-dalek is 2.2.0 and sha2 0.10.9
  (sha2 0.11.1 and later need rustc 1.88). libc is used for open-flag constants only.
- "Transitive" crates include target-specific and build-time ones that \`Cargo.lock\` records for every platform
  (for example r-efi, fiat-crypto, rustc_version). "Fuzz only" crates are in \`fuzz/Cargo.lock\` and never shipped.

### Trimmed vendored set (Dec 16, 2026)

Cargo resolves `Cargo.lock` for every platform, so `cargo vendor` copies crates that the Linux x86-64 build never
compiles, and a feature change cannot drop them (no feature pulls them in). Three such crates are now **stubs**,
made offline with `security/rust-verifier/tools/stub_vendored_crate.py` (the method `cargo-vendor-filterer` uses):
the original `Cargo.toml` and licence or attribution files stay, all other files are removed, and `src/lib.rs` is a
single `compile_error!`, so building for a target that really needs one fails loudly instead of silently. The
`.cargo-checksum.json` keeps the original `package` checksum, which is still the SHA-256 in the table above and
in `Cargo.lock`, and lists the hashes of the files that remain. Licences are unchanged.

| Crate | Why the WCOS build never compiles it |
|---|---|
| fiat-crypto 0.2.9 | curve25519-dalek uses it only under `cfg(curve25519_dalek_backend = "fiat")` |
| getrandom 0.4.4 | jobserver (fuzz build only) uses it only under `cfg(windows)` |
| r-efi 7.2.0 | getrandom uses it only on `target_os = "uefi"` |

Size of `security/rust-verifier/vendor/`: 17,105,547 bytes before, 12,929,613 bytes after (`du -sh`: 22M before,
17M after). The other 28 crates are compiled on Linux x86-64 (`cargo tree -e normal,build` for the crate and its
fuzz crate) and stay complete. To re-vendor: run `cargo vendor --versioned-dirs`, then the stub script on the
three directories, then `make rust-check`.

### Shell taskbar crates, shell/native/vendor/ (Dec 22, 2026, reviewed by Security, Dec 22, 2026)

shell/native/Cargo.lock has 94 third-party crates. 9 of them (cfg-if 1.0.5, find-msvc-tools 0.1.18,
proc-macro2 1.0.107, quote 1.0.47, rustc_version 0.4.1, semver 1.0.28, shlex 2.0.1, syn 2.0.119,
unicode-ident 1.0.27) already had a row above with the same version, licence and checksum, so they were not
added again. The other 85 have new rows above, marked "(shell/native)". Licences were read from each crate's
own Cargo.toml; the slash form MIT/Apache-2.0 (downcast-rs, scoped-tls) is written as MIT OR Apache-2.0.
gl, gl_generator and khronos_api declare Apache-2.0 but ship no licence file; gtk4-layer-shell 0.7.1 and
gtk4-layer-shell-sys 0.5.2 declare MIT and state MIT in their README, with no licence file.
memchr 2.8.4 is Unlicense OR MIT, acceptable through the MIT branch.

Stubs, made with security/rust-verifier/tools/stub_vendored_crate.py as described above:

| Crate | Why the Linux x86-64 build never compiles it |
|---|---|
| windows-sys 0.61.2 | Windows-only dependency recorded in the lock for other platforms |
| windows-sys 0.101.0 | Windows-only dependency recorded in the lock for other platforms |
| windows-link 0.2.1 | Windows-only dependency of windows-sys |
| windows-link 0.101.0 | Windows-only dependency of windows-sys |
| errno 0.3.15 | rustix uses it only with its use-libc feature or as a dev-dependency; cargo tree -e normal,build for x86_64-unknown-linux-gnu does not include it |
| serde_derive 1.0.230 | only reachable through serde features that nothing in the graph enables; not in the Linux tree |
| khronos_api 3.1.0, gl_generator 0.14.0, gl 0.14.0, xml-rs 0.8.29 | gdk4's optional OpenGL bindings, which nothing in our build turns on. A full build on Debian compiled none of them |

Size of shell/native/vendor/: 101,989,430 bytes before, 58,068,720 bytes after (55.4 MiB), measured again
on Dec 22, 2026 and unchanged. The limit for shell/native/vendor/ only is 60 MiB (62,914,560 bytes), approved by
the Coordinator on Dec 22, 2026, so this size is within the limit. The largest crate left is
linux-raw-sys 0.12.1 (16,974,754 bytes, through rustix and wayland-backend). It is compiled, so it stays complete.
Licence texts missing from the vendored crates, and the BSD-2-Clause notice in futures-channel 0.3.34
(src/mpsc/queue.rs), are collected in [shell/native/THIRD_PARTY_NOTICES.md](../shell/native/THIRD_PARTY_NOTICES.md).

The stubs contain a compile error, so a build that needed one would fail. clippy, the unit tests and the release
build pass offline from this tree on Debian 13 (Rust 1.85.1).

## 3. Existing Coordinator-OK exceptions

| Component | Licence | Approval | Scope |
|---|---|---|---|
| Wine | LGPL-2.1-or-later | Approved by tjt5560's project rules; Compat asked for it to be listed here | Dynamically loaded, shipped unmodified from upstream Debian packages (Wine 10.0). See [compat/WINE_INTEGRATION.md](compat/WINE_INTEGRATION.md) sections 1 and 2 (LGPL-2.1+, shipped as shared libraries and PE modules) and clean-room guidelines section 4.5 ("Wine is LGPL-2.1-or-later ... keep it replaceable (shared libraries / PE modules, dynamic linking)"). |
| 7-Zip test corpus | LGPL-2.1-or-later (\`compat/apps/corpus.toml\`: "LGPL-2.1-or-later (7-Zip; see https://www.7-zip.org/license.txt)"; the 7z installer entry adds "with unRAR restriction") | Compat asked for it to be listed here as an existing Coordinator-OK LGPL entry | Test corpus only: binaries are not committed, downloaded from the official source by \`compat/apps/fetch-apps.sh\`, pinned by SHA-256, and not shipped in a release. Note: the Wine test image build does copy the pinned \`7zr.exe\` into \`/opt/wcos/apps/\` (\`kernel/systemd-image/build-image.sh\`), so "never shipped" holds only as long as that image stays a test image. If the Wine image ever goes beyond test-only, this entry is reviewed again first. |
| Shell toolkits: GTK 4, Qt 6, layer-shell-qt (candidates in [ADR-0003](adr/0003-shell-on-wayland.md); at most one toolkit will ship) | GTK 4: LGPL-2.1-or-later (some files LGPL-2.0-or-later). Qt 6 libraries used: LGPL-3.0-only OR GPL-2.0-only, some files other LGPL/GPL choices. layer-shell-qt: LGPL-3.0-or-later. From the Debian copyright files, which also list permissively licensed files | Coordinator, 2026-12-22 | The desktop shell only. Conditions: (1) dynamic linking to unmodified Debian packages, never static; (2) for Qt, only modules offered under the LGPL, each one listed in ADR-0003; (3) ship the licence texts and notices and provide the matching source; (4) users can replace the library and still run the shell. gtk4-layer-shell is MIT and needs no OK. |
| hexf-parse 0.2.1 | CC0-1.0 | Coordinator, 2026-12-22 | This crate and version only (Cargo.lock checksum `dfa686283ad6dd069f105e5ab091b04c62850d3e4cf5d67debad1933f55023df`), as a dependency of iced through wgpu/naga, if iced is chosen. CC0 does not grant patent rights. Not a general OK for CC0 code. |
| target-lexicon 0.13.5 | Apache-2.0 WITH LLVM-exception | Coordinator, 2026-12-22 | This crate and version only (Cargo.lock checksum `adb6935a6f5c20170eeceb1a3835a49e12e19d792f6dd344ccc76a985ca5a6ca`), as a build-time dependency of the GTK 4 Rust bindings through system-deps and cfg-expr. It is not linked into the shell. Not a general OK for this licence expression. |
| labwc (Debian package, 0.8.3 in trixie) | GPL-2.0-only | Coordinator, 2026-12-22 | The desktop image only, as a separate, unmodified Debian program that is never linked into our code. Its licence text and matching source must be available with any image we ship. |
| liblzo2 (Debian package `liblzo2-2`, 2.10 in trixie) | GPL-2.0-or-later | Coordinator, 2026-12-22 | The testing-only desktop image only, as the unmodified Debian library that GTK 4 loads through cairo. Not approved for any image we release: the GTK licence review must settle that first. |

## 4. Security references (docs/research/security-references.md, commit be377fd)

| Component | Licence (as recorded there) | Status |
|---|---|---|
| YARA engine (libyara) | BSD-3-Clause (\`COPYING\` and the Debian copyright file). The Debian copyright file for libyara 4.5.2 also lists Apache-2.0, which covers Debian packaging files. | Allowed. Third-party YARA rule sets have their own terms and are checked one by one. |
| bubblewrap | LGPL. Source headers say \`LGPL-2.0-or-later\`, but the repository \`COPYING\` is the LGPL 2.1 text; Debian records LGPL-2.1+ (box package bubblewrap 0.12.0). So the exact version is **to verify** if we ever ship it. | Not yet used, needs OK before shipping. Today we only borrow ideas. |
| Flatpak | LGPL-2.1-or-later | Not planned to ship; ideas only. Needs OK if that changes. |
| ClamAV engine | GPL-2.0 | Deferred, owner's decision pending. Never statically linked: linking libclamav into \`wcos-scan\` would make that engine GPL-2.0; a separate \`clamd\` process keeps licence separation simpler. Either needs a licence review. |
| ClamAV official databases | GPL version 2 text in each \`COPYING\` | May only be fetched with FreshClam or \`cvdupdate\`; scripted curl/wget downloads are explicitly denied by the FreshClam FAQ. Redistribution terms: counsel to confirm. |

## 5. Existing components, to review

Found by searching the repo for packages installed into images or used by tests and tools. Licences come from
the Debian copyright files or Python package metadata on the box, as noted. "To review" means not yet placed
against section 1; it is not a finding of non-compliance. Separate programs run as their own processes are not
"statically linked userspace code", but the review should confirm how each one is used.

Note (coordinator ruling, Dec 15, 2026): GPL programs shipped as separate binaries (the kernel, systemd,
BusyBox, util-linux, nftables) are fine to bundle alongside our code if we include their source and licence
texts. Completing this table, meaning confirming that and recording each component's source origin, is
Phase 2 Security work.

| Component | Where used | Licence | Source of licence | Status |
|---|---|---|---|---|
| Linux kernel | Base of the OS | GPL-2.0-only (project docs) | [OPEN_SOURCE.md](OPEN_SOURCE.md), clean-room guidelines section 10 | Separate, required by Linux; to review |
| systemd | PID 1 in the systemd guest image (\`kernel/systemd-image/build-image.sh\`) | LGPL-2.1+ for most files; also GPL-2+, Expat, CC0-1.0 | \`/usr/share/doc/systemd/copyright\` | To review (LGPL needs OK if shipped as a linked library) |
| nftables | Per-app firewall, systemd guest image | GPL-2 (some files GPL-2+) | \`/usr/share/doc/nftables/copyright\` | To review; used as the separate \`nft\` program |
| D-Bus (\`dbus\`, \`dbus-daemon\`) | Broker bus, both rootfs builds | "GPL-2+ or AFL-2.1" for most of the package, certain utilities GPL-2+ only | \`/usr/share/doc/dbus-daemon/copyright\` | To review; run as a separate daemon |
| python3-dbus-next (dbus-next) | Broker and D-Bus clients, both rootfs builds | MIT (Expat); pip metadata says MIT. Debian packaging files are CC0-1.0. | \`/usr/share/doc/python3-dbus-next/copyright\`, pip metadata | Allowed (MIT) |
| python3-yara (yara-python) | Scanner in the Wine guest image | Apache-2.0; Debian packaging files GPL-2+ | \`/usr/share/doc/python3-yara/copyright\`, pip metadata | Allowed (Apache-2.0) |
| cryptography (Python) | Ed25519 checks in the definitions client | Apache-2.0 OR BSD-3-Clause | pip metadata; Debian copyright lists Apache and Expat | Allowed |
| BusyBox (static) | Initramfs | GPL-2 | \`/usr/share/doc/busybox-static/copyright\` | To review; separate program |
| util-linux | Both rootfs builds | Mixed: GPL-2+, LGPL-2.1+, BSD, public domain | \`/usr/share/doc/util-linux/copyright\` | To review |
| OpenSSL | Build dependency (\`libssl-dev\`), signature checks | Apache-2.0 for most files | \`/usr/share/doc/openssl/copyright\` | Allowed as far as verified; to review for linking |
| DejaVu fonts (fonts-dejavu-core) | Wine images | Bitstream Vera licence; some files GPL-2+ | \`/usr/share/doc/fonts-dejavu-core/copyright\` | To review (fonts; Bitstream Vera is not on the list) |
| QEMU | Test host only, not shipped | To verify (Debian copyright file is multi-licence) | not checked in detail | To review |
| xz-utils, zstd | Build and image tooling | Mixed (0BSD, LGPL, GPL parts; zstd BSD or GPL-2) | Debian copyright files | To review |
| hypothesis | Test tooling, \`.venv-fuzz/\` | MPL-2.0 | package metadata | Allowed; not shipped |
| atheris | Test tooling, \`.venv-fuzz/\` | Apache-2.0 | LICENSE file in package metadata | Allowed; not shipped |
| PyYAML | CI validation, \`.venv-fuzz/\` | MIT | pip metadata | Allowed; not shipped |
| Playwright | \`tools/install-deps.sh\`, \`shell/mockup/screenshot.py\` | Apache-2.0 | pip metadata | Allowed; tooling only |
| Pillow | \`shell/mockup/screenshot.py\` | MIT-CMU | pip metadata | Unusual SPDX id (a historical MIT variant): to review |
| Corpus test apps other than 7-Zip | Downloaded at test time, \`compat/apps/corpus.toml\` | Various (MIT, BSD-2-Clause, GPL-3.0, AGPL-3.0 for SumatraPDF, public domain) | \`compat/apps/corpus.toml\` | To review as test-only downloads |

## 6. Enforcement with cargo-deny

Testing's Rust gates will run \`cargo-deny\` offline against the vendored tree, checking licences against this file.
The snippet below is a **proposal for Testing to place** (for example in \`deny.toml\`); it is not in the repo yet.

\`\`\`toml
# PROPOSAL for Testing. Mirrors docs/LICENSE_ALLOWLIST.md section 1.
[licenses]
allow = [
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "Unicode-3.0",
    "MPL-2.0",
    "NCSA",
]
# Anything not listed fails the check, including GPL, AGPL, SSPL, LGPL, CC0 and unknown licences.
# Crates with an approved Coordinator OK are added one by one, for example:
# exceptions = [
#     { allow = ["LGPL-2.1-or-later"], crate = "<crate approved in section 3>" },
# ]
\`\`\`

## Next steps / decisions needed
- Security (Phase 2): complete the "Existing components, to review" table, confirming the separate-binary GPL note and recording each component's source origin.
- Testing: place the proposed deny.toml snippet (or an equivalent) in the Rust gates.
- Before any public release: a proper licence review of LGPL replaceability for the shell toolkit. Can users replace the library and still run the shell on a signed, read-only system image, and what does LGPL-3.0 (Qt, layer-shell-qt) require beyond LGPL-2.1 (GTK)? GTK 4 also loads `libcloudproviders` (LGPL-3.0-or-later) and `liblzo2` (GPL-2.0-or-later): does the combined shell process have to follow GPL-3.0 terms? The approvals above are project policy, not legal advice.
