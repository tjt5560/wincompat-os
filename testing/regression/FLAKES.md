# WCOS flaky-test register

Owner: TestBot. One row per intermittent or unexplained failure. Times are America/Toronto (ET).

| test | symptom | first seen (ET) | suspected cause | owner | status |
|---|---|---|---|---|---|
| security.scanner-proto | `make smoke` (fast) 16 passed, 1 failed in `testing/results/20261214-224416-box-fa28` (run 22:44:16-22:45:24): `missing output 'broker_engine OK'`. Broker unit test `test_uid_not_on_allow_list_is_dropped_silently` errored with `BrokenPipeError: [Errno 32] Broken pipe` in `client_request` -> `sock.send(buf)` (`FAILED (errors=1)`, Ran 31 tests). The runs just before (22:42:34) and after (22:45:26) were 17/0. | 2026-12-14 22:44 ET | Probably a race: the broker drops a client whose uid is not on the allow list and closes the socket, and the client's send can then fail with BrokenPipeError, which the test does not accept (it expects `ipc.IpcError`). Not linked to the kernel/boot edits: the kernel fast entries passed in the same run. | SecurityBot | possible flake, watching |
| boot.qemu.wcos-kernel / mini PC (KVM) boot | Stray binfmt_misc kernel messages split guest console lines. 2 of 10 KVM boot runs failed on Dec 14: one missed `/dev/ntsync present`, the other split the "Hello from a Windows PE executable" line. | 2026-12-14 | Stale `binfmt_misc.ko` loaded with insmod from the initramfs. | KernelBot | fix landed, awaiting boot verification (016671d/e409766; 7bb51cc pending boot verification) |
