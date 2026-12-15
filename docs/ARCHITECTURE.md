# Architecture overview

```mermaid
flowchart TB
  subgraph User["User space"]
    Apps["Windows apps (.exe/.msi)"]
    Shell["WCOS Shell: desktop, taskbar, Start, Explorer, Settings"]
    subgraph Compat["Win32/Win64 layer (Wine-derived)"]
      PE["PE loader / ntdll (PE side)"]
      Unix["ntdll.so / win32u unix side"]
      Srv["wineserver -> object manager service"]
      DX["DXVK / vkd3d-proton (D3D -> Vulkan)"]
    end
    Comp["Compositor + WM (Wayland)"]
  end
  subgraph Kernel["Modified Linux kernel"]
    Sched["processes, threads, VM"]
    NT["ntsync, futex_waitv, binfmt_misc, seccomp/SUD"]
    Drv["drivers: storage, input, net, DRM/KMS"]
  end
  Apps --> PE --> Unix --> Kernel
  Unix <--> Srv
  Unix --> DX --> Drv
  Shell --> Comp --> Drv
  Apps -. windows .-> Comp
```

## Layer responsibilities

| Layer | Responsibility | M1 technology choice |
|---|---|---|
| Kernel | processes/threads/VM, sync primitives Windows semantics need, drivers | Linux stable + WCOS config fragment + small patch queue |
| Object manager | NT objects, handles, waits (M2 moves hot paths into the kernel) | wineserver (M1) + `/dev/ntsync` |
| Compat | PE loading, ntdll, kernel32/user32/gdi32..., registry, COM | Wine fork, PE-format modules |
| Graphics | compositing, window management, KMS, GPU API | wlroots-based compositor; Mesa/Vulkan; Wine Wayland driver |
| Shell | desktop, taskbar, Start, Explorer, Settings | native Wayland clients (layer-shell) |
| Security | boot chain, code signing, sandboxing | shim + signed kernel/UKI (M1), seccomp/namespaces (M2) |

## Executing a Windows program (M0 path that works today)

1. User runs `./hello_min.exe`; the kernel sees the `MZ` magic.
2. binfmt_misc (registered by init: `:wcos-pe:M::MZ::/bin/wcos-binfmt:`) runs the loader with the
   file path.
3. `wcos-peload` parses and maps the image, applies DIR64 relocations if the preferred base is
   taken, binds imports to its shim table, and calls the entry point with the ms_abi convention.
4. `ExitProcess` unwinds back to the loader, which exits with the Windows exit code.

In M1 the same binfmt_misc hook points at the Wine loader instead; the in-house loader remains a
diagnostic and test tool (import coverage scanning, fuzzing PE parsing).
