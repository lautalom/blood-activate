# blood-activate

[![BloodPkg](https://bloodpkg.org/badge/lautalom/blood-activate.svg)](https://bloodpkg.org/pkg/lautalom/blood-activate/)

App activation for desktop programs written in [Blood](https://github.com/anomalyco/blood):

- One running instance per user. A second launch hands its arguments, links and working folder to the first and exits.
- Opt-in registration as the handler of a URL scheme such as `zulip://`, with a saved state that puts the previous handler back.

Version 0.1.0, for Blood 0.0.25. It has no UI dependency and no `std.Unsafe`; system calls are in the C and Objective-C files under `activate/c`.

## Use

```blood
Dep {
    name: "activate"
    source: .Git { url: "https://github.com/lautalom/blood-activate.git", tag: "v0.1.0", path: "activate" }
    caps: [.Env]
    allow_ffi: true
}
```

`.Env` is for the `XDG_*` variables that locate the Linux configuration files.

```blood
pub fn main() -> u8 {
    provide { std.sys.Host, activate.Live } {
        let first = try {
            activate.ActivationHost.accept("zulip")?
            activate.ActivationHost.acquire("org.example.app", std.os.args())?
        } catch {
            e => {
                std.sys.Stdio.eprintln("activation: $e")
                return 1u8
            },
        }
        if first is .Forwarded { return 0u8 }
        // Run the app and drain `next` when `poll_fd` is readable.
        activate.ActivationHost.release()
        0u8
    }
}
```

Call `accept` for each scheme before the first `next`, at every start: links of other schemes never come out as `Opened`. Links in the primary's own arguments come out of `next` too, so a link that starts the app takes the same path as a later one.

In a `ui.app` program, call `acquire` before opening the `Runner`. On macOS that installs the handler for the link that started the app, and it has to be there before AppKit finishes launching. In the `shell` closure, declare the descriptor and drain on its message:

```blood
sh.fd(fd, Msg.Activation)       // fd from ActivationHost.poll_fd()
```

```blood
loop {
    let .Some(event) = activate.ActivationHost.next() else { break }
    match event {
        .Opened { url } => open_link(url),
        .Launched { args, cwd } => open_files(args, cwd),
    }
}
```

Windows has no descriptor. Use `sh.every("activation", std.time.millis(100), Msg.Activation)` there.

To take a scheme, and to give it back later, maybe in another run:

```blood
let old = activate.SchemeHost.register("zulip", "org.example.app")?
save(activate.PreviousHandler.to_text(old))

let old = activate.PreviousHandler.from_text(load())?
activate.SchemeHost.unregister("zulip", old)?
```

`register` fails with `AlreadyRegistered` when the app has the scheme already. Links do arrive then, and the state from the first registration is still the right one.

Tests provide `activate.ActivationHost.Memory`, which has both services and `MemoryActivationCtrl` to play the second launch, the system and failures.

## Platforms

| | Linux | macOS | Windows |
|---|---|---|---|
| Primary | `flock` on `$XDG_RUNTIME_DIR/<app_id>.lock` | `flock` on `~/Library/Caches/bact/<hash>.lock` | named mutex, hashed per user, session and app id |
| Transport | `<app_id>.sock`, mode 0600 | `<hash>.sock`, mode 0600 in a 0700 folder, and `kAEGetURL` | named pipe for the user's SID alone |
| Peer check | `SO_PEERCRED` | `getpeereid` | pipe DACL and owner SID |
| Scheme | `mimeapps.list` and a desktop file | `NSWorkspace` | `HKCU\Software\Classes` |

The lock ends with its process, so a primary that crashed or was killed is replaced at the next launch.

Linux: `register` changes one line in `mimeapps.list` under `$XDG_CONFIG_HOME`, or in the `<desktop>-mimeapps.list` that already sets the scheme. It writes `<app_id>-<scheme>-handler.desktop` in `$XDG_DATA_HOME/applications`. New files are created with mode `0600`; existing files keep their mode. Concurrent `mimeapps.list` edits from unrelated processes are not locked. `unregister` puts the line back as it was and leaves changes that others made since, though it removes our `.desktop` file on `NotOwner` too. When `APPIMAGE` is set to an executable absolute path, `register` records that path instead of `/proc/self/exe`. Programs whose path has a `%` can't be registered, because GLib doesn't start them from a desktop file.

macOS: the socket name hashes `app_id` to 24 hex characters, so `app_id` up to 64 bytes works for usernames up to 46 bytes under macOS's 104-byte Unix socket path limit. A scheme must be declared under `CFBundleURLTypes` in the app's `Info.plist`. Otherwise `register` fails with `SchemeNotDeclared`, as it does for a program outside a bundle. Launch Services gives a scheme to the only installed app that declares it, so `AlreadyRegistered` is normal there. It has no call for "no handler", so when nobody had the scheme before, `unregister` leaves this app in place. While waiting on `NSWorkspace`, `register` pumps the default run loop on the main thread, so timers and UI callbacks can run re-entrantly. `acquire` and `release` install and remove the `kAEGetURL` handler synchronously on the main queue, so call them on the main thread (or only off-thread while the main queue is draining). `open -n` starts a second process and sends the link to that one as an event. Its arguments are forwarded, the link is not.

Windows: mutex and pipe names use a 32-hex SHA-256 digest of the user SID, session id and `app_id`, keeping them well below the 256-character pipe limit. A handler chosen in Settings has priority over the registry keys that `register` writes. Programs whose path has a `%` are refused with `Unsupported`. An instance running as administrator can't be reached from a normal one, which gets `AccessDenied`.

## Untrusted input

Any website can open a link, so treat `Opened` as input from a stranger, and `Launched` as input from any program the user runs.

- A link, argument or folder has at most 8 KiB. A launch has at most 64 arguments, and 64 launches can wait.
- NUL and other ASCII control bytes are refused in Blood and again in C.
- `app_id` and scheme names are checked before they become part of a path, an object name or a registry key.
- Links can carry sign-in tokens. Errors hold no text from outside, `std.Show` of an event hides its payload, and queue memory is wiped after use. The strings your program gets from `next` are its own to protect.

## Limits

- `release` drops events that were not taken yet, so drain `next` first. Accepted schemes stay accepted after `release`.
- The primary has 3 seconds to answer. After that the second launch fails with `Timeout`.
- File associations, autostart, tray icons, raising windows, Wayland activation tokens, and the Flatpak and Snap portals are not covered.

## Tests

```sh
blood test
mkdir -p out && blood build probe.main --dev -o out/probe
python3 tests/integration.py out/probe
```

The integration tests start real processes. On Linux they use temporary XDG folders and leave the user's own `mimeapps.list` alone.

## Feedback and issues

Report bugs in [Issues](https://github.com/lautalom/blood-activate/issues) and post feature ideas in [Discussions](https://github.com/lautalom/blood-activate/discussions). Code contributions are not accepted; do not open pull requests (see [CONTRIBUTING.md](CONTRIBUTING.md)).

## License

MIT or Apache-2.0, at your option.
