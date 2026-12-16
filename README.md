# Remote Desktop Connections

A small Windows app that saves your RDP connections and logins, then opens them in Windows' built-in Remote Desktop client (`mstsc`). It's a simple replacement for Microsoft's retired Remote Desktop app.

## Download

Get `RdpManager-<version>-win-x64.exe` from [Releases](../../releases). It's a single file with nothing to install, and it doesn't need .NET. It runs on 64-bit Windows 10 and 11.

The exe isn't code-signed, so Windows SmartScreen may warn the first time you run it. Choose **More info → Run anyway**.

## Using it

- **Add...** saves a connection with a name, a host (`server` or `server:port`), a username and a password.
- **Connect**, a double-click or Enter opens Remote Desktop and signs you in.
- **Edit...** changes a connection, and **Delete** (or the Delete key) removes it.

Usernames can be `DOMAIN\user`, `user@domain` or a plain `user`. For a local account on the remote PC, enter `SERVERNAME\user`. Windows won't save the `.\user` form for Remote Desktop.

## Where your data is stored

- **Connections** are in `%APPDATA%\RdpManager\connections.json`. The app reads the file on start and rewrites it after every change. If the file ever can't be read, the app keeps a copy beside it before starting with an empty list.
- **Passwords in that file are encrypted** with Windows DPAPI. Only your Windows account on this PC can decrypt them. If you copy the file to another PC or account, the connections come across but you'll need to re-enter the passwords. You can't type a password into the file by hand.
- **When you connect**, the login is saved in Windows Credential Manager as `TERMSRV/<host>`, without the port, because that's the name Remote Desktop looks up. It's saved as a Windows credential, so other programs can't read the password back. Deleting a connection, or changing its host, removes it.

## Security notes

- Anything running under your Windows account can decrypt the saved passwords. That's true of any tool that saves RDP passwords. Lock your PC when you step away (Win+L), and use BitLocker so a stolen disk doesn't expose them.
- Passwords are never passed on a command line.
- Remote Desktop's certificate warnings still apply. If a server you've used before starts showing a new warning, treat it as a red flag.
- Some setups ask for a password anyway. Causes include a policy that blocks saved credentials, Credential Guard, or a server set to always prompt.

## Building from source

You need the [.NET 10 SDK](https://dotnet.microsoft.com/download).

```
dotnet build -c Release
bin\Release\net10.0-windows\RdpManager.exe
```

`RdpManager.exe --selftest` runs the built-in checks and exits with code 0 if they pass. It briefly creates and removes a test login in Credential Manager.

## Releasing

Push a version tag. The [Release workflow](.github/workflows/release.yml) builds the self-contained exe, runs the self-test and publishes a GitHub release with the exe attached.

```
git tag v1.0.1
git push origin v1.0.1
```
