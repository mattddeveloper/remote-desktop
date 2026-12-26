# Remote Desktop Connections

A small Windows app that saves your RDP connections and logins, then opens them in Windows' built-in Remote Desktop client (`mstsc`). It's a simple replacement for Microsoft's retired Remote Desktop app.

## Download

Get `RdpManager-<version>-win-x64.exe` from [Releases](../../releases). It's a single file with nothing to install, and it doesn't need .NET. It runs on 64-bit Windows 10 and 11.

Keep it in a folder you can write to, such as `%LOCALAPPDATA%\Programs\RdpManager`, and rename it to `RdpManager.exe`. Updates keep the filename, so shortcuts carry on working.

The exe isn't code-signed, so Windows SmartScreen may warn the first time you run it. Choose **More info → Run anyway**.

## Using it

- **Add** saves a connection with a name, a host (`server` or `server:port`), a username and a password.
- **Connect** on the selected row, a double-click or Enter opens Remote Desktop and signs you in.
- **Search** (Ctrl+F) finds connections by name, host, username or category. Enter connects to the selected match, and Esc clears the search.
- **Edit...** (F2) changes a connection, and **Delete** (the Delete key) removes it. Both are in the **...** menu on the selected row.
- **Right-click** a connection for Connect, Edit and Delete, or empty space for Add.
- **Category** is optional. Pick one or type a new one, such as Home or Work, and the list groups connections under those headings. Click a heading to fold it away, or select it and press Left, Right or Enter.
- The window's size, position and folded categories are remembered, and it follows Windows' light or dark mode.
- **Check for updates...** looks for a newer [release](../../releases). If there is one, it asks first, then downloads it, replaces the exe and restarts the app. Your connections are kept.
- The version number is in the bottom-right corner. When the app starts, it checks for a newer release in the background. If there is one, the **Check for updates...** button changes to **Update to** and the new version number.

Usernames can be `DOMAIN\user`, `user@domain` or a plain `user`. For a local account on the remote PC, enter `SERVERNAME\user`. Windows won't save the `.\user` form for Remote Desktop.

## Where your data is stored

- **Connections** are in `%APPDATA%\RdpManager\connections.json`. The app reads the file on start and rewrites it after every change. If the file ever can't be read, the app keeps a copy beside it before starting with an empty list. The window layout is kept separately in `layout.json`.
- **Passwords in that file are encrypted** with Windows DPAPI. Only your Windows account on this PC can decrypt them. If you copy the file to another PC or account, the connections come across but you'll need to re-enter the passwords. You can't type a password into the file by hand.
- **When you connect**, the login is saved in Windows Credential Manager as `TERMSRV/<host>`, without the port, because that's the name Remote Desktop looks up. For servers that use Network Level Authentication (NLA), such as Windows servers, it's saved as a Windows credential, so other programs can't read the password back. Servers without NLA, such as xrdp on a Raspberry Pi or Linux, need Remote Desktop itself to read the password. For those it's saved as a generic credential, which programs running as you can read. The app checks which kind a server needs each time you connect. Deleting a connection, or changing its host, removes the saved login.

## Security notes

- Anything running under your Windows account can decrypt the saved passwords. That's true of any tool that saves RDP passwords. Lock your PC when you step away (Win+L), and use BitLocker so a stolen disk doesn't expose them.
- Passwords are never passed on a command line.
- The app contacts GitHub when it starts, to see whether there is a newer release, and when you choose **Check for updates...**. Updates are only installed when you agree. It checks the download against the SHA-256 checksum GitHub publishes. That catches a damaged download, but not a malicious release from a compromised GitHub account.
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
