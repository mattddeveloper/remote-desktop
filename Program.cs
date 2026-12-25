using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

static class Program
{
    [STAThread]
    static int Main(string[] args)
    {
        if (args.Contains("--selftest")) return SelfTest.Run();
        Updater.DeleteOldExe();
        ApplicationConfiguration.Initialize();
        Application.SetColorMode(WindowsAppsDark() ? SystemColorMode.Dark : SystemColorMode.Classic);
        Application.Run(new MainForm(Store.DefaultPath));
        return 0;
    }

    // Windows' "default app mode" setting. Read directly because .NET only follows it on Windows 11.
    public static bool WindowsAppsDark() => !SystemInformation.HighContrast &&
        Microsoft.Win32.Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1) is 0;
}

public class Connection
{
    public string Name { get; set; } = "";
    public string Host { get; set; } = "";
    public string Username { get; set; } = "";
    public string Password { get; set; } = ""; // DPAPI-encrypted (current Windows user), base64
    public string Category { get; set; } = ""; // optional heading in the list, e.g. Home or Work
}

static class Secret
{
    public static string Protect(string plain) => plain.Length == 0 ? "" :
        Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(plain), null, DataProtectionScope.CurrentUser));

    public static string Unprotect(string cipher) => cipher.Length == 0 ? "" :
        Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(cipher), null, DataProtectionScope.CurrentUser));
}

static class Store
{
    public static readonly string DefaultPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "RdpManager", "connections.json");

    static readonly JsonSerializerOptions Opts = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        RespectNullableAnnotations = true, // a hand-edited null becomes a load error, not a crash later
    };

    public static List<Connection> Load(string path) =>
        File.Exists(path) ? JsonSerializer.Deserialize<List<Connection>>(File.ReadAllText(path), Opts) ?? [] : [];

    public static void Save<T>(string path, T value)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(value, Opts));
        File.Move(tmp, path, overwrite: true); // write-then-swap so a crash mid-save can't truncate the file
    }

    // Only the window layout: an unreadable file just means the default sizes.
    public static WindowLayout LoadLayout(string path)
    {
        try { return File.Exists(path) ? JsonSerializer.Deserialize<WindowLayout>(File.ReadAllText(path), Opts) ?? new() : new(); }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException) { return new(); }
    }
}

// Window size and position, column widths and folded categories, kept between runs in layout.json.
public class WindowLayout
{
    public int[]? Bounds { get; set; } // x, y, width, height of the restored (not maximized) window
    public bool Maximized { get; set; }
    public int[]? Columns { get; set; }
    public string[] Collapsed { get; set; } = [];

    // The middle of the title bar must be on a screen, so a window saved on a monitor that's gone isn't lost.
    public static bool OnScreen(Rectangle r, IEnumerable<Rectangle> screens) =>
        r.Width >= 200 && r.Height >= 150 && screens.Any(s => s.Contains(r.X + r.Width / 2, r.Y + 10));
}

// Writes the credential straight to Windows Credential Manager, where mstsc looks for it.
// Used instead of `cmdkey /pass:` so the password never appears on a process command line.
// For NLA servers it's a domain-password credential: only Windows' authentication packages can read the password back,
// unlike a generic credential, which any program running as the user can read in plain text. Servers without NLA
// (e.g. xrdp on a Raspberry Pi) need mstsc itself to read the password, so they get a generic one.
static class CredMan
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct CREDENTIAL
    {
        public int Flags;
        public int Type;
        public string TargetName;
        public string? Comment;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
        public int CredentialBlobSize;
        public IntPtr CredentialBlob;
        public int Persist;
        public int AttributeCount;
        public IntPtr Attributes;
        public string? TargetAlias;
        public string UserName;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CredWrite(ref CREDENTIAL cred, int flags);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CredDelete(string target, int type, int flags);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CredRead(string target, int type, int flags, out IntPtr cred);

    [DllImport("advapi32.dll")]
    static extern void CredFree(IntPtr cred);

    const int CRED_TYPE_GENERIC = 1, CRED_TYPE_DOMAIN_PASSWORD = 2, CRED_PERSIST_LOCAL_MACHINE = 2;
    public const int ERROR_BAD_USERNAME = 2202; // domain-password credentials refuse ".\user"

    // mstsc looks the login up without the port (tested: TERMSRV/host:port alone still prompts).
    public static string Target(string host) => "TERMSRV/" + Split(host).Name;

    static (string Name, string? Port) Split(string host)
    {
        int i = host.LastIndexOf(':');
        return i > 0 && host.IndexOf(':') == i ? (host[..i], host[(i + 1)..]) : (host, null); // one colon = host:port, not bare IPv6
    }

    // Asks the server which security it supports, the same first message mstsc sends.
    public static bool SupportsNla(string host)
    {
        try
        {
            var (name, port) = Split(host);
            using var tcp = new TcpClient();
            if (!tcp.ConnectAsync(name, port is null ? 3389 : int.Parse(port)).Wait(3000)) return true;
            var s = tcp.GetStream();
            s.ReadTimeout = 3000;
            s.Write([3, 0, 0, 19, 14, 0xE0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0]); // X.224 connection request offering TLS or NLA
            var reply = new byte[19];
            s.ReadExactly(reply);
            return IsNlaReply(reply);
        }
        catch (Exception) { return true; } // no usable answer: keep the protected kind, and mstsc reports the real problem
    }

    // RDP_NEG_RSP that picked HYBRID (2) or HYBRID_EX (8), i.e. NLA.
    public static bool IsNlaReply(byte[] r) => r[11] == 2 && (BitConverter.ToInt32(r, 15) & (2 | 8)) != 0;

    public static void Write(string target, string user, string password, bool nla)
    {
        var blob = Marshal.StringToCoTaskMemUni(password);
        try
        {
            var c = new CREDENTIAL
            {
                Type = nla ? CRED_TYPE_DOMAIN_PASSWORD : CRED_TYPE_GENERIC, TargetName = target, UserName = user,
                CredentialBlob = blob, CredentialBlobSize = password.Length * 2, Persist = CRED_PERSIST_LOCAL_MACHINE,
            };
            if (!CredWrite(ref c, 0)) throw new Win32Exception();
            CredDelete(target, nla ? CRED_TYPE_GENERIC : CRED_TYPE_DOMAIN_PASSWORD, 0); // one kind per server, so mstsc can't pick a stale one
        }
        finally { Marshal.ZeroFreeCoTaskMemUnicode(blob); }
    }

    // Non-short-circuit | so both types are removed.
    public static bool Delete(string target) =>
        CredDelete(target, CRED_TYPE_DOMAIN_PASSWORD, 0) | CredDelete(target, CRED_TYPE_GENERIC, 0);

    // Self-test only: how many password bytes an ordinary program gets back (0: can't read it, null: no such credential).
    public static int? ReadableBlobSize(string target, bool nla)
    {
        if (!CredRead(target, nla ? CRED_TYPE_DOMAIN_PASSWORD : CRED_TYPE_GENERIC, 0, out var p)) return null;
        try { return Marshal.PtrToStructure<CREDENTIAL>(p).CredentialBlobSize; }
        finally { CredFree(p); }
    }
}

// Installs this repo's latest GitHub release over the running exe, only when the user asks.
static class Updater
{
    public record Release(Version Version, string Url, string Sha256);

    static readonly HttpClient Http = new() { Timeout = TimeSpan.FromMinutes(10), DefaultRequestHeaders = { { "User-Agent", "RdpManager" } } };
    static readonly string Exe = Environment.ProcessPath!; // read before the swap renames the running file

    public static Version Current => typeof(Updater).Assembly.GetName().Version!;

    public static async Task<Release> GetLatest()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        return Parse(await Http.GetStringAsync("https://api.github.com/repos/mattddeveloper/remote-desktop/releases/latest", timeout.Token));
    }

    public static Release Parse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var asset = doc.RootElement.GetProperty("assets").EnumerateArray().Single(a => a.GetProperty("name").GetString()!.EndsWith("-win-x64.exe"));
        var digest = asset.GetProperty("digest").GetString() ?? "";
        if (!digest.StartsWith("sha256:")) throw new InvalidDataException("The release has no SHA-256 checksum.");
        return new(Version.Parse(doc.RootElement.GetProperty("tag_name").GetString()!.TrimStart('v')),
            asset.GetProperty("browser_download_url").GetString()!, digest["sha256:".Length..]);
    }

    public static async Task InstallAndRestart(Release release)
    {
        var bytes = await Http.GetByteArrayAsync(release.Url);
        // A single-file app loads its assemblies from its own exe on demand, so load what the restart needs before the swap.
        Process.GetCurrentProcess().Dispose();
        var restart = new ProcessStartInfo(Exe);
        Swap(Exe, bytes, release.Sha256);
        Process.Start(restart);
        Environment.Exit(0);
    }

    public static void Swap(string exe, byte[] bytes, string sha256)
    {
        if (!Convert.ToHexString(SHA256.HashData(bytes)).Equals(sha256, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("The download doesn't match GitHub's checksum. Nothing was changed.");
        File.WriteAllBytes(exe + ".new", bytes);
        File.Move(exe, exe + ".old", overwrite: true); // Windows lets a running exe be renamed, but not overwritten
        try { File.Move(exe + ".new", exe); }
        catch { File.Move(exe + ".old", exe); throw; }
    }

    public static void DeleteOldExe()
    {
        try { File.Delete(Exe + ".old"); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { } // still closing: goes on the next start
    }
}

class MainForm : Form
{
    [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)]
    static extern int SetWindowTheme(IntPtr hwnd, string? appName, string? idList);

    readonly string path, layoutPath;
    readonly List<Connection> items;
    readonly WindowLayout layout;
    readonly HashSet<string> collapsed;
    readonly ListView list = new() { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, MultiSelect = false, HideSelection = false };
    readonly Button updateButton = new() { Text = "Check for &updates...", AutoSize = true };

    public MainForm(string path)
    {
        this.path = path;
        Text = "Remote Desktop Connections";
        if (typeof(MainForm).Assembly.GetManifestResourceStream("app.ico") is { } ico) Icon = new Icon(ico);
        Size = new Size(640, 400);
        StartPosition = FormStartPosition.CenterScreen;

        list.Columns.Add("Name", 200);
        list.Columns.Add("Host", 200);
        list.Columns.Add("User", 180);
        // Windows Forms' dark mode leaves category headings dark blue on dark grey; Explorer's dark list theme makes them readable.
        // Applied once shown: Windows Forms sets its own theme while the window is being created, which would undo it.
        Shown += (_, _) => { if (Application.IsDarkModeEnabled) SetWindowTheme(list.Handle, "DarkMode_ItemsView", null); };
        list.ItemActivate += (_, _) => Connect(); // double-click or Enter
        list.KeyDown += (_, e) => { if (e.KeyCode == Keys.Delete) Delete(); };

        var menu = new ContextMenuStrip();
        ToolStripItem[] forItem =
        [
            new ToolStripMenuItem("&Connect", null, (_, _) => Connect()) { Font = new Font(menu.Font, FontStyle.Bold) }, // bold = double-click action
            new ToolStripMenuItem("&Edit...", null, (_, _) => Edit()),
            new ToolStripMenuItem("&Delete", null, (_, _) => Delete()),
            new ToolStripSeparator(),
        ];
        menu.Items.AddRange(forItem);
        menu.Items.Add("&Add...", null, (_, _) => Add());
        menu.Opening += (_, _) => { foreach (var i in forItem) i.Visible = Selected is not null; };
        list.ContextMenuStrip = menu;
        list.MouseDown += (_, e) => { if (e.Button == MouseButtons.Right && list.HitTest(e.Location).Item is null) list.SelectedItems.Clear(); };

        layoutPath = Path.Combine(Path.GetDirectoryName(path)!, "layout.json");
        layout = Store.LoadLayout(layoutPath);
        collapsed = new(layout.Collapsed, StringComparer.CurrentCultureIgnoreCase);
        if (layout.Bounds is [var x, var y, var w, var h] && WindowLayout.OnScreen(new(x, y, w, h), Screen.AllScreens.Select(s => s.WorkingArea)))
        {
            StartPosition = FormStartPosition.Manual;
            Bounds = new(x, y, w, h);
        }
        if (layout.Maximized) WindowState = FormWindowState.Maximized;
        if (layout.Columns is { Length: 3 } widths) for (int i = 0; i < 3; i++) list.Columns[i].Width = Math.Clamp(widths[i], 30, 2000);
        list.GroupCollapsedStateChanged += (_, e) =>
        {
            var g = list.Groups[e.GroupIndex];
            if (g.CollapsedState == ListViewGroupCollapsedState.Collapsed) collapsed.Add(g.Header); else collapsed.Remove(g.Header);
        };
        FormClosing += (_, _) => SaveLayout();

        var bar = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true };
        foreach (var (label, action) in new (string, Action)[] { ("&Connect", Connect), ("&Add...", Add), ("&Edit...", Edit), ("&Delete", Delete) })
        {
            var b = new Button { Text = label, AutoSize = true };
            b.Click += (_, _) => action();
            bar.Controls.Add(b);
        }
        updateButton.Click += (_, _) => CheckForUpdates();
        bar.Controls.Add(updateButton);
        // Buttons on the left, version number on the right.
        var bottom = new TableLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, ColumnCount = 2, Padding = new Padding(6) };
        bottom.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        bottom.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        bottom.Controls.Add(bar, 0, 0);
        bottom.Controls.Add(new Label { Text = "Version " + Updater.Current.ToString(3), AutoSize = true, Anchor = AnchorStyles.Right, ForeColor = SystemColors.GrayText }, 1, 0);
        Shown += (_, _) => CheckQuietly();
        Controls.Add(list); // Fill control first so it docks after the button bar
        Controls.Add(bottom);

        items = LoadOrBackup(path);
        Reload();
    }

    static List<Connection> LoadOrBackup(string path)
    {
        try { return Store.Load(path); }
        catch (JsonException ex)
        {
            // Keep the unreadable file so the next save can't silently wipe the user's connections.
            var bak = $"{path}.corrupt-{DateTime.Now:yyyyMMdd-HHmmss}";
            File.Copy(path, bak);
            MessageBox.Show($"Couldn't read {path}:\n{ex.Message}\n\nA copy was saved as {bak}.\nStarting with an empty list.",
                "Remote Desktop Connections", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return [];
        }
    }

    Connection? Selected => list.SelectedItems.Count > 0 ? (Connection)list.SelectedItems[0].Tag! : null;

    // Categories A-Z with uncategorized last; "work" and "Work" are the same category.
    public static IEnumerable<IGrouping<string, Connection>> ByCategory(IEnumerable<Connection> items) =>
        items.GroupBy(c => c.Category, StringComparer.CurrentCultureIgnoreCase)
            .OrderBy(g => g.Key.Length == 0).ThenBy(g => g.Key, StringComparer.CurrentCultureIgnoreCase);

    string[] Categories => [.. ByCategory(items).Select(g => g.Key).Where(k => k.Length > 0)];

    void Reload()
    {
        items.Sort((a, b) => string.Compare(a.Name, b.Name, StringComparison.CurrentCultureIgnoreCase));
        list.BeginUpdate();
        list.Items.Clear();
        list.Groups.Clear();
        list.ShowGroups = Categories.Length > 0; // plain list until a category is used
        foreach (var g in ByCategory(items))
        {
            var header = g.Key.Length > 0 ? g.Key : "Uncategorized";
            var group = new ListViewGroup(header)
            {
                CollapsedState = collapsed.Contains(header) ? ListViewGroupCollapsedState.Collapsed : ListViewGroupCollapsedState.Expanded,
            };
            list.Groups.Add(group);
            foreach (var c in g) list.Items.Add(new ListViewItem([c.Name, c.Host, c.Username], group) { Tag = c });
        }
        list.EndUpdate();
    }

    void SaveLayout()
    {
        var b = WindowState == FormWindowState.Normal ? Bounds : RestoreBounds;
        layout.Bounds = [b.X, b.Y, b.Width, b.Height];
        layout.Maximized = WindowState == FormWindowState.Maximized;
        layout.Columns = [.. list.Columns.Cast<ColumnHeader>().Select(c => c.Width)];
        layout.Collapsed = [.. collapsed];
        try { Store.Save(layoutPath, layout); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { } // only the window layout: never block closing
    }

    void Save()
    {
        try { Store.Save(path, items); }
        catch (Exception ex) { MessageBox.Show(this, $"Couldn't save {path}:\n{ex.Message}", Text, MessageBoxButtons.OK, MessageBoxIcon.Error); }
        Reload();
    }

    void Add()
    {
        var c = new Connection();
        if (EditDialog.Show(this, c, "Add connection", Categories)) { items.Add(c); Save(); }
    }

    void Edit()
    {
        if (Selected is not { } c) return;
        var oldHost = c.Host;
        if (!EditDialog.Show(this, c, "Edit connection", Categories)) return;
        if (c.Host != oldHost) CredMan.Delete(CredMan.Target(oldHost)); // don't leave the old host's password behind
        Save();
    }

    void Delete()
    {
        if (Selected is not { } c) return;
        if (MessageBox.Show(this, $"Delete \"{c.Name}\"?", Text, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        items.Remove(c);
        CredMan.Delete(CredMan.Target(c.Host));
        Save();
    }

    // At start: if a newer release is out, the update button says so. No pop-ups, and nothing shown when offline.
    async void CheckQuietly()
    {
        try
        {
            var latest = await Updater.GetLatest();
            if (latest.Version <= Updater.Current) return;
            updateButton.Text = $"&Update to {latest.Version}...";
        }
        catch { } // the button still reports errors when asked
    }

    async void CheckForUpdates()
    {
        var title = Text;
        void Busy(string? what)
        {
            Text = what ?? title;
            foreach (Control c in Controls) c.Enabled = what is null; // the window can still be closed to cancel
        }
        try
        {
            Busy("Checking for updates...");
            var latest = await Updater.GetLatest();
            if (latest.Version <= Updater.Current)
            {
                MessageBox.Show(this, $"You're up to date (version {Updater.Current.ToString(3)}).", title, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (MessageBox.Show(this, $"Version {latest.Version} is available. You have {Updater.Current.ToString(3)}.\n\nDownload it and restart the app now?",
                title, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            Busy("Downloading update...");
            await Updater.InstallAndRestart(latest);
        }
        catch (Exception ex)
        {
            var why = ex is OperationCanceledException ? "GitHub took too long to respond." : ex.Message;
            MessageBox.Show(this, $"Couldn't update:\n{why}", title, MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally { Busy(null); list.Focus(); }
    }

    async void Connect()
    {
        if (Selected is not { } c) return;
        try
        {
            string pw;
            try { pw = Secret.Unprotect(c.Password); }
            catch (Exception ex) when (ex is CryptographicException or FormatException)
            {
                MessageBox.Show(this, "Couldn't decrypt the saved password. It was probably saved by a different Windows user or PC.\n\nEdit the connection and enter the password again.",
                    Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (c.Username.Length > 0 && pw.Length > 0)
            {
                var nla = await Task.Run(() => CredMan.SupportsNla(c.Host)); // off the UI thread: up to a few seconds if the server is down
                CredMan.Write(CredMan.Target(c.Host), c.Username, pw, nla);
            }

            // Full path: by bare name, Windows would search the app's folder and the working folder before System32.
            var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "mstsc.exe"));
            psi.ArgumentList.Add("/v:" + c.Host);
            Process.Start(psi);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == CredMan.ERROR_BAD_USERNAME)
        {
            MessageBox.Show(this, $"Windows won't save the username \"{c.Username}\".\n\nFor a local account on the remote PC, use SERVERNAME\\user instead of .\\user.",
                Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        catch (Exception ex) { MessageBox.Show(this, $"Couldn't connect:\n{ex.Message}", Text, MessageBoxButtons.OK, MessageBoxIcon.Error); }
    }
}

static class EditDialog
{
    public static bool Show(IWin32Window owner, Connection c, string title, string[] categories)
    {
        using var f = new Form
        {
            Text = title, FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false, MinimizeBox = false,
            StartPosition = FormStartPosition.CenterParent, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(10),
        };
        var grid = new TableLayoutPanel { ColumnCount = 2, AutoSize = true };

        TextBox Field(string label, string value, bool secret = false)
        {
            var tb = new TextBox { Text = value, Width = 280, UseSystemPasswordChar = secret };
            grid.Controls.Add(new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left });
            grid.Controls.Add(tb);
            return tb;
        }

        string current;
        try { current = Secret.Unprotect(c.Password); }
        catch (Exception ex) when (ex is CryptographicException or FormatException) { current = ""; }

        var name = Field("&Name:", c.Name);
        var host = Field("&Host (name or name:port):", c.Host);
        var user = Field("&User (DOMAIN\\user or user@domain):", c.Username);
        var pass = Field("&Password:", current, secret: true);
        var category = new ComboBox { Width = 280 }; // pick an existing category or type a new one
        category.Items.AddRange(categories);
        category.Text = c.Category;
        grid.Controls.Add(new Label { Text = "&Category (optional):", AutoSize = true, Anchor = AnchorStyles.Left });
        grid.Controls.Add(category);

        var ok = new Button { Text = "OK", DialogResult = DialogResult.OK };
        var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel };
        var buttons = new FlowLayoutPanel { FlowDirection = FlowDirection.RightToLeft, AutoSize = true, Dock = DockStyle.Fill };
        buttons.Controls.Add(cancel);
        buttons.Controls.Add(ok);
        grid.Controls.Add(buttons);
        grid.SetColumnSpan(buttons, 2);
        f.Controls.Add(grid);
        f.AcceptButton = ok;
        f.CancelButton = cancel;
        f.FormClosing += (_, e) =>
        {
            if (f.DialogResult == DialogResult.OK && (name.Text.Trim().Length == 0 || host.Text.Trim().Length == 0))
            {
                MessageBox.Show(f, "Name and host are required.", title, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                e.Cancel = true;
            }
        };

        if (f.ShowDialog(owner) != DialogResult.OK) return false;
        c.Name = name.Text.Trim();
        c.Host = host.Text.Trim();
        c.Username = user.Text.Trim();
        c.Password = Secret.Protect(pass.Text); // not trimmed: spaces can be part of a password
        c.Category = category.Text.Trim();
        return true;
    }
}

static class SelfTest
{
    static void Check(bool ok, string what) { if (!ok) throw new Exception("FAILED: " + what); }

    public static int Run()
    {
        var path = Path.Combine(Path.GetTempPath(), $"rdpmanager-test-{Guid.NewGuid()}.json");
        try
        {
            var pw = "p@ss \"word\" ünï";
            Store.Save(path, new List<Connection> { new Connection { Name = "a", Host = "h:3390", Username = @"D\u", Password = Secret.Protect(pw), Category = "Work" } });
            var back = Store.Load(path);
            Check(back.Count == 1 && back[0].Name == "a" && back[0].Host == "h:3390" && back[0].Username == @"D\u" && back[0].Category == "Work", "json round-trip");
            Check(Secret.Unprotect(back[0].Password) == pw, "dpapi round-trip");
            Check(!File.ReadAllText(path).Contains("p@ss"), "no plaintext password in json");
            Check(Store.Load(path + ".missing").Count == 0, "missing file loads empty");
            File.WriteAllText(path, "[{\"Name\": \"old\", \"Host\": \"h\"}]");
            Check(Store.Load(path) is [{ Name: "old", Category: "" }], "file from before categories still loads");
            var groups = MainForm.ByCategory([new() { Name = "a" }, new() { Name = "b", Category = "Work" }, new() { Name = "c", Category = "Home" }, new() { Name = "d", Category = "work" }]);
            Check(string.Join("|", groups.Select(g => g.Key + ":" + string.Concat(g.Select(c => c.Name)))) == "Home:c|Work:bd|:a", "grouped by category");
            var layoutFile = path + ".layout";
            Store.Save(layoutFile, new WindowLayout { Bounds = [10, 20, 700, 500], Maximized = true, Columns = [1, 2, 3], Collapsed = ["Work"] });
            Check(Store.LoadLayout(layoutFile) is { Bounds: [10, 20, 700, 500], Maximized: true, Columns: [1, 2, 3], Collapsed: ["Work"] }, "layout round-trip");
            File.WriteAllText(layoutFile, "{oops");
            Check(Store.LoadLayout(layoutFile) is { Bounds: null, Collapsed: [] }, "unreadable layout falls back to defaults");
            File.Delete(layoutFile);
            Rectangle[] screens = [new(0, 0, 2560, 1400), new(0, -1080, 2560, 1040)];
            Check(WindowLayout.OnScreen(new(100, 100, 640, 400), screens) && WindowLayout.OnScreen(new(100, -900, 640, 400), screens), "window on a screen restored");
            Check(!WindowLayout.OnScreen(new(-1500, 100, 640, 400), screens) && !WindowLayout.OnScreen(new(100, 100, 50, 400), screens), "window on a missing monitor, or too small, ignored");
            File.WriteAllText(path, "[{\"name\": null}]");
            try { Store.Load(path); Check(false, "null field rejected"); } catch (JsonException) { }
            try { CredMan.Write($"TERMSRV/rdpmanager-selftest-{Guid.NewGuid()}.invalid", @".\u", pw, nla: true); Check(false, @".\user refused"); }
            catch (Win32Exception ex) when (ex.NativeErrorCode == CredMan.ERROR_BAD_USERNAME) { }
            foreach (var user in new[] { "user", @"DOM\u", "u@dom.example" })
            {
                var target = $"TERMSRV/rdpmanager-selftest-{Guid.NewGuid()}.invalid";
                try
                {
                    CredMan.Write(target, user, pw, nla: true);
                    Check(CredMan.ReadableBlobSize(target, nla: true) == 0 && CredMan.ReadableBlobSize(target, nla: false) is null, $"NLA: password not readable back ({user})");
                    CredMan.Write(target, user, pw, nla: false);
                    Check(CredMan.ReadableBlobSize(target, nla: false) == pw.Length * 2 && CredMan.ReadableBlobSize(target, nla: true) is null, $"no NLA: readable kind replaces the other ({user})");
                }
                finally { Check(CredMan.Delete(target), $"credential delete ({user})"); }
            }
            byte[] tlsOnly = [3, 0, 0, 19, 14, 0xD0, 0, 0, 0x12, 0x34, 0, 2, 1, 8, 0, 1, 0, 0, 0]; // the Raspberry Pi's (xrdp) real reply
            byte[] nlaReply = [3, 0, 0, 19, 14, 0xD0, 0, 0, 0x12, 0x34, 0, 2, 1, 8, 0, 2, 0, 0, 0];
            byte[] refused = [3, 0, 0, 19, 14, 0xD0, 0, 0, 0x12, 0x34, 0, 3, 0, 8, 0, 2, 0, 0, 0];
            Check(!CredMan.IsNlaReply(tlsOnly) && CredMan.IsNlaReply(nlaReply) && !CredMan.IsNlaReply(refused), "NLA reply parsed");
            var fake = new TcpListener(IPAddress.Loopback, 0);
            fake.Start();
            try
            {
                var serve = Task.Run(() => { using var cl = fake.AcceptTcpClient(); var st = cl.GetStream(); st.ReadExactly(new byte[19]); st.Write(tlsOnly); });
                Check(!CredMan.SupportsNla($"127.0.0.1:{((IPEndPoint)fake.LocalEndpoint).Port}"), "server without NLA detected");
                serve.Wait(3000);
            }
            finally { fake.Stop(); }
            Check(CredMan.SupportsNla("127.0.0.1:1"), "unreachable server keeps the protected kind");
            Check(File.Exists(Path.Combine(Environment.SystemDirectory, "mstsc.exe")), "mstsc in System32");
            Check(CredMan.Target("h:3390") == "TERMSRV/h" && CredMan.Target("h") == "TERMSRV/h", "port dropped from target");
            Check(CredMan.Target("fe80::1") == "TERMSRV/fe80::1", "bare ipv6 untouched");
            var rel = Updater.Parse("""{"tag_name":"v1.10.0","assets":[{"name":"RdpManager-1.10.0-win-x64.exe","digest":"sha256:ab","browser_download_url":"https://x/y"}]}""");
            Check(rel is { Url: "https://x/y", Sha256: "ab" } && rel.Version > new Version(1, 9, 0, 0) && rel.Version <= new Version(1, 10, 0, 0), "release parsed and compared");
            File.WriteAllText(path, "old exe");
            byte[] update = [1, 2, 3];
            try { Updater.Swap(path, update, new string('0', 64)); Check(false, "bad checksum refused"); } catch (InvalidDataException) { }
            Check(File.ReadAllText(path) == "old exe" && !File.Exists(path + ".new"), "bad checksum changes nothing");
            Updater.Swap(path, update, Convert.ToHexString(SHA256.HashData(update)));
            Check(File.ReadAllBytes(path).SequenceEqual(update) && File.ReadAllText(path + ".old") == "old exe", "update swapped in");
            Console.Error.WriteLine("selftest OK");
            return 0;
        }
        catch (Exception ex) { Console.Error.WriteLine(ex); return 1; }
        finally { File.Delete(path); File.Delete(path + ".old"); }
    }
}
