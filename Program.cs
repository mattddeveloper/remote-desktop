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

    public override string ToString() => $"{Name}, {Host}, {Username}"; // what the list tells screen readers, and finds as you type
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

// Window size and position and folded categories, kept between runs in layout.json.
public class WindowLayout
{
    public int[]? Window { get; set; } // x, y, width, height when not maximized. 1.x called it Bounds: ignored, as those sizes are small for the 2.0 design
    public bool Maximized { get; set; }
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
    readonly string path, layoutPath;
    readonly List<Connection> items;
    readonly WindowLayout layout;
    readonly HashSet<string> collapsed;
    readonly ConnectionList list = new() { Dock = DockStyle.Fill };
    readonly Label empty = new() { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleCenter, Font = Draw.Body, ForeColor = Theme.Current.Sub, Visible = false };
    readonly TextFrame search = new("Search connections", Draw.Search) { Dock = DockStyle.Fill };
    readonly RoundButton updateButton = new("Check for &updates...", Look.Link) { Dock = DockStyle.Left };

    public MainForm(string path)
    {
        this.path = path;
        Text = "Remote Desktop Connections";
        if (typeof(MainForm).Assembly.GetManifestResourceStream("app.ico") is { } ico) Icon = new Icon(ico);
        int S(int v) => v * DeviceDpi / 96;
        var screen = Screen.PrimaryScreen!.WorkingArea;
        Size = new Size(Math.Min(S(960), screen.Width), Math.Min(S(640), screen.Height));
        MinimumSize = new Size(S(480), S(280));
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Theme.Current.Back;

        list.ConnectClicked += Connect;
        list.FoldClicked += () => Fold(null);
        list.KeyDown += (_, e) =>
        {
            e.Handled = true;
            if (e.KeyCode == Keys.Enter) { if (Selected is null) Fold(null); else Connect(); }
            else if (e.KeyCode == Keys.Left && list.SelectedItem is Heading) Fold(true);
            else if (e.KeyCode == Keys.Right && list.SelectedItem is Heading) Fold(false);
            else if (e.KeyCode == Keys.Delete) Delete();
            else if (e.KeyCode == Keys.F2) Edit();
            else e.Handled = false;
        };

        var menu = new ContextMenuStrip();
        ToolStripItem[] forItem =
        [
            new ToolStripMenuItem("&Connect", null, (_, _) => Connect()) { Font = new Font(menu.Font, FontStyle.Bold), ShortcutKeyDisplayString = "Enter" }, // bold = double-click action
            new ToolStripMenuItem("&Edit...", null, (_, _) => Edit()) { ShortcutKeyDisplayString = "F2" },
            new ToolStripMenuItem("&Delete", null, (_, _) => Delete()) { ShortcutKeyDisplayString = "Del" },
            new ToolStripSeparator(),
        ];
        menu.Items.AddRange(forItem);
        menu.Items.Add("&Add...", null, (_, _) => Add());
        menu.Opening += (_, _) => { foreach (var i in forItem) i.Visible = Selected is not null; };
        list.ContextMenuStrip = empty.ContextMenuStrip = menu;
        list.MoreClicked += p => menu.Show(list, p);

        search.Box.PlaceholderText = "Search connections";
        search.Box.TextChanged += (_, _) => Reload();
        search.Box.KeyDown += (_, e) =>
        {
            e.SuppressKeyPress = true;
            if (e.KeyCode == Keys.Escape) search.Box.Clear();
            else if (e.KeyCode == Keys.Enter) Connect();
            else if (e.KeyCode == Keys.Down) list.Focus();
            else e.SuppressKeyPress = false;
        };

        layoutPath = Path.Combine(Path.GetDirectoryName(path)!, "layout.json");
        layout = Store.LoadLayout(layoutPath);
        collapsed = new(layout.Collapsed, StringComparer.CurrentCultureIgnoreCase);
        if (layout.Window is [var x, var y, var w, var h] && WindowLayout.OnScreen(new(x, y, w, h), Screen.AllScreens.Select(s => s.WorkingArea)))
        {
            StartPosition = FormStartPosition.Manual;
            Bounds = new(x, y, w, h);
        }
        if (layout.Maximized) WindowState = FormWindowState.Maximized;
        FormClosing += (_, _) => SaveLayout();

        var add = new RoundButton("&Add", Look.Primary, Draw.Plus) { Dock = DockStyle.Right, Width = S(84) };
        add.Click += (_, _) => Add();
        var top = new Panel { Dock = DockStyle.Top, Height = S(58), Padding = new Padding(S(12), S(12), S(12), S(12)) };
        top.Controls.Add(search); // Fill control first so it docks after the others
        top.Controls.Add(new Panel { Dock = DockStyle.Right, Width = S(10) });
        top.Controls.Add(add);

        updateButton.Width = S(150);
        updateButton.Click += (_, _) => CheckForUpdates();
        var bottom = new Panel { Dock = DockStyle.Bottom, Height = S(38), Padding = new Padding(S(10), S(6), S(16), S(6)) };
        bottom.Controls.Add(new Label { Text = "Version " + Updater.Current.ToString(3), Dock = DockStyle.Right, AutoSize = false, Width = S(120), TextAlign = ContentAlignment.MiddleRight, Font = Draw.Small, ForeColor = Theme.Current.Sub });
        bottom.Controls.Add(updateButton);

        Controls.Add(list); // Fill controls first so they dock after the bars
        Controls.Add(empty);
        Controls.Add(bottom);
        Controls.Add(top);
        (top.TabIndex, list.TabIndex, bottom.TabIndex) = (0, 1, 2);
        ActiveControl = list;
        Shown += (_, _) => CheckQuietly();

        items = LoadOrBackup(path);
        Reload();
    }

    protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
    {
        if (keyData != (Keys.Control | Keys.F)) return base.ProcessCmdKey(ref msg, keyData);
        search.Box.Focus();
        search.Box.SelectAll();
        return true;
    }
    static List<Connection> LoadOrBackup(string path)
    {
        try { return Store.Load(path); }
        catch (JsonException ex)
        {
            // Keep the unreadable file so the next save can't silently wipe the user's connections.
            var bak = $"{path}.corrupt-{DateTime.Now:yyyyMMdd-HHmmss}";
            File.Copy(path, bak);
            Msg.Tell(null, $"Couldn't read {path}:\n{ex.Message}\n\nA copy was saved as {bak}.\nStarting with an empty list.",
                "Remote Desktop Connections", MessageBoxIcon.Warning);
            return [];
        }
    }

    Connection? Selected => list.SelectedItem as Connection;

    // Categories A-Z with uncategorized last; "work" and "Work" are the same category.
    public static IEnumerable<IGrouping<string, Connection>> ByCategory(IEnumerable<Connection> items) =>
        items.GroupBy(c => c.Category, StringComparer.CurrentCultureIgnoreCase)
            .OrderBy(g => g.Key.Length == 0).ThenBy(g => g.Key, StringComparer.CurrentCultureIgnoreCase);

    string[] Categories => [.. ByCategory(items).Select(g => g.Key).Where(k => k.Length > 0)];

    // Every word typed must appear somewhere in the connection.
    public static bool Matches(Connection c, string search) =>
        search.Split(' ', StringSplitOptions.RemoveEmptyEntries).All(word =>
            new[] { c.Name, c.Host, c.Username, c.Category }.Any(s => s.Contains(word, StringComparison.CurrentCultureIgnoreCase)));

    // The list's rows: headings with their connections under them. A search looks inside folded categories too.
    public static List<object> Rows(List<Connection> items, ICollection<string> collapsed, string search)
    {
        var rows = new List<object>();
        var headings = items.Any(c => c.Category.Length > 0); // plain list until a category is used
        foreach (var g in ByCategory(items.Where(c => Matches(c, search))))
        {
            var name = g.Key.Length > 0 ? g.Key : "Uncategorized";
            var folded = headings && string.IsNullOrWhiteSpace(search) && collapsed.Contains(name);
            if (headings) rows.Add(new Heading(name, g.Count(), folded));
            if (!folded) rows.AddRange(g);
        }
        return rows;
    }

    void Reload()
    {
        var (selected, top) = (list.SelectedItem, list.TopIndex);
        items.Sort((a, b) => string.Compare(a.Name, b.Name, StringComparison.CurrentCultureIgnoreCase));
        var rows = Rows(items, collapsed, search.Box.Text);
        list.BeginUpdate();
        list.Items.Clear();
        list.Items.AddRange([.. rows]);
        // Keep the same row selected; in a search, fall back to the first match so Enter connects to it.
        int index = rows.FindIndex(r => ReferenceEquals(r, selected) || (r is Heading a && selected is Heading b && a.Name == b.Name));
        if (search.Box.Text.Length > 0 && (index < 0 || rows[index] is Heading)) index = rows.FindIndex(r => r is Connection);
        list.SelectedIndex = index;
        if (rows.Count > 0) list.TopIndex = Math.Clamp(top, 0, rows.Count - 1);
        list.EndUpdate();
        empty.Text = items.Count == 0 ? "No connections yet. Choose Add to save one." : "No connections match your search.";
        empty.Visible = rows.Count == 0;
        list.Visible = rows.Count > 0;
    }

    // Folds or unfolds the selected heading; null switches it.
    void Fold(bool? fold)
    {
        if (list.SelectedItem is not Heading h || search.Box.Text.Length > 0 || fold == h.Folded) return;
        if (h.Folded) collapsed.Remove(h.Name); else collapsed.Add(h.Name);
        Reload();
    }
    void SaveLayout()
    {
        var b = WindowState == FormWindowState.Normal ? Bounds : RestoreBounds;
        layout.Window = [b.X, b.Y, b.Width, b.Height];
        layout.Maximized = WindowState == FormWindowState.Maximized;
        layout.Collapsed = [.. collapsed];
        try { Store.Save(layoutPath, layout); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { } // only the window layout: never block closing
    }

    void Save()
    {
        try { Store.Save(path, items); }
        catch (Exception ex) { Msg.Tell(this, $"Couldn't save {path}:\n{ex.Message}", Text, MessageBoxIcon.Error); }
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
        if (!Msg.Ask(this, $"Delete \"{c.Name}\"?", Text, "Delete", "Cancel")) return;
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
                Msg.Tell(this, $"You're up to date (version {Updater.Current.ToString(3)}).", title, MessageBoxIcon.Information);
                return;
            }
            if (!Msg.Ask(this, $"Version {latest.Version} is available. You have {Updater.Current.ToString(3)}.\n\nDownload it and restart the app now?",
                title, "Update now", "Not now")) return;
            Busy("Downloading update...");
            await Updater.InstallAndRestart(latest);
        }
        catch (Exception ex)
        {
            var why = ex is OperationCanceledException ? "GitHub took too long to respond." : ex.Message;
            Msg.Tell(this, $"Couldn't update:\n{why}", title, MessageBoxIcon.Error);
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
                Msg.Tell(this, "Couldn't decrypt the saved password. It was probably saved by a different Windows user or PC.\n\nEdit the connection and enter the password again.",
                    Text, MessageBoxIcon.Warning);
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
            Msg.Tell(this, $"Windows won't save the username \"{c.Username}\".\n\nFor a local account on the remote PC, use SERVERNAME\\user instead of .\\user.",
                Text, MessageBoxIcon.Warning);
        }
        catch (Exception ex) { Msg.Tell(this, $"Couldn't connect:\n{ex.Message}", Text, MessageBoxIcon.Error); }
    }
}

class EditDialog : Dialog
{
    readonly TextFrame name, host, user, pass, category;

    EditDialog(Connection c, string title, string[] categories) : base(title)
    {
        StartPosition = FormStartPosition.CenterParent;

        string current;
        try { current = Secret.Unprotect(c.Password); }
        catch (Exception ex) when (ex is CryptographicException or FormatException) { current = ""; }

        name = Field("&Name", "", c.Name);
        host = Field("&Host", "name or name:port", c.Host);
        user = Field("&User", @"DOMAIN\user or user@domain", c.Username);
        pass = Field("&Password", "", current);
        pass.Box.UseSystemPasswordChar = true;

        // Type a new category or pick an existing one from the arrow (or Alt+Down).
        var pick = categories.Length == 0 ? null : new RoundButton("", Look.Link, Draw.Unfolded) { AccessibleName = "Choose a category", TabStop = false };
        category = Field("&Category", "optional", c.Category, pick);
        if (pick is not null)
        {
            var menu = new ContextMenuStrip();
            foreach (var k in categories) menu.Items.Add(new ToolStripMenuItem(k.Replace("&", "&&"), null, (_, _) => { category.Box.Text = k; category.Box.Focus(); category.Box.SelectAll(); }));
            void Open() => menu.Show(category, new Point(0, category.Height));
            pick.Click += (_, _) => Open();
            category.Box.KeyDown += (_, e) => { if (e.KeyData == (Keys.Alt | Keys.Down)) { e.SuppressKeyPress = true; Open(); } };
            category.Box.AutoCompleteCustomSource.AddRange(categories);
            category.Box.AutoCompleteSource = AutoCompleteSource.CustomSource;
            category.Box.AutoCompleteMode = AutoCompleteMode.Append;
            Disposed += (_, _) => menu.Dispose();
        }
        Y += S(6);
        Finish("Save", "Cancel");
    }

    TextFrame Field(string label, string hint, string value, Control? end = null)
    {
        int width = S(Wide - 2 * Edge);
        var l = new Label { Text = label, Font = Draw.Heading, AutoSize = true, Location = new(S(Edge - 2), Y) };
        Controls.Add(l);
        if (hint.Length > 0) Controls.Add(new Label { Text = hint, Font = Draw.Small, ForeColor = Theme.Current.Sub, AutoSize = true, Location = new(l.Right + S(4), Y), UseMnemonic = false });
        var frame = new TextFrame(label.Replace("&", "") + (hint.Length > 0 ? $", {hint}" : ""), end: end) { Bounds = new(S(Edge), Y + S(20), width, S(34)) };
        frame.Box.Text = value;
        Controls.Add(frame);
        Y += S(66);
        return frame;
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        base.OnFormClosing(e);
        if (DialogResult != DialogResult.OK) return;
        if (new[] { name, host }.FirstOrDefault(f => f.Box.Text.Trim().Length == 0) is not { } missing) return;
        e.Cancel = true;
        Msg.Tell(this, "Name and host are required.", Text, MessageBoxIcon.Warning);
        missing.Box.Focus();
    }

    public static bool Show(IWin32Window owner, Connection c, string title, string[] categories)
    {
        using var f = new EditDialog(c, title, categories);
        if (f.ShowDialog(owner) != DialogResult.OK) return false;
        c.Name = f.name.Box.Text.Trim();
        c.Host = f.host.Box.Text.Trim();
        c.Username = f.user.Box.Text.Trim();
        c.Password = Secret.Protect(f.pass.Box.Text); // not trimmed: spaces can be part of a password
        c.Category = f.category.Box.Text.Trim();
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
            string Show(string[] folded, string search, params Connection[] cs) => string.Join("|", MainForm.Rows([.. cs], folded, search).Select(r => r is Heading h ? $"[{h.Name} {h.Count}{(h.Folded ? " folded" : "")}]" : ((Connection)r).Name));
            Connection web = new() { Name = "Web", Host = "10.0.0.5", Username = @"CORP\admin", Category = "Work" }, nas = new() { Name = "NAS", Host = "10.0.0.9" };
            Check(Show([], "", web, nas) == "[Work 1]|Web|[Uncategorized 1]|NAS" && Show(["Work"], "", web, nas) == "[Work 1 folded]|[Uncategorized 1]|NAS", "rows with headings and folding");
            Check(Show([], "", nas) == "NAS", "no headings until a category is used");
            Check(Show(["Work"], "corp 0.5", web, nas) == "[Work 1]|Web" && Show([], "work", web, nas) == "[Work 1]|Web" && Show([], "nope", web, nas) == "", "search finds folded connections, by any field");
            var layoutFile = path + ".layout";
            Store.Save(layoutFile, new WindowLayout { Window = [10, 20, 700, 500], Maximized = true, Collapsed = ["Work"] });
            Check(Store.LoadLayout(layoutFile) is { Window: [10, 20, 700, 500], Maximized: true, Collapsed: ["Work"] }, "layout round-trip");
            File.WriteAllText(layoutFile, "{\"Bounds\": [1, 2, 700, 500], \"Columns\": [1, 2, 3], \"Collapsed\": [\"Work\"]}");
            Check(Store.LoadLayout(layoutFile) is { Window: null, Collapsed: ["Work"] }, "1.x layout keeps folded categories but not the size");
            File.WriteAllText(layoutFile, "{oops");
            Check(Store.LoadLayout(layoutFile) is { Window: null, Collapsed: [] }, "unreadable layout falls back to defaults");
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
