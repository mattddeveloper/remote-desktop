using System.ComponentModel;
using System.Diagnostics;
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
        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm(Store.DefaultPath));
        return 0;
    }
}

public class Connection
{
    public string Name { get; set; } = "";
    public string Host { get; set; } = "";
    public string Username { get; set; } = "";
    public string Password { get; set; } = ""; // DPAPI-encrypted (current Windows user), base64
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

    public static void Save(string path, List<Connection> list)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(list, Opts));
        File.Move(tmp, path, overwrite: true); // write-then-swap so a crash mid-save can't truncate the file
    }
}

// Writes the credential straight to Windows Credential Manager, where mstsc looks for it.
// Used instead of `cmdkey /pass:` so the password never appears on a process command line.
// Saved as a domain-password credential: only Windows' authentication packages can read the password back,
// unlike a generic credential, which any program running as the user can read in plain text.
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
    public static string Target(string host)
    {
        int i = host.LastIndexOf(':');
        return "TERMSRV/" + (i > 0 && host.IndexOf(':') == i ? host[..i] : host); // one colon = host:port, not bare IPv6
    }

    public static void Write(string target, string user, string password)
    {
        var blob = Marshal.StringToCoTaskMemUni(password);
        try
        {
            var c = new CREDENTIAL
            {
                Type = CRED_TYPE_DOMAIN_PASSWORD, TargetName = target, UserName = user,
                CredentialBlob = blob, CredentialBlobSize = password.Length * 2, Persist = CRED_PERSIST_LOCAL_MACHINE,
            };
            if (!CredWrite(ref c, 0)) throw new Win32Exception();
            CredDelete(target, CRED_TYPE_GENERIC, 0); // remove the readable copy the first version of this app saved
        }
        finally { Marshal.ZeroFreeCoTaskMemUnicode(blob); }
    }

    // Non-short-circuit | so both types are removed.
    public static bool Delete(string target) =>
        CredDelete(target, CRED_TYPE_DOMAIN_PASSWORD, 0) | CredDelete(target, CRED_TYPE_GENERIC, 0);

    // Self-test only: how many password bytes an ordinary program gets back (0 means it can't read the password).
    public static int ReadableBlobSize(string target)
    {
        if (!CredRead(target, CRED_TYPE_DOMAIN_PASSWORD, 0, out var p)) throw new Win32Exception();
        try { return Marshal.PtrToStructure<CREDENTIAL>(p).CredentialBlobSize; }
        finally { CredFree(p); }
    }
}

class MainForm : Form
{
    readonly string path;
    readonly List<Connection> items;
    readonly ListView list = new() { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, MultiSelect = false, HideSelection = false };

    public MainForm(string path)
    {
        this.path = path;
        Text = "Remote Desktop Connections";
        Size = new Size(640, 400);
        StartPosition = FormStartPosition.CenterScreen;

        list.Columns.Add("Name", 200);
        list.Columns.Add("Host", 200);
        list.Columns.Add("User", 180);
        list.ItemActivate += (_, _) => Connect(); // double-click or Enter
        list.KeyDown += (_, e) => { if (e.KeyCode == Keys.Delete) Delete(); };

        var bar = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, Padding = new Padding(6) };
        foreach (var (label, action) in new (string, Action)[] { ("&Connect", Connect), ("&Add...", Add), ("&Edit...", Edit), ("&Delete", Delete) })
        {
            var b = new Button { Text = label, AutoSize = true };
            b.Click += (_, _) => action();
            bar.Controls.Add(b);
        }
        Controls.Add(list); // Fill control first so it docks after the button bar
        Controls.Add(bar);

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

    void Reload()
    {
        items.Sort((a, b) => string.Compare(a.Name, b.Name, StringComparison.CurrentCultureIgnoreCase));
        list.BeginUpdate();
        list.Items.Clear();
        foreach (var c in items) list.Items.Add(new ListViewItem([c.Name, c.Host, c.Username]) { Tag = c });
        list.EndUpdate();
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
        if (EditDialog.Show(this, c, "Add connection")) { items.Add(c); Save(); }
    }

    void Edit()
    {
        if (Selected is not { } c) return;
        var oldHost = c.Host;
        if (!EditDialog.Show(this, c, "Edit connection")) return;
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

    void Connect()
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
                CredMan.Write(CredMan.Target(c.Host), c.Username, pw);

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
    public static bool Show(IWin32Window owner, Connection c, string title)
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
            Store.Save(path, [new Connection { Name = "a", Host = "h:3390", Username = @"D\u", Password = Secret.Protect(pw) }]);
            var back = Store.Load(path);
            Check(back.Count == 1 && back[0].Name == "a" && back[0].Host == "h:3390" && back[0].Username == @"D\u", "json round-trip");
            Check(Secret.Unprotect(back[0].Password) == pw, "dpapi round-trip");
            Check(!File.ReadAllText(path).Contains("p@ss"), "no plaintext password in json");
            Check(Store.Load(path + ".missing").Count == 0, "missing file loads empty");
            File.WriteAllText(path, "[{\"name\": null}]");
            try { Store.Load(path); Check(false, "null field rejected"); } catch (JsonException) { }
            try { CredMan.Write($"TERMSRV/rdpmanager-selftest-{Guid.NewGuid()}.invalid", @".\u", pw); Check(false, @".\user refused"); }
            catch (Win32Exception ex) when (ex.NativeErrorCode == CredMan.ERROR_BAD_USERNAME) { }
            foreach (var user in new[] { "user", @"DOM\u", "u@dom.example" })
            {
                var target = $"TERMSRV/rdpmanager-selftest-{Guid.NewGuid()}.invalid";
                CredMan.Write(target, user, pw);
                try { Check(CredMan.ReadableBlobSize(target) == 0, $"password not readable back ({user})"); }
                finally { Check(CredMan.Delete(target), $"credential delete ({user})"); }
            }
            Check(File.Exists(Path.Combine(Environment.SystemDirectory, "mstsc.exe")), "mstsc in System32");
            Check(CredMan.Target("h:3390") == "TERMSRV/h" && CredMan.Target("h") == "TERMSRV/h", "port dropped from target");
            Check(CredMan.Target("fe80::1") == "TERMSRV/fe80::1", "bare ipv6 untouched");
            Console.Error.WriteLine("selftest OK");
            return 0;
        }
        catch (Exception ex) { Console.Error.WriteLine(ex); return 1; }
        finally { File.Delete(path); }
    }
}
