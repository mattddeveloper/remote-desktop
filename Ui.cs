using System.ComponentModel;
using System.Drawing.Drawing2D;

// Colours for the main window. Accent is a fill behind OnAccent text; Link is the same blue made readable as text.
record Theme(Color Back, Color Card, Color Hot, Color Selected, Color Line, Color Text, Color Sub, Color Accent, Color OnAccent, Color Link, Color Warn, Color Error)
{
    static Theme? current;
    // Read on first use, after Main has set the colour mode.
    public static Theme Current => current ??=
        SystemInformation.HighContrast ? new(SystemColors.Window, SystemColors.Window, SystemColors.Window, SystemColors.Window, SystemColors.WindowText,
            SystemColors.WindowText, SystemColors.WindowText, SystemColors.Highlight, SystemColors.HighlightText, SystemColors.WindowText, SystemColors.WindowText, SystemColors.WindowText)
        : Application.IsDarkModeEnabled ? new(Rgb(0x1B1D21), Rgb(0x25282D), Rgb(0x23262B), Rgb(0x2F343B), Rgb(0x3D434C), Rgb(0xF2F3F5), Rgb(0xA3A9B3), Rgb(0x2F6FE4), Color.White, Rgb(0x6EA0FF), Rgb(0xFFC83D), Rgb(0xFF8A8A))
        : new(Rgb(0xF6F7F9), Color.White, Rgb(0xECEFF4), Rgb(0xE4ECFB), Rgb(0xD3D8E0), Rgb(0x1B1D21), Rgb(0x5C636E), Rgb(0x2563D9), Color.White, Rgb(0x2563D9), Rgb(0x9D5D00), Rgb(0xC42B1C));

    static Color Rgb(int v) => Color.FromArgb(v >> 16, v >> 8 & 255, v & 255);
}

static class Draw
{
    public static readonly Font Body = new("Segoe UI", 10.5f), Name = new("Segoe UI Semibold", 10.5f), Small = new("Segoe UI", 9f), Heading = new("Segoe UI Semibold", 9f);
    static readonly Font Icons = new("Segoe MDL2 Assets", 10.5f), SmallIcons = new("Segoe MDL2 Assets", 7.5f); // comes with Windows 10 and 11

    public const string Search = "\uE721", Plus = "\uE710", More = "\uE712", Go = "\uE72A", Computer = "\uE977", Unfolded = "\uE70D", Folded = "\uE76C";

    const TextFormatFlags InBuffer = TextFormatFlags.PreserveGraphicsTranslateTransform; // rows are drawn in an offset buffer, which text ignores by default

    public static void Text(Graphics g, string s, Font f, Color c, Rectangle r, TextFormatFlags extra = 0) =>
        TextRenderer.DrawText(g, s, f, r, c, TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding | TextFormatFlags.SingleLine | InBuffer | extra);

    public static void Icon(Graphics g, string icon, Color c, Rectangle r, bool small = false) =>
        TextRenderer.DrawText(g, icon, small ? SmallIcons : Icons, r, c, TextFormatFlags.VerticalCenter | TextFormatFlags.HorizontalCenter | TextFormatFlags.NoPadding | InBuffer);

    public static void Round(Graphics g, Rectangle r, int radius, Color fill, Color? line = null)
    {
        int d = radius * 2;
        r.Width--; r.Height--;
        using var p = new GraphicsPath();
        p.AddArc(r.X, r.Y, d, d, 180, 90);
        p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
        p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
        p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
        p.CloseFigure();
        g.SmoothingMode = SmoothingMode.AntiAlias;
        using (var b = new SolidBrush(fill)) g.FillPath(b, p);
        if (line is { } c) { using var pen = new Pen(c); g.DrawPath(pen, p); }
        g.SmoothingMode = SmoothingMode.None;
    }
}

enum Look { Primary, Secondary, Link }

// A normal button (keyboard, Alt keys, screen readers) that paints itself.
class RoundButton : Button
{
    readonly Look look;
    readonly string icon;
    bool hot;

    // Flat: dark mode draws standard buttons itself, skipping OnPaint.
    public RoundButton(string text, Look look, string icon = "") { Text = text; this.look = look; this.icon = icon; FlatStyle = FlatStyle.Flat; }

    int S(int v) => v * DeviceDpi / 96;

    protected override void OnMouseEnter(EventArgs e) { hot = true; base.OnMouseEnter(e); Invalidate(); }
    protected override void OnMouseLeave(EventArgs e) { hot = false; base.OnMouseLeave(e); Invalidate(); }

    protected override void OnPaint(PaintEventArgs e)
    {
        var (g, t, r) = (e.Graphics, Theme.Current, ClientRectangle);
        g.Clear(Parent?.BackColor ?? t.Back);
        var color = !Enabled ? t.Sub : look == Look.Primary ? t.OnAccent : look == Look.Link ? t.Link : t.Text;
        var fill = look == Look.Primary ? (!Enabled ? t.Card : hot ? ControlPaint.Light(t.Accent, 0.2f) : t.Accent) : hot ? t.Selected : t.Card;
        if (look != Look.Link || hot) Draw.Round(g, r, S(5), fill, look == Look.Secondary ? t.Line : null);
        if (Focused && ShowFocusCues) ControlPaint.DrawFocusRectangle(g, Rectangle.Inflate(r, -S(3), -S(3)), color, fill);
        var hideKeys = ShowKeyboardCues ? 0 : TextFormatFlags.HidePrefix;
        if (Text.Length == 0) Draw.Icon(g, icon, t.Sub, r, small: true);
        else if (icon.Length > 0)
        {
            Draw.Icon(g, icon, color, new(S(10), 0, S(20), r.Height));
            Draw.Text(g, Text, Draw.Body, color, new(S(36), 0, r.Width - S(40), r.Height), hideKeys);
        }
        else if (look == Look.Link) Draw.Text(g, Text, Draw.Small, color, new(S(8), 0, r.Width - S(8), r.Height), hideKeys);
        else Draw.Text(g, Text, Draw.Body, color, r, hideKeys | TextFormatFlags.HorizontalCenter);
    }
}
// A category heading in the list.
record Heading(string Name, int Count, bool Folded)
{
    public override string ToString() => $"{Name}, {Count} connection{(Count == 1 ? "" : "s")}, {(Folded ? "collapsed" : "expanded")}"; // for screen readers
}

// The connection list. Windows' own list box does the selection, keyboard, scrolling and screen reader support; this only draws the rows
// (just the visible ones) and handles the two buttons on the selected row. Rows are Connection or Heading objects.
class ConnectionList : ListBox
{
    const int WM_ERASEBKGND = 0x14, WM_LBUTTONDOWN = 0x201, WM_LBUTTONUP = 0x202, WM_LBUTTONDBLCLK = 0x203;
    enum Part { None, Row, Heading, Connect, More }

    int hotRow = -1;
    Part hotPart, pressed;

    public event Action? ConnectClicked, FoldClicked;
    public event Action<Point>? MoreClicked;

    public ConnectionList()
    {
        DrawMode = DrawMode.OwnerDrawVariable;
        BorderStyle = BorderStyle.None;
        IntegralHeight = false;
        BackColor = Theme.Current.Back;
        ForeColor = Theme.Current.Text;
        AccessibleName = "Connections";
    }

    int S(int v) => v * DeviceDpi / 96;

    protected override void OnMeasureItem(MeasureItemEventArgs e) => e.ItemHeight = S(Items[e.Index] is Heading ? 30 : 44);

    static Rectangle ConnectButton(Rectangle row, Func<int, int> s) => new(row.Right - s(172), row.Y + s(7), s(106), s(30));
    static Rectangle MoreButton(Rectangle row, Func<int, int> s) => new(row.Right - s(58), row.Y + s(7), s(32), s(30));

    (int Row, Part Part) HitTest(Point p)
    {
        int i = IndexFromPoint(p);
        if (i < 0 || i >= Items.Count) return (-1, Part.None);
        var r = GetItemRectangle(i);
        if (!r.Contains(p)) return (-1, Part.None); // the empty space below the last row
        if (Items[i] is Heading) return (i, Part.Heading);
        if (i == SelectedIndex && ConnectButton(r, S).Contains(p)) return (i, Part.Connect);
        if (i == SelectedIndex && MoreButton(r, S).Contains(p)) return (i, Part.More);
        return (i, Part.Row);
    }

    public bool IsOnConnection(Point p) => HitTest(p).Part is Part.Row or Part.Connect or Part.More;

    void SetHot((int Row, Part Part) now)
    {
        if (now == (hotRow, hotPart)) return;
        var old = hotRow;
        (hotRow, hotPart) = now;
        foreach (var i in new[] { old, hotRow }.Distinct()) if (i >= 0 && i < Items.Count) Invalidate(GetItemRectangle(i));
    }

    protected override void OnMouseMove(MouseEventArgs e) { base.OnMouseMove(e); SetHot(HitTest(e.Location)); }
    protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); SetHot((-1, Part.None)); }
    protected override void OnResize(EventArgs e) { base.OnResize(e); Invalidate(); } // the buttons sit against the right edge

    protected override void OnMouseDown(MouseEventArgs e)
    {
        base.OnMouseDown(e);
        if (e.Button == MouseButtons.Right) SelectedIndex = IsOnConnection(e.Location) ? HitTest(e.Location).Row : -1; // Windows only selects on a left click
    }

    protected override void OnMouseDoubleClick(MouseEventArgs e)
    {
        base.OnMouseDoubleClick(e);
        if (e.Button == MouseButtons.Left && HitTest(e.Location).Part == Part.Row) ConnectClicked?.Invoke();
    }

    static Point At(Message m) => new((short)(long)m.LParam, (short)((long)m.LParam >> 16)); // mouse position in the message

    protected override void WndProc(ref Message m)
    {
        switch (m.Msg)
        {
            case WM_ERASEBKGND: // rows paint their own background, so only clear below them: no flicker
                int bottom = Items.Count == 0 ? 0 : Math.Max(0, GetItemRectangle(Items.Count - 1).Bottom);
                if (bottom < ClientSize.Height)
                {
                    using var g = Graphics.FromHdc(m.WParam);
                    using var b = new SolidBrush(BackColor);
                    g.FillRectangle(b, 0, bottom, ClientSize.Width, ClientSize.Height - bottom);
                }
                m.Result = 1;
                return;
            // Buttons and headings act on their own; Windows would treat the press as a row click, and a double-click as a second connect.
            case WM_LBUTTONDOWN or WM_LBUTTONDBLCLK:
                var (row, part) = HitTest(At(m));
                pressed = Part.None;
                if (part is not (Part.Heading or Part.Connect or Part.More)) break;
                Focus();
                if (part == Part.Heading) { SelectedIndex = row; FoldClicked?.Invoke(); }
                else if (m.Msg == WM_LBUTTONDOWN) pressed = part;
                return;
            case WM_LBUTTONUP when pressed != Part.None:
                var was = pressed;
                pressed = Part.None;
                if (HitTest(At(m)).Part != was) return;
                if (was == Part.Connect) ConnectClicked?.Invoke();
                else { var r = MoreButton(GetItemRectangle(SelectedIndex), S); MoreClicked?.Invoke(new(r.X, r.Bottom)); }
                return;
        }
        base.WndProc(ref m);
    }

    protected override void OnDrawItem(DrawItemEventArgs e)
    {
        if (e.Index < 0 || e.Index >= Items.Count || e.Bounds.Width <= 0 || e.Bounds.Height <= 0) return;
        using var buffer = BufferedGraphicsManager.Current.Allocate(e.Graphics, e.Bounds);
        var (g, t, r) = (buffer.Graphics, Theme.Current, e.Bounds);
        g.Clear(t.Back);

        var selected = (e.State & DrawItemState.Selected) != 0;
        var box = new Rectangle(r.X + S(12), r.Y + S(1), r.Width - S(24), r.Height - S(2));
        var focusLine = selected && (SystemInformation.HighContrast || (Focused && (e.State & DrawItemState.NoFocusRect) == 0));
        if (selected || e.Index == hotRow) Draw.Round(g, box, S(6), selected ? t.Selected : t.Hot, focusLine ? t.Link : null);

        if (Items[e.Index] is Heading h)
        {
            Draw.Icon(g, h.Folded ? Draw.Folded : Draw.Unfolded, t.Sub, new(r.X + S(18), r.Y, S(16), r.Height), small: true);
            Draw.Text(g, h.Folded ? $"{h.Name} ({h.Count})" : h.Name, Draw.Heading, t.Sub, new(r.X + S(40), r.Y, r.Width - S(60), r.Height), TextFormatFlags.NoPrefix);
        }
        else if (Items[e.Index] is Connection c)
        {
            if (selected) Draw.Round(g, new(box.X, r.Y + S(12), S(4), r.Height - S(24)), S(2), t.Link);
            Draw.Icon(g, Draw.Computer, selected ? t.Link : t.Sub, new(r.X + S(26), r.Y, S(20), r.Height));
            // Three columns share the space left of the buttons.
            int x = r.X + S(56), room = Math.Max(0, r.Width - S(56) - S(184)), gap = S(12);
            foreach (var (text, font, color, share) in new[] { (c.Name, Draw.Name, t.Text, 38), (c.Host, Draw.Body, t.Sub, 34), (c.Username, Draw.Body, t.Sub, 28) })
            {
                int w = room * share / 100;
                Draw.Text(g, text, font, color, new(x, r.Y, Math.Max(0, w - gap), r.Height), TextFormatFlags.NoPrefix);
                x += w;
            }
            if (selected)
            {
                var (connect, more) = (ConnectButton(r, S), MoreButton(r, S));
                var hot = e.Index == hotRow ? hotPart : Part.None;
                Draw.Round(g, connect, S(5), hot == Part.Connect ? ControlPaint.Light(t.Accent, 0.2f) : t.Accent);
                Draw.Icon(g, Draw.Go, t.OnAccent, new(connect.X + S(8), connect.Y, S(20), connect.Height));
                Draw.Text(g, "Connect", Draw.Body, t.OnAccent, new(connect.X + S(34), connect.Y, connect.Width - S(36), connect.Height));
                Draw.Round(g, more, S(5), hot == Part.More ? t.Hot : t.Card, t.Line);
                Draw.Icon(g, Draw.More, t.Text, more);
            }
        }
        buffer.Render();
    }
}

// A normal text box inside a rounded frame, with an optional icon before it and button after it.
class TextFrame : Panel
{
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public TextBox Box { get; } = new() { BorderStyle = BorderStyle.None, Font = Draw.Body };
    readonly string icon;
    readonly Control? end;

    int S(int v) => v * DeviceDpi / 96;

    public TextFrame(string name, string icon = "", Control? end = null)
    {
        (this.icon, this.end) = (icon, end);
        DoubleBuffered = true;
        ResizeRedraw = true;
        Cursor = Cursors.IBeam;
        BackColor = Box.BackColor = Theme.Current.Card;
        Box.ForeColor = Theme.Current.Text;
        Box.AccessibleName = name;
        Controls.Add(Box);
        if (end is not null) { end.Cursor = Cursors.Default; Controls.Add(end); }
        Click += (_, _) => Box.Focus();
        Box.GotFocus += (_, _) => Invalidate();
        Box.LostFocus += (_, _) => Invalidate();
    }

    protected override void OnLayout(LayoutEventArgs e)
    {
        base.OnLayout(e);
        int left = S(icon.Length > 0 ? 36 : 10), right = S(end is null ? 10 : 38);
        Box.SetBounds(left, (Height - Box.Height) / 2, Math.Max(0, Width - left - right), Box.Height);
        end?.SetBounds(Width - S(32), S(3), S(29), Height - S(6));
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var t = Theme.Current;
        e.Graphics.Clear(t.Back);
        Draw.Round(e.Graphics, ClientRectangle, S(5), t.Card, Box.Focused ? t.Link : t.Line);
        if (icon.Length > 0) Draw.Icon(e.Graphics, icon, t.Sub, new(S(8), 0, S(20), Height));
    }
}

// A small window in the app's style. Content is stacked downwards from Y; Finish adds the buttons and sets the size.
class Dialog : Form
{
    protected const int Wide = 400, Edge = 20; // before display scaling
    protected int Y;

    protected int S(int v) => v * DeviceDpi / 96;

    protected Dialog(string title)
    {
        Text = title;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = ShowInTaskbar = false;
        BackColor = Theme.Current.Back;
        ForeColor = Theme.Current.Text;
        Font = Draw.Body;
        Y = S(Edge);
    }

    // Enter presses ok; Esc presses cancel, or ok when there's nothing to cancel.
    protected void Finish(string ok, string? cancel)
    {
        int x = S(Wide - Edge);
        RoundButton Add(string text, Look look, DialogResult result)
        {
            int w = Math.Max(S(88), TextRenderer.MeasureText(text, Draw.Body).Width + S(24));
            var b = new RoundButton(text, look) { DialogResult = result, Bounds = new(x - w, Y, w, S(34)) };
            x -= w + S(10);
            return b;
        }
        var no = cancel is null ? null : Add(cancel, Look.Secondary, DialogResult.Cancel);
        var yes = Add(ok, Look.Primary, DialogResult.OK);
        Controls.Add(yes);
        if (no is not null) Controls.Add(no);
        AcceptButton = yes;
        CancelButton = no ?? yes;
        ClientSize = new(S(Wide), Y + S(34 + Edge));
    }
}

// Message boxes in the app's style. Like Windows' own: they play the matching sound, and Ctrl+C copies the text.
class Msg : Dialog
{
    class WrapLabel : Label // also breaks long words, such as file paths
    {
        public const TextFormatFlags Flags = TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding;
        protected override void OnPaint(PaintEventArgs e) => TextRenderer.DrawText(e.Graphics, Text, Font, ClientRectangle, ForeColor, Flags);
    }

    static readonly Font BigIcons = new("Segoe MDL2 Assets", 18f);

    Msg(string text, string title, MessageBoxIcon icon, string ok, string? cancel) : base(title)
    {
        var (glyph, color) = icon switch
        {
            MessageBoxIcon.Error => ("\uEA39", Theme.Current.Error),
            MessageBoxIcon.Warning => ("\uE7BA", Theme.Current.Warn),
            MessageBoxIcon.Question => ("\uE897", Theme.Current.Link),
            _ => ("\uE946", Theme.Current.Link),
        };
        int left = S(Edge + 42), width = S(Wide - Edge) - left;
        var size = TextRenderer.MeasureText(text, Draw.Body, new(width, int.MaxValue), WrapLabel.Flags);
        int height = Math.Max(size.Height + S(2), S(30));
        Controls.Add(new Label { Text = glyph, Font = BigIcons, ForeColor = color, Bounds = new(S(Edge - 4), Y - S(2), S(38), S(34)), AccessibleName = icon.ToString() });
        Controls.Add(new WrapLabel { Text = text, Bounds = new(left, Y + (size.Height < S(24) ? S(4) : 0), width, height) });
        Y += height + S(20);
        Finish(ok, cancel);
        AccessibleRole = AccessibleRole.Alert; // screen readers read the message out
        AccessibleDescription = text;
        KeyPreview = true;
        KeyDown += (_, e) => { if (e.KeyData == (Keys.Control | Keys.C)) Clipboard.SetText($"{title}\n\n{text}"); };
        Shown += (_, _) => (icon switch
        {
            MessageBoxIcon.Error => System.Media.SystemSounds.Hand,
            MessageBoxIcon.Warning => System.Media.SystemSounds.Exclamation,
            MessageBoxIcon.Question => System.Media.SystemSounds.Question,
            _ => System.Media.SystemSounds.Asterisk,
        }).Play();
    }

    static bool Open(Msg m, IWin32Window? owner)
    {
        using (m)
        {
            m.StartPosition = owner is null ? FormStartPosition.CenterScreen : FormStartPosition.CenterParent;
            m.ShowInTaskbar = owner is null; // shown before the main window exists, so it needs its own button
            return m.ShowDialog(owner) == DialogResult.OK;
        }
    }

    public static void Tell(IWin32Window? owner, string text, string title, MessageBoxIcon icon) => Open(new(text, title, icon, "OK", null), owner);

    public static bool Ask(IWin32Window owner, string text, string title, string yes, string no) => Open(new(text, title, MessageBoxIcon.Question, yes, no), owner);
}