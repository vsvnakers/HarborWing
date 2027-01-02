using System;
using System.Collections.Generic;
using System.IO;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Net.NetworkInformation;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using System.Runtime.InteropServices;
using System.Web.Script.Serialization;
using Microsoft.Web.WebView2.WinForms;
using Microsoft.Web.WebView2.Core;

class TrayNodeItem {
    public int index;
    public string name = "";
    public int delay = -1; // -1 untested, 0 probe failed, >0 ms
    public bool active;
    public bool pinned;
}

class TraySnap {
    public bool running;
    public bool busy;
    public bool admin;
    public bool tempPaused;
    public string mode = "follow";
    public string def = "DIRECT";
    public int port = 7890;
    public string node = "";
    public Dictionary<string, object> labels = new Dictionary<string, object>();
    public string TextFor(string key, string fallback) {
        object label;
        return labels.TryGetValue(key, out label) && label is string ? (string)label : fallback;
    }
    public int nodesCount;
    public string sysOwner = "";
    public List<TrayNodeItem> topNodes = new List<TrayNodeItem>();
}

static class TrayGfx {
    public static GraphicsPath RoundRect(RectangleF r, float rad) {
        GraphicsPath p = new GraphicsPath();
        float d = rad * 2f;
        if (d > r.Width) d = r.Width;
        if (d > r.Height) d = r.Height;
        p.AddArc(r.X, r.Y, d, d, 180, 90);
        p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
        p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
        p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
        p.CloseFigure();
        return p;
    }

    public static void FillRound(Graphics g, Brush b, RectangleF r, float rad) {
        using (var path = RoundRect(r, rad)) g.FillPath(b, path);
    }

    public static void DrawRound(Graphics g, Pen pen, RectangleF r, float rad) {
        using (var path = RoundRect(r, rad)) g.DrawPath(pen, path);
    }
}

class TrayNodesForm : Form {
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr hWnd, IntPtr hAfter, int x, int y, int cx, int cy, uint flags);
    [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr handle, int key, ref int value, int size);

    struct RowHit {
        public string id;
        public Rectangle rect;
        public TrayNodeItem node;
    }

    readonly TrayMenuForm ownerMenu;
    readonly Action<string> onAction;
    readonly List<RowHit> rows = new List<RowHit>();
    TraySnap snap = new TraySnap();
    bool night = true;
    string hoverId;
    float sc = 1f;

    protected override CreateParams CreateParams {
        get {
            CreateParams cp = base.CreateParams;
            cp.ClassStyle |= 0x00020000;
            cp.ExStyle |= 0x00000080;
            return cp;
        }
    }

    public TrayNodesForm(TrayMenuForm parent, Action<string> actionHandler) {
        ownerMenu = parent;
        onAction = actionHandler;
        FormBorderStyle = FormBorderStyle.None;
        ShowInTaskbar = false;
        TopMost = true;
        StartPosition = FormStartPosition.Manual;
        DoubleBuffered = true;
        KeyPreview = true;
        using (var g = Graphics.FromHwnd(IntPtr.Zero)) {
            sc = Math.Max(1f, g.DpiX / 96f);
        }
        Deactivate += (s, e) => {
            if (!ownerMenu.IsFocusedOrSelf(GetForegroundWindow())) ownerMenu.Dismiss();
        };
        MouseMove += OnHoverMove;
        MouseLeave += (s, e) => { if (hoverId != null) { hoverId = null; Invalidate(); } };
        MouseUp += OnRowClick;
    }

    int Px(float v) { return (int)Math.Round(v * sc); }

    void ApplyChrome() {
        if (!IsHandleCreated) return;
        int dark = night ? 1 : 0;
        if (DwmSetWindowAttribute(Handle, 20, ref dark, 4) != 0)
            DwmSetWindowAttribute(Handle, 19, ref dark, 4);
        int corner = 2;
        DwmSetWindowAttribute(Handle, 33, ref corner, 4);
        int border = night ? 0x004a3224 : 0x00e8dfd7;
        DwmSetWindowAttribute(Handle, 34, ref border, 4);
    }

    protected override void OnHandleCreated(EventArgs e) {
        base.OnHandleCreated(e);
        ApplyChrome();
    }

    int ComputeLayout(int w) {
        rows.Clear();
        int pad = Px(7);
        int innerW = w - pad * 2;
        int y = Px(7);
        int rowH = Px(32);
        rows.Add(new RowHit { id = "fast", rect = new Rectangle(pad, y, innerW, rowH), node = null });
        y += rowH + Px(8);
        if (snap != null && snap.topNodes != null) {
            int max = Math.Min(12, snap.topNodes.Count);
            for (int i = 0; i < max; i++) {
                TrayNodeItem it = snap.topNodes[i];
                rows.Add(new RowHit { id = "node:" + it.index, rect = new Rectangle(pad, y, innerW, rowH), node = it });
                y += rowH + Px(1);
            }
        }
        return y + Px(6);
    }

    public void ShowBeside(Rectangle anchorRowScreen, Rectangle parentBounds, TraySnap nextSnap, bool isNight) {
        snap = nextSnap ?? new TraySnap();
        night = isNight;
        hoverId = null;
        int w = Px(252);
        int h = ComputeLayout(w);
        Size = new Size(w, h);
        Rectangle area = Screen.FromPoint(new Point(parentBounds.Left, parentBounds.Top)).WorkingArea;
        int gap = Px(4);
        int x = parentBounds.Left - w - gap;
        if (x < area.Left + Px(6)) x = parentBounds.Right + gap;
        if (x + w > area.Right - Px(6)) x = area.Right - w - Px(6);
        int y = anchorRowScreen.Top - Px(8);
        if (y + h > area.Bottom - Px(6)) y = area.Bottom - h - Px(6);
        if (y < area.Top + Px(6)) y = area.Top + Px(6);
        Location = new Point(x, y);
        ApplyChrome();
        if (!Visible) Show();
        SetWindowPos(Handle, new IntPtr(-1), x, y, w, h, 0x0010); // HWND_TOPMOST | SWP_NOACTIVATE
        Invalidate();
    }

    public void HideQuiet() {
        hoverId = null;
        if (Visible) Hide();
    }

    string HitAt(Point p) {
        for (int i = 0; i < rows.Count; i++) {
            if (rows[i].rect.Contains(p)) return rows[i].id;
        }
        return null;
    }

    void OnHoverMove(object sender, MouseEventArgs e) {
        string next = HitAt(e.Location);
        if (next != hoverId) {
            hoverId = next;
            Cursor = next != null ? Cursors.Hand : Cursors.Default;
            Invalidate();
        }
    }

    void OnRowClick(object sender, MouseEventArgs e) {
        if (e.Button != MouseButtons.Left) return;
        string id = HitAt(e.Location);
        if (id == null) return;
        ownerMenu.Dismiss();
        if (onAction != null) onAction(id);
    }

    protected override bool ProcessCmdKey(ref Message msg, Keys keyData) {
        if (keyData == Keys.Escape) {
            ownerMenu.Dismiss();
            return true;
        }
        return base.ProcessCmdKey(ref msg, keyData);
    }

    protected override void OnPaint(PaintEventArgs e) {
        Graphics g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;

        Color bg = night ? Color.FromArgb(15, 23, 42) : Color.FromArgb(255, 255, 255);
        Color border = night ? Color.FromArgb(38, 52, 77) : Color.FromArgb(226, 232, 240);
        Color divider = night ? Color.FromArgb(30, 44, 68) : Color.FromArgb(238, 242, 247);
        Color hoverBg = night ? Color.FromArgb(27, 41, 66) : Color.FromArgb(241, 245, 249);
        Color txt = night ? Color.FromArgb(241, 245, 249) : Color.FromArgb(15, 23, 42);
        Color sub = night ? Color.FromArgb(148, 163, 184) : Color.FromArgb(100, 116, 139);
        Color emerald = night ? Color.FromArgb(16, 185, 129) : Color.FromArgb(5, 150, 105);
        Color emeraldSoft = night ? Color.FromArgb(34, 16, 185, 129) : Color.FromArgb(26, 5, 150, 105);
        Color amber = night ? Color.FromArgb(251, 191, 36) : Color.FromArgb(217, 119, 6);
        Color danger = night ? Color.FromArgb(248, 113, 113) : Color.FromArgb(220, 38, 38);

        g.Clear(bg);
        using (var bp = new Pen(border, 1f)) g.DrawRectangle(bp, 0, 0, Width - 1, Height - 1);

        using (var fRow = new Font("Microsoft YaHei UI", 8.8f, FontStyle.Regular))
        using (var fBold = new Font("Microsoft YaHei UI", 8.8f, FontStyle.Bold))
        using (var fMono = new Font("Consolas", 8f, FontStyle.Regular))
        using (var sfLeft = new StringFormat { Alignment = StringAlignment.Near, LineAlignment = StringAlignment.Center, Trimming = StringTrimming.EllipsisCharacter, FormatFlags = StringFormatFlags.NoWrap })
        using (var sfRight = new StringFormat { Alignment = StringAlignment.Far, LineAlignment = StringAlignment.Center, FormatFlags = StringFormatFlags.NoWrap }) {
            for (int i = 0; i < rows.Count; i++) {
                RowHit rh = rows[i];
                bool hov = hoverId == rh.id;
                if (rh.id == "fast") {
                    if (hov) {
                        using (var hb = new SolidBrush(hoverBg)) TrayGfx.FillRound(g, hb, rh.rect, 7f * sc);
                    }
                    // Lightning icon
                    using (var pen = new Pen(emerald, 1.55f * sc)) {
                        pen.LineJoin = LineJoin.Round;
                        float ix = rh.rect.X + Px(10), iy = rh.rect.Y + (rh.rect.Height - Px(14)) / 2f, iw = Px(14), ih = Px(14);
                        g.DrawLines(pen, new PointF[] {
                            new PointF(ix + iw * 0.56f, iy + ih * 0.06f),
                            new PointF(ix + iw * 0.16f, iy + ih * 0.56f),
                            new PointF(ix + iw * 0.52f, iy + ih * 0.56f),
                            new PointF(ix + iw * 0.44f, iy + ih * 0.94f),
                            new PointF(ix + iw * 0.84f, iy + ih * 0.44f),
                            new PointF(ix + iw * 0.48f, iy + ih * 0.44f)
                        });
                    }
                    using (var tb = new SolidBrush(emerald)) {
                        g.DrawString(snap.TextFor("tray_fast", "一键测速选最快"), fBold, tb, new RectangleF(rh.rect.X + Px(31), rh.rect.Y, rh.rect.Width - Px(40), rh.rect.Height), sfLeft);
                    }
                    using (var dp = new Pen(divider, 1f)) g.DrawLine(dp, Px(10), rh.rect.Bottom + Px(4f), Width - Px(10), rh.rect.Bottom + Px(4f));
                    continue;
                }
                TrayNodeItem n = rh.node;
                if (n.active) {
                    using (var ab = new SolidBrush(hov ? hoverBg : emeraldSoft)) TrayGfx.FillRound(g, ab, rh.rect, 7f * sc);
                } else if (hov) {
                    using (var hb = new SolidBrush(hoverBg)) TrayGfx.FillRound(g, hb, rh.rect, 7f * sc);
                }
                // Dot or Star
                float cx = rh.rect.X + Px(14), cy = rh.rect.Y + rh.rect.Height / 2f;
                if (n.active) {
                    using (var db = new SolidBrush(emerald)) g.FillEllipse(db, cx - Px(3.5f), cy - Px(3.5f), Px(7f), Px(7f));
                } else if (n.pinned) {
                    using (var sb = new SolidBrush(amber)) g.FillEllipse(sb, cx - Px(3f), cy - Px(3f), Px(6f), Px(6f));
                } else {
                    using (var dp = new Pen(sub, 1.2f * sc)) g.DrawEllipse(dp, cx - Px(3f), cy - Px(3f), Px(6f), Px(6f));
                }
                string dText = n.delay > 0 ? (n.delay + "ms") : (n.delay == 0 ? snap.TextFor("tray_err", "未测通") : "-");
                Color dCol = n.delay > 0 ? emerald : (n.delay == 0 ? danger : sub);
                RectangleF nameRect = new RectangleF(rh.rect.X + Px(26), rh.rect.Y, rh.rect.Width - Px(78), rh.rect.Height);
                using (var tb = new SolidBrush(n.active ? emerald : txt)) {
                    g.DrawString(n.name, n.active ? fBold : fRow, tb, nameRect, sfLeft);
                }
                using (var db = new SolidBrush(dCol)) {
                    g.DrawString(dText, fMono, db, new RectangleF(rh.rect.Right - Px(50), rh.rect.Y, Px(42), rh.rect.Height), sfRight);
                }
            }
        }
    }
}

class TrayMenuForm : Form {
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr hWnd, IntPtr hAfter, int x, int y, int cx, int cy, uint flags);
    [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr handle, int key, ref int value, int size);

    struct HitItem {
        public string id;
        public Rectangle rect;
        public bool disabled;
    }

    readonly Action<string> onAction;
    readonly Image birdIcon;
    readonly System.Windows.Forms.Timer watchTimer = new System.Windows.Forms.Timer();
    readonly List<HitItem> hits = new List<HitItem>();
    readonly TrayNodesForm subMenu;
    TraySnap snap = new TraySnap();
    bool night = true;
    string hoverId;
    IntPtr initialFg = IntPtr.Zero;
    bool hadFocus;
    int lastDismissTick;
    float sc = 1f;

    public int LastDismissTick { get { return lastDismissTick; } }

    protected override CreateParams CreateParams {
        get {
            CreateParams cp = base.CreateParams;
            cp.ClassStyle |= 0x00020000; // CS_DROPSHADOW (Win10 fallback)
            cp.ExStyle |= 0x00000080;    // WS_EX_TOOLWINDOW (hide from Alt+Tab)
            return cp;
        }
    }

    public TrayMenuForm(Action<string> actionHandler, Image bird) {
        onAction = actionHandler;
        birdIcon = bird;
        subMenu = new TrayNodesForm(this, actionHandler);
        FormBorderStyle = FormBorderStyle.None;
        ShowInTaskbar = false;
        TopMost = true;
        StartPosition = FormStartPosition.Manual;
        DoubleBuffered = true;
        KeyPreview = true;
        using (var g = Graphics.FromHwnd(IntPtr.Zero)) {
            sc = Math.Max(1f, g.DpiX / 96f);
        }
        watchTimer.Interval = 100;
        watchTimer.Tick += WatchFocusTick;
        Deactivate += (s, e) => {
            if (!IsFocusedOrSelf(GetForegroundWindow())) Dismiss();
        };
        MouseMove += OnHoverMove;
        MouseLeave += (s, e) => { if (hoverId != null && hoverId != "switchNode") { hoverId = null; Invalidate(); } };
        MouseUp += OnMenuMouseUp;
    }

    public bool IsFocusedOrSelf(IntPtr hwnd) {
        if (hwnd == IntPtr.Zero) return false;
        if (IsHandleCreated && hwnd == Handle) return true;
        if (subMenu != null && !subMenu.IsDisposed && subMenu.IsHandleCreated && hwnd == subMenu.Handle) return true;
        return false;
    }

    int Px(float v) { return (int)Math.Round(v * sc); }


    void ApplyChrome() {
        if (!IsHandleCreated) return;
        int dark = night ? 1 : 0;
        if (DwmSetWindowAttribute(Handle, 20, ref dark, 4) != 0)
            DwmSetWindowAttribute(Handle, 19, ref dark, 4);
        int corner = 2; // DWMWCP_ROUND on Win11
        DwmSetWindowAttribute(Handle, 33, ref corner, 4);
        int border = night ? 0x004a3224 : 0x00e8dfd7; // BGR subtle border
        DwmSetWindowAttribute(Handle, 34, ref border, 4);
    }

    protected override void OnHandleCreated(EventArgs e) {
        base.OnHandleCreated(e);
        ApplyChrome();
    }

    public void UpdateState(TraySnap next, bool isNight) {
        if (next != null) snap = next;
        bool themeChanged = night != isNight;
        night = isNight;
        if (themeChanged) ApplyChrome();
        if (Visible) Invalidate();
    }

    public void SetTheme(bool isNight) {
        if (night == isNight) return;
        night = isNight;
        ApplyChrome();
        if (Visible) Invalidate();
    }

    public void ShowAt(Point cursor) {
        hoverId = null;
        subMenu.HideQuiet();
        int w = Px(274);
        int h = ComputeLayout(w);
        Size = new Size(w, h);
        Rectangle area = Screen.FromPoint(cursor).WorkingArea;
        int pad = Px(8);
        int x = cursor.X - w / 2;
        if (cursor.X + w + pad <= area.Right) x = cursor.X;
        else if (cursor.X - w - pad >= area.Left) x = cursor.X - w;
        if (x + w > area.Right - pad) x = area.Right - w - pad;
        if (x < area.Left + pad) x = area.Left + pad;

        int y = cursor.Y - h - Px(6);
        if (y < area.Top + pad) y = cursor.Y + Px(6);
        if (y + h > area.Bottom - pad) y = area.Bottom - h - pad;
        if (y < area.Top + pad) y = area.Top + pad;

        Location = new Point(x, y);
        ApplyChrome();
        Show();
        SetWindowPos(Handle, new IntPtr(-1), x, y, w, h, 0x0040); // HWND_TOPMOST | SWP_SHOWWINDOW
        SetForegroundWindow(Handle);
        Activate();
        Focus();
        initialFg = GetForegroundWindow();
        hadFocus = IsFocusedOrSelf(initialFg);
        if (!hadFocus) {
            BeginInvoke(new Action(delegate {
                if (!Visible || IsDisposed) return;
                SetForegroundWindow(Handle);
                Activate();
                IntPtr fgNow = GetForegroundWindow();
                if (IsFocusedOrSelf(fgNow)) hadFocus = true;
                else initialFg = fgNow;
            }));
        }
        watchTimer.Start();
        Invalidate();
    }

    public void Dismiss() {
        watchTimer.Stop();
        hoverId = null;
        hadFocus = false;
        initialFg = IntPtr.Zero;
        if (subMenu != null && !subMenu.IsDisposed) subMenu.HideQuiet();
        if (Visible) {
            lastDismissTick = Environment.TickCount;
            Hide();
        }
    }

    void WatchFocusTick(object sender, EventArgs e) {
        if (!Visible || IsDisposed) { watchTimer.Stop(); return; }
        IntPtr fg = GetForegroundWindow();
        if (hadFocus) {
            if (!IsFocusedOrSelf(fg)) Dismiss();
            return;
        }
        if (IsFocusedOrSelf(fg)) {
            hadFocus = true;
            return;
        }
        if (fg != initialFg || (initialFg != IntPtr.Zero && !IsWindowVisible(initialFg))) {
            Dismiss();
            return;
        }
        Point cur = Cursor.Position;
        bool inAny = Bounds.Contains(cur) || (subMenu.Visible && subMenu.Bounds.Contains(cur));
        if (Control.MouseButtons != MouseButtons.None && !inAny) {
            Dismiss();
        }
    }

    protected override bool ProcessCmdKey(ref Message msg, Keys keyData) {
        if (keyData == Keys.Escape) {
            Dismiss();
            return true;
        }
        return base.ProcessCmdKey(ref msg, keyData);
    }

    protected override void WndProc(ref Message m) {
        if (m.Msg == 0x001F) { // WM_CANCELMODE
            Dismiss();
        } else if (m.Msg == 0x001C && m.WParam == IntPtr.Zero) { // WM_ACTIVATEAPP false
            Dismiss();
        } else if (m.Msg == 0x0006 && ((m.WParam.ToInt32() & 0xFFFF) == 0)) { // WM_ACTIVATE WA_INACTIVE
            IntPtr activating = m.LParam;
            if (!IsFocusedOrSelf(activating)) Dismiss();
        }
        base.WndProc(ref m);
    }

    int ComputeLayout(int w) {
        hits.Clear();
        int padX = Px(8);
        int innerW = w - padX * 2;
        int y = Px(8);

        // Header card
        hits.Add(new HitItem { id = "open", rect = new Rectangle(padX, y, innerW, Px(52)) });
        y += Px(52) + Px(9);

        // 3-way outbound policy segmented bar
        int segH = Px(32);
        int segPad = Px(3);
        int segW = (innerW - segPad * 2) / 3;
        bool polDisabled = snap.busy || snap.mode == "follow";
        hits.Add(new HitItem { id = "pol:PROXY", rect = new Rectangle(padX + segPad, y + segPad, segW, segH - segPad * 2), disabled = polDisabled });
        hits.Add(new HitItem { id = "pol:DIRECT", rect = new Rectangle(padX + segPad + segW, y + segPad, segW, segH - segPad * 2), disabled = polDisabled });
        hits.Add(new HitItem { id = "pol:BLOCK", rect = new Rectangle(padX + segPad + segW * 2, y + segPad, innerW - segPad * 2 - segW * 2, segH - segPad * 2), disabled = polDisabled });
        y += segH + Px(9);

        // Quick toggles
        int swH = Px(34);
        hits.Add(new HitItem { id = "system", rect = new Rectangle(padX, y, innerW, swH), disabled = snap.busy }); y += swH + Px(2);
        hits.Add(new HitItem { id = "tun", rect = new Rectangle(padX, y, innerW, swH), disabled = snap.busy }); y += swH + Px(2);
        hits.Add(new HitItem { id = "power", rect = new Rectangle(padX, y, innerW, Px(32)), disabled = snap.busy }); y += Px(32) + Px(2);
        if (snap.tempPaused) {
            hits.Add(new HitItem { id = "cancelTempPause", rect = new Rectangle(padX, y, innerW, Px(32)), disabled = snap.busy });
            y += Px(32) + Px(9);
        } else {
            hits.Add(new HitItem { id = "tempPause", rect = new Rectangle(padX, y, innerW, Px(32)), disabled = snap.busy });
            int pW = Px(34), pH = Px(22), pGap = Px(4);
            int pY = y + (Px(32) - pH) / 2;
            int pX = padX + innerW - Px(8) - pW * 3 - pGap * 2;
            hits.Add(new HitItem { id = "tempPause:5", rect = new Rectangle(pX, pY, pW, pH), disabled = snap.busy });
            hits.Add(new HitItem { id = "tempPause:15", rect = new Rectangle(pX + pW + pGap, pY, pW, pH), disabled = snap.busy });
            hits.Add(new HitItem { id = "tempPause:60", rect = new Rectangle(pX + (pW + pGap) * 2, pY, pW, pH), disabled = snap.busy });
            y += Px(32) + Px(9);
        }

        // Navigation & tools
        int rowH = Px(32);
        if (snap.topNodes != null && snap.topNodes.Count > 0) {
            hits.Add(new HitItem { id = "switchNode", rect = new Rectangle(padX, y, innerW, rowH), disabled = snap.busy }); y += rowH + Px(1);
        }
        hits.Add(new HitItem { id = "open2", rect = new Rectangle(padX, y, innerW, rowH) }); y += rowH + Px(1);
        hits.Add(new HitItem { id = "nodes", rect = new Rectangle(padX, y, innerW, rowH) }); y += rowH + Px(1);
        hits.Add(new HitItem { id = "connections", rect = new Rectangle(padX, y, innerW, rowH) }); y += rowH + Px(1);
        hits.Add(new HitItem { id = "copy", rect = new Rectangle(padX, y, innerW, rowH) }); y += rowH + Px(9);

        // Quit
        hits.Add(new HitItem { id = "quit", rect = new Rectangle(padX, y, innerW, rowH) }); y += rowH + Px(8);
        return y;
    }

    Rectangle FindRect(string id) {
        for (int i = 0; i < hits.Count; i++) {
            if (hits[i].id == id) return hits[i].rect;
        }
        return Rectangle.Empty;
    }

    string HitAt(Point p) {
        for (int i = hits.Count - 1; i >= 0; i--) {
            if (!hits[i].disabled && hits[i].rect.Contains(p)) return hits[i].id;
        }
        return null;
    }

    void OpenNodesSubmenu() {
        Rectangle r = FindRect("switchNode");
        if (r.IsEmpty) return;
        Rectangle screenR = RectangleToScreen(r);
        subMenu.ShowBeside(screenR, Bounds, snap, night);
    }

    void OnHoverMove(object sender, MouseEventArgs e) {
        string next = HitAt(e.Location);
        if (next != hoverId) {
            hoverId = next;
            Cursor = next != null ? Cursors.Hand : Cursors.Default;
            if (next == "switchNode") OpenNodesSubmenu();
            else if (next != null) subMenu.HideQuiet();
            Invalidate();
        }
    }

    void OnMenuMouseUp(object sender, MouseEventArgs e) {
        if (e.Button != MouseButtons.Left) return;
        string id = HitAt(e.Location);
        if (id == null) return;
        if (id == "switchNode") {
            if (subMenu.Visible) subMenu.HideQuiet();
            else OpenNodesSubmenu();
            return;
        }
        Dismiss();
        if (onAction != null) onAction(id);
    }

    void DrawRowIcon(Graphics g, string kind, RectangleF r, Color c) {
        using (var pen = new Pen(c, 1.55f * sc)) {
            pen.StartCap = LineCap.Round;
            pen.EndCap = LineCap.Round;
            pen.LineJoin = LineJoin.Round;
            float x = r.X, y = r.Y, w = r.Width, h = r.Height;
            if (kind == "system") {
                TrayGfx.DrawRound(g, pen, new RectangleF(x + w * 0.08f, y + h * 0.14f, w * 0.84f, h * 0.54f), 2f * sc);
                g.DrawLine(pen, x + w * 0.34f, y + h * 0.86f, x + w * 0.66f, y + h * 0.86f);
                g.DrawLine(pen, x + w * 0.5f, y + h * 0.68f, x + w * 0.5f, y + h * 0.86f);
            } else if (kind == "tun") {
                PointF[] pts = new PointF[] {
                    new PointF(x + w * 0.5f, y + h * 0.08f),
                    new PointF(x + w * 0.86f, y + h * 0.24f),
                    new PointF(x + w * 0.80f, y + h * 0.62f),
                    new PointF(x + w * 0.5f, y + h * 0.92f),
                    new PointF(x + w * 0.20f, y + h * 0.62f),
                    new PointF(x + w * 0.14f, y + h * 0.24f)
                };
                g.DrawPolygon(pen, pts);
            } else if (kind == "power") {
                g.DrawArc(pen, x + w * 0.16f, y + h * 0.18f, w * 0.68f, h * 0.68f, -52f, 284f);
                g.DrawLine(pen, x + w * 0.5f, y + h * 0.08f, x + w * 0.5f, y + h * 0.48f);
            } else if (kind == "tempPause" || kind == "cancelTempPause") {
                g.DrawEllipse(pen, x + w * 0.10f, y + h * 0.10f, w * 0.80f, h * 0.80f);
                g.DrawLine(pen, x + w * 0.50f, y + h * 0.26f, x + w * 0.50f, y + h * 0.52f);
                g.DrawLine(pen, x + w * 0.50f, y + h * 0.52f, x + w * 0.72f, y + h * 0.64f);
            } else if (kind == "switchNode") {
                g.DrawLine(pen, x + w * 0.12f, y + h * 0.32f, x + w * 0.86f, y + h * 0.32f);
                g.DrawLines(pen, new PointF[] {
                    new PointF(x + w * 0.66f, y + h * 0.14f),
                    new PointF(x + w * 0.86f, y + h * 0.32f),
                    new PointF(x + w * 0.66f, y + h * 0.50f)
                });
                g.DrawLine(pen, x + w * 0.86f, y + h * 0.68f, x + w * 0.12f, y + h * 0.68f);
                g.DrawLines(pen, new PointF[] {
                    new PointF(x + w * 0.32f, y + h * 0.50f),
                    new PointF(x + w * 0.12f, y + h * 0.68f),
                    new PointF(x + w * 0.32f, y + h * 0.86f)
                });
            } else if (kind == "open2") {
                float box = w * 0.34f;
                TrayGfx.DrawRound(g, pen, new RectangleF(x + w * 0.1f, y + h * 0.1f, box, box), 1.6f * sc);
                TrayGfx.DrawRound(g, pen, new RectangleF(x + w * 0.56f, y + h * 0.1f, box, box), 1.6f * sc);
                TrayGfx.DrawRound(g, pen, new RectangleF(x + w * 0.1f, y + h * 0.56f, box, box), 1.6f * sc);
                TrayGfx.DrawRound(g, pen, new RectangleF(x + w * 0.56f, y + h * 0.56f, box, box), 1.6f * sc);
            } else if (kind == "nodes") {
                g.DrawEllipse(pen, x + w * 0.12f, y + h * 0.12f, w * 0.76f, h * 0.76f);
                PointF[] tri = new PointF[] {
                    new PointF(x + w * 0.66f, y + h * 0.34f),
                    new PointF(x + w * 0.54f, y + h * 0.56f),
                    new PointF(x + w * 0.34f, y + h * 0.66f),
                    new PointF(x + w * 0.46f, y + h * 0.44f)
                };
                g.DrawPolygon(pen, tri);
            } else if (kind == "connections") {
                PointF[] pts = new PointF[] {
                    new PointF(x + w * 0.06f, y + h * 0.54f),
                    new PointF(x + w * 0.28f, y + h * 0.54f),
                    new PointF(x + w * 0.42f, y + h * 0.18f),
                    new PointF(x + w * 0.60f, y + h * 0.84f),
                    new PointF(x + w * 0.74f, y + h * 0.54f),
                    new PointF(x + w * 0.94f, y + h * 0.54f)
                };
                g.DrawLines(pen, pts);
            } else if (kind == "copy") {
                TrayGfx.DrawRound(g, pen, new RectangleF(x + w * 0.32f, y + h * 0.30f, w * 0.56f, h * 0.58f), 1.8f * sc);
                g.DrawLines(pen, new PointF[] {
                    new PointF(x + w * 0.66f, y + h * 0.28f),
                    new PointF(x + w * 0.66f, y + h * 0.14f),
                    new PointF(x + w * 0.14f, y + h * 0.14f),
                    new PointF(x + w * 0.14f, y + h * 0.68f),
                    new PointF(x + w * 0.30f, y + h * 0.68f)
                });
            } else if (kind == "quit") {
                g.DrawLines(pen, new PointF[] {
                    new PointF(x + w * 0.48f, y + h * 0.14f),
                    new PointF(x + w * 0.16f, y + h * 0.14f),
                    new PointF(x + w * 0.16f, y + h * 0.86f),
                    new PointF(x + w * 0.48f, y + h * 0.86f)
                });
                g.DrawLine(pen, x + w * 0.42f, y + h * 0.50f, x + w * 0.88f, y + h * 0.50f);
                g.DrawLines(pen, new PointF[] {
                    new PointF(x + w * 0.68f, y + h * 0.30f),
                    new PointF(x + w * 0.88f, y + h * 0.50f),
                    new PointF(x + w * 0.68f, y + h * 0.70f)
                });
            }
        }
    }

    void DrawTogglePill(Graphics g, RectangleF r, bool on, Color accentOn) {
        Color trackOff = night ? Color.FromArgb(47, 62, 87) : Color.FromArgb(203, 213, 225);
        using (var tb = new SolidBrush(on ? accentOn : trackOff)) {
            TrayGfx.FillRound(g, tb, r, r.Height / 2f);
        }
        float knob = r.Height - 4f * sc;
        float kx = on ? (r.Right - knob - 2f * sc) : (r.X + 2f * sc);
        using (var kb = new SolidBrush(Color.White)) {
            g.FillEllipse(kb, kx, r.Y + 2f * sc, knob, knob);
        }
    }

    protected override void OnPaint(PaintEventArgs e) {
        Graphics g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
        g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;

        Color bg = night ? Color.FromArgb(15, 23, 42) : Color.FromArgb(255, 255, 255);
        Color border = night ? Color.FromArgb(38, 52, 77) : Color.FromArgb(226, 232, 240);
        Color divider = night ? Color.FromArgb(30, 44, 68) : Color.FromArgb(238, 242, 247);
        Color hoverBg = night ? Color.FromArgb(27, 41, 66) : Color.FromArgb(241, 245, 249);
        Color cardBg = night ? Color.FromArgb(20, 31, 52) : Color.FromArgb(246, 249, 253);
        Color trackBg = night ? Color.FromArgb(10, 17, 31) : Color.FromArgb(241, 245, 249);
        Color txt = night ? Color.FromArgb(241, 245, 249) : Color.FromArgb(15, 23, 42);
        Color sub = night ? Color.FromArgb(148, 163, 184) : Color.FromArgb(100, 116, 139);
        Color emerald = night ? Color.FromArgb(16, 185, 129) : Color.FromArgb(5, 150, 105);
        Color emeraldSoft = night ? Color.FromArgb(34, 16, 185, 129) : Color.FromArgb(26, 5, 150, 105);
        Color sky = night ? Color.FromArgb(56, 189, 248) : Color.FromArgb(2, 132, 199);
        Color skySoft = night ? Color.FromArgb(36, 56, 189, 248) : Color.FromArgb(26, 2, 132, 199);
        Color danger = night ? Color.FromArgb(248, 113, 113) : Color.FromArgb(220, 38, 38);
        Color dangerSoft = night ? Color.FromArgb(34, 248, 113, 113) : Color.FromArgb(22, 220, 38, 38);
        Color amber = night ? Color.FromArgb(251, 191, 36) : Color.FromArgb(217, 119, 6);

        g.Clear(bg);
        using (var bp = new Pen(border, 1f)) {
            g.DrawRectangle(bp, 0, 0, Width - 1, Height - 1);
        }

        string fontName = "Microsoft YaHei UI";
        using (var fTitle = new Font(fontName, 9.5f, FontStyle.Bold))
        using (var fRow = new Font(fontName, 9f, FontStyle.Regular))
        using (var fRowBold = new Font(fontName, 9f, FontStyle.Bold))
        using (var fSmall = new Font(fontName, 7.8f, FontStyle.Regular))
        using (var fSmallBold = new Font(fontName, 7.8f, FontStyle.Bold))
        using (var fMono = new Font("Consolas", 8.2f, FontStyle.Regular))
        using (var sfLeft = new StringFormat { Alignment = StringAlignment.Near, LineAlignment = StringAlignment.Center, Trimming = StringTrimming.EllipsisCharacter, FormatFlags = StringFormatFlags.NoWrap })
        using (var sfRight = new StringFormat { Alignment = StringAlignment.Far, LineAlignment = StringAlignment.Center, Trimming = StringTrimming.EllipsisCharacter, FormatFlags = StringFormatFlags.NoWrap })
        using (var sfCenter = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center, FormatFlags = StringFormatFlags.NoWrap }) {

            bool isTun = snap.running && snap.mode == "tun";
            bool isSys = snap.running && snap.mode == "system";
            Color stateCol = isTun ? sky : (snap.running ? emerald : sub);
            Color stateSoft = isTun ? skySoft : (snap.running ? emeraldSoft : (night ? Color.FromArgb(36, 148, 163, 184) : Color.FromArgb(26, 100, 116, 139)));

            // 1. Header card
            Rectangle hdr = hits[0].rect;
            using (var hb = new SolidBrush(hoverId == "open" ? hoverBg : cardBg)) {
                TrayGfx.FillRound(g, hb, hdr, 8f * sc);
            }
            RectangleF orb = new RectangleF(hdr.X + Px(10), hdr.Y + (hdr.Height - Px(30)) / 2f, Px(30), Px(30));
            using (var rp = new Pen(stateCol, 2f * sc)) g.DrawEllipse(rp, orb);
            RectangleF innerOrb = RectangleF.Inflate(orb, -2.2f * sc, -2.2f * sc);
            if (birdIcon != null) {
                var gs = g.Save();
                using (var clip = new GraphicsPath()) {
                    clip.AddEllipse(innerOrb);
                    g.SetClip(clip);
                    g.DrawImage(birdIcon, innerOrb);
                    if (!snap.running) {
                        using (var dim = new SolidBrush(Color.FromArgb(100, 15, 23, 42))) g.FillEllipse(dim, innerOrb);
                    }
                }
                g.Restore(gs);
            } else {
                using (var ob = new SolidBrush(stateSoft)) g.FillEllipse(ob, innerOrb);
            }
            using (var rim = new SolidBrush(cardBg)) g.FillEllipse(rim, orb.Right - Px(8.5f), orb.Bottom - Px(8.5f), Px(9.5f), Px(9.5f));
            using (var db = new SolidBrush(stateCol)) g.FillEllipse(db, orb.Right - Px(7f), orb.Bottom - Px(7f), Px(6.5f), Px(6.5f));

            string badgeTxt = snap.busy ? snap.TextFor("status_busy", "处理中") : (isTun ? "TUN" : (snap.running ? (snap.TextFor("status_on", "运行中") + " :" + snap.port) : snap.TextFor("status_off", "已停止")));
            SizeF bSz = g.MeasureString(badgeTxt, fSmallBold);
            float bw = Math.Min(Px(106), bSz.Width + Px(12));
            RectangleF badgeRect = new RectangleF(hdr.Right - bw - Px(9), hdr.Y + Px(8), bw, Px(18));
            using (var bb = new SolidBrush(stateSoft)) TrayGfx.FillRound(g, bb, badgeRect, 9f * sc);
            using (var bt = new SolidBrush(stateCol)) g.DrawString(badgeTxt, fSmallBold, bt, badgeRect, sfCenter);

            float tx = orb.Right + Px(10);
            float twTitle = Math.Max(Px(50), badgeRect.X - tx - Px(4));
            using (var tb = new SolidBrush(txt)) {
                g.DrawString("HarborWing", fTitle, tb, new RectangleF(tx, hdr.Y + Px(7), twTitle, Px(20)), sfLeft);
            }
            string modeLbl = snap.mode == "system" ? snap.TextFor("mode_system", "系统代理") : (snap.mode == "tun" ? "TUN" : (snap.mode == "local" ? snap.TextFor("mode_local", "本地代理") : snap.TextFor("mode_follow", "跟随系统")));
            string subLine = snap.running
                ? (!string.IsNullOrEmpty(snap.node) ? (snap.node + " · " + modeLbl) : (modeLbl + " · 127.0.0.1:" + snap.port))
                : snap.TextFor("tray_open", "点击打开工作台或下方快捷启动");
            using (var sb = new SolidBrush(sub)) {
                g.DrawString(subLine, fSmall, sb, new RectangleF(tx, hdr.Y + Px(27), hdr.Right - tx - Px(10), Px(18)), sfLeft);
            }

            DrawDivider(g, divider, hdr.Bottom + Px(4.5f));

            // 2. 3-way outbound policy bar
            Rectangle segTrack = new Rectangle(hits[0].rect.X, hits[1].rect.Y - Px(3), hits[0].rect.Width, Px(32));
            using (var tb = new SolidBrush(trackBg)) TrayGfx.FillRound(g, tb, segTrack, 8f * sc);
            string[] polVals = new string[] { "PROXY", "DIRECT", "BLOCK" };
            string[] polNames = new string[] { snap.TextFor("act_PROXY", "代理"), snap.TextFor("act_DIRECT", "直连"), snap.TextFor("act_BLOCK", "拦截") };
            bool polMuted = snap.mode == "follow";
            for (int i = 0; i < 3; i++) {
                HitItem hi = hits[1 + i];
                bool active = string.Equals(snap.def, polVals[i], StringComparison.OrdinalIgnoreCase);
                bool hov = hoverId == hi.id;
                Color actBg = i == 0 ? emeraldSoft : (i == 1 ? skySoft : dangerSoft);
                Color actFg = i == 0 ? emerald : (i == 1 ? sky : danger);
                if (active) {
                    using (var ab = new SolidBrush(polMuted ? (night ? Color.FromArgb(24, 148, 163, 184) : Color.FromArgb(26, 148, 163, 184)) : actBg)) {
                        TrayGfx.FillRound(g, ab, hi.rect, 6f * sc);
                    }
                } else if (hov) {
                    using (var hb = new SolidBrush(hoverBg)) TrayGfx.FillRound(g, hb, hi.rect, 6f * sc);
                }
                Color fg = polMuted ? Color.FromArgb(130, sub) : (active ? actFg : (hov ? txt : sub));
                using (var fb = new SolidBrush(fg)) {
                    g.DrawString(polNames[i], active ? fRowBold : fRow, fb, hi.rect, sfCenter);
                }
            }

            DrawDivider(g, divider, segTrack.Bottom + Px(4.5f));

            // 3. Toggles & Actions
            for (int i = 4; i < hits.Count; i++) {
                HitItem hi = hits[i];
                if (hi.id.StartsWith("tempPause:")) {
                    bool phov = hoverId == hi.id;
                    string mins = hi.id.Substring(10) + "m";
                    Color pBg = phov ? (night ? Color.FromArgb(46, 251, 191, 36) : Color.FromArgb(38, 217, 119, 6)) : trackBg;
                    Color pFg = phov ? amber : sub;
                    using (var pb = new SolidBrush(pBg)) TrayGfx.FillRound(g, pb, hi.rect, 5f * sc);
                    if (phov) {
                        using (var pp = new Pen(Color.FromArgb(140, amber), 1f)) TrayGfx.DrawRound(g, pp, hi.rect, 5f * sc);
                    }
                    using (var fb = new SolidBrush(pFg)) g.DrawString(mins, fSmall, fb, hi.rect, sfCenter);
                    continue;
                }
                bool hov = hoverId == hi.id || (hi.id == "switchNode" && subMenu.Visible);
                bool isQuit = hi.id == "quit";
                bool isResumePause = hi.id == "cancelTempPause";
                if (isResumePause) {
                    using (var hb = new SolidBrush(hov ? (night ? Color.FromArgb(52, 251, 191, 36) : Color.FromArgb(42, 217, 119, 6)) : (night ? Color.FromArgb(30, 251, 191, 36) : Color.FromArgb(24, 217, 119, 6)))) {
                        TrayGfx.FillRound(g, hb, hi.rect, 7f * sc);
                    }
                } else if (hov) {
                    using (var hb = new SolidBrush(isQuit ? dangerSoft : hoverBg)) {
                        TrayGfx.FillRound(g, hb, hi.rect, 7f * sc);
                    }
                }
                Color icCol = isQuit ? (hov ? danger : sub)
                    : isResumePause ? amber
                    : (hi.id == "tempPause") ? (hov ? amber : sub)
                    : (hi.id == "system" && isSys) ? emerald
                    : (hi.id == "tun" && isTun) ? sky
                    : (hi.id == "power") ? (snap.running ? amber : emerald)
                    : (hi.id == "switchNode" && hov) ? emerald
                    : (hov ? txt : sub);
                Color txtCol = isQuit ? (hov ? danger : txt)
                    : isResumePause ? amber
                    : (hi.disabled ? Color.FromArgb(120, sub) : txt);

                RectangleF icRect = new RectangleF(hi.rect.X + Px(10), hi.rect.Y + (hi.rect.Height - Px(15)) / 2f, Px(15), Px(15));
                DrawRowIcon(g, hi.id, icRect, icCol);

                string label = "";
                if (hi.id == "system") label = snap.TextFor("mode_system", "系统代理");
                else if (hi.id == "tun") label = snap.TextFor("mode_tun", "TUN 模式");
                else if (hi.id == "power") label = snap.running ? snap.TextFor("tray_stop", "停止代理") : snap.TextFor("tray_start", "启动代理");
                else if (hi.id == "tempPause") label = snap.TextFor("tray_temp_pause", "临时暂停");
                else if (hi.id == "cancelTempPause") label = snap.TextFor("tray_temp_resume", "恢复代理（暂停中）");
                else if (hi.id == "switchNode") label = snap.TextFor("tray_switch", "切换节点");
                else if (hi.id == "open2") label = snap.TextFor("tray_open", "打开工作台");
                else if (hi.id == "nodes") label = snap.TextFor("nav_nodes", "代理节点");
                else if (hi.id == "connections") label = snap.TextFor("nav_connections", "流量与进程");
                else if (hi.id == "copy") label = snap.TextFor("tray_copy", "复制代理地址");
                else if (hi.id == "quit") label = snap.TextFor("tray_quit", "退出 HarborWing");

                float rightPad = (hi.id == "system" || hi.id == "tun") ? Px(48)
                    : (hi.id == "tempPause") ? Px(118)
                    : (hi.id == "cancelTempPause") ? Px(12)
                    : (hi.id == "copy" ? Px(72) : (hi.id == "switchNode" ? Px(92) : Px(38)));
                RectangleF lblRect = new RectangleF(icRect.Right + Px(10), hi.rect.Y, hi.rect.Width - (icRect.Right - hi.rect.X) - Px(12) - rightPad, hi.rect.Height);
                using (var tb = new SolidBrush(txtCol)) {
                    g.DrawString(label, isResumePause ? fRowBold : fRow, tb, lblRect, sfLeft);
                }

                if (hi.id == "system") {
                    RectangleF pill = new RectangleF(hi.rect.Right - Px(42), hi.rect.Y + (hi.rect.Height - Px(18)) / 2f, Px(32), Px(18));
                    DrawTogglePill(g, pill, isSys, emerald);
                } else if (hi.id == "tun") {
                    RectangleF pill = new RectangleF(hi.rect.Right - Px(42), hi.rect.Y + (hi.rect.Height - Px(18)) / 2f, Px(32), Px(18));
                    DrawTogglePill(g, pill, isTun, sky);
                    if (!snap.admin && !isTun) {
                        using (var sb = new SolidBrush(sub)) {
                            g.DrawString(snap.TextFor("tray_admin", "管理员"), fSmall, sb, new RectangleF(hi.rect.X, hi.rect.Y, pill.X - hi.rect.X - Px(6), hi.rect.Height), sfRight);
                        }
                    }
                } else if (hi.id == "switchNode") {
                    using (var sb = new SolidBrush(sub)) {
                        string hint = string.IsNullOrEmpty(snap.node) ? "▸" : (snap.node + " ▸");
                        g.DrawString(hint, fSmall, sb, new RectangleF(hi.rect.Right - Px(98), hi.rect.Y, Px(88), hi.rect.Height), sfRight);
                    }
                } else if (hi.id == "nodes" && snap.nodesCount > 0) {
                    using (var sb = new SolidBrush(sub)) {
                        g.DrawString(snap.nodesCount.ToString(), fMono, sb, new RectangleF(hi.rect.Right - Px(46), hi.rect.Y, Px(36), hi.rect.Height), sfRight);
                    }
                } else if (hi.id == "copy") {
                    using (var sb = new SolidBrush(sub)) {
                        g.DrawString(":" + snap.port, fMono, sb, new RectangleF(hi.rect.Right - Px(64), hi.rect.Y, Px(54), hi.rect.Height), sfRight);
                    }
                }

                if (hi.id == "tempPause" || hi.id == "cancelTempPause" || hi.id == "copy") {
                    DrawDivider(g, divider, hi.rect.Bottom + Px(4.5f));
                }
            }
        }
    }

    void DrawDivider(Graphics g, Color c, float y) {
        using (var pen = new Pen(c, 1f)) {
            g.DrawLine(pen, Px(12), y, Width - Px(12), y);
        }
    }

    protected override void Dispose(bool disposing) {
        if (disposing) {
            watchTimer.Dispose();
            if (subMenu != null) subMenu.Dispose();
        }
        base.Dispose(disposing);
    }
}

class FloatBarForm : Form {
    [DllImport("user32.dll")] static extern int GetWindowLong(IntPtr hWnd, int nIndex);
    [DllImport("user32.dll")] static extern int SetWindowLong(IntPtr hWnd, int nIndex, int dwNewLong);
    [DllImport("shell32.dll")] static extern int SHQueryUserNotificationState(out int pquns);
    Action onOpen, onHide;
    bool night = true, running = false, clickThrough = false, dragging = false;
    bool autoHideFullscreen = true, hiddenByFullscreen = false, compact = false;
    double baseOpacity = 0.94;
    float dpiScale = 1f;
    string mode = "off", downText = "0 B/s", upText = "0 B/s", delayText = "--";
    int delayMs = -1;
    Point dragStart;
    ContextMenuStrip menu;
    ToolStripMenuItem miAutoHide, miCompact, miClickThrough, miOp95, miOp80, miOp65;
    System.Windows.Forms.Timer fsTimer;

    protected override bool ShowWithoutActivation { get { return true; } }

    public FloatBarForm(Action openCb, Action hideCb) {
        onOpen = openCb; onHide = hideCb;
        FormBorderStyle = FormBorderStyle.None;
        StartPosition = FormStartPosition.Manual;
        ShowInTaskbar = false;
        TopMost = true;
        DoubleBuffered = true;
        Opacity = baseOpacity;
        using (var g = CreateGraphics()) dpiScale = Math.Max(1f, g.DpiX / 96f);
        Size = new Size((int)Math.Round(248 * dpiScale), (int)Math.Round(36 * dpiScale));
        var area = Screen.PrimaryScreen.WorkingArea;
        Location = new Point(area.Right - Width - (int)(18 * dpiScale), area.Bottom - Height - (int)(18 * dpiScale));
        UpdateRoundRegion();

        menu = new ContextMenuStrip();
        menu.Items.Add("打开 HarborWing", null, (s, e) => { if (onOpen != null) onOpen(); });
        menu.Items.Add(new ToolStripSeparator());
        miAutoHide = new ToolStripMenuItem("全屏游戏 / 视频自动隐藏") { Checked = true };
        miAutoHide.Click += (s, e) => {
            autoHideFullscreen = !autoHideFullscreen;
            miAutoHide.Checked = autoHideFullscreen;
            if (!autoHideFullscreen && hiddenByFullscreen) { hiddenByFullscreen = false; Show(); }
        };
        menu.Items.Add(miAutoHide);
        miCompact = new ToolStripMenuItem("紧凑尺寸（小号）") { Checked = false };
        miCompact.Click += (s, e) => SetCompact(!compact);
        menu.Items.Add(miCompact);
        var miOpacity = new ToolStripMenuItem("不透明度");
        miOp95 = new ToolStripMenuItem("95%（默认）") { Checked = true };
        miOp80 = new ToolStripMenuItem("80%（半透）");
        miOp65 = new ToolStripMenuItem("65%（轻透）");
        miOp95.Click += (s, e) => SetBarOpacity(0.95);
        miOp80.Click += (s, e) => SetBarOpacity(0.80);
        miOp65.Click += (s, e) => SetBarOpacity(0.65);
        miOpacity.DropDownItems.AddRange(new ToolStripItem[] { miOp95, miOp80, miOp65 });
        menu.Items.Add(miOpacity);
        miClickThrough = new ToolStripMenuItem("开启鼠标穿透（可在设置中关闭悬浮条解除）") { Checked = false };
        miClickThrough.Click += (s, e) => SetClickThrough(!clickThrough);
        menu.Items.Add(miClickThrough);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("隐藏桌面悬浮条", null, (s, e) => { if (onHide != null) onHide(); });

        fsTimer = new System.Windows.Forms.Timer { Interval = 1500 };
        fsTimer.Tick += (s, e) => CheckFullscreen();
        fsTimer.Start();

        MouseDown += (s, e) => {
            if (e.Button == MouseButtons.Left) { dragging = true; dragStart = e.Location; }
            else if (e.Button == MouseButtons.Right) { menu.Show(Cursor.Position); }
        };
        MouseMove += (s, e) => {
            if (!dragging) return;
            int nx = Left + e.X - dragStart.X, ny = Top + e.Y - dragStart.Y;
            var wa = Screen.FromPoint(Cursor.Position).WorkingArea;
            if (Math.Abs(nx - wa.Left) < 12) nx = wa.Left + 6;
            if (Math.Abs(nx + Width - wa.Right) < 12) nx = wa.Right - Width - 6;
            if (Math.Abs(ny - wa.Top) < 12) ny = wa.Top + 6;
            if (Math.Abs(ny + Height - wa.Bottom) < 12) ny = wa.Bottom - Height - 6;
            Location = new Point(nx, ny);
        };
        MouseUp += (s, e) => { dragging = false; };
        DoubleClick += (s, e) => { if (onOpen != null) onOpen(); };
    }

    void CheckFullscreen() {
        if (IsDisposed || !autoHideFullscreen) return;
        try {
            int st;
            if (SHQueryUserNotificationState(out st) != 0) return;
            bool isFs = (st == 2 || st == 3 || st == 4); // QUNS_BUSY / D3D_FULL_SCREEN / PRESENTATION_MODE
            if (isFs && Visible && !dragging) {
                hiddenByFullscreen = true;
                Hide();
            } else if (!isFs && hiddenByFullscreen) {
                hiddenByFullscreen = false;
                Show();
            }
        } catch { }
    }

    void SetCompact(bool on) {
        compact = on;
        if (miCompact != null) miCompact.Checked = on;
        int prevRight = Right, prevBottom = Bottom;
        Size = new Size((int)Math.Round((on ? 184 : 248) * dpiScale), (int)Math.Round((on ? 30 : 36) * dpiScale));
        var wa = Screen.FromPoint(Location).WorkingArea;
        int nx = Math.Max(wa.Left + 4, Math.Min(prevRight - Width, wa.Right - Width - 4));
        int ny = Math.Max(wa.Top + 4, Math.Min(prevBottom - Height, wa.Bottom - Height - 4));
        Location = new Point(nx, ny);
        UpdateRoundRegion();
        Invalidate();
    }

    void SetBarOpacity(double val) {
        baseOpacity = val;
        if (miOp95 != null) miOp95.Checked = Math.Abs(val - 0.95) < 0.02;
        if (miOp80 != null) miOp80.Checked = Math.Abs(val - 0.80) < 0.02;
        if (miOp65 != null) miOp65.Checked = Math.Abs(val - 0.65) < 0.02;
        Opacity = clickThrough ? Math.Min(val, 0.78) : val;
    }

    void UpdateRoundRegion() {
        using (var path = new GraphicsPath()) {
            int r = Height - 2;
            path.AddArc(0, 0, r, r, 90, 180);
            path.AddArc(Width - r - 1, 0, r, r, 270, 180);
            path.CloseFigure();
            Region = new Region(path);
        }
    }

    public void SetClickThrough(bool on) {
        clickThrough = on;
        if (miClickThrough != null) miClickThrough.Checked = on;
        if (!IsHandleCreated) return;
        int ex = GetWindowLong(Handle, -20);
        if (on) ex |= 0x80000 | 0x20;
        else ex &= ~0x20;
        SetWindowLong(Handle, -20, ex);
        Opacity = on ? Math.Min(baseOpacity, 0.78) : baseOpacity;
    }

    public void UpdateMetrics(bool isRunning, string curMode, string down, string up, int ms, bool isNight) {
        running = isRunning; mode = curMode ?? "off";
        downText = string.IsNullOrEmpty(down) ? "0 B/s" : down;
        upText = string.IsNullOrEmpty(up) ? "0 B/s" : up;
        delayMs = ms;
        delayText = ms > 0 ? (ms + " ms") : "--";
        night = isNight;
        Invalidate();
    }

    protected override void OnPaint(PaintEventArgs e) {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;
        Color bg = night ? Color.FromArgb(14, 24, 42) : Color.FromArgb(246, 250, 255);
        Color border = night ? Color.FromArgb(56, 189, 248) : Color.FromArgb(14, 165, 233);
        Color fg = night ? Color.FromArgb(241, 245, 249) : Color.FromArgb(15, 23, 42);
        Color sub = night ? Color.FromArgb(148, 163, 184) : Color.FromArgb(71, 85, 105);
        Color dot = !running ? Color.FromArgb(148, 163, 184) : (mode == "tun" ? Color.FromArgb(56, 189, 248) : Color.FromArgb(52, 211, 153));
        Color dCol = delayMs <= 0 ? sub : (delayMs <= 150 ? Color.FromArgb(52, 211, 153) : (delayMs <= 300 ? Color.FromArgb(251, 191, 36) : Color.FromArgb(248, 113, 113)));

        using (var path = new GraphicsPath()) {
            int r = Height - 2;
            path.AddArc(1, 1, r - 1, r - 1, 90, 180);
            path.AddArc(Width - r - 1, 1, r - 1, r - 1, 270, 180);
            path.CloseFigure();
            using (var br = new SolidBrush(bg)) g.FillPath(br, path);
            using (var pen = new Pen(Color.FromArgb(night ? 90 : 75, border), 1.2f)) g.DrawPath(pen, path);
        }
        float cy = Height / 2f;
        float dotR = compact ? 7.5f : 9f;
        using (var db = new SolidBrush(dot)) g.FillEllipse(db, compact ? 9f : 11f, cy - dotR / 2f, dotR, dotR);
        using (var f = new Font("Segoe UI", compact ? 8.0f : 8.5f, FontStyle.Bold))
        using (var sf = new StringFormat { LineAlignment = StringAlignment.Center })
        using (var brDown = new SolidBrush(night ? Color.FromArgb(56, 189, 248) : Color.FromArgb(2, 132, 199)))
        using (var brUp = new SolidBrush(night ? Color.FromArgb(251, 191, 36) : Color.FromArgb(217, 119, 6)))
        using (var brDelay = new SolidBrush(dCol)) {
            if (compact) {
                g.DrawString("↓ " + downText, f, brDown, new RectangleF(20f, 0, Width * 0.56f, Height), sf);
                sf.Alignment = StringAlignment.Far;
                g.DrawString(delayText, f, brDelay, new RectangleF(Width * 0.54f, 0, Width * 0.40f, Height), sf);
            } else {
                g.DrawString("↓ " + downText, f, brDown, new RectangleF(24f, 0, Width * 0.37f, Height), sf);
                g.DrawString("↑ " + upText, f, brUp, new RectangleF(24f + Width * 0.36f, 0, Width * 0.34f, Height), sf);
                sf.Alignment = StringAlignment.Far;
                g.DrawString(delayText, f, brDelay, new RectangleF(Width * 0.68f, 0, Width * 0.28f, Height), sf);
            }
        }
    }

    protected override void Dispose(bool disposing) {
        if (disposing) {
            if (fsTimer != null) fsTimer.Dispose();
            if (menu != null) menu.Dispose();
        }
        base.Dispose(disposing);
    }
}

class WingView : Form {
    [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] static extern bool DestroyIcon(IntPtr hIcon);
    [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr hWnd, IntPtr hAfter, int x, int y, int cx, int cy, uint flags);
    [DllImport("user32.dll")] static extern bool RedrawWindow(IntPtr hWnd, IntPtr rect, IntPtr hrgn, uint flags);
    [DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr handle, int key, ref int value, int size);
    WebView2 view = new WebView2();
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct TrayData {
        public int size;
        public IntPtr hwnd;
        public uint id, flags, callback;
        public IntPtr icon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string tip;
        public uint state, mask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string info;
        public uint version;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string title;
        public uint infoFlags;
        public Guid guid;
        public IntPtr balloon;
    }
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)] static extern bool Shell_NotifyIcon(uint action, ref TrayData data);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int RegisterWindowMessage(string name);
    TrayData tray;
    int taskbar = RegisterWindowMessage("TaskbarCreated");
    TrayMenuForm trayMenu;
    FloatBarForm floatBar;
    TraySnap snap = new TraySnap();
    Image birdImg;
    bool trayLive, quitting;
    EventWaitHandle restore;
    Icon iconOn, iconTun, iconOff;
    string trayState = "off";
    int lastTheme = -1;
    int lastLeftClickTick;
    System.Windows.Forms.Timer resumeTimer;
    System.Windows.Forms.Timer trayRetryTimer;
    int trayRetryCount;
    NetworkAddressChangedEventHandler netHandler;

    void ScheduleNetworkResume() {
        if (test || IsDisposed || resumeTimer == null) return;
        resumeTimer.Stop();
        resumeTimer.Start();
    }

    void ApplyTitleBarTheme(bool night, bool force = false) {
        int dark = night ? 1 : 0;
        if (!force && lastTheme == dark) return;
        lastTheme = dark;
        if (DwmSetWindowAttribute(Handle, 20, ref dark, 4) != 0)
            DwmSetWindowAttribute(Handle, 19, ref dark, 4);
        int capColor = night ? 0x0026160d : 0x00f8f2ec;
        int txtColor = night ? 0x00f9f5f1 : 0x0024130b;
        DwmSetWindowAttribute(Handle, 35, ref capColor, 4);
        DwmSetWindowAttribute(Handle, 36, ref txtColor, 4);
        BackColor = night ? Color.FromArgb(10, 17, 31) : Color.FromArgb(229, 236, 244);
        try { view.DefaultBackgroundColor = BackColor; } catch { }
        if (trayMenu != null && !trayMenu.IsDisposed) trayMenu.SetTheme(night);
        if (Visible) {
            SetWindowPos(Handle, IntPtr.Zero, 0, 0, 0, 0, 0x0037);
            RedrawWindow(Handle, IntPtr.Zero, IntPtr.Zero, 0x0585);
            if (Form.ActiveForm == this) {
                SendMessage(Handle, 0x0086, IntPtr.Zero, IntPtr.Zero);
                SendMessage(Handle, 0x0086, new IntPtr(1), IntPtr.Zero);
            }
        }
    }

    static Icon BuildCircularStatusIcon(Image bird, Color ring, Color dotColor, Color fillTop, Color fillBot, bool active) {
        const int S = 64;
        using (var bmp = new Bitmap(S, S)) {
            using (var g = Graphics.FromImage(bmp)) {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                g.Clear(Color.Transparent);
                if (bird != null) {
                    using (var pen = new Pen(ring, active ? 5.0f : 3.8f)) {
                        g.DrawEllipse(pen, 4.0f, 4.0f, S - 8.0f, S - 8.0f);
                    }
                    var inner = new RectangleF(7.5f, 7.5f, S - 15.0f, S - 15.0f);
                    var state = g.Save();
                    using (var clip = new GraphicsPath()) {
                        clip.AddEllipse(inner);
                        g.SetClip(clip);
                        g.DrawImage(bird, inner);
                        if (!active) {
                            using (var dim = new SolidBrush(Color.FromArgb(115, 15, 23, 42))) {
                                g.FillEllipse(dim, inner);
                            }
                        }
                    }
                    g.Restore(state);
                } else {
                    using (var bg = new LinearGradientBrush(new Rectangle(4, 4, S - 8, S - 8), fillTop, fillBot, LinearGradientMode.ForwardDiagonal)) {
                        g.FillEllipse(bg, 4, 4, S - 8, S - 8);
                    }
                    using (var pen = new Pen(ring, active ? 4.8f : 3.6f)) {
                        g.DrawEllipse(pen, 5f, 5f, S - 10f, S - 10f);
                    }
                    using (var p = new Pen(active ? Color.White : Color.FromArgb(205, 216, 230), 4.6f)) {
                        p.StartCap = LineCap.Round; p.EndCap = LineCap.Round;
                        g.DrawArc(p, 19f, 19f, 26f, 26f, -55f, 290f);
                        g.DrawLine(p, 32f, 15f, 32f, 30f);
                    }
                }
                var dotRect = new RectangleF(S - 19.5f, S - 19.5f, 14.5f, 14.5f);
                using (var rim = new SolidBrush(Color.FromArgb(10, 22, 40))) {
                    g.FillEllipse(rim, dotRect.X - 2.3f, dotRect.Y - 2.3f, dotRect.Width + 4.6f, dotRect.Height + 4.6f);
                }
                using (var dot = new SolidBrush(dotColor)) {
                    g.FillEllipse(dot, dotRect);
                }
            }
            IntPtr h = bmp.GetHicon();
            try { return (Icon)Icon.FromHandle(h).Clone(); }
            finally { DestroyIcon(h); }
        }
    }

    string BuildTooltip() {
        string tip;
        if (snap.tempPaused) {
            tip = "HarborWing · " + snap.TextFor("tray_temp_resume", "临时暂停中（点击可恢复）") + "\n" +
                  snap.TextFor("tray_tip", "左键打开工作台，右键快捷菜单");
        } else if (!snap.running) {
            tip = "HarborWing · " + snap.TextFor("status_off", "已停止") + "\n" +
                  snap.TextFor("tray_tip", "左键打开工作台，右键快捷菜单");
        } else {
            string mode = snap.mode == "tun" ? "TUN" : snap.TextFor("mode_" + snap.mode, snap.mode);
            string detail = !string.IsNullOrEmpty(snap.node)
                ? snap.TextFor("node", "节点") + " · " + snap.node
                : snap.TextFor("tray_policy", "策略") + " · " + snap.TextFor("act_" + snap.def, snap.def);
            tip = "HarborWing · " + snap.TextFor("status_on", "运行中") + " (" + mode + ")\n" +
                  detail + "\n127.0.0.1:" + snap.port;
        }
        if (tip.Length > 120) tip = tip.Substring(0, 119) + "…";
        return tip;
    }

    void ApplyStatusIcon(string st) {
        trayState = st;
        Icon chosen = st == "tun" ? iconTun : (st == "on" ? iconOn : iconOff);
        if (chosen == null) return;
        Icon = chosen;
        if (trayLive) {
            tray.icon = chosen.Handle;
            tray.tip = BuildTooltip();
            Shell_NotifyIcon(1, ref tray);
        }
    }

    static bool ReadBool(Dictionary<string, object> d, string key, bool fallback) {
        object v;
        if (d.TryGetValue(key, out v) && v is bool) return (bool)v;
        return fallback;
    }

    static int ReadInt(Dictionary<string, object> d, string key, int fallback) {
        object v;
        if (d.TryGetValue(key, out v) && v != null) {
            try { return Convert.ToInt32(v); } catch { }
        }
        return fallback;
    }

    static string ReadStr(Dictionary<string, object> d, string key, string fallback) {
        object v;
        if (d.TryGetValue(key, out v) && v != null) return v.ToString();
        return fallback;
    }

    void UpdateTrayState(string json) {
        try {
            var ser = new JavaScriptSerializer();
            var d = ser.Deserialize<Dictionary<string, object>>(json);
            if (d == null) return;
            var next = new TraySnap();
            next.running = ReadBool(d, "running", snap.running);
            next.busy = ReadBool(d, "busy", false);
            next.admin = ReadBool(d, "admin", false);
            next.tempPaused = ReadBool(d, "tempPaused", false);
            next.mode = ReadStr(d, "mode", "follow");
            next.def = ReadStr(d, "def", "DIRECT");
            next.port = ReadInt(d, "port", 7890);
            next.node = ReadStr(d, "node", "");
            object labels;
            if (d.TryGetValue("labels", out labels) && labels is Dictionary<string, object>)
                next.labels = (Dictionary<string, object>)labels;
            next.nodesCount = ReadInt(d, "nodesCount", 0);
            next.sysOwner = ReadStr(d, "sysOwner", "");
            object rawNodes;
            if (d.TryGetValue("topNodes", out rawNodes) && rawNodes is System.Collections.ArrayList) {
                var arr = (System.Collections.ArrayList)rawNodes;
                foreach (object o in arr) {
                    var nd = o as Dictionary<string, object>;
                    if (nd == null) continue;
                    next.topNodes.Add(new TrayNodeItem {
                        index = ReadInt(nd, "i", -1),
                        name = ReadStr(nd, "name", ""),
                        delay = ReadInt(nd, "delay", -1),
                        active = ReadBool(nd, "active", false),
                        pinned = ReadBool(nd, "pinned", false)
                    });
                }
            }
            snap = next;
            if (trayMenu != null && !trayMenu.IsDisposed) {
                trayMenu.UpdateState(snap, lastTheme != 0);
            }
            if (trayLive) {
                tray.tip = BuildTooltip();
                Shell_NotifyIcon(1, ref tray);
            }
        } catch { }
    }

    void SyncHeadlessTrayFromState(string json) {
        try {
            var ser = new JavaScriptSerializer();
            ser.MaxJsonLength = 8 * 1024 * 1024;
            var d = ser.Deserialize<Dictionary<string, object>>(json);
            if (d == null) return;
            var next = new TraySnap();
            next.running = ReadBool(d, "running", snap.running);
            next.busy = ReadBool(d, "busy", false);
            next.mode = ReadStr(d, "mode", "follow");
            next.def = ReadStr(d, "default", "DIRECT");
            int livePort = ReadInt(d, "port", 0);
            next.port = livePort > 0 ? livePort : ReadInt(d, "preferredPort", 7890);
            next.sysOwner = ReadStr(d, "systemProxyOwner", "");
            object platObj;
            if (d.TryGetValue("platform", out platObj) && platObj is Dictionary<string, object>) {
                next.admin = ReadBool((Dictionary<string, object>)platObj, "admin", false);
            }
            object tempOpsObj;
            if (d.TryGetValue("tempOps", out tempOpsObj) && tempOpsObj is Dictionary<string, object>) {
                object pObj;
                if (((Dictionary<string, object>)tempOpsObj).TryGetValue("pause", out pObj) && pObj != null)
                    next.tempPaused = true;
            }
            int activeIdx = ReadInt(d, "active", ReadInt(d, "preferred", 0));
            Dictionary<string, object> delays = null;
            object delaysObj;
            if (d.TryGetValue("delays", out delaysObj) && delaysObj is Dictionary<string, object>) {
                delays = (Dictionary<string, object>)delaysObj;
            }
            object rawNodes;
            if (d.TryGetValue("nodes", out rawNodes) && rawNodes is System.Collections.ArrayList) {
                var arr = (System.Collections.ArrayList)rawNodes;
                next.nodesCount = arr.Count;
                var items = new List<TrayNodeItem>();
                for (int i = 0; i < arr.Count; i++) {
                    var nd = arr[i] as Dictionary<string, object>;
                    if (nd == null) continue;
                    string nm = ReadStr(nd, "name", "");
                    if (i == activeIdx) next.node = nm;
                    int dl = -1;
                    if (delays != null) {
                        object dv;
                        if (delays.TryGetValue(i.ToString(), out dv) && dv != null) {
                            try { dl = Convert.ToInt32(dv); } catch { }
                        }
                    }
                    items.Add(new TrayNodeItem {
                        index = i,
                        name = nm,
                        delay = dl,
                        active = (i == activeIdx),
                        pinned = ReadBool(nd, "pinned", false)
                    });
                }
                items.Sort((a, b) => {
                    if (a.active != b.active) return a.active ? -1 : 1;
                    if (a.pinned != b.pinned) return a.pinned ? -1 : 1;
                    int da = a.delay > 0 ? a.delay : 9999999;
                    int db = b.delay > 0 ? b.delay : 9999999;
                    if (da != db) return da.CompareTo(db);
                    return a.index.CompareTo(b.index);
                });
                for (int i = 0; i < Math.Min(12, items.Count); i++) next.topNodes.Add(items[i]);
            }
            string theme = ReadStr(d, "theme", "dark");
            bool isNight = theme != "light";
            snap = next;
            ApplyStatusIcon(next.running ? (next.mode == "tun" ? "tun" : "on") : "off");
            if (trayMenu != null && !trayMenu.IsDisposed) {
                trayMenu.UpdateState(snap, isNight);
            }
        } catch { }
    }

    void QueueOrPost(string line) {
        if (webReady && !IsDisposed) {
            view.CoreWebView2.PostWebMessageAsJson(line);
        } else {
            pendingPosts.Enqueue(line);
        }
    }

    void HandleTrayAction(string id) {
        if (id == "open" || id == "open2") {
            RestoreView();
            QueueOrPost("{\"page\":\"home\"}");
        } else if (id == "nodes") {
            RestoreView();
            QueueOrPost("{\"page\":\"nodes\"}");
        } else if (id == "connections") {
            RestoreView();
            QueueOrPost("{\"page\":\"connections\"}");
        } else if (id == "copy") {
            try { Clipboard.SetText("127.0.0.1:" + snap.port); } catch { }
            if (webReady) Post("{\"trayAction\":\"copied\"}");
        } else if (id == "power") {
            if (webReady) Post("{\"trayAction\":\"power\"}");
            else Send("{\"cmd\":\"trayAction\",\"action\":\"power\"}");
        } else if (id == "tempPause" || id.StartsWith("tempPause:")) {
            int mins = 15;
            if (id.StartsWith("tempPause:")) int.TryParse(id.Substring(10), out mins);
            if (mins < 0 || mins > 240) mins = 15;
            if (webReady) Post("{\"trayAction\":\"tempPause\",\"minutes\":" + mins + "}");
            else Send("{\"cmd\":\"trayAction\",\"action\":\"tempPause\",\"minutes\":" + mins + "}");
        } else if (id == "cancelTempPause") {
            if (webReady) Post("{\"trayAction\":\"cancelTempPause\"}");
            else Send("{\"cmd\":\"trayAction\",\"action\":\"cancelTempPause\"}");
        } else if (id == "system") {
            if (webReady) Post("{\"trayAction\":\"system\"}");
            else Send("{\"cmd\":\"trayAction\",\"action\":\"system\"}");
        } else if (id == "tun") {
            if (webReady) Post("{\"trayAction\":\"tun\"}");
            else Send("{\"cmd\":\"trayAction\",\"action\":\"tun\"}");
        } else if (id == "fast") {
            if (webReady) Post("{\"trayAction\":\"pickFastest\"}");
            else Send("{\"cmd\":\"trayAction\",\"action\":\"pickFastest\"}");
        } else if (id.StartsWith("node:")) {
            int idx;
            if (int.TryParse(id.Substring(5), out idx) && idx >= 0) {
                if (webReady) Post("{\"trayAction\":\"selectNode\",\"index\":" + idx + "}");
                else Send("{\"cmd\":\"trayAction\",\"action\":\"selectNode\",\"index\":" + idx + "}");
            }
        } else if (id.StartsWith("pol:")) {
            string pol = id.Substring(4);
            if (webReady) Post("{\"trayAction\":\"policy\",\"value\":\"" + pol + "\"}");
            else Send("{\"cmd\":\"trayAction\",\"action\":\"policy\",\"value\":\"" + pol + "\"}");
        } else if (id == "quit") {
            Send("{\"cmd\":\"quit\"}");
            quitting = true;
            Close();
        }
    }

    void RegisterTray(bool allowFallbackRestore = true) {
        Icon chosen = trayState == "tun" ? iconTun : (trayState == "on" ? iconOn : iconOff);
        tray.size = Marshal.SizeOf(typeof(TrayData)); tray.hwnd = Handle; tray.id = 1; tray.flags = 7;
        tray.callback = 0x8001; tray.icon = (chosen ?? Icon).Handle;
        tray.tip = BuildTooltip();
        trayLive = Shell_NotifyIcon(0, ref tray);
        if (!trayLive) trayLive = Shell_NotifyIcon(1, ref tray);
        if (trayLive && trayRetryTimer != null) trayRetryTimer.Stop();
        if (!trayLive && !Visible && allowFallbackRestore && !silentStart) RestoreView();
        if (!trayLive && silentStart && !test && trayRetryTimer != null && trayRetryCount < 10) {
            trayRetryTimer.Start();
        }
        Post(trayLive ? "{\"tray\":true}" : "{\"tray\":false}");
    }

    protected override void WndProc(ref Message m) {
        if (m.Msg == 0x8001) {
            int ev = m.LParam.ToInt32();
            if (ev == 0x202 || ev == 0x203) { // WM_LBUTTONUP / WM_LBUTTONDBLCLK
                if (trayMenu != null && trayMenu.Visible) trayMenu.Dismiss();
                int now = Environment.TickCount;
                if (now - lastLeftClickTick > 180) {
                    lastLeftClickTick = now;
                    RestoreView();
                }
            } else if (ev == 0x205 || ev == 0x007B) { // WM_RBUTTONUP / WM_CONTEXTMENU
                if (trayMenu != null && !trayMenu.IsDisposed) {
                    if (trayMenu.Visible || Math.Abs(Environment.TickCount - trayMenu.LastDismissTick) < 220) {
                        trayMenu.Dismiss();
                    } else {
                        trayMenu.UpdateState(snap, lastTheme != 0);
                        trayMenu.ShowAt(Cursor.Position);
                    }
                }
            }
            return;
        }
        if (m.Msg == 0x0218 && !test) { // WM_POWERBROADCAST
            int wp = m.WParam.ToInt32();
            if (wp == 0x0007 || wp == 0x0012) { // PBT_APMRESUMESUSPEND / PBT_APMRESUMEAUTOMATIC
                ScheduleNetworkResume();
            }
        }
        if (taskbar != 0 && m.Msg == taskbar && !test) RegisterTray();
        base.WndProc(ref m);
    }

    string dir = Directory.GetCurrentDirectory();
    bool test, hostReady, webReady, webInitStarted, silentStart;
    Queue<string> pendingPosts = new Queue<string>();
    string lastStateLine;
    static int result = 3;
    static string cache;
    static void Send(string line) { Console.Out.WriteLine(line); Console.Out.Flush(); }
    protected override bool ShowWithoutActivation { get { return silentStart; } }
    [STAThread] static int Main(string[] args) {
        SetProcessDPIAware();
        Console.SetOut(new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false)));
        Console.SetIn(new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false)));
        Application.EnableVisualStyles();
        cache = Path.Combine(Environment.GetEnvironmentVariable("LOCALAPPDATA"), "HarborWing", "View");
        bool testing = false, silent = false;
        foreach (string a in args) {
            if (a == "--test") testing = true;
            else if (a == "--silent") silent = true;
        }
        Application.Run(new WingView(testing, silent && !testing));
        return result;
    }

    void RestoreView() {
        silentStart = false;
        ShowInTaskbar = true;
        if (Opacity < 1) Opacity = 1;
        Show();
        if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
        SetForegroundWindow(Handle);
        Activate();
        if (lastTheme >= 0) ApplyTitleBarTheme(lastTheme == 1, true);
        if (!webInitStarted) InitWebViewAsync();
        else if (webReady) view.Focus();
    }

    async void InitWebViewAsync() {
        if (webInitStarted || IsDisposed) return;
        webInitStarted = true;
        try {
            var env = await CoreWebView2Environment.CreateAsync(null, cache);
            await view.EnsureCoreWebView2Async(env);
            var core = view.CoreWebView2;
            core.Settings.AreDevToolsEnabled = false;
            core.Settings.AreDefaultContextMenusEnabled = false;
            core.Settings.AreHostObjectsAllowed = false;
            core.Settings.IsStatusBarEnabled = false;
            core.NewWindowRequested += (sender, ev) => ev.Handled = true;
            core.PermissionRequested += (sender, ev) => ev.State = CoreWebView2PermissionState.Deny;
            core.SetVirtualHostNameToFolderMapping("app.harborwing.invalid", Path.Combine(dir, "desktop"), CoreWebView2HostResourceAccessKind.Deny);
            core.SetVirtualHostNameToFolderMapping("assets.harborwing.invalid", Path.Combine(dir, "docs"), CoreWebView2HostResourceAccessKind.Allow);
            string url = "https://app.harborwing.invalid/home.html" + (test ? "?test" : "");
            core.NavigationStarting += (sender, ev) => { if (ev.Uri != url) ev.Cancel = true; };
            core.WebMessageReceived += async (sender, ev) => {
                if (ev.Source != url) return;
                string msg = ev.TryGetWebMessageAsString();
                if (msg == "ready" && !webReady) {
                    webReady = true; result = 0;
                    core.PostWebMessageAsJson(trayLive ? "{\"tray\":true}" : "{\"tray\":false}");
                    if (!hostReady) {
                        hostReady = true;
                        Send("{\"cmd\":\"ready\",\"tray\":" + (trayLive ? "true" : "false") + "}");
                        var thread = new Thread(Read); thread.IsBackground = true; thread.Start();
                    } else {
                        if (!string.IsNullOrEmpty(lastStateLine)) core.PostWebMessageAsJson(lastStateLine);
                        while (pendingPosts.Count > 0) core.PostWebMessageAsJson(pendingPosts.Dequeue());
                        Send("{\"cmd\":\"sync\"}");
                    }
                    if (Visible) view.Focus();
                } else if (msg == "night" || msg == "day") {
                    ApplyTitleBarTheme(msg == "night");
                } else if (msg == "status:on" || msg == "status:tun" || msg == "status:off") {
                    ApplyStatusIcon(msg.Substring(7));
                } else if (msg.StartsWith("trayState:")) {
                    UpdateTrayState(msg.Substring(10));
                } else if (msg == "floatBar:on" && !test) {
                    if (floatBar == null || floatBar.IsDisposed) {
                        floatBar = new FloatBarForm(
                            () => RestoreView(),
                            () => { if (floatBar != null && !floatBar.IsDisposed) { floatBar.Close(); floatBar = null; } Send("{\"cmd\":\"extensions\",\"floatBar\":false}"); }
                        );
                    }
                    floatBar.Show();
                } else if (msg == "floatBar:off") {
                    if (floatBar != null && !floatBar.IsDisposed) { floatBar.Close(); floatBar = null; }
                } else if (msg.StartsWith("floatStats:") && floatBar != null && !floatBar.IsDisposed) {
                    try {
                        var fd = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(msg.Substring(11));
                        if (fd != null) {
                            floatBar.UpdateMetrics(
                                ReadBool(fd, "running", false), ReadStr(fd, "mode", "off"),
                                ReadStr(fd, "down", "0 B/s"), ReadStr(fd, "up", "0 B/s"),
                                ReadInt(fd, "delay", -1), ReadBool(fd, "night", lastTheme != 0)
                            );
                        }
                    } catch { }
                } else if (msg == "restore") {
                    RestoreView();
                } else if (msg == "minimize") { WindowState = FormWindowState.Minimized; }
                else if (msg == "hide") { if (trayLive) Hide(); else WindowState = FormWindowState.Minimized; }
                else if ((msg == "passed" || msg == "captureDark") && test) {
                    if (Directory.Exists(Path.Combine(dir, "build"))) {
                        using (var stream = File.Create(Path.Combine(dir, "build", msg == "passed" ? "dashboard.png" : "night.png"))) {
                            await core.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png, stream);
                        }
                    }
                    if (msg == "captureDark") { Post("{\"darkCaptured\":true}"); return; }
                    Send("{\"cmd\":\"passed\"}"); Close();
                } else if (msg.StartsWith("{") && !msg.Contains("\n") && msg.Length < 2400000) Send(msg);
            };
            core.ProcessFailed += (sender, ev) => { if (ev.ProcessFailedKind == CoreWebView2ProcessFailedKind.BrowserProcessExited) { result = 3; Close(); } };
            core.Navigate(url);
        } catch (Exception ex) { Send("{\"cmd\":\"viewError\",\"code\":" + ex.HResult + "}"); Close(); }
    }

    WingView(bool testing, bool silent) {
        test = testing;
        silentStart = silent;
        string birdPath = Path.Combine(dir, "docs", "harbor.png");
        if (File.Exists(birdPath)) {
            try { using (var fs = File.OpenRead(birdPath)) birdImg = Image.FromStream(fs); } catch { }
        }
        iconOn = BuildCircularStatusIcon(birdImg, Color.FromArgb(52, 211, 153), Color.FromArgb(16, 185, 129), Color.FromArgb(14, 116, 144), Color.FromArgb(5, 150, 105), true);
        iconTun = BuildCircularStatusIcon(birdImg, Color.FromArgb(56, 189, 248), Color.FromArgb(56, 189, 248), Color.FromArgb(29, 78, 216), Color.FromArgb(14, 165, 233), true);
        iconOff = BuildCircularStatusIcon(birdImg, Color.FromArgb(148, 163, 184), Color.FromArgb(100, 116, 139), Color.FromArgb(51, 65, 85), Color.FromArgb(30, 41, 59), false);

        Text = "HarborWing"; Icon = iconOff;
        StartPosition = FormStartPosition.CenterScreen;
        var area = Screen.PrimaryScreen.WorkingArea;
        MinimumSize = new Size(Math.Min(860, area.Width), Math.Min(600, area.Height));
        Size = new Size(Math.Min(1240, area.Width), Math.Min(820, area.Height));
        BackColor = Color.FromArgb(244, 247, 253);
        if (silentStart) {
            ShowInTaskbar = false;
            WindowState = FormWindowState.Minimized;
            Opacity = 0;
        }
        view.Dock = DockStyle.Fill;
        view.DefaultBackgroundColor = BackColor;
        Controls.Add(view);

        trayMenu = new TrayMenuForm(HandleTrayAction, birdImg);
        if (!test) {
            trayRetryTimer = new System.Windows.Forms.Timer() { Interval = 1500 };
            trayRetryTimer.Tick += (s, e) => {
                trayRetryCount++;
                if (trayLive || trayRetryCount > 10) {
                    trayRetryTimer.Stop();
                    return;
                }
                RegisterTray(false);
            };
            resumeTimer = new System.Windows.Forms.Timer() { Interval = 1800 };
            resumeTimer.Tick += (s, e) => {
                resumeTimer.Stop();
                if (webReady) Post("{\"trayAction\":\"networkResume\"}");
                else if (hostReady) Send("{\"cmd\":\"resume\"}");
            };
            netHandler = (s, e) => {
                try {
                    if (!IsDisposed && IsHandleCreated) BeginInvoke(new Action(ScheduleNetworkResume));
                } catch { }
            };
            try { NetworkChange.NetworkAddressChanged += netHandler; } catch { }
        }

        FormClosing += (s, e) => {
            if (!test && !quitting && trayLive && e.CloseReason == CloseReason.UserClosing) {
                e.Cancel = true;
                Hide();
            }
        };
        FormClosed += (s, e) => {
            if (netHandler != null) { try { NetworkChange.NetworkAddressChanged -= netHandler; } catch { } }
            if (resumeTimer != null) resumeTimer.Dispose();
            if (trayRetryTimer != null) trayRetryTimer.Dispose();
            if (trayLive) Shell_NotifyIcon(2, ref tray);
            if (restore != null) restore.Dispose();
            if (trayMenu != null) trayMenu.Dispose();
            if (floatBar != null && !floatBar.IsDisposed) floatBar.Dispose();
            if (iconOn != null) iconOn.Dispose();
            if (iconTun != null) iconTun.Dispose();
            if (iconOff != null) iconOff.Dispose();
            if (birdImg != null) birdImg.Dispose();
            view.Dispose();
        };
        Shown += (s, e) => {
            RegisterTray(!silentStart);
            if (!test) {
                restore = new EventWaitHandle(false, EventResetMode.AutoReset, "Local\\HarborWingRestore");
                var ticker = new System.Windows.Forms.Timer() { Interval = 500 };
                ticker.Tick += (a, z) => { if (restore.WaitOne(0)) RestoreView(); }; ticker.Start();
            }
            if (silentStart && !test) {
                // Headless silent boot: keep tray & backend core live immediately, defer WebView2 until window opens.
                Hide();
                WindowState = FormWindowState.Normal;
                ShowInTaskbar = true;
                Opacity = 1;
                silentStart = false;
                hostReady = true;
                result = 0;
                Send("{\"cmd\":\"ready\",\"tray\":" + (trayLive ? "true" : "false") + ",\"headless\":true}");
                var thread = new Thread(Read); thread.IsBackground = true; thread.Start();
            } else {
                InitWebViewAsync();
            }
        };
        var timer = new System.Windows.Forms.Timer() { Interval = 20000 };
        timer.Tick += (s, e) => { timer.Stop(); if (!hostReady) { result = 3; Close(); } }; timer.Start();
    }

    void Post(string line) {
        if (line == "restore") { RestoreView(); return; }
        if (line.Contains("\"event\": \"state\"") || line.Contains("\"event\":\"state\"")) {
            lastStateLine = line;
            if (!webReady) SyncHeadlessTrayFromState(line);
        }
        if (webReady && !IsDisposed) view.CoreWebView2.PostWebMessageAsJson(line);
    }

    void Read() {
        try {
            string data;
            while ((data = Console.ReadLine()) != null) {
                string line = data;
                BeginInvoke(new Action(() => Post(line)));
            }
            BeginInvoke(new Action(() => { quitting = true; Close(); }));
        } catch (Exception) { }
    }
}
