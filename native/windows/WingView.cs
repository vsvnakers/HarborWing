using System;
using System.IO;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using System.Runtime.InteropServices;
using Microsoft.Web.WebView2.WinForms;
using Microsoft.Web.WebView2.Core;

class WingView : Form {
    [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] static extern bool DestroyIcon(IntPtr hIcon);
    [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr hWnd,IntPtr hAfter,int x,int y,int cx,int cy,uint flags);
    [DllImport("user32.dll")] static extern bool RedrawWindow(IntPtr hWnd,IntPtr rect,IntPtr hrgn,uint flags);
    [DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr hWnd,int msg,IntPtr wParam,IntPtr lParam);
    [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr handle,int key,ref int value,int size);
    WebView2 view=new WebView2();
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct TrayData {
        public int size;
        public IntPtr hwnd;
        public uint id,flags,callback;
        public IntPtr icon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst=128)] public string tip;
        public uint state,mask;
        [MarshalAs(UnmanagedType.ByValTStr,SizeConst=256)] public string info;
        public uint version;
        [MarshalAs(UnmanagedType.ByValTStr,SizeConst=64)] public string title;
        public uint infoFlags;
        public Guid guid;
        public IntPtr balloon;
    }
    [DllImport("shell32.dll",CharSet=CharSet.Unicode)] static extern bool Shell_NotifyIcon(uint action,ref TrayData data);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int RegisterWindowMessage(string name);
    TrayData tray;
    int taskbar=RegisterWindowMessage("TaskbarCreated");
    ContextMenuStrip menu=new ContextMenuStrip();
    bool trayLive, quitting;
    EventWaitHandle restore;
    Icon iconOn, iconTun, iconOff;
    string trayState="off";
    int lastTheme=-1;
    void ApplyTitleBarTheme(bool night, bool force=false){
        int dark=night?1:0;
        if(!force && lastTheme==dark)return;
        lastTheme=dark;
        if(DwmSetWindowAttribute(Handle,20,ref dark,4)!=0)
            DwmSetWindowAttribute(Handle,19,ref dark,4);
        int capColor=night?0x0026160d:0x00fdfaf8;
        int txtColor=night?0x00f9f5f1:0x002a170f;
        DwmSetWindowAttribute(Handle,35,ref capColor,4);
        DwmSetWindowAttribute(Handle,36,ref txtColor,4);
        BackColor=night?Color.FromArgb(10,17,31):Color.FromArgb(243,246,250);
        try{view.DefaultBackgroundColor=BackColor;}catch{}
        if(Visible){
            SetWindowPos(Handle,IntPtr.Zero,0,0,0,0,0x0037);
            RedrawWindow(Handle,IntPtr.Zero,IntPtr.Zero,0x0585);
            if(Form.ActiveForm==this){
                SendMessage(Handle,0x0086,IntPtr.Zero,IntPtr.Zero);
                SendMessage(Handle,0x0086,new IntPtr(1),IntPtr.Zero);
            }
        }
    }
    static Icon BuildCircularStatusIcon(Image bird, Color ring, Color dotColor, Color fillTop, Color fillBot, bool active){
        const int S=64;
        using(var bmp=new Bitmap(S,S)){
            using(var g=Graphics.FromImage(bmp)){
                g.SmoothingMode=SmoothingMode.AntiAlias;
                g.InterpolationMode=InterpolationMode.HighQualityBicubic;
                g.PixelOffsetMode=PixelOffsetMode.HighQuality;
                g.Clear(Color.Transparent);
                if(bird!=null){
                    // Outer status ring matching the in-app circular brand orb
                    using(var pen=new Pen(ring,active?4.6f:3.4f)){
                        g.DrawEllipse(pen,3.5f,3.5f,S-7f,S-7f);
                    }
                    // Circular clipped HarborWing bird emblem in the center
                    var inner=new RectangleF(7f,7f,S-14f,S-14f);
                    var state=g.Save();
                    using(var clip=new GraphicsPath()){
                        clip.AddEllipse(inner);
                        g.SetClip(clip);
                        g.DrawImage(bird,inner);
                        if(!active){
                            using(var dim=new SolidBrush(Color.FromArgb(115,15,23,42))){
                                g.FillEllipse(dim,inner);
                            }
                        }
                    }
                    g.Restore(state);
                }else{
                    using(var bg=new LinearGradientBrush(new Rectangle(4,4,S-8,S-8),fillTop,fillBot,LinearGradientMode.ForwardDiagonal)){
                        g.FillEllipse(bg,4,4,S-8,S-8);
                    }
                    using(var pen=new Pen(ring,active?4.6f:3.6f)){
                        g.DrawEllipse(pen,5f,5f,S-10f,S-10f);
                    }
                    using(var p=new Pen(active?Color.White:Color.FromArgb(205,216,230),4.6f)){
                        p.StartCap=LineCap.Round; p.EndCap=LineCap.Round;
                        g.DrawArc(p,19f,19f,26f,26f,-55f,290f);
                        g.DrawLine(p,32f,15f,32f,30f);
                    }
                }
                // Bottom-right status indicator dot
                var dotRect=new RectangleF(S-20f,S-20f,15f,15f);
                using(var rim=new SolidBrush(Color.FromArgb(10,22,40))){
                    g.FillEllipse(rim,dotRect.X-2.5f,dotRect.Y-2.5f,dotRect.Width+5f,dotRect.Height+5f);
                }
                using(var dot=new SolidBrush(dotColor)){
                    g.FillEllipse(dot,dotRect);
                }
            }
            IntPtr h=bmp.GetHicon();
            try{return (Icon)Icon.FromHandle(h).Clone();}
            finally{DestroyIcon(h);}
        }
    }
    void ApplyStatusIcon(string st){
        trayState=st;
        Icon chosen=st=="tun"?iconTun:(st=="on"?iconOn:iconOff);
        if(chosen==null)return;
        Icon=chosen;
        if(trayLive){
            tray.icon=chosen.Handle;
            tray.tip=st=="tun"?"HarborWing · TUN 运行中":(st=="on"?"HarborWing · 代理运行中":"HarborWing · 已停止");
            Shell_NotifyIcon(1,ref tray);
        }
    }
    void RegisterTray(){
        Icon chosen=trayState=="tun"?iconTun:(trayState=="on"?iconOn:iconOff);
        tray.size=Marshal.SizeOf(typeof(TrayData));tray.hwnd=Handle;tray.id=1;tray.flags=7;
        tray.callback=0x8001;tray.icon=(chosen??Icon).Handle;
        tray.tip=trayState=="on"?"HarborWing · 代理运行中":"HarborWing · 双击打开，右键菜单";
        trayLive=Shell_NotifyIcon(0,ref tray);
        if(!trayLive && !Visible)RestoreView();
        Post(trayLive?"{\"tray\":true}":"{\"tray\":false}");
    }
    protected override void WndProc(ref Message m){
        if(m.Msg==0x8001){
            if(m.LParam.ToInt32()==0x203)RestoreView();
            if(m.LParam.ToInt32()==0x205)menu.Show(Cursor.Position);
            return;
        }
        if(taskbar!=0 && m.Msg==taskbar && !test)RegisterTray();
        base.WndProc(ref m);
    }
    string dir=Directory.GetCurrentDirectory();
    bool test,ready;
    static int result=3;
    static string cache;
    static void Send(string line){Console.Out.WriteLine(line); Console.Out.Flush();}
    [STAThread] static int Main(string[] args){
        SetProcessDPIAware();
        Console.SetOut(new StreamWriter(Console.OpenStandardOutput(),new UTF8Encoding(false)));
        Console.SetIn(new StreamReader(Console.OpenStandardInput(),new UTF8Encoding(false)));
        Application.EnableVisualStyles();
        cache=Path.Combine(Environment.GetEnvironmentVariable("LOCALAPPDATA"),"HarborWing","View");
        Application.Run(new WingView(args.Length>0 && args[0]=="--test"));
        return result;
    }
    void RestoreView(){
        Show(); if(WindowState==FormWindowState.Minimized)WindowState=FormWindowState.Normal;
        Activate();
        if(lastTheme>=0)ApplyTitleBarTheme(lastTheme==1,true);
        view.Focus();
    }
    WingView(bool testing){
        test=testing;
        Image bird=null;
        string birdPath=Path.Combine(dir,"docs","harbor.png");
        if(File.Exists(birdPath)){
            try{using(var fs=File.OpenRead(birdPath))bird=Image.FromStream(fs);}catch{}
        }
        try{
            iconOn=BuildCircularStatusIcon(bird,Color.FromArgb(52,211,153),Color.FromArgb(16,185,129),Color.FromArgb(14,116,144),Color.FromArgb(5,150,105),true);
            iconTun=BuildCircularStatusIcon(bird,Color.FromArgb(56,189,248),Color.FromArgb(56,189,248),Color.FromArgb(29,78,216),Color.FromArgb(14,165,233),true);
            iconOff=BuildCircularStatusIcon(bird,Color.FromArgb(148,163,184),Color.FromArgb(100,116,139),Color.FromArgb(51,65,85),Color.FromArgb(30,41,59),false);
        }finally{if(bird!=null)bird.Dispose();}
        Text="HarborWing"; Icon=iconOff;
        StartPosition=FormStartPosition.CenterScreen;
        var area=Screen.PrimaryScreen.WorkingArea;
        MinimumSize=new Size(Math.Min(860,area.Width),Math.Min(600,area.Height));
        Size=new Size(Math.Min(1240,area.Width),Math.Min(820,area.Height));
        BackColor=Color.FromArgb(244,247,253);
        view.Dock=DockStyle.Fill;
        view.DefaultBackgroundColor=BackColor;
        Controls.Add(view);

        menu.Items.Add("打开工作台",null,(s,e)=>RestoreView());
        menu.Items.Add("流量与进程",null,(s,e)=>{RestoreView();Post("{\"page\":\"connections\"}");});
        menu.Items.Add("启动 / 停止",null,(s,e)=>{RestoreView();Post("{\"trigger\":\"toggle\"}");});
        menu.Items.Add("退出 HarborWing",null,(s,e)=>{quitting=true;Close();});
        FormClosing+=(s,e)=>{
            if(!test && !quitting && trayLive && e.CloseReason==CloseReason.UserClosing){
                e.Cancel=true;
                Hide();
            }
        };
        FormClosed+=(s,e)=>{
            if(trayLive)Shell_NotifyIcon(2,ref tray);
            if(restore!=null)restore.Dispose();
            if(iconOn!=null)iconOn.Dispose();
            if(iconTun!=null)iconTun.Dispose();
            if(iconOff!=null)iconOff.Dispose();
            menu.Dispose();view.Dispose();
        };
        Shown+=async(s,e)=>{
            try {
                RegisterTray();
                if(!test){
                    restore=new EventWaitHandle(false,EventResetMode.AutoReset,"Local\\HarborWingRestore");
                    var ticker=new System.Windows.Forms.Timer(){Interval=500};
                    ticker.Tick+=(a,z)=>{if(restore.WaitOne(0))RestoreView();};ticker.Start();
                }
                var env=await CoreWebView2Environment.CreateAsync(null,cache);
                await view.EnsureCoreWebView2Async(env);
                var core=view.CoreWebView2;
                core.Settings.AreDevToolsEnabled=false;
                core.Settings.AreDefaultContextMenusEnabled=false;
                core.Settings.AreHostObjectsAllowed=false;
                core.Settings.IsStatusBarEnabled=false;
                core.NewWindowRequested+=(sender,ev)=>ev.Handled=true;
                core.PermissionRequested+=(sender,ev)=>ev.State=CoreWebView2PermissionState.Deny;
                core.SetVirtualHostNameToFolderMapping("app.harborwing.invalid",Path.Combine(dir,"desktop"),CoreWebView2HostResourceAccessKind.Deny);
                core.SetVirtualHostNameToFolderMapping("assets.harborwing.invalid",Path.Combine(dir,"docs"),CoreWebView2HostResourceAccessKind.Allow);
                string url="https://app.harborwing.invalid/home.html"+(test?"?test":"");
                core.NavigationStarting+=(sender,ev)=>{if(ev.Uri!=url)ev.Cancel=true;};
                core.WebMessageReceived+=async(sender,ev)=>{
                    if(ev.Source!=url)return;
                    string msg=ev.TryGetWebMessageAsString();
                    if(msg=="ready"&&!ready){
                        ready=true; result=0;Post(trayLive?"{\"tray\":true}":"{\"tray\":false}");Send("{\"cmd\":\"ready\",\"tray\":"+(trayLive?"true":"false")+"}");
                        var thread=new Thread(Read);thread.IsBackground=true;thread.Start();
                    }else if(msg=="night"||msg=="day"){
                        ApplyTitleBarTheme(msg=="night");
                    }else if(msg=="status:on"||msg=="status:tun"||msg=="status:off"){
                        ApplyStatusIcon(msg.Substring(7));
                    }else if(msg=="minimize"){WindowState=FormWindowState.Minimized;}
                    else if(msg=="hide"){if(trayLive)Hide();else WindowState=FormWindowState.Minimized;}
                    else if((msg=="passed"||msg=="captureDark") && test){
                        if(Directory.Exists(Path.Combine(dir,"build"))){
                            using(var stream=File.Create(Path.Combine(dir,"build",msg=="passed"?"dashboard.png":"night.png"))){
                                await core.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png,stream);
                            }
                        }
                        if(msg=="captureDark"){Post("{\"darkCaptured\":true}");return;}
                        Send("{\"cmd\":\"passed\"}");Close();}
                    else if(msg.StartsWith("{") && !msg.Contains("\n") && msg.Length<2400000)Send(msg);
                };
                core.ProcessFailed+=(sender,ev)=>{if(ev.ProcessFailedKind==CoreWebView2ProcessFailedKind.BrowserProcessExited){result=3;Close();}};
                core.Navigate(url);
            }catch(Exception ex){Send("{\"cmd\":\"viewError\",\"code\":"+ex.HResult+"}");Close();}
        };
        var timer=new System.Windows.Forms.Timer(){Interval=20000};
        timer.Tick+=(s,e)=>{timer.Stop();if(!ready){result=3;Close();}};timer.Start();
    }
    void Post(string line){
        if(line=="restore"){RestoreView();return;}
        if(ready && !IsDisposed)view.CoreWebView2.PostWebMessageAsJson(line);
    }
    void Read(){
        try{
            string data;
            while((data=Console.ReadLine())!=null){
                string line=data;
                BeginInvoke(new Action(()=>Post(line)));
            }
            BeginInvoke(new Action(()=>{quitting=true;Close();}));
        }catch(Exception){}
    }
}
