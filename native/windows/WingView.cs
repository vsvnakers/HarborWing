using System;
using System.IO;
using System.Drawing;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using System.Runtime.InteropServices;
using Microsoft.Web.WebView2.WinForms;
using Microsoft.Web.WebView2.Core;

class WingView : Form {
    [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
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
    bool trayLive;
    EventWaitHandle restore;
    void RegisterTray(){
        tray.size=Marshal.SizeOf(typeof(TrayData));tray.hwnd=Handle;tray.id=1;tray.flags=7;
        tray.callback=0x8001;tray.icon=Icon.Handle;tray.tip="HarborWing · 双击打开，右键菜单";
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
        Activate(); view.Focus();
    }
    WingView(bool testing){
        test=testing;
        Text="HarborWing"; Icon=new Icon(Path.Combine(dir,"native/windows/HarborWing.ico"));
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
        menu.Items.Add("退出 HarborWing",null,(s,e)=>Close());
        FormClosed+=(s,e)=>{
            if(trayLive)Shell_NotifyIcon(2,ref tray);
            if(restore!=null)restore.Dispose();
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
                        int dark=msg=="night"?1:0;
                        DwmSetWindowAttribute(Handle,20,ref dark,4);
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
            BeginInvoke(new Action(Close));
        }catch(Exception){}
    }
}
