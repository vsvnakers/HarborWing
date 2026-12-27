using System;
using System.IO;
using System.IO.Compression;
using System.Diagnostics;
using System.Reflection;
using System.Windows.Forms;

[assembly: AssemblyTitle("HarborWing")]
[assembly: AssemblyProduct("HarborWing")]
[assembly: AssemblyInformationalVersion("0.6.0-beta.1")]
[assembly: AssemblyVersion("0.6.0.0")]
class Launcher {
    [STAThread]
    static int Main(string[] args) {
        bool test = args.Length==1 && args[0]=="--self-test";
#if WEB
        bool web = true;
#else
        bool web = args.Length==1 && args[0]=="--web";
#endif
        if(test && args.Length==1 && Environment.GetEnvironmentVariable("HARBORWING_TEST_MODE")!=null &&
           Environment.GetEnvironmentVariable("HARBORWING_TEST_MODE")!=(web?"Web":"Desktop")) return 4;
        string folder = Path.Combine(Path.GetTempPath(), "HarborWing-"+Guid.NewGuid().ToString("N"));
        try {
            Directory.CreateDirectory(folder);
            using(var bytes = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload"))
            using(var zip = new ZipArchive(bytes,ZipArchiveMode.Read)){
                foreach(var entry in zip.Entries){
                    string path=Path.GetFullPath(Path.Combine(folder,entry.FullName));
                    if(!path.StartsWith(folder+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException();
                    Directory.CreateDirectory(Path.GetDirectoryName(path));
                    entry.ExtractToFile(path);
                }
            }
            var info=new ProcessStartInfo(Path.Combine(folder,"pythonw.exe"),test?"-B smoke.py":web?"-B HarborWing.pyw --web":"-B HarborWing.pyw");
            info.WorkingDirectory=folder;
            info.UseShellExecute=false;
            info.CreateNoWindow=true;
            info.EnvironmentVariables["TCL_LIBRARY"]=Path.Combine(folder,@"tcl\tcl8.6");
            info.EnvironmentVariables["TK_LIBRARY"]=Path.Combine(folder,@"tcl\tk8.6");
            info.EnvironmentVariables.Remove("HARBORWING_RUST_ONLY");
            if(File.Exists(Path.Combine(folder,"rust-only.flag")))
                info.EnvironmentVariables.Remove("HARBORWING_CORE");
            else info.EnvironmentVariables["HARBORWING_CORE"]=Path.Combine(folder,"mihomo.exe");
            info.EnvironmentVariables.Remove("PYTHONHOME");
            info.EnvironmentVariables.Remove("PYTHONPATH");
            if(test) {
                info.EnvironmentVariables["LOCALAPPDATA"]=folder;
                info.EnvironmentVariables["PATH"]=Environment.SystemDirectory;
            }
            using(Process child=Process.Start(info)){
                child.WaitForExit();
                if(child.ExitCode!=0 && !test) MessageBox.Show("工作台未正常退出，请检查用户目录权限或运行 --self-test。","HarborWing");
                return child.ExitCode;
            }
        } catch(Exception e) {
            if(!test) MessageBox.Show(e.Message,"HarborWing");
            return 2;
        } finally {
            for(int attempt=0; attempt<8 && Directory.Exists(folder); attempt++){
                try { Directory.Delete(folder,true); break; }
                catch(IOException){} catch(UnauthorizedAccessException){}
                System.Threading.Thread.Sleep(250);
            }
        }
    }
}
