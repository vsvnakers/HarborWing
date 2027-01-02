using System;
using System.IO;
using System.IO.Compression;
using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
using System.Windows.Forms;

[assembly: AssemblyTitle("HarborWing")]
[assembly: AssemblyProduct("HarborWing")]
[assembly: AssemblyInformationalVersion("0.6.7-beta.1")]
[assembly: AssemblyVersion("0.6.7.0")]
class Launcher {
    static string ComputePayloadHash() {
        object[] meta = Assembly.GetExecutingAssembly().GetCustomAttributes(typeof(AssemblyMetadataAttribute), false);
        if (meta != null) {
            foreach (object obj in meta) {
                var attr = obj as AssemblyMetadataAttribute;
                if (attr != null && attr.Key == "PayloadHash" && !string.IsNullOrEmpty(attr.Value))
                    return attr.Value;
            }
        }
        using (var bytes = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload"))
        using (var sha = SHA256.Create()) {
            byte[] digest = sha.ComputeHash(bytes);
            char[] hex = new char[12];
            const string digits = "0123456789abcdef";
            for (int i = 0; i < 6; i++) {
                hex[i * 2] = digits[(digest[i] >> 4) & 0xF];
                hex[i * 2 + 1] = digits[digest[i] & 0xF];
            }
            return new string(hex);
        }
    }

    static int ExtractPayload(string targetDir) {
        Directory.CreateDirectory(targetDir);
        int count = 0;
        using (var bytes = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload"))
        using (var zip = new ZipArchive(bytes, ZipArchiveMode.Read)) {
            foreach (var entry in zip.Entries) {
                if (string.IsNullOrEmpty(entry.Name)) continue;
                string path = Path.GetFullPath(Path.Combine(targetDir, entry.FullName));
                if (!path.StartsWith(targetDir + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException();
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                entry.ExtractToFile(path, true);
                count++;
            }
        }
        return count;
    }

    static bool IsRuntimeInUse(string dir) {
        foreach (string name in new[] { "pythonw.exe", "WingView.exe", "harborwing-core.exe", "mihomo.exe" }) {
            string exe = Path.Combine(dir, name);
            if (!File.Exists(exe)) continue;
            try {
                using (var fs = new FileStream(exe, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) { }
            } catch (IOException) {
                return true;
            } catch (UnauthorizedAccessException) {
                return true;
            }
        }
        return false;
    }

    static void CleanupOldRuntimes(string runtimeRoot, string keepName) {
        try {
            if (!Directory.Exists(runtimeRoot)) return;
            foreach (string dir in Directory.GetDirectories(runtimeRoot)) {
                string name = Path.GetFileName(dir);
                if (string.Equals(name, keepName, StringComparison.OrdinalIgnoreCase)) continue;
                if (IsRuntimeInUse(dir)) continue;
                try { Directory.Delete(dir, true); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        } catch { }
    }

    static string PrepareRuntime(string hash, bool test) {
        if (test) {
            string tmp = Path.Combine(Path.GetTempPath(), "HarborWing-test-" + Guid.NewGuid().ToString("N"));
            ExtractPayload(tmp);
            return tmp;
        }
        string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrEmpty(localApp)) localApp = Path.GetTempPath();
        string runtimeRoot = Path.Combine(localApp, "HarborWing", "runtime");
        Directory.CreateDirectory(runtimeRoot);
        string folder = Path.Combine(runtimeRoot, hash);
        string marker = Path.Combine(folder, ".ready");
        string pythonExe = Path.Combine(folder, "pythonw.exe");
        bool owned = false;
        using (var mtx = new Mutex(false, "Local\\HarborWingUnpack_" + hash)) {
            try {
                try { owned = mtx.WaitOne(30000); }
                catch (AbandonedMutexException) { owned = true; }
                bool ready = File.Exists(marker) && File.Exists(pythonExe);
                if (ready) {
                    try {
                        string stamp = File.ReadAllText(marker).Trim();
                        if (!stamp.StartsWith(hash + ":", StringComparison.Ordinal)) ready = false;
                    } catch { ready = false; }
                }
                if (!ready) {
                    string stage = Path.Combine(runtimeRoot, hash + ".tmp-" + Guid.NewGuid().ToString("N"));
                    try {
                        int count = ExtractPayload(stage);
                        File.WriteAllText(Path.Combine(stage, ".ready"), hash + ":" + count);
                        if (Directory.Exists(folder)) {
                            try { Directory.Delete(folder, true); }
                            catch {
                                // Folder partially locked; refresh files directly in place
                                ExtractPayload(folder);
                                File.WriteAllText(marker, hash + ":" + count);
                                try { Directory.Delete(stage, true); } catch { }
                                CleanupOldRuntimes(runtimeRoot, hash);
                                return folder;
                            }
                        }
                        Directory.Move(stage, folder);
                    } finally {
                        if (Directory.Exists(stage)) {
                            try { Directory.Delete(stage, true); } catch { }
                        }
                    }
                }
            } finally {
                if (owned) {
                    try { mtx.ReleaseMutex(); } catch { }
                }
            }
        }
        CleanupOldRuntimes(runtimeRoot, hash);
        return folder;
    }

    static string AppVersion() {
        object[] attrs = Assembly.GetExecutingAssembly().GetCustomAttributes(typeof(AssemblyInformationalVersionAttribute), false);
        if (attrs != null && attrs.Length > 0) {
            return ((AssemblyInformationalVersionAttribute)attrs[0]).InformationalVersion;
        }
        return "0.6.7-beta.1";
    }

    [STAThread]
    static int Main(string[] args) {
        bool test = args.Length == 1 && args[0] == "--self-test";
        bool silent = false;
#if WEB
        bool web = true;
        foreach (string a in args) {
            if (a == "--silent") silent = true;
        }
#else
        bool web = false;
        foreach (string a in args) {
            if (a == "--silent") silent = true;
            else if (a == "--web") web = true;
        }
#endif
        if (test && args.Length == 1 && Environment.GetEnvironmentVariable("HARBORWING_TEST_MODE") != null &&
           Environment.GetEnvironmentVariable("HARBORWING_TEST_MODE") != (web ? "Web" : "Desktop")) return 4;
        string folder = null;
        try {
            string hash = ComputePayloadHash();
            folder = PrepareRuntime(hash, test);
            string pyArgs = test ? "-B smoke.py"
                : web ? "-B HarborWing.pyw --web"
                : (silent ? "-B HarborWing.pyw --silent" : "-B HarborWing.pyw");
            var info = new ProcessStartInfo(Path.Combine(folder, "pythonw.exe"), pyArgs);
            info.WorkingDirectory = folder;
            info.UseShellExecute = false;
            info.CreateNoWindow = true;
            info.EnvironmentVariables["TCL_LIBRARY"] = Path.Combine(folder, @"tcl\tcl8.6");
            info.EnvironmentVariables["TK_LIBRARY"] = Path.Combine(folder, @"tcl\tk8.6");
            info.EnvironmentVariables["HARBORWING_VERSION"] = AppVersion();
            info.EnvironmentVariables["HARBORWING_BUILD_HASH"] = hash;
            if (silent && !test) info.EnvironmentVariables["HARBORWING_SILENT_BOOT"] = "1";
            else info.EnvironmentVariables.Remove("HARBORWING_SILENT_BOOT");
            if (!test) {
                try {
                    string selfExe = Process.GetCurrentProcess().MainModule.FileName;
                    if (!string.IsNullOrEmpty(selfExe)) info.EnvironmentVariables["HARBORWING_LAUNCHER"] = selfExe;
                } catch { }
            }
            info.EnvironmentVariables.Remove("HARBORWING_RUST_ONLY");
            if (File.Exists(Path.Combine(folder, "rust-only.flag")))
                info.EnvironmentVariables.Remove("HARBORWING_CORE");
            else info.EnvironmentVariables["HARBORWING_CORE"] = Path.Combine(folder, "mihomo.exe");
            info.EnvironmentVariables.Remove("PYTHONHOME");
            info.EnvironmentVariables.Remove("PYTHONPATH");
            if (test) {
                info.EnvironmentVariables["LOCALAPPDATA"] = folder;
                info.EnvironmentVariables["PATH"] = Environment.SystemDirectory;
            }
            using (Process child = Process.Start(info)) {
                if (test) {
                    child.WaitForExit();
                    return child.ExitCode;
                }
                // Release the launcher EXE immediately once pythonw is alive so newer builds
                // can overwrite this EXE on disk without "file in use" locks.
                if (child.WaitForExit(400) && child.ExitCode != 0) {
                    if (!silent) MessageBox.Show("工作台未正常退出，请检查用户目录权限或运行 --self-test。", "HarborWing");
                    return child.ExitCode;
                }
                return 0;
            }
        } catch (Exception e) {
            if (!test && !silent) MessageBox.Show(e.Message, "HarborWing");
            return 2;
        } finally {
            if (test && !string.IsNullOrEmpty(folder)) {
                for (int attempt = 0; attempt < 8 && Directory.Exists(folder); attempt++) {
                    try { Directory.Delete(folder, true); break; }
                    catch (IOException) { } catch (UnauthorizedAccessException) { }
                    Thread.Sleep(250);
                }
            }
        }
    }
}
