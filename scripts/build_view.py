"""Compile the native Windows view from the pinned Microsoft SDK."""
from pathlib import Path
import hashlib,os,subprocess,zipfile

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/"build"/"view"
SDK="1.0.3537.50"
SHA="5ea526bbd728adda0da4d31219267e96460494a427e4894c4e09d9f320f4b9aa"

def build():
    OUT.mkdir(parents=True,exist_ok=True)
    path=OUT.parent/"webview.zip"
    if not path.exists():
        subprocess.run(["curl.exe","-fsSL","--retry","2","--max-time","150",
          f"https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/{SDK}/microsoft.web.webview2.{SDK}.nupkg","-o",str(path)],check=True)
    if hashlib.sha256(path.read_bytes()).hexdigest()!=SHA: raise ValueError("WebView2 SDK digest mismatch")
    refs=["Microsoft.Web.WebView2."+name+".dll" for name in ("Core","WinForms")]
    with zipfile.ZipFile(path) as sdk:
        for name in ["lib/net462/"+x for x in refs]+["runtimes/win-x64/native/WebView2Loader.dll","LICENSE.txt"]:
            dest="WebView2-LICENSE.txt" if name=="LICENSE.txt" else Path(name).name
            (OUT/dest).write_bytes(sdk.read(name))
    compiler=Path(os.environ["WINDIR"])/"Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    subprocess.run([str(compiler),"/target:winexe","/nologo","/platform:x64","/codepage:65001",
                    "/win32icon:"+str(ROOT/"native/windows/HarborWing.ico"),"/out:WingView.exe",
                    *["/r:"+x for x in refs+["System.Windows.Forms.dll","System.Drawing.dll","System.Web.Extensions.dll"]],
                    str(ROOT/"native/windows/WingView.cs")],cwd=OUT,check=True)
    return [OUT/f for f in refs+["WebView2Loader.dll","WingView.exe","WebView2-LICENSE.txt"]]

if __name__=="__main__": build()
