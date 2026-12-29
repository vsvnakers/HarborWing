from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED

# Only allow public static assets. Never include profiles, logs or executables.
ROOT=Path(__file__).resolve().parents[1]
FILES=(".nojekyll","mobile.html","mobile.js","theme.js","index.html","lab.html","lab.js","harbor.png","dashboard.png","night.png")

if __name__=="__main__":
    out=ROOT/"dist"/"HarborWing-Web.zip"
    out.parent.mkdir(exist_ok=True)
    with ZipFile(out,"w",compression=ZIP_DEFLATED) as package:
        for name in FILES:
            package.write(ROOT/"docs"/name,name)
    with ZipFile(out) as package:
        assert package.testzip() is None
        assert set(package.namelist())==set(FILES)
    print(out)
