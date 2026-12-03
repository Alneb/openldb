#!/bin/sh
# Build ldb's blues action provider.
#
# blues.jar keeps everything outside the `blues` package as `.class.gz`
# resources -- the sandbox loader inflates them at run time -- so javac cannot
# compile against the jar alone. This extracts them into java/target/classpath
# once, then compiles java/ldb/*.java into java/target/classes.
#
#   LDB_BLUES_JAR=/path/to/blues.jar java/build.sh
#
# Nothing here is copied from MakeMKV: the classpath is only used to COMPILE
# against, and the jar is GPLv2 with its own sources inside it.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
jar="${LDB_BLUES_JAR:-}"
if [ -z "$jar" ]; then
    for c in "$HOME"/.local/share/flatpak/app/com.makemkv.MakeMKV/x86_64/*/*/files/share/MakeMKV/blues.jar \
             /usr/share/MakeMKV/blues.jar; do
        [ -f "$c" ] && jar="$c" && break
    done
fi
[ -n "$jar" ] || { echo "no blues.jar found; set LDB_BLUES_JAR" >&2; exit 1; }
echo "[build] jar        $jar"

cp_dir="$here/target/classpath"
out_dir="$here/target/classes"
mkdir -p "$cp_dir" "$out_dir"

if [ ! -d "$cp_dir/org" ]; then
    echo "[build] extracting the jar's .class.gz resources -- javac cannot read them compressed"
    python3 - "$jar" "$cp_dir" <<'PY'
import sys, zipfile, gzip, os
jar, out = sys.argv[1], sys.argv[2]
z = zipfile.ZipFile(jar)
n = 0
for name in z.namelist():
    if not name.endswith('.class.gz'):
        continue
    path = os.path.join(out, name[:-3])
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as f:
        f.write(gzip.decompress(z.read(name)))
    n += 1
print(f"[build] extracted {n} classes")
PY
fi

echo "[build] compiling  java/ldb/*.java  (--release 8: the JVM is whatever the operator has)"
javac -nowarn --release 8 -cp "$jar:$cp_dir" -d "$out_dir" "$here"/ldb/*.java
echo "[build] classes in $out_dir"
