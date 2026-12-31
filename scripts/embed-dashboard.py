"""Embed a tightly allowlisted Vite production build. Linux build-time only."""
import hashlib
import os
import re
import stat
import sys
from html.parser import HTMLParser
from pathlib import PurePosixPath

root, output = sys.argv[1:]
if not root.startswith("/") or ".." in PurePosixPath(root).parts:
    raise SystemExit("absolute trusted build directory required")

# Walk every component without following symlinks.
fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
try:
    for part in PurePosixPath(root).parts[1:]:
        nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        os.close(fd)
        fd = nxt
    def read_file(parent, name, maximum):
        f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            st = os.fstat(f)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not 0 < st.st_size <= maximum:
                raise ValueError("invalid asset file")
            with os.fdopen(os.dup(f), "rb") as stream:
                data = stream.read(maximum + 1)
            if len(data) != st.st_size:
                raise ValueError("asset changed during read")
            return data
        finally:
            os.close(f)
    files = {"/": ("text/html; charset=utf-8", read_file(fd, "index.html", 32768))}
    if set(os.listdir(fd)) != {"index.html", "assets"}:
        raise ValueError("unexpected build entries")
    assets = os.open("assets", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
    try:
        names = sorted(os.listdir(assets))
        if len(names) != 2 or {name.rsplit(".", 1)[-1] for name in names} != {"js", "css"}:
            raise ValueError("expected one JS and one CSS bundle")
        for name in names:
            if not re.fullmatch(r"index-[A-Za-z0-9_-]+\.(js|css)", name):
                raise ValueError("unexpected asset name")
            mime = "text/javascript; charset=utf-8" if name.endswith(".js") else "text/css; charset=utf-8"
            files["/assets/" + name] = (mime, read_file(assets, name, 1048576))
    finally:
        os.close(assets)
finally:
    os.close(fd)

class Index(HTMLParser):
    def __init__(self):
        super().__init__()
        self.references = set()
    def handle_starttag(self, tag, attrs):
        if tag not in {"html", "head", "meta", "title", "body", "div", "script", "link"}:
            raise ValueError("unexpected index tag")
        a = dict(attrs)
        if len(a) != len(attrs) or any(k.startswith("on") or k == "style" for k in a):
            raise ValueError("unsafe index attributes")
        allowed = {"html": {"lang"}, "head": set(), "meta": {"charset", "name", "content"},
                   "title": set(), "body": set(), "div": {"id"},
                   "script": {"type", "crossorigin", "src"}, "link": {"rel", "crossorigin", "href"}}
        if not set(a).issubset(allowed[tag]):
            raise ValueError("unexpected index attributes")
        if tag in {"script", "link"}:
            ref = a.get("src") if tag == "script" else a.get("href")
            if ref not in files or ref == "/":
                raise ValueError("unknown index reference")
            if tag == "script" and (a.get("type") != "module" or not ref.endswith(".js")):
                raise ValueError("unexpected script")
            if tag == "link" and (a.get("rel") != "stylesheet" or not ref.endswith(".css")):
                raise ValueError("unexpected link")
            self.references.add(ref)
        elif "src" in a or "href" in a:
            raise ValueError("unexpected external reference")
    def handle_data(self, data):
        if data.strip() and not self.in_title:
            raise ValueError("unexpected inline content")
    in_title = False
    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False

parser = Index()
# Track title text without allowing inline script or style content.
original_start = parser.handle_starttag
def start(tag, attrs):
    original_start(tag, attrs)
    if tag == "title":
        parser.in_title = True
parser.handle_starttag = start
parser.feed(files["/"][1].decode("utf-8"))
if parser.references != set(files) - {"/"}:
    raise ValueError("incomplete asset references")
with open(output, "w", encoding="ascii") as out:
    out.write("#pragma once\n#include <cstddef>\n#include <string_view>\nnamespace dashboard_assets {\n")
    for i, (path, (_, data)) in enumerate(files.items()):
        out.write("// " + path + " sha256 " + hashlib.sha256(data).hexdigest() + "\n")
        out.write("inline constexpr unsigned char data" + str(i) + "[] = {")
        out.write(",".join(str(b) for b in data))
        out.write("};\n")
    out.write("struct Asset { std::string_view path, mime; const unsigned char* data; std::size_t size; };\n")
    out.write("inline constexpr Asset all[] = {\n")
    for i, (path, (mime, _)) in enumerate(files.items()):
        out.write('{"' + path + '","' + mime + '",data' + str(i) + ',sizeof(data' + str(i) + ')},\n')
    out.write("};\n}\n")
