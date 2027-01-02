self.description = "escape package filenames on the first mirror and on retry"
self.require_capability("curl")

pkg = self.addpkg2db("sync", pmpkg("pkg", "1.0+r1+gabc-1"))
other = self.addpkg2db("sync", pmpkg("libc++"))

first = self.add_simple_http_server({
    "/pool+one/" + pkg.filename().replace("+", "%2B"): pkg.makepkg_bytes(),
})
second = self.add_simple_http_server({
    "/pool%2Btwo/" + other.filename().replace("+", "%2B"): other.makepkg_bytes(),
})
self.db["sync"].option["Server"] = [first + "/pool+one", second + "/pool%2Btwo"]
self.db["sync"].syncdir = False
self.cachepkgs = False

self.args = "-Sw pkg libc++"

self.addrule("PACMAN_RETCODE=0")
self.addrule("CACHE_FEXISTS=" + pkg.filename())
self.addrule("CACHE_FEXISTS=" + other.filename())
