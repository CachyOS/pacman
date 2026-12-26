self.description = "Highlight version changes in the verbose package list"

lp1 = pmpkg("dummy", "1.0.8-1")
self.addpkg2db("local", lp1)
lp2 = pmpkg("release", "1.0-1")
self.addpkg2db("local", lp2)

p1 = pmpkg("dummy", "1.0.10-1.1")
self.addpkg2db("sync", p1)
p2 = pmpkg("release", "1.0-1.1")
self.addpkg2db("sync", p2)
p3 = pmpkg("newpkg", "2.0-1")
self.addpkg2db("sync", p3)

self.option["VerbosePkgLists"] = [None]
self.args = "-S --color always dummy release newpkg"

nocolor = r"\x1b\[0m"
old = r"\x1b\[1;31m"
new = r"\x1b\[1;32m"

self.addrule("PACMAN_RETCODE=0")
self.addrule("PACMAN_OUTPUT=1\\.0\\.%s8-1%s +1\\.0\\.%s10-1\\.1%s" % (old, nocolor, new, nocolor))
self.addrule("PACMAN_OUTPUT=1\\.0-%s1%s +1\\.0-%s1\\.1%s" % (old, nocolor, new, nocolor))
self.addrule("PACMAN_OUTPUT=newpkg%s +2\\.0-1 " % nocolor)
