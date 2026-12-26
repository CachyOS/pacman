self.description = "Highlight configured packages in the verbose package list"

for name in ["kernel", "kernel-headers", "dummy"]:
    self.addpkg2db("local", pmpkg(name, "1.0-1"))
    self.addpkg2db("sync", pmpkg(name, "1.0-2"))

self.option["VerbosePkgLists"] = [None]
self.option["HighlightPkg"] = ["kernel dumm*"]
self.args = "-Su --color always"

self.addrule("PACMAN_RETCODE=0")
self.addrule("PACMAN_OUTPUT=\\x1b\\[1;33msync/kernel\\x1b\\[0m")
self.addrule("PACMAN_OUTPUT=\\x1b\\[1;33msync/dummy\\x1b\\[0m")
self.addrule("PACMAN_OUTPUT=sync/\\x1b\\[0;1mkernel-headers\\x1b\\[0m")
