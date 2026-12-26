self.description = "Highlight configured packages in the short package list"

for name in ["kernel", "kernel-headers", "dummy"]:
    self.addpkg2db("local", pmpkg(name, "1.0-1"))
    self.addpkg2db("sync", pmpkg(name, "1.0-2"))

self.option["HighlightPkg"] = ["kernel dumm*"]
self.args = "-Su --color always"

self.addrule("PACMAN_RETCODE=0")
self.addrule("PACMAN_OUTPUT=\\x1b\\[1;33mkernel\\x1b\\[0m")
self.addrule("PACMAN_OUTPUT=\\x1b\\[1;33mdummy\\x1b\\[0m")
self.addrule("!PACMAN_OUTPUT=\\x1b\\[1;33mkernel-headers")
