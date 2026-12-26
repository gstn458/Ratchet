package main

import "os/exec"

func f() {
	exec.Command("openssl", "genrsa", "-out", path, "2048").Run()                // expect: RSA-2048
	exec.CommandContext(ctx, "ssh-keygen", "-t", "rsa", "-b", "3072").Run()      // expect: RSA-3072
	exec.Command("git", "commit", "-m", "openssl genrsa 1024")
	fmt.Println("openssl genrsa 1024")
}
