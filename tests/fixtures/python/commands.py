import os
import subprocess

BITS = 3072
subprocess.run(["openssl", "genrsa", "-out", path, BITS], check=True)  # expect: RSA-3072
subprocess.check_call(("/usr/bin/ssh-keygen", "-t", "ed25519"))  # expect: Ed25519
os.system("cd /tmp && openssl dhparam 2048")  # expect: DH-2048
subprocess.Popen(["sh", "-c", "openssl md5 x"])  # expect: MD5
subprocess.run(["openssl", "genrsa", size])  # expect: RSA
subprocess.run(["openssl", "version"])
subprocess.run(["echo", "openssl genrsa 1024"])
subprocess.run(command)
print("openssl genrsa 1024")
