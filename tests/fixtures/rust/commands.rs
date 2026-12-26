use std::process::Command;
fn f() {
    Command::new("openssl").arg("genrsa").arg("2048").status(); // expect: RSA-2048
    Command::new("openssl").args(["dgst", "-md5"]).arg(path).status(); // expect: MD5
    Command::new("ls").arg("openssl").status();
}
