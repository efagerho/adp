use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::PathBuf,
    process::{Child, Command, Stdio},
};

const ADP: &str = env!("CARGO_BIN_EXE_adp");

struct Demo {
    dir: PathBuf,
    server: Option<Child>,
}

impl Drop for Demo {
    fn drop(&mut self) {
        if let Some(server) = &mut self.server {
            let _ = server.kill();
            let _ = server.wait();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn cli_round_trips_binary_and_empty_stdin() {
    let dir = std::env::temp_dir().join(format!("adp-cli-{:016x}", getrandom::u64().unwrap()));
    fs::create_dir(&dir).unwrap();
    let mut demo = Demo { dir, server: None };
    let cmd = || {
        let mut cmd = Command::new(ADP);
        cmd.current_dir(&demo.dir);
        cmd
    };
    for role in ["server", "client"] {
        let key = cmd()
            .args(["keygen", &format!("{role}.seed")])
            .output()
            .unwrap();
        assert!(key.status.success());
        fs::write(demo.dir.join(format!("{role}.pub")), key.stdout).unwrap();
    }
    let mut server = cmd()
        .args(["server", "127.0.0.1:0", "server.seed", "client.pub"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = server.stderr.take().unwrap();
    demo.server = Some(server);
    let startup = BufReader::new(stderr).lines().next().unwrap().unwrap();
    let addr = startup
        .strip_prefix("ADP echo server listening on ")
        .unwrap();
    for bytes in [b"\x00\xffhello\n\x00".as_slice(), &[]] {
        let mut client = cmd()
            .args(["client", addr, "client.seed", "server.pub"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        client.stdin.take().unwrap().write_all(bytes).unwrap();
        let output = client.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, bytes);
    }
}
