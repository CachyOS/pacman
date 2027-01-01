use std::fs;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

#[test]
fn lock_contention() {
    let dir = std::env::temp_dir().join(format!("repo-add-lock-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let db = dir.join("test.db.tar.zst");
    let lock = dir.join("test.db.tar.zst.lck");
    fs::write(&lock, "1234\n").unwrap();

    // Bound both invocations if a regression leaves a writer waiting indefinitely.
    let mut cmd = Command::new("timeout");
    cmd.args(["--kill-after=2", "30", env!("CARGO_BIN_EXE_repo-add"), "--nocolor"]).arg(&db);
    assert_eq!(cmd.output().unwrap().status.code(), Some(2));
    assert_eq!(fs::read_to_string(&lock).unwrap(), "1234\n");

    let mut child = cmd.arg("--wait-for-lock").stdout(Stdio::piped()).spawn().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    assert!(line.contains("Retrying"), "{line}");
    assert_eq!(fs::read_to_string(&lock).unwrap(), "1234\n");
    fs::remove_file(&lock).unwrap();
    assert!(child.wait().unwrap().success());
    assert!(!lock.exists());
    fs::remove_dir(&dir).unwrap();
}
