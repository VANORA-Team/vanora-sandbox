//! Standalone child fixture compiled by the integration test, not a product entry point.
use std::io::{self, BufRead, Write};
fn main() {
    println!("ready");
    io::stdout().flush().unwrap();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        if line == "exit" { break; }
        let (operation, path) = line.split_once('|').unwrap();
        let result = match operation {
            "read" => std::fs::read(path).map(|_| ()),
            "write" => std::fs::write(path, b"sandbox-output"),
            _ => panic!("unknown probe operation"),
        };
        match result { Ok(()) => println!("allowed"), Err(error) => println!("denied:{}", error.raw_os_error().unwrap_or(0)) }
        io::stdout().flush().unwrap();
    }
}
