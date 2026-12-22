//! Read-only E2E against a real repository with more than 100 releases.
//! Fetch a narrower second page to reproduce a one-row boundary shift.
use leap_release_launcher::{Result, input::valid_repo_slug, release_pages::matching_ids};
use serde_json::Value;
use std::process::Command;

fn main() {
    let repo = std::env::args().nth(1).expect("repository slug required");
    assert!(valid_repo_slug(&repo));
    let read = |page, width| -> Result<Value> {
        let output = Command::new("gh")
            .args([
                "api",
                &format!("repos/{repo}/releases?per_page={width}&page={page}"),
                "--jq",
                "map({id})",
            ])
            .output()
            .map_err(|_| "Could not read release inventory")?;
        assert!(output.status.success());
        serde_json::from_slice(&output.stdout).map_err(|_| "Invalid inventory")
    };
    let select = |row: &Value| Ok(row["id"].as_u64());
    let expected = matching_ids(|p| read(p, 100), select).unwrap();
    assert!(expected.len() > 100);
    for persistent in [false, true] {
        let mut scans = 0;
        let result = matching_ids(
            |page| {
                if page == 1 {
                    scans += 1;
                }
                let overlap = page == 2 && (persistent || scans == 1);
                read(page, if overlap { 99 } else { 100 })
            },
            select,
        );
        if persistent {
            assert_eq!(result.unwrap_err(), "Duplicate release pagination id");
            assert_eq!(scans, 3);
        } else {
            assert_eq!(result.unwrap(), expected);
            assert_eq!(scans, 2);
        }
    }
    println!("Verified complete recovery and bounded failure with live release pages");
}
