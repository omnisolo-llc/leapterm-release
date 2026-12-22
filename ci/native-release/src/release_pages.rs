//! Bounded traversal of draft releases. Concurrent uploads can shift a page
//! boundary. Never use results from a scan with overlapping pages.
use crate::Result;
use serde_json::Value;
use std::{collections::BTreeSet, time::Duration};

pub fn matching_ids(
    mut load: impl FnMut(usize) -> Result<Value>,
    validate: impl Fn(&Value) -> Result<Option<u64>>,
) -> Result<Vec<u64>> {
    'scan: for attempt in 0..3 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(300 * attempt));
        }
        let mut found = Vec::new();
        let mut seen = BTreeSet::new();
        for page in 1..=20 {
            let val = load(page)?;
            let rows = val
                .as_array()
                .filter(|r| r.len() <= 100)
                .ok_or("Invalid private release list")?;
            let mut page_ids = BTreeSet::new();
            for row in rows {
                let id = row["id"]
                    .as_u64()
                    .filter(|v| *v > 0)
                    .ok_or("Invalid release id")?;
                if !page_ids.insert(id) {
                    return Err("Duplicate release id within page");
                }
                if !seen.insert(id) {
                    continue 'scan;
                }
                if let Some(candidate) = validate(row)? {
                    found.push(candidate);
                }
            }
            if rows.len() < 100 {
                return Ok(found);
            }
        }
        return Err("Private candidate release pagination exceeded");
    }
    Err("Duplicate release pagination id")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn invalid_or_repeated_identifiers_never_select_a_draft() {
        for page in [json!([{"id":0}]), json!([{"id":1},{"id":1}]), json!([{}])] {
            assert!(matching_ids(|_| Ok(page.clone()), |_| Ok(None)).is_err());
        }
    }
}
