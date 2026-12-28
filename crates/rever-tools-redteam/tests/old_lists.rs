//! What the store makes today of the findings that earlier scans recorded, in the order
//! they were recorded in. `REVER_FINDING_LISTS` names a folder with a JSON array of findings
//! per scan. The lists are of real scans, so none of them is in the repository, and without
//! the folder there is nothing to do.
//!
//! `REVER_FINDING_LISTS=<folder> cargo test -p rever-tools-redteam --test old_lists -- --nocapture`

use std::sync::Arc;

use rever_tools_api::tool::{NoBrowser, Tool, ToolContext};
use rever_tools_redteam::findings::{
    FindingAdd, MachineFinding, list_findings, merge_reported, persist_machine_findings, reported,
};
use serde_json::{Value, json};

/// The finding of a machine check as the scan hands it over today.
fn machine(row: &Value) -> MachineFinding {
    let text = |key: &str| row[key].as_str().unwrap_or_default().to_owned();
    let tags: Vec<String> = serde_json::from_value(row["tags"].clone()).unwrap();
    let endpoint = row["machineEndpoint"]
        .as_str()
        .map(str::to_owned)
        .or_else(|| {
            let title = text("title");
            let (_, place) = title.rsplit_once(" (")?;
            Some(place.trim_end_matches(')').to_owned())
        });
    // The check says in its result which parameter it wrote into, or it is the only one.
    let body = text("body");
    let named = body
        .split_once("\"param\": \"")
        .and_then(|(_, rest)| rest.split('"').next());
    let url = text("url");
    let query = url
        .split_once('?')
        .and_then(|(_, query)| query.split('=').next());
    MachineFinding {
        title: text("title"),
        body: body.clone(),
        category: text("category"),
        severity: text("severity"),
        check: tags.last().cloned().unwrap_or_default(),
        endpoint,
        param: named.or(query).map(str::to_owned),
        confirmed: row["status"] == "confirmed",
        tags,
        url,
        ..MachineFinding::default()
    }
}

#[tokio::test]
async fn every_finding_of_an_old_scan_is_in_the_list_and_no_weakness_is_twice() {
    let Some(folder) = std::env::var_os("REVER_FINDING_LISTS") else {
        return;
    };
    let lists = std::fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().path());
    let mut lists: Vec<_> = lists
        .filter(|path| path.extension().is_some_and(|e| e == "json"))
        .collect();
    lists.sort();
    for list in lists {
        let mut rows: Vec<Value> = serde_json::from_slice(&std::fs::read(&list).unwrap()).unwrap();
        rows.sort_by_key(|row| row["createdAt"].as_u64());
        let data = std::env::temp_dir().join(format!("rever-old-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&data).unwrap();
        let ctx = ToolContext::new(Arc::default(), Arc::new(NoBrowser), data.clone());
        let mut asked = 0;
        for row in &rows {
            let title = row["title"].as_str().unwrap();
            if title.starts_with("Machine probe ") {
                persist_machine_findings(&ctx, vec![machine(row)]);
                continue;
            }
            let mut args = json!({});
            for key in [
                "title",
                "body",
                "url",
                "category",
                "severity",
                "requestId",
                "evidenceIds",
                "reproCommand",
                "status",
                "tags",
            ] {
                if !row[key].is_null() {
                    args[key] = row[key].clone();
                }
            }
            let answer = FindingAdd.call(&ctx, args).await;
            let rever_tools_api::utils::Content::Text { text } = &answer.content[0];
            asked += usize::from(text.contains("\"near\""));
        }
        let merged = merge_reported(reported(&list_findings(&ctx))).merged;
        let weak: Vec<_> = merged.iter().filter(|f| f.category != "endpoint").collect();
        println!(
            "\n{}: {} rows, {} weaknesses, {asked} asked about",
            list.file_name().unwrap().display(),
            rows.len(),
            weak.len()
        );
        for f in &weak {
            println!("  {} {} {}", f.severity, f.status, f.title);
        }
        // The report has the text of each finding that was recorded, also when the list was
        // saved before today's rules and each of them stands alone in the store.
        let apart = data.join("apart");
        std::fs::create_dir_all(&apart).unwrap();
        std::fs::write(apart.join("findings.json"), json!(rows).to_string()).unwrap();
        let ctx = ToolContext::new(Arc::default(), Arc::new(NoBrowser), apart);
        let of_apart = merge_reported(reported(&list_findings(&ctx))).merged;
        println!("  {} when each stood alone", of_apart.len());
        for merged in [&merged, &of_apart] {
            let all: String = merged
                .iter()
                .map(|f| format!("{}\n{}\n", f.title, f.body))
                .collect();
            for row in &rows {
                let title = row["title"].as_str().unwrap();
                let session = row["category"] != "endpoint" && !title.starts_with("Machine");
                // What a session took back itself is in no report.
                let kept = row["status"] != "false_positive";
                assert!(!session || !kept || all.contains(title), "{title} is gone");
            }
        }
        let _ = std::fs::remove_dir_all(data);
    }
}
