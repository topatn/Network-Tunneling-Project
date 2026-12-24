//! Tests for console stdin validation, IP redaction, and named server slugs (`T-132`, `PNL-006`).

use gtt_server_manager::{
    is_valid_server_slug, DataPaths, ManagedServerSupervisor, ProvisionableSet,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn rejects_empty_oversized_and_newline_console_commands() -> TestResult {
    let dir = std::env::temp_dir().join("gtt-console-cmd-test");
    let _ = std::fs::create_dir_all(&dir);
    let paths = DataPaths::new(&dir, "gtt-test")?;
    let mut sup = ManagedServerSupervisor::new(paths, ProvisionableSet::none());

    assert!(sup.send_console_command("").is_err());
    assert!(sup.send_console_command("   ").is_err());
    assert!(sup.send_console_command("say hi\nop evil").is_err());
    assert!(sup.send_console_command("say hi\rstop").is_err());
    assert!(sup.send_console_command(&"a".repeat(600)).is_err());
    // Valid syntax but no running process returns error.
    assert!(sup.send_console_command("list").is_err());

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn redacts_ipv4_and_ipv6_from_recent_logs_and_validates_slugs() -> TestResult {
    let dir = std::env::temp_dir().join("gtt-log-redact-test");
    let _ = std::fs::create_dir_all(&dir);
    let paths = DataPaths::new(&dir, "gtt-test")?;
    let mut sup = ManagedServerSupervisor::new(paths, ProvisionableSet::none());

    sup.ingest_log_line("[12:00:01] [Server thread/INFO]: Alex[/100.64.12.34:54321] logged in");
    sup.ingest_log_line("[12:00:02] Connection from 26.88.1.9:12345 and fd7a:115c:a1e0::1");
    let lines = sup.recent_log_lines(10);
    assert_eq!(lines.len(), 2);
    for line in &lines {
        assert!(!line.contains("100.64.12.34"), "leaked in: {line}");
        assert!(!line.contains("26.88.1.9"), "leaked in: {line}");
        assert!(!line.contains("fd7a:115c:a1e0::1"), "leaked in: {line}");
    }

    assert!(is_valid_server_slug("survival-smp"));
    assert!(is_valid_server_slug("minecraft-java"));
    assert!(!is_valid_server_slug("../escape"));
    assert!(!is_valid_server_slug("UPPER"));
    assert!(!is_valid_server_slug(""));

    assert!(sup.server_dir_for_slug("survival-smp").is_ok());
    assert!(sup.server_dir_for_slug("../escape").is_err());

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
