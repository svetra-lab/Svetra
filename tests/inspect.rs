use serde_json::{Value, json};
use std::process::Command;
use svetra::inspect::{Severity, findings, findings_with, query, redact};

fn leaky() -> Value {
    serde_json::from_str(include_str!("fixtures/check/leaky_app.json")).unwrap()
}

fn svetra(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_svetra"))
        .args(args)
        .output()
        .unwrap()
}

/// The snapshot was taken from tests/pg/check/leaky_app.sql applied to PostgreSQL 16 with the
/// Supabase stand-in; scripts/pg-check.sh takes it again and compares with the same golden file.
#[test]
fn every_planted_leak_is_found_and_matches_the_golden_file() {
    let out = svetra(&[
        "check",
        "--snapshot",
        "tests/fixtures/check/leaky_app.json",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(1), "critical findings exit 1");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        include_str!("golden/leaky_app.check.json")
    );
    let found: Vec<(&str, String)> = findings(&leaky())
        .into_iter()
        .map(|f| (f.kind, f.object))
        .collect();
    for (kind, object) in [
        ("rls_off", "public.orders"),
        ("open_write", "public.comments"),
        ("view_bypass", "public.user_emails"),
        ("view_bypass", "public.order_totals"),
        ("open_read", "public.posts"),
        ("signed_in_write", "public.notes"),
        ("user_metadata", "public.notes"),
        ("definer_function", "public.make_admin(target uuid)"),
        ("mutable_search_path", "public.make_admin(target uuid)"),
        ("no_policy", "public.audit"),
    ] {
        assert!(
            found.iter().any(|(k, o)| *k == kind && o == object),
            "{kind} on {object}: {found:?}"
        );
    }
    assert!(
        found.iter().all(|(_, o)| !o.contains("private_stuff")),
        "unreachable tables aren't reported"
    );
}

#[test]
fn severities_follow_the_spec() {
    let all = findings(&leaky());
    let sev = |kind: &str, object: &str| {
        all.iter()
            .find(|f| f.kind == kind && f.object == object)
            .unwrap()
            .severity
    };
    assert_eq!(sev("rls_off", "public.orders"), Severity::Critical);
    assert_eq!(sev("view_bypass", "public.user_emails"), Severity::Critical);
    assert_eq!(sev("view_bypass", "public.order_totals"), Severity::Warning);
    assert_eq!(
        sev("definer_function", "public.make_admin(target uuid)"),
        Severity::Warning
    );
    // Most severe first.
    assert!(all.windows(2).all(|w| w[0].severity <= w[1].severity));
}

#[test]
fn a_function_only_signed_in_people_can_call_is_a_note() {
    let snap = json!({ "tables": [], "policies": [], "views": [], "functions": [
        { "schema": "public", "name": "transfer", "args": "", "security_definer": true, "search_path_set": true,
          "anon_execute": false, "authenticated_execute": true }
    ]});
    let f = findings(&snap);
    assert_eq!(f.len(), 1);
    assert_eq!(
        (f[0].kind, f[0].severity),
        ("definer_function", Severity::Info)
    );
}

#[test]
fn roles_as_a_postgres_array_literal_count_too() {
    let snap = json!({ "tables": [], "views": [], "functions": [], "policies": [
        { "schema": "public", "table": "t", "name": "p", "permissive": "PERMISSIVE", "roles": "{public}",
          "cmd": "SELECT", "using": "true", "check": null }
    ]});
    assert_eq!(findings(&snap)[0].kind, "open_read");
}

#[test]
fn the_query_only_reads() {
    let q = query(&["public".into(), "api".into()]);
    assert!(q.starts_with("select json_build_object("));
    assert!(!q.contains(';'), "one statement");
    for word in [
        "insert into",
        "update ",
        "delete from",
        "create ",
        "drop ",
        "alter ",
        "grant ",
        "truncate",
    ] {
        assert!(!q.to_lowercase().contains(word), "{word}");
    }
    assert!(q.contains("in ('public', 'api')"));
}

#[test]
fn passwords_are_never_printed() {
    assert_eq!(
        redact("postgresql://postgres:s3cret@db.x.supabase.co:5432/postgres"),
        "postgresql://postgres:***@db.x.supabase.co:5432/postgres"
    );
    assert_eq!(
        redact("postgresql://localhost/db"),
        "postgresql://localhost/db"
    );
}

#[test]
fn usage_errors_exit_2() {
    assert_eq!(svetra(&["check"]).status.code(), Some(2));
    let bad = std::env::temp_dir().join(format!("svetra-bad-snapshot-{}.json", std::process::id()));
    std::fs::write(&bad, "not json").unwrap();
    assert_eq!(
        svetra(&["check", "--snapshot", bad.to_str().unwrap()])
            .status
            .code(),
        Some(2)
    );
    let q = svetra(&["check", "--print-query"]);
    assert_eq!(q.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&q.stdout).starts_with("select json_build_object("));
}

#[test]
fn an_open_insert_is_a_warning_not_a_critical_write() {
    let policy = |roles: Value, cmd: &str| {
        json!({ "tables": [], "views": [], "functions": [], "policies": [
            { "schema": "public", "table": "contact", "name": "p", "permissive": "PERMISSIVE",
              "roles": roles, "cmd": cmd, "using": null, "check": "true" }
        ]})
    };
    let f = findings(&policy(json!(["anon"]), "INSERT"));
    assert_eq!(
        (f[0].kind, f[0].severity),
        ("open_insert", Severity::Warning)
    );
    assert!(f[0].message.contains("add rows"), "{}", f[0].message);
    // An open insert for signed-in people is ordinary: nothing to report.
    assert!(findings(&policy(json!(["authenticated"]), "INSERT")).is_empty());
}

#[test]
fn a_policy_named_for_the_backend_gets_the_service_role_wording() {
    let policy = |name: &str, roles: Value| {
        json!({ "tables": [], "views": [], "functions": [], "policies": [
            { "schema": "public", "table": "sessions", "name": name, "permissive": "PERMISSIVE",
              "roles": roles, "cmd": "ALL", "using": "true", "check": "true" }
        ]})
    };
    // Same kind and severity either way; only the explanation and the fix change.
    let f = findings(&policy("Service role manages sessions", json!(["public"])));
    assert_eq!(
        (f[0].kind, f[0].severity),
        ("open_write", Severity::Critical)
    );
    assert!(
        f[0].message.contains("no `to service_role`"),
        "{}",
        f[0].message
    );
    assert!(f[0].fix.starts_with("Delete the policy"), "{}", f[0].fix);
    let g = findings(&policy("anyone_edits", json!(["public"])));
    assert_eq!(
        (g[0].kind, g[0].severity),
        ("open_write", Severity::Critical)
    );
    assert!(!g[0].message.contains("service role"), "{}", g[0].message);
    assert!(g[0].fix.starts_with("Replace `true`"), "{}", g[0].fix);
    // Signed-in people: the same wording on the warning.
    let h = findings(&policy("System can manage", json!(["authenticated"])));
    assert_eq!(h[0].kind, "signed_in_write");
    assert!(h[0].fix.starts_with("Delete the policy"));
    // Listing service_role among the roles is not given the wording, and not reported alone.
    assert!(
        findings(&policy(
            "Service role manages sessions",
            json!(["service_role"])
        ))
        .is_empty()
    );
    let k = findings(&policy(
        "Service role manages sessions",
        json!(["service_role", "anon"]),
    ));
    assert!(!k[0].message.contains("no `to service_role`"));
}

/// PostgreSQL rejects `alter view` on a materialized view, and it has no `security_invoker`, so
/// the advice for one must be to revoke access.
#[test]
fn a_materialized_view_is_told_to_revoke_not_to_alter_view() {
    let view = |materialized: bool| {
        json!({ "tables": [], "policies": [], "functions": [], "views": [
            { "schema": "public", "name": "mv", "materialized": materialized,
              "security_invoker": false, "anon_select": true, "authenticated_select": true,
              "definition": "select 1" }
        ]})
    };
    let f = findings(&view(true));
    assert_eq!(f.len(), 1);
    assert!(
        f[0].message.contains("materialized view"),
        "{}",
        f[0].message
    );
    assert!(
        f[0].fix
            .starts_with("revoke select on public.mv from public, anon, authenticated"),
        "{}",
        f[0].fix
    );
    assert!(!f[0].fix.contains("alter view"), "{}", f[0].fix);
    assert!(
        findings(&view(false))[0]
            .fix
            .starts_with("alter view public.mv")
    );
}

/// One table, row-level security on, every privilege for `authenticated`.
fn guest_snapshot(policies: Value) -> Value {
    let all = json!({ "select": true, "insert": true, "update": true, "delete": true });
    let none = json!({ "select": false, "insert": false, "update": false, "delete": false });
    json!({ "views": [], "functions": [], "policies": policies, "tables": [
        { "schema": "public", "name": "notes", "rls": true, "anon": none, "authenticated": all }
    ]})
}

fn guest_policy(kind: &str, role: &str, cmd: &str, cond: &str) -> Value {
    json!({ "schema": "public", "table": "notes", "name": "p", "permissive": kind,
        "roles": [role], "cmd": cmd, "using": cond, "check": cond })
}

fn kinds(snap: &Value, guests: bool) -> Vec<&'static str> {
    findings_with(snap, guests).iter().map(|f| f.kind).collect()
}

#[test]
fn signed_in_rules_are_reported_only_when_guests_are_on() {
    let read = guest_snapshot(json!([guest_policy(
        "PERMISSIVE",
        "authenticated",
        "SELECT",
        "true"
    )]));
    assert!(kinds(&read, false).is_empty());
    assert_eq!(kinds(&read, true), ["guest_read"]);
    let insert = guest_snapshot(json!([guest_policy(
        "PERMISSIVE",
        "authenticated",
        "INSERT",
        "true"
    )]));
    assert_eq!(kinds(&insert, true), ["guest_insert"]);
}

#[test]
fn the_auth_role_condition_counts_with_or_without_a_to_clause() {
    for cond in [
        "(auth.role() = 'authenticated'::text)",
        "(( SELECT auth.role() AS role) = 'authenticated'::text)",
    ] {
        for role in ["authenticated", "public"] {
            let s = guest_snapshot(json!([guest_policy("PERMISSIVE", role, "SELECT", cond)]));
            assert_eq!(kinds(&s, true), ["guest_read"], "{role} {cond}");
        }
    }
    // Narrower than "signed in": not reported.
    let own = guest_snapshot(json!([guest_policy(
        "PERMISSIVE",
        "authenticated",
        "SELECT",
        "(auth.uid() = owner)"
    )]));
    assert!(kinds(&own, true).is_empty());
    // `true` for everyone is already `open_read`, not a second finding.
    let public = guest_snapshot(json!([guest_policy(
        "PERMISSIVE",
        "public",
        "SELECT",
        "true"
    )]));
    assert_eq!(kinds(&public, true), ["open_read"]);
}

#[test]
fn a_restrictive_is_anonymous_policy_keeps_guests_out() {
    let guard = "((( SELECT (auth.jwt() ->> 'is_anonymous'::text)))::boolean IS FALSE)";
    let with = |cmd: &str| {
        guest_snapshot(json!([
            guest_policy("PERMISSIVE", "authenticated", "SELECT", "true"),
            guest_policy("RESTRICTIVE", "authenticated", cmd, guard),
        ]))
    };
    assert!(kinds(&with("SELECT"), true).is_empty());
    assert!(kinds(&with("ALL"), true).is_empty());
    // A guard for another command doesn't cover reads.
    assert_eq!(kinds(&with("INSERT"), true), ["guest_read"]);
}

#[test]
fn a_signed_in_write_says_it_includes_guests() {
    let s = guest_snapshot(json!([guest_policy(
        "PERMISSIVE",
        "authenticated",
        "UPDATE",
        "true"
    )]));
    assert!(
        findings_with(&s, true)[0]
            .message
            .contains("including guests")
    );
    assert!(!findings_with(&s, false)[0].message.contains("guests"));
}

#[test]
fn the_guests_flag_and_the_project_config_turn_the_guest_findings_on() {
    let dir = std::env::temp_dir().join(format!("svetra-guests-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("supabase")).unwrap();
    let snap = dir.join("snap.json");
    let policy = guest_policy("PERMISSIVE", "authenticated", "SELECT", "true");
    std::fs::write(&snap, guest_snapshot(json!([policy])).to_string()).unwrap();
    let run = |extra: &[&str]| {
        let mut args = vec!["check", "--snapshot", snap.to_str().unwrap()];
        args.extend(extra);
        String::from_utf8(svetra(&args).stdout).unwrap()
    };
    // A local config says nothing about a snapshot: only the flag does.
    assert!(!run(&[]).contains("as a guest"));
    assert!(run(&["--guests"]).contains("signing in as a guest"));

    assert!(!svetra::doctor::auth::guests(&dir), "no config file");
    let write = |name: &str, body: &str| std::fs::write(dir.join("supabase").join(name), body);
    write("config.toml", "[auth]\nenable_anonymous_sign_ins = true\n").unwrap();
    assert!(svetra::doctor::auth::guests(&dir));
    // config.jsonc is the file the CLI uses when both are there.
    write(
        "config.jsonc",
        "{ \"auth\": { \"enable_anonymous_sign_ins\": false } }",
    )
    .unwrap();
    assert!(!svetra::doctor::auth::guests(&dir));
    write(
        "config.jsonc",
        "{\n  // guests\n  \"auth\": { \"enable_anonymous_sign_ins\": true }\n}",
    )
    .unwrap();
    assert!(svetra::doctor::auth::guests(&dir));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn only_a_supabase_migrations_folder_has_a_project() {
    let of = |p: &str| svetra::project::of_migrations(std::path::Path::new(p));
    assert_eq!(of("supabase/migrations"), Some(".".into()));
    assert_eq!(of("app/supabase/migrations/"), Some("app".into()));
    assert_eq!(of("db/migrations"), None);
}

#[test]
fn self_promotion_is_reported_only_when_nothing_names_the_column() {
    let policy = |kind: &str, using: &str, check: Value| {
        json!({ "schema": "public", "table": "profiles", "name": "p", "permissive": kind,
            "roles": ["authenticated"], "cmd": "UPDATE", "using": using, "check": check })
    };
    let snap = |update: bool, guards: Value, policies: Value| {
        json!({ "tables": [], "views": [], "functions": [], "policies": policies,
            "privilege_columns": [{ "schema": "public", "table": "profiles", "column": "role",
                "authenticated_update": update, "guards": guards }] })
    };
    let own = policy("PERMISSIVE", "(auth.uid() = id)", Value::Null);
    let found = |s: Value| kinds(&s, false) == ["self_promotion"];
    assert!(found(snap(true, json!([]), json!([own]))));
    // `auth.role()` isn't the column, and a trigger about something else guards nothing.
    assert!(found(snap(
        true,
        json!(["begin new.updated_at := now(); return new; end"]),
        json!([policy(
            "PERMISSIVE",
            "(( SELECT auth.uid() AS uid) = id)",
            json!("(auth.role() = 'authenticated'::text)")
        )])
    )));
    for quiet in [
        snap(false, json!([]), json!([own])),
        snap(true, json!(["if new.role <> old.role then"]), json!([own])),
        snap(
            true,
            json!([]),
            json!([policy(
                "PERMISSIVE",
                "(auth.uid() = id)",
                json!("(role = 'member'::text)")
            )]),
        ),
        snap(
            true,
            json!([]),
            json!([
                own,
                policy("RESTRICTIVE", "true", json!("(role = 'member'::text)"))
            ]),
        ),
        // Not only an ownership test: an admin's policy, say.
        snap(
            true,
            json!([]),
            json!([policy(
                "PERMISSIVE",
                "(EXISTS ( SELECT 1 FROM admins WHERE (admins.id = auth.uid())))",
                Value::Null
            )]),
        ),
    ] {
        assert!(kinds(&quiet, false).is_empty(), "{quiet}");
    }
}
