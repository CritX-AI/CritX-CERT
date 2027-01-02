//! Compare Lean's finite cases with the same private source that Kani compiles.

#[path = "../src/kernels.rs"]
#[expect(
    dead_code,
    reason = "J-TEST: the Lean model excludes the chunk range and digest helpers."
)]
mod kernels;

use critx_wire::BodyStatus;
use kernels::{LogicalAccumulator, Mode, PolicyGates, admit, combine, logical_not, reconcile};
use std::collections::{BTreeMap, BTreeSet};

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;
type Eval = Result<bool, &'static str>;

fn eval(token: &str) -> TestResult<Eval> {
    match token {
        "ok_true" => Ok(Ok(true)),
        "ok_false" => Ok(Ok(false)),
        "err" => Ok(Err("err")),
        _ => Err(format!("invalid Eval {token:?}").into()),
    }
}

fn finding(token: &str) -> TestResult<BodyStatus> {
    match token {
        "pass" => Ok(BodyStatus::Match),
        "unknown" => Ok(BodyStatus::MissingBody),
        "fail" => Ok(BodyStatus::BindingMismatch),
        _ => Err(format!("invalid Finding {token:?}").into()),
    }
}

fn count(token: &str) -> TestResult<u64> {
    match token {
        "0" | "1" | "2" => Ok(token.parse()?),
        _ => Err(format!("invalid count {token:?}").into()),
    }
}

fn compare(kind: &str, input: &str, expected: &str) -> TestResult<()> {
    let fields = if input.is_empty() {
        Vec::new()
    } else {
        input.split(',').collect()
    };
    match (kind, fields.as_slice()) {
        ("admit", [mode, integrity, native, coverage, criteria]) => {
            let mode = match *mode {
                "report" => Mode::Report,
                "audit" => Mode::Audit,
                "assess" => Mode::Assess,
                _ => return Err(format!("invalid mode {mode:?}").into()),
            };
            let policy = PolicyGates {
                coverage_ok: coverage.parse()?,
                criteria_ok: criteria.parse()?,
            };
            let actual = admit(mode, integrity.parse()?, native.parse()?, policy);
            assert_eq!(actual, expected.parse::<bool>()?, "{kind} {input}");
        }
        ("all" | "any", xs) if xs.len() <= 4 => {
            let mut accumulator = LogicalAccumulator::new(kind == "all");
            for x in xs {
                accumulator.observe(eval(x)?);
            }
            assert_eq!(accumulator.finish(), eval(expected)?, "{kind} {input}");
        }
        ("not", [x]) => assert_eq!(logical_not(eval(x)?), eval(expected)?, "{kind} {input}"),
        ("join", [pins, citations]) => {
            let actual = combine(finding(pins)?, finding(citations)?);
            assert_eq!(actual, finding(expected)?, "{kind} {input}");
        }
        ("impact", [pins, citations, stale, declared, closed]) => {
            let originals = combine(finding(pins)?, finding(citations)?);
            let observed = match *stale {
                "none" => None,
                n => Some(count(n)?),
            };
            let actual = reconcile(
                originals,
                observed,
                count(declared)?,
                !closed.parse::<bool>()?,
            );
            assert_eq!(actual, finding(expected)?, "{kind} {input}");
        }
        _ => return Err(format!("invalid case {kind} {input:?}").into()),
    }
    Ok(())
}

#[test]
fn finite_domains_agree_with_lean() -> TestResult<()> {
    let cases = include_str!("../proofs/lean/cases.tsv");
    assert!(cases.ends_with('\n') && !cases.contains('\r'));
    let digest = critx_wire::sha256_digest(cases.as_bytes());
    let hex = digest.as_str().trim_start_matches("sha256:");
    let binding = format!("- `proofs/lean/cases.tsv`: `{hex}`");
    assert!(
        include_str!("../proofs/results.md")
            .lines()
            .any(|line| line == binding),
        "missing SHA-256 binding for cases.tsv ({hex})"
    );

    let mut rows = cases.lines();
    assert_eq!(rows.next(), Some("kind\tinput\texpected"));
    // Unique, canonically encoded members plus the domain sizes rule out omissions.
    let mut seen = BTreeSet::new();
    let mut counts = BTreeMap::<_, usize>::new();
    for row in rows {
        let (kind, rest) = row.split_once('\t').ok_or(row)?;
        let (input, expected) = rest.split_once('\t').ok_or(row)?;
        assert!(seen.insert((kind, input)), "duplicate case {row}");
        compare(kind, input, expected)?;
        *counts.entry(kind).or_default() += 1;
    }
    assert_eq!(
        counts,
        BTreeMap::from([
            ("admit", 48),
            ("all", 121),
            ("any", 121),
            ("not", 3),
            ("join", 9),
            ("impact", 216),
        ])
    );
    Ok(())
}
