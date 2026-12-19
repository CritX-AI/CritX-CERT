#![expect(
    clippy::panic,
    clippy::unwrap_used,
    reason = "J-TEST: unreadable or invalid repository sources and baseline must fail the ratchet."
)]

use std::fmt::Write;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};
use syn::{Expr, Lit, Meta, Token, punctuated::Punctuated, visit::Visit};

type Sites = BTreeSet<(String, String)>;
type MetaArgs = Punctuated<Meta, Token![,]>;

fn baseline_lints(meta: &Meta, lints: &mut Vec<String>) {
    let Meta::List(attribute) = meta else { return };
    if attribute.path.is_ident("cfg_attr") {
        for attr in attribute
            .parse_args_with(MetaArgs::parse_terminated)
            .unwrap()
            .iter()
            .skip(1)
        {
            baseline_lints(attr, lints);
        }
    } else if attribute.path.is_ident("expect") {
        let args = attribute
            .parse_args_with(MetaArgs::parse_terminated)
            .unwrap();
        let recorded = args.iter().any(|arg| {
            matches!(arg, Meta::NameValue(pair) if pair.path.is_ident("reason")
                && matches!(&pair.value, Expr::Lit(expr)
                    if matches!(&expr.lit, Lit::Str(s) if s.value().starts_with("baseline site (ci/lint-sites.toml):"))))
        });
        if recorded {
            for arg in args {
                if let Meta::Path(path) = arg {
                    let mut segments = path.segments.iter();
                    let lint = match (segments.next(), segments.next(), segments.next()) {
                        (Some(tool), Some(lint), None) if tool.ident == "clippy" => {
                            lint.ident.to_string()
                        }
                        _ => path
                            .segments
                            .iter()
                            .map(|s| s.ident.to_string())
                            .collect::<Vec<_>>()
                            .join("::"),
                    };
                    lints.push(lint);
                }
            }
        }
    }
}

// Baseline sites are attributes of file-level functions. An expectation at any
// other scope is new, even if its lint and enclosing function match a listed site.
struct OtherScopes<'a>(&'a Path);

impl<'ast> Visit<'ast> for OtherScopes<'_> {
    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        let mut lints = Vec::new();
        baseline_lints(&attr.meta, &mut lints);
        assert!(
            lints.is_empty(),
            "unexpected recorded lint scope in {}: {lints:?}",
            self.0.display()
        );
    }
}

fn collect_sites(root: &Path, dir: &Path, sites: &mut Sites) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            collect_sites(root, &path, sites);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let file = syn::parse_file(&fs::read_to_string(&path).unwrap())
                .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
            let stem = path.strip_prefix(root).unwrap().with_extension("");
            let stem = stem.to_str().unwrap().replace('\\', "/");
            let mut other = OtherScopes(&path);
            for attr in &file.attrs {
                other.visit_attribute(attr);
            }
            for item in &file.items {
                if let syn::Item::Fn(function) = item {
                    let mut lints = Vec::new();
                    for attr in &function.attrs {
                        baseline_lints(&attr.meta, &mut lints);
                    }
                    for lint in lints {
                        let site = format!("{stem}::{}", function.sig.ident);
                        assert!(
                            sites.insert((lint.clone(), site.clone())),
                            "duplicate {lint} at {site}"
                        );
                    }
                    other.visit_signature(&function.sig);
                    other.visit_block(&function.block);
                } else {
                    other.visit_item(item);
                }
            }
        }
    }
}

fn toml_record(rows: &BTreeMap<&str, Vec<&str>>) -> String {
    let mut record = String::from(
        "# Shrinking violation baseline outside the checking kernels.\n# Generate or check with ci/lint-sites.py. Paths below src/ are written as file::item.\n[critx-cert]\n",
    );
    for (lint, sites) in rows {
        writeln!(record, "{lint} = [").unwrap();
        for site in sites {
            writeln!(record, "    \"{site}\",").unwrap();
        }
        record.push_str("]\n");
    }
    record
}

#[test]
fn baseline_lint_sites_match_baseline() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut actual = Sites::new();
    collect_sites(&root, &root, &mut actual);
    for (_, site) in &actual {
        assert!(
            !["kernels::", "attest::", "promotion::"]
                .iter()
                .any(|p| site.starts_with(p)),
            "kernel baseline site {site}"
        );
    }
    if let Some(path) = std::env::var_os("CERT_LINT_SITE_OUTPUT") {
        let mut rows: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (lint, site) in &actual {
            rows.entry(lint).or_default().push(site);
        }
        fs::write(path, toml_record(&rows)).unwrap();
    }
    let mut baseline: BTreeMap<String, BTreeMap<String, Vec<String>>> =
        toml::from_str(include_str!("../ci/lint-sites.toml")).unwrap();
    let mut expected = Sites::new();
    for (lint, sites) in baseline.remove("critx-cert").unwrap() {
        for site in sites {
            assert!(
                expected.insert((lint.clone(), site.clone())),
                "duplicate {lint} at {site} in baseline"
            );
        }
    }
    baseline.remove("diagnostics");
    assert!(baseline.is_empty(), "unexpected crate in lint baseline");
    let new: Vec<_> = actual.difference(&expected).collect();
    let stale: Vec<_> = expected.difference(&actual).collect();
    assert!(
        new.is_empty() && stale.is_empty(),
        "new recorded sites: {new:?}; stale baseline sites: {stale:?}"
    );
}
