#![no_main]
mod readers;
// Select once per process, outside the mutated input; each reader has its own corpus.
static READER: std::sync::LazyLock<fn(&[u8])> =
    std::sync::LazyLock::new(|| match std::env::var("CERT_FUZZ_TARGET").as_deref() {
        Ok("add_bundle") => readers::add_bundle::exercise,
        Ok("archive") => readers::archive::exercise,
        Ok("assurance_case") => readers::assurance_case::exercise,
        Ok("database_manifest") => readers::database_manifest::exercise,
        Ok("discovery") => readers::discovery::exercise,
        Ok("examination") => readers::examination::exercise,
        Ok("graph") => readers::graph::exercise,
        Ok("inventory") => readers::inventory::exercise,
        Ok("junit") => readers::junit::exercise,
        Ok("mapped_json") => readers::mapped_json::exercise,
        Ok("mapped_jsonl") => readers::mapped_jsonl::exercise,
        Ok("mapped_toml") => readers::mapped_toml::exercise,
        Ok("mapped_yaml") => readers::mapped_yaml::exercise,
        Ok("mapping") => readers::mapping::exercise,
        Ok("measurement") => readers::measurement::exercise,
        Ok("policy") => readers::policy::exercise,
        Ok("review") => readers::review::exercise,
        Ok("sarif") => readers::sarif::exercise,
        Ok("transformation_manifest") => readers::transformation_manifest::exercise,
        _ => panic!("set CERT_FUZZ_TARGET to a registered reader"),
    });
cert_fuzz::target!(|bytes| READER(bytes));
