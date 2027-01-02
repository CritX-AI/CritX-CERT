//! Canonical result about supplied originals, not a decision or an authorization.
use crate::kernels::{Mode, PolicyGates, admit};
use crate::{Bytes, Code, ExamResult, Limits, RecordRef, Refusal};
use critx_protocol::{Check, Context, Reader};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
pub const FORMAT: &str = "critx.examination/1";
pub static RECORD: std::sync::LazyLock<critx_wire::Format> =
    std::sync::LazyLock::new(|| critx_wire::Format::new(FORMAT, "critx-cert", SCHEMA));
pub const SCHEMA: &[u8] = include_bytes!("../schemas/examination.schema.json");
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Purpose {
    Audit,
    Report,
    Assess,
    Analyze,
    Validate,
    Verify,
    Test,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Pass,
    Fail,
    Unknown,
    NotChecked,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Basis {
    Standalone,
    Plan(RecordRef),
    Context(Context),
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenCheck {
    pub subject: Bytes,
    pub check: Check,
    pub inputs: RecordRef,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expected {
    pub id: String,
    pub binding: Option<Bytes>,
}
/// Attribution of a current packet judgement. Its row cites the review and item revision.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JudgedUnit {
    pub unit: String,
    pub user: String,
}
/// Provider facts about one saved remark; `closed` alone does not entitle a rejection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub unit: Option<String>,
    pub cites: Vec<String>,
    pub origin: String,
    pub severity: critx_protocol::review::Severity,
    pub text: String,
    pub disposition: String,
    pub closed: bool,
    pub orphaned: bool,
    pub rejecting_actor: Option<String>,
    pub entitled: bool,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Obligation {
    pub criterion: String,
    pub check: Option<usize>,
    pub target: String,
    pub required: bool,
    pub outcome: Outcome,
    pub reason: String,
    pub evidence: Vec<Bytes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub judged: Option<JudgedUnit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finding: Option<Finding>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Examination {
    pub format: String,
    pub purpose: Purpose,
    pub basis: Basis,
    pub profile: Option<RecordRef>,
    pub policy: Option<RecordRef>,
    pub checks: Vec<FrozenCheck>,
    pub subjects: Vec<Bytes>,
    pub inventory: Option<RecordRef>,
    pub expected: Vec<Expected>,
    pub options: BTreeMap<String, Value>,
    pub readers: Vec<Reader>,
    pub checker: String,
    pub obligations: Vec<Obligation>,
}
impl Examination {
    pub(crate) fn new(purpose: Purpose) -> Self {
        Self {
            format: FORMAT.into(),
            purpose,
            basis: Basis::Standalone,
            profile: None,
            policy: None,
            checks: vec![],
            subjects: vec![],
            inventory: None,
            expected: vec![],
            options: BTreeMap::new(),
            readers: vec![],
            checker: concat!(
                "critx-cert@",
                env!("CARGO_PKG_VERSION"),
                env!("CERT_READER_FEATURES")
            )
            .into(),
            obligations: vec![],
        }
    }
    pub(crate) fn reader(&mut self, id: &str) {
        let version = match id {
            "critx-wire" => env!("critx-wire-version"),
            "critx-protocol" => env!("critx-protocol-version"),
            "regen-core" => env!("regen-core-version"),
            "regen-formats" => env!("regen-formats-version"),
            "regen-build" => env!("regen-build-version"),
            "regen-db" => env!("regen-db-version"),
            "critx-cert" => env!("CARGO_PKG_VERSION"),
            _ => unreachable!("reader not in build"),
        };
        let r = Reader {
            id: id.into(),
            version: version.into(),
            build: format!("{id}@{version}"),
        };
        if !self.readers.contains(&r) {
            self.readers.push(r);
        }
    }
    pub(crate) fn check_index(&mut self, check: FrozenCheck) -> usize {
        if let Some(i) = self.checks.iter().position(|c| c == &check) {
            return i;
        }
        self.checks.push(check);
        self.checks.len() - 1
    }
    pub(crate) fn row(
        &mut self,
        criterion: &str,
        target: &str,
        outcome: Outcome,
        reason: impl Into<String>,
        evidence: Vec<Bytes>,
    ) {
        self.obligations.push(Obligation {
            criterion: criterion.into(),
            target: target.into(),
            required: true,
            check: None,
            outcome,
            reason: reason.into(),
            evidence,
            judged: None,
            finding: None,
        });
    }
    #[must_use]
    pub fn complete(&self) -> bool {
        let mut unmet = self
            .obligations
            .iter()
            .filter(|row| row.required && row.outcome != Outcome::Pass);
        let mode = match self.purpose {
            Purpose::Audit => Mode::Audit,
            Purpose::Report => Mode::Report,
            Purpose::Assess => Mode::Assess,
            _ => return unmet.next().is_none(),
        };
        let mut integrity_ok = true;
        let mut native_ok = true;
        let mut policy = PolicyGates {
            coverage_ok: true,
            criteria_ok: true,
        };
        // Every required row must affect an active gate, including unfamiliar
        // criterion names in saved examinations and caller-defined policies.
        for row in unmet {
            match (mode, row.criterion.as_str()) {
                (Mode::Audit, _) | (_, "bytes" | "subject") => integrity_ok = false,
                (Mode::Report, _) | (_, "native" | "mapped-report") => native_ok = false,
                (Mode::Assess, "policy-coverage") => policy.coverage_ok = false,
                (Mode::Assess, _) => policy.criteria_ok = false,
            }
        }
        admit(mode, integrity_ok, native_ok, policy)
    }
    fn validate_judged_rows(&self) -> ExamResult<()> {
        if !self.obligations.iter().any(|r| r.judged.is_some()) {
            return Ok(());
        }
        let selected: std::collections::BTreeSet<_> = self
            .options
            .get("packet_reviews")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let mut members = BTreeMap::new();
        let mut targets = BTreeMap::new();
        for r in &self.obligations {
            if r.criterion == "occurrence"
                && r.outcome == Outcome::Pass
                && r.reason == "matched"
                && let [head, member] = r.evidence.as_slice()
            {
                members.insert(
                    (head.key.as_str(), &member.key),
                    (member, r.target.as_str()),
                );
                targets.insert((head.key.as_str(), r.target.as_str()), member);
            }
        }
        let mut head = None;
        for (i, r) in self.obligations.iter().enumerate() {
            if r.criterion == "packet-review-set" {
                head = r.evidence.first().map(|b| b.key.as_str());
            }
            if let Some(j) = &r.judged {
                let valid = !j.unit.is_empty()
                    && !j.user.is_empty()
                    && r.finding.is_none()
                    && r.criterion == "packet-review"
                    && r.outcome == Outcome::Pass
                    && r.reason == "current_clean_judgement"
                    && matches!((head, r.evidence.as_slice()), (Some(h), [review, revision])
                        if members.get(&(h, &review.key)).is_some_and(|&(b, id)| b == review && selected.contains(id))
                        && members.get(&(h, &revision.key)).is_some_and(|&(b, _)| b == revision)
                        // Element judgements bind the enclosing occurrence's revision.
                        && targets.get(&(h, r.target.as_str())).is_none_or(|&b| b == revision)
                        && review.key != revision.key);
                if !valid {
                    return Err(Refusal::new(
                        Code::InvalidRelationship,
                        None,
                        format!("/obligations/{i}/judged"),
                    ));
                }
            }
        }
        Ok(())
    }
    fn validate(&self) -> ExamResult<()> {
        if self.format != FORMAT {
            return Err(Refusal::new(Code::UnsupportedFormat, None, "/format"));
        }
        if self
            .inventory
            .as_ref()
            .is_some_and(|r| r.format != critx_wire::INVENTORY_FORMAT)
            || self
                .policy
                .as_ref()
                .is_some_and(|r| r.format != "critx-cert-policy/1")
            || self
                .profile
                .as_ref()
                .is_some_and(|r| r.format != critx_protocol::Profile::FORMAT)
            || matches!(&self.basis,Basis::Plan(r) if r.format!=critx_protocol::Plan::FORMAT)
        {
            return Err(Refusal::new(Code::InvalidRelationship, None, "/format"));
        }
        if self.purpose == Purpose::Audit && !self.checks.is_empty()
            || self.checks.iter().any(|c| {
                c.check.policy.format != "critx-cert-policy/1"
                    || c.inputs.format != critx_wire::INVENTORY_FORMAT
            })
        {
            return Err(Refusal::new(Code::InvalidRelationship, None, "/checks"));
        }
        for (i, r) in self.obligations.iter().enumerate() {
            if r.check.is_some_and(|n| n >= self.checks.len())
                || r.criterion.is_empty()
                || r.reason.is_empty()
                || r.target.is_empty()
            {
                return Err(Refusal::new(
                    Code::InvalidRelationship,
                    None,
                    format!("/obligations/{i}"),
                ));
            }
        }
        self.validate_judged_rows()
    }
    /// Compare current support to one exact frozen check. Empty populations, another
    /// input inventory, or a conflicting/unknown required row never give criterion credit.
    #[must_use]
    pub fn supports(&self, criterion: &str, check: &FrozenCheck, targets: &[&str]) -> bool {
        if criterion.is_empty() || targets.is_empty() || self.validate().is_err() {
            return false;
        }
        targets.iter().all(|target| {
            let mut seen = false;
            for row in self.obligations.iter().filter(|r| {
                r.required
                    && r.criterion == criterion
                    && r.target == *target
                    && r.check.and_then(|i| self.checks.get(i)) == Some(check)
            }) {
                if row.outcome != Outcome::Pass || row.evidence.is_empty() {
                    return false;
                }
                seen = true;
            }
            seen
        })
    }
    /// # Errors
    /// Refuses an invalid examination or a value the canonical encoder cannot represent.
    pub fn canonical_bytes(&self) -> ExamResult<Vec<u8>> {
        self.validate()?;
        Ok(critx_wire::canonical_json_bytes(self)?)
    }
    /// # Errors
    /// Refuses a missing or mismatched body, an unsupported format or an invalid examination.
    pub fn read_bound(
        reference: &RecordRef,
        set: &crate::ArtifactSet<'_>,
        limits: &Limits,
    ) -> ExamResult<Self> {
        Self::read_bound_budget(reference, set, limits, &mut limits.json.max_nodes.clone())
    }
    pub(crate) fn read_bound_budget(
        reference: &RecordRef,
        set: &crate::ArtifactSet<'_>,
        limits: &Limits,
        nodes: &mut usize,
    ) -> ExamResult<Self> {
        if reference.format != FORMAT {
            return Err(Refusal::new(
                Code::UnsupportedFormat,
                Some(reference.key.clone()),
                "/format",
            ));
        }
        let bytes = set.bind(reference)?;
        let e = Self::decode_budget(bytes, limits, nodes).map_err(|mut e| {
            e.key = Some(reference.key.clone());
            e
        })?;
        if critx_wire::canonical_json_bytes(&e)? != bytes {
            return Err(Refusal::new(
                Code::InvalidRelationship,
                Some(reference.key.clone()),
                "/canonical",
            ));
        }
        Ok(e)
    }
    /// # Errors
    /// Refuses malformed or over-limit JSON and invalid examination relationships.
    pub fn decode(bytes: &[u8], limits: &Limits) -> ExamResult<Self> {
        Self::decode_budget(bytes, limits, &mut limits.json.max_nodes.clone())
    }
    #[expect(
        clippy::map_err_ignore,
        reason = "J-INTERFACE: this boundary reports a fixed failure category; provider messages are not part of the record."
    )]
    fn decode_budget(bytes: &[u8], limits: &Limits, nodes: &mut usize) -> ExamResult<Self> {
        let v = critx_wire::parse_bounded_json_with_budget(bytes, limits.json, nodes).map_err(
            |err| {
                let mut e = Refusal::from(err);
                if e.pointer.is_empty() {
                    e.pointer = "/examination".into();
                }
                e
            },
        )?;
        let bad = || Refusal::new(Code::MalformedInput, None, "/examination");
        let r: Self = serde_json::from_value(v.clone()).map_err(|_| bad())?;
        if serde_json::to_value(&r).map_err(|_| bad())? != v {
            return Err(bad());
        }
        r.validate()?;
        Ok(r)
    }
}
