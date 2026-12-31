//! Independent examination of a `critx.assurance-case/2` GSN assurance case,
//! or of an earlier `critx.assurance-case/1` one, read as it always was.
//!
//! This reader is CERT's own: it shares no code with the Workflow checker that
//! authors use, so an assessment is a second reading of the same bytes. It
//! reports every finding instead of stopping at the first: each structural
//! defect, each Solution whose file is absent from the sealed closure or has
//! other bytes than its stated SHA-256, and each Goal the argument leaves
//! unsupported. Structure, evidence binding and completeness are separate
//! verdicts; whether an argument is true or sufficient is never examined.
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const PROFILE: &str = "critx-cert.assurance-case-examination/1";
pub const FORMAT: &str = "critx.assurance-case/2";
/// The earlier format: no claim points, evidence classes or Context citations.
pub const FORMAT_V1: &str = "critx.assurance-case/1";
pub(crate) const MAX_ITEMS: usize = 1024;
const MAX_TEXT: usize = 4096;
const MAX_PATH: usize = 512;

const KINDS: [&str; 8] = [
    "goal",
    "strategy",
    "solution",
    "context",
    "assumption",
    "justification",
    "away_goal",
    "module",
];
const STATUSES: [&str; 6] = [
    "planned",
    "in_progress",
    "supported",
    "challenged",
    "unknown",
    "not_run",
];
const CLAIM_KINDS: [&str; 4] = ["design_goal", "hypothesis", "observed", "formal"];
const EVIDENCE_KINDS: [&str; 6] = [
    "research",
    "design",
    "observed",
    "formal",
    "synthetic",
    "review",
];
/// Evidence classes: a technical check of a stated property, a human review
/// record and an authored design record.
const CLASSES: [&str; 3] = ["technical_check", "human_review", "design_record"];
const DIMENSIONS: [&str; 5] = [
    "schema_validated",
    "evidence_linked",
    "formally_proved",
    "observed_execution",
    "independently_reviewed",
];

/// One structural defect: a stable code, the element or link it concerns and why.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Defect {
    pub code: &'static str,
    pub element: String,
    pub detail: &'static str,
}

/// One Solution's binding as observed in the sealed closure.
#[derive(Debug, Clone, Serialize)]
pub struct Binding {
    pub solution: String,
    pub path: String,
    pub key: Option<String>,
    pub declared_sha256: String,
    pub observed_sha256: Option<String>,
    pub status: &'static str,
}

/// A Goal the argument does not support, and why.
#[derive(Debug, Clone, Serialize)]
pub struct Unsupported {
    pub goal: String,
    pub reason: &'static str,
}

/// One GSN Challenges relationship (GSN 1:6) and its derived status: `defeated`
/// when the link or its source is defeated; otherwise `defeating` when its
/// source is evidenced (a Solution, an Away Goal or a Goal with support of its
/// own) and its target is defeated, and `open` when the source is a counter-goal
/// without support or the target stands.
#[derive(Debug, Clone, Serialize)]
pub struct Challenge {
    pub id: String,
    pub from: String,
    pub to: String,
    /// `element` or `relationship`.
    pub target: &'static str,
    pub status: &'static str,
}

/// One GSN Assurance Claim Point (1:5) as read: where it stands and the
/// confidence argument its identifier names.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ClaimPoint {
    pub id: String,
    /// `relationship` or `element`.
    pub on: &'static str,
    /// The decorated relationships (several `SupportedBy` relationships of one
    /// Goal when it spans them, 1:5.3.5) or the decorated element.
    pub targets: Vec<String>,
    /// The element the relationships leave, or the decorated element.
    pub subject: String,
    /// The Goal or Away Goal stating the confidence argument.
    pub confidence: String,
}

/// Elements and relationships carrying the Defeated decorator (GSN 1:6.2.4).
#[derive(Debug, Clone, Default, Serialize)]
pub struct Defeated {
    pub elements: Vec<String>,
    pub links: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Examination {
    pub format: &'static str,
    pub case_id: Option<String>,
    pub revision: Option<u64>,
    pub structure: &'static str,
    pub evidence_binding: &'static str,
    pub completeness: &'static str,
    pub defects: Vec<Defect>,
    pub bindings: Vec<Binding>,
    /// Each file a Context cites, bound like a Solution's (`solution` names the Context).
    pub citations: Vec<Binding>,
    pub unsupported_goals: Vec<Unsupported>,
    pub challenges: Vec<Challenge>,
    pub defeated: Defeated,
    /// Elements of the main argument that would be supported if no defeat
    /// took effect and are not supported with them (see the definition below).
    pub unsupported_by_defeat: Vec<String>,
    /// The definition `unsupported_by_defeat` and its count follow, the same in the Workflow check.
    pub unsupported_by_defeat_definition: &'static str,
    pub external_references: Vec<String>,
    /// Every claim point, elements first, then relationships.
    pub claim_points: Vec<ClaimPoint>,
    pub counts: BTreeMap<&'static str, usize>,
    pub semantics: &'static str,
}

impl Examination {
    pub(crate) fn record(
        &self,
        subject: &crate::RecordRef,
        out: &mut crate::Examination,
        local_completeness: bool,
    ) {
        use crate::Outcome;
        let evidence = || vec![crate::raw(subject)];
        let bound = self.binding_ok();
        out.reader("critx-cert");
        for (id, ok) in [
            ("structure", self.structure_ok()),
            ("evidence-binding", bound),
        ] {
            let outcome = if ok { Outcome::Pass } else { Outcome::Fail };
            out.row(id, subject.key.as_str(), outcome, id, evidence());
        }
        if local_completeness {
            let outcome = if !bound {
                Outcome::Fail
            } else if self.complete() {
                Outcome::Pass
            } else {
                Outcome::Unknown
            };
            out.row(
                "completeness",
                subject.key.as_str(),
                outcome,
                "completeness",
                evidence(),
            );
        }
        for d in &self.defects {
            out.row(d.code, &d.element, Outcome::Fail, d.detail, evidence());
        }
        for g in &self.unsupported_goals {
            out.row(
                "unsupported-goal",
                &g.goal,
                Outcome::Unknown,
                g.reason,
                evidence(),
            );
        }
    }

    #[must_use]
    pub fn structure_ok(&self) -> bool {
        self.defects.is_empty()
    }
    #[must_use]
    pub fn binding_ok(&self) -> bool {
        self.structure_ok()
            && self
                .bindings
                .iter()
                .chain(&self.citations)
                .all(|binding| binding.status == "matched")
    }
    /// Every Goal of the main argument supported and no challenge left open.
    #[must_use]
    pub fn complete(&self) -> bool {
        self.binding_ok() && self.unsupported_goals.is_empty() && self.open_challenges() == 0
    }
    /// Challenges in force whose target still stands: undecided doubt.
    #[must_use]
    pub fn open_challenges(&self) -> usize {
        self.challenges
            .iter()
            .filter(|challenge| challenge.status == "open")
            .count()
    }
    /// `pass`, `incomplete` (structure and bindings hold, a Goal is not
    /// supported or a challenge is open) or `fail`.
    #[must_use]
    pub fn outcome(&self) -> &'static str {
        if !self.binding_ok() {
            "fail"
        } else if self.complete() {
            "pass"
        } else {
            "incomplete"
        }
    }
}

struct Node<'a> {
    kind: &'a str,
    status: &'a str,
    undeveloped: bool,
    uninstantiated: bool,
    defeated: bool,
    /// A Goal's claim kind.
    claim: Option<&'a str>,
    /// A Solution's evidence kind.
    evidence: Option<&'a str>,
    /// A Solution's evidence class.
    class: Option<&'a str>,
}

fn text<'a>(object: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    object
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty() && value.len() <= MAX_TEXT)
}

fn identifier(value: Option<&str>) -> Option<&str> {
    value.filter(|value| {
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    })
}

/// An element or link id, as the format closes it: 1 to 64 of `A-Z a-z 0-9 _ -`.
pub(crate) fn element_id(value: Option<&str>) -> Option<&str> {
    value.filter(|value| {
        !value.is_empty()
            && value.len() <= 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    })
}

/// A Solution path as the format closes it: at most 512 bytes of `/`-joined
/// components, each `..` or of `A-Z a-z 0-9 . _ @ + -`, none empty or `.`.
/// Whether it stays inside the closure is the binding's question.
fn portable_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_PATH
        && path.split('/').all(|part| {
            part == ".."
                || (!part.is_empty()
                    && part != "."
                    && part.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric()
                            || matches!(byte, b'.' | b'_' | b'@' | b'+' | b'-')
                    }))
        })
}

/// Whether Solution evidence of `evidence` kind may directly support a Goal of
/// `claim` kind: an observed Goal needs observed evidence, a formal Goal formal.
fn support_compatible(claim: Option<&str>, evidence: Option<&str>) -> bool {
    match claim {
        Some("observed") => evidence == Some("observed"),
        Some("formal") => evidence == Some("formal"),
        _ => true,
    }
}

/// Whether evidence of `kind` may be of `class`: a technical check is
/// observed, formal or design evidence; a human review record review
/// evidence; an authored design record design, research or synthetic evidence.
fn class_admits(class: &str, kind: Option<&str>) -> bool {
    match class {
        "technical_check" => matches!(kind, Some("observed" | "formal" | "design")),
        "human_review" => kind == Some("review"),
        "design_record" => matches!(kind, Some("design" | "research" | "synthetic")),
        _ => false,
    }
}

/// A claim point's identifier and the confidence argument it names, from a
/// closed `{id, confidence}` object.
fn read_point(value: &Value) -> Option<(&str, &str)> {
    let point = value
        .as_object()
        .filter(|point| closed(point, &["id", "confidence"], &["id", "confidence"]))?;
    Some((
        element_id(point.get("id").and_then(Value::as_str))?,
        point.get("confidence")?.as_str()?,
    ))
}

fn closed(object: &Map<String, Value>, allowed: &[&str], required: &[&str]) -> bool {
    object.keys().all(|key| allowed.contains(&key.as_str()))
        && required.iter().all(|key| object.contains_key(*key))
}

fn digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The key a case-relative path names: the case directory joined with the
/// path, `..` resolved lexically; `None` when it leaves the closure root.
fn resolve(case_key: &str, path: &str) -> Option<String> {
    if path.is_empty() || path.contains('\\') || path.contains(':') || path.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = case_key.split('/').collect();
    parts.pop();
    for part in path.split('/') {
        match part {
            ".." => {
                parts.pop()?;
            }
            "" | "." => return None,
            part => parts.push(part),
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

/// Examine one case held under `case_key`; `bytes_of` returns a sealed file's bytes.
pub fn examine<'b>(
    case_key: &str,
    raw: &[u8],
    bytes_of: &dyn Fn(&str) -> Option<&'b [u8]>,
) -> Examination {
    let document = crate::parse_strict_json(raw).ok();
    // Resolve every citation, even when keys repeat. The borrowed originals
    // live through this call; only the very same immutable slice shares a hash.
    let mut digests = BTreeMap::new();
    examine_document(case_key, document.as_ref(), None, &mut |key| {
        let bytes = bytes_of(key)?;
        let digest = digests
            .entry((bytes.as_ptr(), bytes.len()))
            .or_insert_with(|| crate::sha256_text(bytes));
        Some(digest.clone())
    })
}

/// Facts for the enclosing case graph, derived while the admitted relationships
/// and the main argument are available. They do not change the public case record.
#[derive(Clone, Copy, Default)]
pub(crate) struct Argument {
    pub bounded: bool,
    pub challenges: usize,
    pub unresolved: usize,
}

/// The set reader parses each original once under a shared JSON budget and
/// supplies digests only for inventory entries already matched to sealed bytes.
#[expect(
    clippy::too_many_lines,
    reason = "baseline site (ci/lint-sites.toml): the GSN reader emits ordered structural, evidence and completeness defects for one case."
)]
pub(crate) fn examine_document(
    case_key: &str,
    document: Option<&Value>,
    linked: Option<&mut Argument>,
    digest_of: &mut dyn FnMut(&str) -> Option<String>,
) -> Examination {
    struct Link<'a> {
        id: &'a str,
        kind: &'a str,
        from: &'a str,
        to: &'a str,
        defeated: bool,
        claim_point: Option<&'a Value>,
    }
    // One support rule for the whole case, main argument and counter-arguments
    // alike (GSN 1:6.3.6-1:6.3.8, 2:11.2.4): an element supports when it is not
    // defeated and not openly challenged; a Goal or Strategy also when it is
    // argued (developed, every supporting and contextual link and element
    // standing); a Solution when its bytes match. Only the set graph
    // can resolve external support. A cycle cannot support its own premise.
    struct Eval<'g, 'a> {
        elements: &'g BTreeMap<&'a str, Node<'a>>,
        children: &'g BTreeMap<&'a str, Vec<(&'a str, &'a str)>>,
        contexts: &'g BTreeMap<&'a str, Vec<(&'a str, &'a str)>>,
        admitted: &'g BTreeMap<&'a str, &'g Link<'a>>,
        /// Challenges by the node or link they target.
        against: &'g BTreeMap<&'a str, Vec<&'g Link<'a>>>,
        counters: &'g BTreeSet<&'a str>,
        matched: &'g BTreeSet<&'a str>,
        /// Read the argument as if nothing were defeated, to count what a defeat leaves unsupported.
        ignore_defeat: bool,
        graph_follows: bool,
        kinds: &'g BTreeSet<(&'a str, &'a str)>,
        confidence: &'g BTreeMap<&'a str, Vec<&'a str>>,
        /// `None` while being evaluated.
        supported: BTreeMap<&'a str, Option<bool>>,
        argued: BTreeMap<&'a str, Option<bool>>,
        status: BTreeMap<&'a str, Option<&'static str>>,
    }
    impl<'a> Eval<'_, 'a> {
        fn defeated(&self, id: &str) -> bool {
            self.elements.get(id).map_or_else(
                || self.admitted.get(id).is_some_and(|link| link.defeated),
                |node| node.defeated,
            )
        }
        /// Whether the Defeated decorator on `id` takes effect: only when a
        /// challenge targeting it is defeating (a qualified source, neither
        /// openly challenged nor itself defeated).
        fn effective(&mut self, id: &str) -> bool {
            if !self.defeated(id) {
                return false;
            }
            // A counter-goal neither supported nor undeveloped is never defeated.
            let elements = self.elements;
            if let Some((key, node)) = elements.get_key_value(id)
                && node.kind == "goal"
                && !node.undeveloped
                && self.counters.contains(id)
                && !self.argued_of(key)
            {
                return false;
            }
            let against = self.against;
            against
                .get(id)
                .into_iter()
                .flatten()
                .any(|challenge| self.status_of(challenge) == "defeating")
        }
        fn openly_challenged(&mut self, id: &str) -> bool {
            let against = self.against;
            against
                .get(id)
                .into_iter()
                .flatten()
                .any(|challenge| self.status_of(challenge) == "open")
        }
        /// A counter-goal can defeat or be defeated only when it is argued or
        /// marked undeveloped; a Solution or Away Goal always can.
        fn qualified(&mut self, id: &'a str) -> bool {
            let elements = self.elements;
            elements
                .get(id)
                .is_some_and(|node| node.kind != "goal" || node.undeveloped)
                || self.argued_of(id)
        }
        fn status_of(&mut self, challenge: &Link<'a>) -> &'static str {
            match self.status.get(challenge.id) {
                Some(Some(known)) => return known,
                // Undecided while its own evaluation is under way.
                Some(None) => return "open",
                None => {}
            }
            self.status.insert(challenge.id, None);
            let elements = self.elements;
            let Some(source) = elements.get(challenge.from) else {
                self.status.insert(challenge.id, Some("open"));
                return "open";
            };
            let value = if source.kind == "goal" && !self.qualified(challenge.from) {
                "open"
            } else if self.effective(challenge.id) || self.effective(challenge.from) {
                "defeated"
            } else if challenge.defeated || source.defeated {
                // A Defeated decorator without a defeating challenge does not
                // take effect; the decorated challenge stays open.
                "open"
            } else if self.defeated(challenge.to)
                && !self.openly_challenged(challenge.from)
                && !self.openly_challenged(challenge.id)
            {
                "defeating"
            } else {
                "open"
            };
            self.status.insert(challenge.id, Some(value));
            value
        }
        fn link_stands(&mut self, link: &str) -> bool {
            (self.ignore_defeat || !self.effective(link)) && !self.openly_challenged(link)
        }
        fn supported_of(&mut self, id: &'a str) -> bool {
            match self.supported.get(id) {
                Some(Some(known)) => return *known,
                Some(None) => return false,
                None => {}
            }
            self.supported.insert(id, None);
            let elements = self.elements;
            let Some(node) = elements.get(id) else {
                self.supported.insert(id, Some(false));
                return false;
            };
            let confidence = self.confidence;
            // The set graph checks status and instantiation alongside
            // external dependencies and reports the specific open element.
            let value = (self.graph_follows
                || (!node.uninstantiated
                    && (node.status == "supported" || (self.ignore_defeat && self.effective(id)))))
                && (self.ignore_defeat || !self.effective(id))
                && !self.openly_challenged(id)
                && (self.graph_follows
                    || confidence
                        .get(id)
                        .into_iter()
                        .flatten()
                        .all(|root| self.supported_of(root)))
                && match node.kind {
                    "solution" => self.matched.contains(id),
                    "away_goal" | "module" => self.graph_follows,
                    "goal" | "strategy" => self.argued_of(id),
                    _ => true,
                };
            self.supported.insert(id, Some(value));
            value
        }
        /// Developed with every supporting and contextual link and element
        /// standing; the element's own defeat and challenges are not read here.
        fn argued_of(&mut self, id: &'a str) -> bool {
            match self.argued.get(id) {
                Some(Some(known)) => return *known,
                Some(None) => return false,
                None => {}
            }
            self.argued.insert(id, None);
            let (children, contexts) = (self.children, self.contexts);
            let value = self.elements.get(id).is_some_and(|node| {
                !node.undeveloped
                    && (self.graph_follows
                        || match node.claim {
                            Some(kind @ ("formal" | "observed")) => {
                                self.kinds.contains(&(id, kind))
                            }
                            _ => true,
                        })
            }) && children.get(id).is_some_and(|below| !below.is_empty())
                && children
                    .get(id)
                    .into_iter()
                    .chain(contexts.get(id))
                    .flatten()
                    .all(|(link, next)| self.link_stands(link) && self.supported_of(next));
            self.argued.insert(id, Some(value));
            value
        }
    }
    let mut out = Examination {
        format: "critx-cert.assurance-case-examination/1",
        case_id: None,
        revision: None,
        structure: "not_satisfied",
        evidence_binding: "not_satisfied",
        completeness: "not_satisfied",
        defects: Vec::new(),
        bindings: Vec::new(),
        citations: Vec::new(),
        unsupported_goals: Vec::new(),
        challenges: Vec::new(),
        defeated: Defeated::default(),
        unsupported_by_defeat: Vec::new(),
        unsupported_by_defeat_definition: "elements of the main argument that would be supported if no defeat took effect and are not supported with them",
        external_references: Vec::new(),
        claim_points: Vec::new(),
        counts: BTreeMap::new(),
        semantics: "argument structure, Solution byte bindings, undeveloped Goals, challenges and defeat of the supplied case; truth or sufficiency of the argument, domain acceptance and authority are not established",
    };
    let defect = |out: &mut Examination, code, element: &str, detail| {
        out.defects.push(Defect {
            code,
            element: element.to_owned(),
            detail,
        });
    };
    let Some(root) = document.and_then(Value::as_object) else {
        defect(
            &mut out,
            "format",
            "case",
            "the case is not one duplicate-key-free JSON object",
        );
        return out;
    };
    if !matches!(
        root.get("format").and_then(Value::as_str),
        Some(FORMAT | FORMAT_V1)
    ) || !closed(
        root,
        &["format", "case", "nodes", "links", "authority_boundary"],
        &["format", "case", "nodes", "links", "authority_boundary"],
    ) {
        defect(
            &mut out,
            "format",
            "case",
            "the document is not a closed critx.assurance-case/2 or /1 case",
        );
        return out;
    }
    // Claim points, evidence classes and Context citations are members of /2.
    let v2 = root.get("format").and_then(Value::as_str) == Some(FORMAT);
    let (Some(header), Some(nodes), Some(links), Some(authority)) = (
        root.get("case").and_then(Value::as_object),
        root.get("nodes").and_then(Value::as_array),
        root.get("links").and_then(Value::as_array),
        root.get("authority_boundary").and_then(Value::as_object),
    ) else {
        defect(
            &mut out,
            "format",
            "case",
            "case, nodes, links and authority_boundary have the wrong types",
        );
        return out;
    };
    if !closed(
        authority,
        &["domain_acceptance", "external_authority"],
        &["domain_acceptance", "external_authority"],
    ) || authority.values().any(|value| value != &Value::Bool(false))
    {
        defect(
            &mut out,
            "authority_claimed",
            "authority_boundary",
            "a case establishes neither domain acceptance nor external authority",
        );
    }
    if !closed(
        header,
        &["id", "title", "subject", "root_goal", "revision", "modules"],
        &["id", "title", "subject", "root_goal", "revision", "modules"],
    ) || identifier(header.get("id").and_then(Value::as_str)).is_none()
        || text(header, "title").is_none()
        || text(header, "subject").is_none()
    {
        defect(
            &mut out,
            "header",
            "case",
            "the case header is not closed or lacks id, title or subject",
        );
    }
    out.case_id = identifier(header.get("id").and_then(Value::as_str)).map(str::to_owned);
    let revision = header.get("revision").and_then(Value::as_object);
    out.revision = revision
        .and_then(|revision| revision.get("number"))
        .and_then(Value::as_u64);
    let revision_ok = revision.is_some_and(|revision| {
        closed(
            revision,
            &["number", "predecessor_sha256"],
            &["number", "predecessor_sha256"],
        ) && match (
            revision.get("number").and_then(Value::as_u64),
            revision.get("predecessor_sha256"),
        ) {
            (Some(1), Some(Value::Null)) => true,
            (Some(number), Some(Value::String(value))) => number > 1 && digest(value),
            _ => false,
        }
    });
    if !revision_ok {
        defect(
            &mut out,
            "revision",
            "case.revision",
            "revision 1 has no predecessor; a later revision names its predecessor's SHA-256",
        );
    }
    let mut modules = BTreeSet::new();
    if !header.get("modules").is_some_and(Value::is_array) {
        defect(
            &mut out,
            "module",
            "case.modules",
            "modules is an array of {id, title}",
        );
    }
    for module in header
        .get("modules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let id = module
            .as_object()
            .filter(|module| {
                closed(module, &["id", "title"], &["id", "title"])
                    && text(module, "title").is_some()
            })
            .and_then(|module| identifier(module.get("id").and_then(Value::as_str)));
        match id {
            Some(id) if modules.insert(id) => {}
            _ => defect(
                &mut out,
                "module",
                "case.modules",
                "a module is malformed or repeated",
            ),
        }
    }
    if nodes.is_empty() || nodes.len() > MAX_ITEMS || links.len() > MAX_ITEMS {
        defect(
            &mut out,
            "bounds",
            "nodes",
            "a case has 1 to 1024 nodes and at most 1024 links",
        );
        return out;
    }

    let mut elements: BTreeMap<&str, Node<'_>> = BTreeMap::new();
    let mut evidence: Vec<(&str, &str, &str)> = Vec::new();
    // Claim points on elements, in document order: the element and the raw decorator.
    let mut node_points: Vec<(&str, &Value)> = Vec::new();
    // Each Context's cited files: (context, path, sha256).
    let mut cited: Vec<(&str, &str, &str)> = Vec::new();
    for (index, value) in nodes.iter().enumerate() {
        let Some(node) = value.as_object() else {
            defect(
                &mut out,
                "node",
                &format!("nodes[{index}]"),
                "a node is not an object",
            );
            continue;
        };
        let Some(id) = element_id(node.get("id").and_then(Value::as_str)) else {
            defect(
                &mut out,
                "node",
                &format!("nodes[{index}]"),
                "a node has no valid id (1 to 64 of A-Z a-z 0-9 _ -)",
            );
            continue;
        };
        let kind = node
            .get("kind")
            .and_then(Value::as_str)
            .filter(|kind| KINDS.contains(kind));
        let status = node
            .get("status")
            .and_then(Value::as_str)
            .filter(|status| STATUSES.contains(status));
        let flags = (
            node.get("undeveloped").and_then(Value::as_bool),
            node.get("uninstantiated").and_then(Value::as_bool),
        );
        let allowed = [
            "id",
            "kind",
            "statement",
            "module",
            "status",
            "undeveloped",
            "uninstantiated",
            "claim_kind",
            "pcx_claim",
            "evidence",
            "away",
            "defeated",
            "claim_point",
            "cites",
        ];
        let required = [
            "id",
            "kind",
            "statement",
            "status",
            "undeveloped",
            "uninstantiated",
        ];
        let (Some(kind), Some(status), (Some(undeveloped), Some(uninstantiated))) =
            (kind, status, flags)
        else {
            defect(
                &mut out,
                "node",
                id,
                "kind, status, undeveloped or uninstantiated is missing or not admitted",
            );
            continue;
        };
        let defeated = node.get("defeated").and_then(Value::as_bool);
        if !closed(node, &allowed, &required)
            || text(node, "statement").is_none()
            || (node.contains_key("defeated") && defeated.is_none())
        {
            defect(
                &mut out,
                "node",
                id,
                "the node has an unknown member or no statement",
            );
        }
        if node.get("module").is_some_and(|module| {
            !module
                .as_str()
                .is_some_and(|module| modules.contains(module))
        }) {
            defect(
                &mut out,
                "module",
                id,
                "the node names an undeclared module",
            );
        }
        let goal = kind == "goal";
        let claim = node.get("claim_kind").and_then(Value::as_str);
        if goal != claim.is_some_and(|claim| CLAIM_KINDS.contains(&claim))
            || (!goal && node.contains_key("claim_kind"))
        {
            defect(
                &mut out,
                "claim_kind",
                id,
                "a Goal, and only a Goal, declares an admitted claim_kind",
            );
        }
        if node
            .get("pcx_claim")
            .is_some_and(|claim| !goal || identifier(claim.as_str()).is_none())
        {
            defect(
                &mut out,
                "pcx_claim",
                id,
                "only a Goal names a PCX claim, by identifier",
            );
        }
        match (kind, node.get("evidence").and_then(Value::as_object)) {
            ("solution", Some(binding)) => {
                let (path, sha256) = (
                    binding.get("path").and_then(Value::as_str),
                    binding.get("sha256").and_then(Value::as_str),
                );
                let typed = binding
                    .get("kind")
                    .and_then(Value::as_str)
                    .is_some_and(|kind| EVIDENCE_KINDS.contains(&kind))
                    && binding
                        .get("dimension")
                        .and_then(Value::as_str)
                        .is_some_and(|dimension| DIMENSIONS.contains(&dimension));
                match (path, sha256) {
                    (Some(path), Some(sha256))
                        if typed
                            && portable_path(path)
                            && digest(sha256)
                            && closed(
                                binding,
                                &["path", "sha256", "kind", "dimension", "class", "property"],
                                if v2 {
                                    &["path", "sha256", "kind", "dimension", "class"]
                                } else {
                                    &["path", "sha256", "kind", "dimension"]
                                },
                            ) =>
                    {
                        evidence.push((id, path, sha256));
                    }
                    _ => defect(
                        &mut out,
                        "evidence",
                        id,
                        "a Solution binds a portable relative path, sha256, an admitted kind, a support dimension and an evidence class",
                    ),
                }
                let class = binding.get("class").and_then(Value::as_str);
                let kind = binding.get("kind").and_then(Value::as_str);
                if class.is_some_and(|class| !class_admits(class, kind))
                    || binding.get("class").is_some_and(|class| {
                        !class.as_str().is_some_and(|class| CLASSES.contains(&class))
                    })
                {
                    defect(
                        &mut out,
                        "evidence_class",
                        id,
                        "a technical check is observed, formal or design evidence, a human review record review evidence, and an authored design record design, research or synthetic evidence",
                    );
                }
                let property = binding.get("property");
                let stated = property
                    .and_then(Value::as_str)
                    .is_some_and(|text| !text.trim().is_empty() && text.len() <= MAX_TEXT);
                if !v2 && (binding.contains_key("class") || property.is_some()) {
                    defect(
                        &mut out,
                        "format_version",
                        id,
                        "evidence classes belong to critx.assurance-case/2",
                    );
                } else if v2
                    && ((class == Some("technical_check")) != stated
                        || (property.is_some() && !stated))
                {
                    defect(
                        &mut out,
                        "evidence_property",
                        id,
                        "a technical check, and only a technical check, states the property it checks",
                    );
                }
            }
            ("solution", None) => defect(&mut out, "evidence", id, "a Solution binds evidence"),
            (_, _) if node.contains_key("evidence") => {
                defect(&mut out, "evidence", id, "only a Solution binds evidence");
            }
            _ => {}
        }
        let away = node.get("away").and_then(Value::as_object);
        match (kind, away) {
            ("away_goal" | "module", Some(away)) => {
                let module = identifier(away.get("module").and_then(Value::as_str));
                let named = identifier(away.get("goal").and_then(Value::as_str));
                let ok = module.is_some()
                    && closed(away, &["module", "goal"], &["module"])
                    && (kind == "module") != away.contains_key("goal")
                    && (kind == "module" || named.is_some());
                if ok {
                    out.external_references.push(match named {
                        Some(goal) => format!("{}:{goal}", module.unwrap_or_default()),
                        None => module.unwrap_or_default().to_owned(),
                    });
                } else {
                    defect(
                        &mut out,
                        "away",
                        id,
                        "an Away Goal names its module and goal; a Module names its module only",
                    );
                }
            }
            ("away_goal" | "module", None) => defect(
                &mut out,
                "away",
                id,
                "an Away Goal or Module names its module",
            ),
            _ if node.contains_key("away") => defect(
                &mut out,
                "away",
                id,
                "only an Away Goal or Module names a module",
            ),
            _ => {}
        }
        if !v2 && (node.contains_key("claim_point") || node.contains_key("cites")) {
            defect(
                &mut out,
                "format_version",
                id,
                "claim points and Context citations belong to critx.assurance-case/2",
            );
        }
        match (kind, node.get("cites")) {
            (_, None) => {}
            ("context", Some(bindings)) => {
                let entries = bindings
                    .as_array()
                    .filter(|entries| !entries.is_empty() && entries.len() <= 64);
                for cite in entries.into_iter().flatten() {
                    let parts = cite
                        .as_object()
                        .filter(|cite| closed(cite, &["path", "sha256"], &["path", "sha256"]))
                        .and_then(|cite| {
                            Some((
                                cite.get("path")?
                                    .as_str()
                                    .filter(|path| portable_path(path))?,
                                cite.get("sha256")?.as_str().filter(|sha| digest(sha))?,
                            ))
                        });
                    match parts {
                        Some((path, sha256)) => cited.push((id, path, sha256)),
                        None => defect(
                            &mut out,
                            "cites",
                            id,
                            "a citation is a closed {path, sha256} with a portable relative path",
                        ),
                    }
                }
                if entries.is_none() {
                    defect(&mut out, "cites", id, "a Context cites 1 to 64 artifacts");
                }
            }
            (_, Some(_)) => defect(&mut out, "cites", id, "only a Context cites artifacts"),
        }
        if let Some(point) = node.get("claim_point") {
            if matches!(kind, "solution" | "context") {
                node_points.push((id, point));
            } else {
                defect(
                    &mut out,
                    "claim_point_place",
                    id,
                    "a claim point decorates a Solution or Context, or a SupportedBy or InContextOf relationship",
                );
            }
        }
        if undeveloped && !matches!(kind, "goal" | "strategy") {
            defect(
                &mut out,
                "undeveloped",
                id,
                "only a Goal or Strategy is undeveloped",
            );
        }
        if undeveloped && status == "supported" {
            defect(
                &mut out,
                "status",
                id,
                "an undeveloped element is not supported",
            );
        }
        if elements
            .insert(
                id,
                Node {
                    kind,
                    status,
                    undeveloped,
                    uninstantiated,
                    defeated: defeated.unwrap_or(false),
                    claim: claim.filter(|_| goal),
                    evidence: node
                        .get("evidence")
                        .and_then(|evidence| evidence.get("kind"))
                        .and_then(Value::as_str),
                    class: node
                        .get("evidence")
                        .and_then(|evidence| evidence.get("class"))
                        .and_then(Value::as_str),
                },
            )
            .is_some()
        {
            defect(&mut out, "duplicate", id, "the node id is repeated");
        }
    }
    let root_goal = header
        .get("root_goal")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if elements
        .get(root_goal)
        .is_none_or(|node| node.kind != "goal")
    {
        defect(
            &mut out,
            "root_goal",
            "case.root_goal",
            "the root goal names no Goal of the case",
        );
    }

    // Links: one closed record each, in one id namespace with the nodes.
    let mut parsed: Vec<Link<'_>> = Vec::new();
    let mut link_ids = BTreeSet::new();
    for (index, value) in links.iter().enumerate() {
        let link = value.as_object().filter(|link| {
            closed(
                link,
                &["id", "kind", "from", "to", "defeated", "claim_point"],
                &["id", "kind", "from", "to"],
            ) && link.get("defeated").is_none_or(Value::is_boolean)
        });
        let parts = link.and_then(|link| {
            Some(Link {
                id: element_id(link.get("id").and_then(Value::as_str))?,
                kind: link.get("kind")?.as_str()?,
                from: link.get("from")?.as_str()?,
                to: link.get("to")?.as_str()?,
                defeated: link
                    .get("defeated")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                claim_point: link.get("claim_point"),
            })
        });
        let Some(link) = parts else {
            defect(
                &mut out,
                "link",
                &format!("links[{index}]"),
                "a link is not a closed {id, kind, from, to, defeated?, claim_point?} object",
            );
            continue;
        };
        if !link_ids.insert(link.id) {
            defect(&mut out, "duplicate", link.id, "the link id is repeated");
        }
        if elements.contains_key(link.id) {
            defect(
                &mut out,
                "id_namespace",
                link.id,
                "a link id is also a node id; nodes and links share one namespace",
            );
        }
        parsed.push(link);
    }
    let goal_like = |kind: &str| matches!(kind, "goal" | "away_goal" | "module");
    let mut children: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    let mut parents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut contexts: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    // Admitted links by id, and the admitted challenges in document order.
    let mut admitted: BTreeMap<&str, &Link<'_>> = BTreeMap::new();
    let mut challenge_links: Vec<&Link<'_>> = Vec::new();
    let mut pairs = BTreeSet::new();
    for link in &parsed {
        let Link {
            id, kind, from, to, ..
        } = *link;
        if kind == "challenges" {
            // GSN 1:6.2.6 / Table 1:6-2: a goal (in any form) or a solution
            // challenges any element or any relationship.
            let source_ok = elements
                .get(from)
                .is_some_and(|source| matches!(source.kind, "goal" | "away_goal" | "solution"));
            let target_ok = (to != from && elements.contains_key(to))
                || (to != id && link_ids.contains(to) && !elements.contains_key(to));
            if !source_ok || !target_ok {
                defect(
                    &mut out,
                    "challenge_endpoint",
                    id,
                    "a challenge runs from a Goal, Away Goal or Solution to another element or to a relationship",
                );
                continue;
            }
        } else {
            let (Some(source), Some(target)) = (elements.get(from), elements.get(to)) else {
                defect(
                    &mut out,
                    "link_endpoint",
                    id,
                    "the link names a node the case does not have",
                );
                continue;
            };
            // Table 1:2-2 with the Away Goal and Module connections of Table 1:4-2.
            let admissible = match kind {
                "supported_by" => match source.kind {
                    "goal" => matches!(
                        target.kind,
                        "goal" | "strategy" | "solution" | "away_goal" | "module"
                    ),
                    "strategy" => matches!(target.kind, "goal" | "away_goal"),
                    _ => false,
                },
                "in_context_of" => {
                    matches!(source.kind, "goal" | "strategy")
                        && matches!(
                            target.kind,
                            "context" | "assumption" | "justification" | "away_goal" | "module"
                        )
                }
                _ => {
                    defect(
                        &mut out,
                        "link_kind",
                        id,
                        "the link kind is not supported_by, in_context_of or challenges",
                    );
                    continue;
                }
            };
            if !admissible {
                defect(
                    &mut out,
                    "link_endpoint",
                    id,
                    "the link joins element kinds GSN does not join that way",
                );
                continue;
            }
            if kind == "supported_by"
                && source.kind == "goal"
                && target.kind == "solution"
                && !support_compatible(source.claim, target.evidence)
            {
                defect(
                    &mut out,
                    "support_kind",
                    id,
                    "an observed Goal needs observed evidence and a formal Goal formal evidence",
                );
            }
        }
        if !pairs.insert((kind, from, to)) {
            defect(&mut out, "duplicate", id, "the same link is declared twice");
        }
        admitted.entry(id).or_insert(link);
        match kind {
            "supported_by" => {
                children.entry(from).or_default().push((id, to));
                parents.entry(to).or_default().push(from);
            }
            "in_context_of" => contexts.entry(from).or_default().push((id, to)),
            _ => challenge_links.push(link),
        }
    }
    // GSN 1:6.3.12: the inference to several supporting goals is indivisible,
    // so a challenge to it goes through the Strategy that states it.
    let joint: BTreeSet<_> = children
        .iter()
        .filter_map(|(&from, below)| {
            below
                .iter()
                .filter(|(_, child)| elements.get(child).is_some_and(|node| goal_like(node.kind)))
                .nth(1)
                .map(|_| from)
        })
        .collect();
    for challenge in &challenge_links {
        let Some(target) = admitted
            .get(challenge.to)
            .filter(|target| target.kind == "supported_by")
        else {
            continue;
        };
        if elements
            .get(target.to)
            .is_some_and(|node| goal_like(node.kind))
            && joint.contains(target.from)
        {
            defect(
                &mut out,
                "challenge_inference",
                challenge.id,
                "a challenge to one of several supporting Goals must challenge the Strategy that states the inference",
            );
        }
    }

    // Claim points (GSN 1:5): an identifier naming a confidence argument (a
    // Goal of the case other than the root goal, or an Away Goal for a goal in
    // another module), on a Solution, a Context, a SupportedBy or an
    // InContextOf relationship; never on one leg below a Strategy (1:5.3.3);
    // over the support of a Goal on every SupportedBy relationship of it
    // (1:5.3.5); an identifier unique except across those relationships.
    let names_confidence = |confidence: &str| {
        elements.get(confidence).is_some_and(|node| {
            (node.kind == "goal" && confidence != root_goal) || node.kind == "away_goal"
        })
    };
    let mut point_indices = BTreeMap::new();
    let mut spans = BTreeMap::new();
    for link in parsed.iter().filter(|link| link.kind == "supported_by") {
        let common = spans.entry(link.from).or_insert(link.claim_point);
        if *common != link.claim_point {
            *common = None;
        }
    }
    for (id, value) in &node_points {
        match read_point(value) {
            Some((point, confidence)) if names_confidence(confidence) => {
                if point_indices.contains_key(point) {
                    defect(
                        &mut out,
                        "claim_point_id",
                        id,
                        "a claim point identifier is unique in the case",
                    );
                } else {
                    point_indices.insert(point, out.claim_points.len());
                    out.claim_points.push(ClaimPoint {
                        id: point.to_owned(),
                        on: "element",
                        targets: vec![(*id).to_owned()],
                        subject: (*id).to_owned(),
                        confidence: confidence.to_owned(),
                    });
                }
            }
            Some(_) => defect(
                &mut out,
                "claim_point_confidence",
                id,
                "the claim point's identifier names no confidence argument of the case",
            ),
            None => defect(
                &mut out,
                "claim_point",
                id,
                "a claim point is a closed {id, confidence} object",
            ),
        }
    }
    for link in &parsed {
        let Some(value) = link.claim_point else {
            continue;
        };
        if !v2 {
            defect(
                &mut out,
                "format_version",
                link.id,
                "claim points belong to critx.assurance-case/2",
            );
            continue;
        }
        if !admitted.contains_key(link.id) || !matches!(link.kind, "supported_by" | "in_context_of")
        {
            defect(
                &mut out,
                "claim_point_place",
                link.id,
                "a claim point decorates a SupportedBy or InContextOf relationship, not a challenge",
            );
            continue;
        }
        if link.kind == "supported_by"
            && elements
                .get(link.from)
                .is_some_and(|node| node.kind == "strategy")
        {
            defect(
                &mut out,
                "claim_point_strategy_leg",
                link.id,
                "a claim point on one leg below a Strategy is ambiguous; it belongs on the relationship from the Goal to the Strategy",
            );
            continue;
        }
        let Some((point, confidence)) = read_point(value) else {
            defect(
                &mut out,
                "claim_point",
                link.id,
                "a claim point is a closed {id, confidence} object",
            );
            continue;
        };
        if !names_confidence(confidence) {
            defect(
                &mut out,
                "claim_point_confidence",
                link.id,
                "the claim point's identifier names no confidence argument of the case",
            );
            continue;
        }
        if link.kind == "supported_by" && spans.get(link.from) != Some(&Some(value)) {
            defect(
                &mut out,
                "claim_point_span",
                link.id,
                "a claim point on the support of a Goal spans every SupportedBy relationship of that Goal",
            );
            continue;
        }
        match point_indices
            .get(point)
            .and_then(|&i| out.claim_points.get_mut(i))
        {
            None => {
                point_indices.insert(point, out.claim_points.len());
                out.claim_points.push(ClaimPoint {
                    id: point.to_owned(),
                    on: "relationship",
                    targets: vec![link.id.to_owned()],
                    subject: link.from.to_owned(),
                    confidence: confidence.to_owned(),
                });
            }
            Some(other)
                if link.kind == "supported_by"
                    && other.on == "relationship"
                    && other.subject == link.from
                    && other.confidence == confidence =>
            {
                other.targets.push(link.id.to_owned());
            }
            Some(_) => defect(
                &mut out,
                "claim_point_id",
                link.id,
                "a claim point identifier is unique in the case, spanning only the SupportedBy relationships of one Goal",
            ),
        }
    }
    let counters: BTreeSet<_> = challenge_links.iter().map(|link| link.from).collect();
    // A defeat is marked only where a challenge in force targets it.
    let challenged_in_force: BTreeSet<_> = challenge_links
        .iter()
        .filter(|link| !link.defeated && elements.get(link.from).is_some_and(|node| !node.defeated))
        .map(|link| link.to)
        .collect();
    for (id, node) in &elements {
        if node.defeated {
            out.defeated.elements.push((*id).to_owned());
            if !challenged_in_force.contains(id) {
                defect(
                    &mut out,
                    "defeat_without_challenge",
                    id,
                    "a defeated element is the target of a challenge in force",
                );
            }
        }
    }
    for link in &parsed {
        if link.defeated {
            out.defeated.links.push(link.id.to_owned());
            if !challenged_in_force.contains(link.id) {
                defect(
                    &mut out,
                    "defeat_without_challenge",
                    link.id,
                    "a defeated relationship is the target of a challenge in force",
                );
            }
        }
    }
    if parents.contains_key(root_goal) {
        defect(
            &mut out,
            "root_goal",
            root_goal,
            "the root goal supports another element",
        );
    }
    // Cycles: repeatedly remove elements without remaining supported-by parents.
    let mut indegree: BTreeMap<&str, usize> = elements
        .keys()
        .map(|id| (*id, parents.get(id).map_or(0, Vec::len)))
        .collect();
    let mut ready: Vec<&str> = indegree
        .iter()
        .filter(|(_, count)| **count == 0)
        .map(|(id, _)| *id)
        .collect();
    let mut order = Vec::new();
    while let Some(id) = ready.pop() {
        order.push(id);
        for (_, child) in children.get(id).into_iter().flatten() {
            if let Some(count) = indegree.get_mut(child) {
                *count -= 1;
                if *count == 0 {
                    ready.push(child);
                }
            }
        }
    }
    let acyclic = order.len() == elements.len();
    // Carry evidence kinds along support only, never along context or
    // confidence edges. Mixed strategies need at least one matching leaf.
    let mut kinds = BTreeSet::new();
    for id in order.into_iter().rev() {
        for kind in ["observed", "formal"] {
            if elements.get(id).is_some_and(|n| n.evidence == Some(kind))
                || children
                    .get(id)
                    .into_iter()
                    .flatten()
                    .any(|(_, child)| kinds.contains(&(*child, kind)))
            {
                kinds.insert((id, kind));
            }
        }
    }
    if !acyclic {
        defect(
            &mut out,
            "cycle",
            "links",
            "the supported-by relation contains a cycle",
        );
    }
    // The main argument: what the root reaches through support and context.
    let mut main: BTreeSet<&str> = BTreeSet::new();
    let mut stack = vec![root_goal];
    while let Some(id) = stack.pop() {
        if elements.contains_key(id) && main.insert(id) {
            for (_, next) in children
                .get(id)
                .into_iter()
                .chain(contexts.get(id))
                .flatten()
            {
                stack.push(next);
            }
        }
    }
    // Everything hangs off the root: a link once its source is reached, a
    // challenge and its source once its target is reached.
    // A confidence argument hangs off the claim point that names it; it is
    // not part of the main argument.
    let points = std::mem::take(&mut out.claim_points);
    let mut connected: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for point in &points {
        for target in &point.targets {
            connected.entry(target).or_default().push(&point.confidence);
        }
    }
    for link in admitted.values() {
        let (start, end) = if link.kind == "challenges" {
            (link.to, link.from)
        } else {
            (link.from, link.to)
        };
        connected.entry(start).or_default().extend([link.id, end]);
    }
    let mut reached = BTreeSet::new();
    let mut stack: Vec<_> = main.iter().copied().collect();
    while let Some(id) = stack.pop() {
        if reached.insert(id) {
            stack.extend(connected.get(id).into_iter().flatten());
        }
    }
    for (id, node) in &elements {
        if !reached.contains(id) {
            defect(
                &mut out,
                "unreachable",
                id,
                "the element is not connected to the root goal",
            );
        }
        let leaf = !children.contains_key(id);
        if matches!(node.kind, "goal" | "strategy") {
            // A counter-goal may stand without support: its challenge stays open.
            let exempt = node.kind == "goal" && counters.contains(id);
            if leaf && !node.undeveloped && !exempt {
                defect(
                    &mut out,
                    "unsolved_leaf",
                    id,
                    "a Goal or Strategy without supported-by children is neither solved nor marked undeveloped",
                );
            }
            if !leaf && node.undeveloped {
                defect(
                    &mut out,
                    "developed_undeveloped",
                    id,
                    "an element with supported-by children is marked undeveloped",
                );
            }
        }
        if node.kind == "strategy"
            && parents.get(id).is_none_or(|above| {
                above.is_empty()
                    || above
                        .iter()
                        .any(|parent| elements.get(parent).is_none_or(|node| node.kind != "goal"))
            })
        {
            defect(
                &mut out,
                "strategy_placement",
                id,
                "a Strategy sits between a Goal above and Goals below",
            );
        }
        if node.kind == "solution" && !leaf {
            defect(
                &mut out,
                "solution_leaf",
                id,
                "a Solution supports nothing beneath it",
            );
        }
    }

    out.claim_points = points;
    // Evidence binding: every Solution's file sealed in the closure, with its bytes.
    let mut matched: BTreeSet<&str> = BTreeSet::new();
    for (solution, path, declared) in evidence {
        let key = resolve(case_key, path);
        let observed = key.as_deref().and_then(&mut *digest_of);
        let status = match (&key, &observed) {
            (None, _) => "path_outside_closure",
            (Some(_), None) => "absent",
            (Some(_), Some(observed)) if observed == declared => "matched",
            _ => "digest_mismatch",
        };
        if status == "matched" {
            matched.insert(solution);
        }
        out.bindings.push(Binding {
            solution: solution.to_owned(),
            path: path.to_owned(),
            key,
            declared_sha256: declared.to_owned(),
            observed_sha256: observed,
            status,
        });
    }
    // Each Context's cited files, sealed the same way; `solution` names the citing Context.
    for (context, path, declared) in cited {
        let key = resolve(case_key, path);
        let observed = key.as_deref().and_then(&mut *digest_of);
        let status = match (&key, &observed) {
            (None, _) => "path_outside_closure",
            (Some(_), None) => "absent",
            (Some(_), Some(observed)) if observed == declared => "matched",
            _ => "digest_mismatch",
        };
        out.citations.push(Binding {
            solution: context.to_owned(),
            path: path.to_owned(),
            key,
            declared_sha256: declared.to_owned(),
            observed_sha256: observed,
            status,
        });
    }

    let mut against: BTreeMap<&str, Vec<&Link<'_>>> = BTreeMap::new();
    for challenge in &challenge_links {
        against.entry(challenge.to).or_default().push(*challenge);
    }
    let mut confidence: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for point in &out.claim_points {
        if let (Some((&subject, _)), Some((&root, _))) = (
            elements.get_key_value(point.subject.as_str()),
            elements.get_key_value(point.confidence.as_str()),
        ) {
            confidence.entry(subject).or_default().push(root);
        }
    }
    let graph_follows = linked.is_some();
    let mut eval = Eval {
        graph_follows,
        kinds: &kinds,
        confidence: &confidence,
        elements: &elements,
        children: &children,
        contexts: &contexts,
        admitted: &admitted,
        against: &against,
        counters: &counters,
        matched: &matched,
        ignore_defeat: false,
        supported: BTreeMap::new(),
        argued: BTreeMap::new(),
        status: BTreeMap::new(),
    };
    let mut open: BTreeSet<&str> = BTreeSet::new();
    for challenge in &challenge_links {
        let status = eval.status_of(challenge);
        if status == "open" {
            open.insert(challenge.to);
        }
        out.challenges.push(Challenge {
            id: challenge.id.to_owned(),
            from: challenge.from.to_owned(),
            to: challenge.to.to_owned(),
            target: if elements.contains_key(challenge.to) {
                "element"
            } else {
                "relationship"
            },
            status,
        });
    }
    // The record names the defeat that takes effect.
    out.defeated.elements.retain(|id| eval.effective(id));
    out.defeated.links.retain(|id| eval.effective(id));
    for (id, node) in &elements {
        if node.status == "supported" && (node.defeated || open.contains(id)) {
            defect(
                &mut out,
                "status",
                id,
                "a defeated or openly challenged element is not supported",
            );
        }
    }
    // Completeness over the main argument, by the same rule.
    if acyclic {
        for id in &main {
            #[expect(
                clippy::indexing_slicing,
                reason = "J-FALSE-POSITIVE: the graph contains both endpoints of each admitted link."
            )]
            let node = &elements[id];
            if node.kind != "goal" || eval.supported_of(id) {
                continue;
            }
            let own_links = children
                .get(id)
                .into_iter()
                .chain(contexts.get(id))
                .flatten();
            let reason = if node.undeveloped {
                "undeveloped"
            } else if eval.effective(id) {
                "defeated"
            } else if open.contains(id) || own_links.clone().any(|(link, _)| open.contains(link)) {
                "challenged"
            } else if children.get(id).into_iter().flatten().any(|(_, child)| {
                elements
                    .get(child)
                    .is_some_and(|node| node.kind == "solution")
                    && !matched.contains(child)
            }) {
                "solution_not_bound"
            } else {
                "support_beneath_incomplete"
            };
            out.unsupported_goals.push(Unsupported {
                goal: (*id).to_owned(),
                reason,
            });
        }
        if !graph_follows {
            let roots: BTreeSet<_> = confidence.values().flatten().copied().collect();
            for id in roots {
                if !main.contains(id)
                    && elements.get(id).is_some_and(|n| !n.undeveloped)
                    && !eval.supported_of(id)
                {
                    out.unsupported_goals.push(Unsupported {
                        goal: id.to_owned(),
                        reason: "confidence_incomplete",
                    });
                }
            }
        }
        // An undeveloped counter-goal (or any undeveloped Goal of a
        // counter-argument) is an undeveloped Goal like any other: it leaves
        // completeness not satisfied, whatever its challenge's status.
        for (id, node) in &elements {
            if node.kind == "goal" && node.undeveloped && !main.contains(id) {
                out.unsupported_goals.push(Unsupported {
                    goal: (*id).to_owned(),
                    reason: "undeveloped",
                });
            }
        }
        // Elements of the argument that only a defeat leaves without support:
        // the same statuses, the defeat marks ignored.
        let mut undefeated = Eval {
            ignore_defeat: true,
            supported: BTreeMap::new(),
            argued: BTreeMap::new(),
            status: eval.status.clone(),
            ..eval
        };
        for id in &main {
            if !eval.supported_of(id) && undefeated.supported_of(id) {
                out.unsupported_by_defeat.push((*id).to_owned());
            }
        }
        out.counts.insert(
            "elements_unsupported_by_defeat",
            out.unsupported_by_defeat.len(),
        );
    } else {
        out.unsupported_goals.push(Unsupported {
            goal: root_goal.to_owned(),
            reason: "cycle",
        });
    }
    if let Some(argument) = linked {
        // A rebuttal of a challenge is a resolution. A defeat of a support
        // or context relationship in the main argument is still outstanding.
        let is_main = |id: &str| {
            main.contains(id)
                || admitted
                    .get(id)
                    .is_some_and(|link| link.kind != "challenges" && main.contains(link.from))
        };
        argument.challenges = out.challenges.len();
        argument.unresolved = out
            .challenges
            .iter()
            .filter(|challenge| {
                challenge.status == "open"
                    || (challenge.status == "defeating" && is_main(&challenge.to))
            })
            .count();
        // The enclosing graph checks the root's actual support, including
        // status, instantiation, confidence and cross-case dependencies.
        let has = |kind| {
            elements
                .iter()
                .any(|(id, node)| main.contains(id) && node.kind == kind)
        };
        argument.bounded = has("context") && has("assumption");
    }
    let count = |kind: &str| elements.values().filter(|node| node.kind == kind).count();
    for kind in KINDS {
        out.counts.insert(kind, count(kind));
    }
    out.counts.insert(
        "goals_undeveloped",
        elements
            .values()
            .filter(|node| node.kind == "goal" && node.undeveloped)
            .count(),
    );
    out.counts
        .insert("goals_unsupported", out.unsupported_goals.len());
    out.counts.insert(
        "solutions_matched",
        out.bindings
            .iter()
            .filter(|binding| binding.status == "matched")
            .count(),
    );
    out.counts.insert(
        "solutions_not_matched",
        out.bindings
            .iter()
            .filter(|binding| binding.status != "matched")
            .count(),
    );
    out.counts.insert("claim_points", out.claim_points.len());
    out.counts.insert("context_citations", out.citations.len());
    for (key, class) in [
        ("solutions_technical_check", "technical_check"),
        ("solutions_human_review", "human_review"),
        ("solutions_design_record", "design_record"),
    ] {
        out.counts.insert(
            key,
            elements
                .values()
                .filter(|node| node.kind == "solution" && node.class == Some(class))
                .count(),
        );
    }
    out.counts.insert("structural_defects", out.defects.len());
    for status in ["open", "defeating", "defeated"] {
        let count = out
            .challenges
            .iter()
            .filter(|challenge| challenge.status == status)
            .count();
        out.counts.insert(
            match status {
                "open" => "challenges_open",
                "defeating" => "challenges_defeating",
                _ => "challenges_defeated",
            },
            count,
        );
    }
    out.counts
        .insert("elements_defeated", out.defeated.elements.len());
    out.counts
        .insert("links_defeated", out.defeated.links.len());
    out.counts.insert(
        "solutions_not_defeated",
        elements
            .iter()
            .filter(|(id, node)| {
                node.kind == "solution"
                    && out
                        .defeated
                        .elements
                        .binary_search_by(|defeated| defeated.as_str().cmp(id))
                        .is_err()
            })
            .count(),
    );
    out.counts
        .entry("elements_unsupported_by_defeat")
        .or_insert(0);
    out.structure = if out.structure_ok() {
        "satisfied"
    } else {
        "not_satisfied"
    };
    out.evidence_binding = if out.binding_ok() {
        "satisfied"
    } else {
        "not_satisfied"
    };
    out.completeness = if out.complete() {
        "satisfied"
    } else {
        "not_satisfied"
    };
    out
}

#[cfg(test)]
mod tests {
    use super::{element_id, portable_path, resolve, support_compatible};

    #[test]
    fn case_relative_paths_stay_inside_the_closure() {
        assert_eq!(
            resolve("assurance/case.json", "../tests/a.rs").as_deref(),
            Some("tests/a.rs")
        );
        assert_eq!(
            resolve("case.json", "evidence/a.txt").as_deref(),
            Some("evidence/a.txt")
        );
        assert_eq!(resolve("assurance/case.json", "../../a.rs"), None);
        assert_eq!(resolve("assurance/case.json", "./a.rs"), None);
        assert_eq!(resolve("assurance/case.json", "/etc/hostname"), None);
    }

    #[test]
    fn ids_paths_and_support_kinds_follow_the_format() {
        assert!(element_id(Some("G-1_a")).is_some());
        assert!(element_id(Some("G.1")).is_none());
        assert!(element_id(Some(&"x".repeat(65))).is_none());
        assert!(portable_path("../tests/check.rs") && portable_path("evidence/a@b+c.txt"));
        let long = "a".repeat(513);
        for path in [
            "",
            "./a",
            "a//b",
            "a/./b",
            "with space.txt",
            "a\\b",
            "c:x",
            long.as_str(),
        ] {
            assert!(!portable_path(path), "{path}");
        }
        assert!(support_compatible(Some("design_goal"), Some("review")));
        assert!(!support_compatible(Some("observed"), Some("design")));
        assert!(!support_compatible(Some("formal"), Some("observed")));
    }
}
