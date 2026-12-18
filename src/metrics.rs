use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
};

use serde_json::{Map, Value};

use super::{
    CertError,
    kernels::{LogicalAccumulator, logical_not},
};

const MAX_EXPRESSION_NODES: usize = 256;
const MAX_EXPRESSION_DEPTH: usize = 16;
const MAX_NAME_LENGTH: usize = 96;

const ERR_METRIC_UNAVAILABLE: &str = "metric is unavailable";
const ERR_METRIC_TYPE: &str = "metric value has an invalid type";
const ERR_TYPE_MISMATCH: &str = "metric and operand types differ";
const ERR_NUMERIC: &str = "numeric comparison requires numbers";
const ERR_CONTAINS: &str = "contains requires a string, array, or object metric";

/// A bounded, already-resolved metric expression.
///
/// Parameters are resolved while parsing, so evaluation is deterministic and
/// does not consult runtime configuration. Numeric comparisons retain integer
/// precision instead of converting integers to `f64`. Structural equality
/// recursively compares numeric leaves with the same exact comparator, while
/// top-level type mismatches remain errors.
#[derive(Clone, Debug)]
pub(super) struct Expression(Node);

#[derive(Clone, Debug)]
enum Node {
    Compare {
        metric: String,
        op: Comparison,
        value: Value,
    },
    Between {
        metric: String,
        min: Value,
        max: Value,
        include_min: bool,
        include_max: bool,
    },
    All(Vec<Expression>),
    Any(Vec<Expression>),
    Not(Box<Expression>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Comparison {
    Between,
    Greater,
    GreaterOrEqual,
    Less,
    LessOrEqual,
    Equal,
    NotEqual,
    Contains,
    NotContains,
}

impl Comparison {
    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "between" => Self::Between,
            "gt" => Self::Greater,
            "gte" => Self::GreaterOrEqual,
            "lt" => Self::Less,
            "lte" => Self::LessOrEqual,
            "eq" => Self::Equal,
            "ne" => Self::NotEqual,
            "contains" => Self::Contains,
            "not_contains" => Self::NotContains,
            _ => return None,
        })
    }

    fn is_numeric(self) -> bool {
        matches!(
            self,
            Self::Greater | Self::GreaterOrEqual | Self::Less | Self::LessOrEqual
        )
    }
}

/// Parse one expression using the already validated set of metric names and
/// the effective, typed parameter values.
///
/// The parser accepts only the frozen expression grammar: one comparison leaf,
/// one `between` leaf, or one non-empty logical node. It counts every node and
/// rejects trees deeper than sixteen nodes or larger than 256 nodes. Parameter
/// operands are copied from `parameters`; no expression retains a runtime
/// parameter name or performs substitution during evaluation.
pub(super) fn parse(
    value: &Value,
    names: &BTreeSet<&str>,
    parameters: &BTreeMap<String, Value>,
) -> Result<Expression, CertError> {
    let mut nodes = 0usize;
    parse_node(value, 1, names, parameters, &mut nodes).map(Expression)
}

fn parse_node(
    value: &Value,
    depth: usize,
    names: &BTreeSet<&str>,
    parameters: &BTreeMap<String, Value>,
    nodes: &mut usize,
) -> Result<Node, CertError> {
    if depth > MAX_EXPRESSION_DEPTH {
        return Err(invalid_expression("expression depth exceeds limit"));
    }
    *nodes = nodes.saturating_add(1);
    if *nodes > MAX_EXPRESSION_NODES {
        return Err(invalid_expression("expression node count exceeds limit"));
    }

    let object = value
        .as_object()
        .ok_or_else(|| invalid_expression("expression must be an object"))?;
    if object.is_empty() {
        return Err(invalid_expression("expression has no recognized form"));
    }

    if let Some(children) = object.get("all") {
        if object.len() != 1 {
            return Err(invalid_expression(
                "expression has unknown or ambiguous fields",
            ));
        }
        return parse_logical(children, depth, names, parameters, nodes, true);
    }
    if let Some(children) = object.get("any") {
        if object.len() != 1 {
            return Err(invalid_expression(
                "expression has unknown or ambiguous fields",
            ));
        }
        return parse_logical(children, depth, names, parameters, nodes, false);
    }
    if let Some(child) = object.get("not") {
        if object.len() != 1 {
            return Err(invalid_expression(
                "expression has unknown or ambiguous fields",
            ));
        }
        let child = parse_node(child, depth + 1, names, parameters, nodes)?;
        return Ok(Node::Not(Box::new(Expression(child))));
    }

    parse_leaf(object, names, parameters)
}

fn parse_logical(
    value: &Value,
    depth: usize,
    names: &BTreeSet<&str>,
    parameters: &BTreeMap<String, Value>,
    nodes: &mut usize,
    all: bool,
) -> Result<Node, CertError> {
    let values = value
        .as_array()
        .ok_or_else(|| invalid_expression("logical expression must be an array"))?;
    if values.is_empty() {
        return Err(invalid_expression("logical expression must be non-empty"));
    }

    let mut children = Vec::with_capacity(values.len().min(MAX_EXPRESSION_NODES));
    for value in values {
        let child = parse_node(value, depth + 1, names, parameters, nodes)?;
        children.push(Expression(child));
    }
    Ok(if all {
        Node::All(children)
    } else {
        Node::Any(children)
    })
}

#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: this boundary reports a fixed failure category; provider messages are not part of the record."
)]
fn parse_leaf(
    object: &Map<String, Value>,
    names: &BTreeSet<&str>,
    parameters: &BTreeMap<String, Value>,
) -> Result<Node, CertError> {
    let metric = object
        .get("metric")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_expression("metric name is missing or invalid"))?;
    if !valid_name(metric) {
        return Err(invalid_expression("metric name is invalid"));
    }
    if !names.contains(metric) {
        return Err(invalid_expression("expression metric is unknown"));
    }
    let op = object
        .get("op")
        .and_then(Value::as_str)
        .and_then(Comparison::parse)
        .ok_or_else(|| invalid_expression("expression operator is invalid"))?;

    match op {
        Comparison::Between => {
            require_fields(
                object,
                &["metric", "op", "min", "max"],
                &["include_min", "include_max"],
            )?;
            let min = parse_operand(
                object
                    .get("min")
                    .ok_or_else(|| invalid_expression("lower range operand is missing"))?,
                parameters,
            )?;
            let max = parse_operand(
                object
                    .get("max")
                    .ok_or_else(|| invalid_expression("upper range operand is missing"))?,
                parameters,
            )?;
            let Some(min_number) = number_value(&min) else {
                return Err(invalid_expression("numeric range operands required"));
            };
            let Some(max_number) = number_value(&max) else {
                return Err(invalid_expression("numeric range operands required"));
            };
            let include_min = match object.get("include_min") {
                Some(value) => value
                    .as_bool()
                    .ok_or_else(|| invalid_expression("range inclusion flag is invalid"))?,
                None => true,
            };
            let include_max = match object.get("include_max") {
                Some(value) => value
                    .as_bool()
                    .ok_or_else(|| invalid_expression("range inclusion flag is invalid"))?,
                None => true,
            };
            let ordering = compare_numbers(min_number, max_number)
                .map_err(|_| invalid_expression("range bounds are invalid"))?;
            if ordering == Ordering::Greater
                || (ordering == Ordering::Equal && !(include_min && include_max))
            {
                return Err(invalid_expression("range bounds are reversed or empty"));
            }
            Ok(Node::Between {
                metric: metric.to_owned(),
                min,
                max,
                include_min,
                include_max,
            })
        }
        Comparison::Greater
        | Comparison::GreaterOrEqual
        | Comparison::Less
        | Comparison::LessOrEqual
        | Comparison::Equal
        | Comparison::NotEqual
        | Comparison::Contains
        | Comparison::NotContains => {
            require_fields(object, &["metric", "op", "value"], &[])?;
            let value = parse_operand(
                object
                    .get("value")
                    .ok_or_else(|| invalid_expression("expression operand is missing"))?,
                parameters,
            )?;
            if op.is_numeric() && number_value(&value).is_none() {
                return Err(invalid_expression("numeric operand required"));
            }
            Ok(Node::Compare {
                metric: metric.to_owned(),
                op,
                value,
            })
        }
    }
}

fn parse_operand(value: &Value, parameters: &BTreeMap<String, Value>) -> Result<Value, CertError> {
    let object = value
        .as_object()
        .ok_or_else(|| invalid_expression("operand must be an object"))?;
    if object.len() != 1 {
        return Err(invalid_expression("operand must contain exactly one form"));
    }
    if let Some(literal) = object.get("literal") {
        return Ok(literal.clone());
    }
    let Some(parameter) = object.get("parameter") else {
        return Err(invalid_expression("operand form is unknown"));
    };
    let name = parameter
        .as_str()
        .ok_or_else(|| invalid_expression("parameter name is invalid"))?;
    if !valid_name(name) {
        return Err(invalid_expression("operand parameter is invalid"));
    }
    parameters
        .get(name)
        .cloned()
        .ok_or_else(|| invalid_expression("operand parameter is unresolved"))
}

fn require_fields(
    object: &Map<String, Value>,
    required: &[&str],
    optional: &[&str],
) -> Result<(), CertError> {
    if object
        .keys()
        .any(|key| !required.contains(&key.as_str()) && !optional.contains(&key.as_str()))
        || required.iter().any(|field| !object.contains_key(*field))
    {
        return Err(invalid_expression(
            "expression has unknown or missing fields",
        ));
    }
    Ok(())
}

/// Evaluate the expression against staged metric values.
///
/// `None` means that a metric is unavailable; `Some(Value::Null)` remains an
/// available JSON null. Logical nodes deliberately evaluate every child before
/// returning, so a hidden unavailable metric or type error cannot be masked by
/// `all`, `any`, or `not`.
impl Expression {
    pub(super) fn operands<'a>(
        &'a self,
        values: &'a BTreeMap<String, Option<Value>>,
        out: &mut BTreeMap<&'a str, Option<&'a Value>>,
    ) {
        match &self.0 {
            Node::Compare { metric, .. } | Node::Between { metric, .. } => {
                out.insert(metric, values.get(metric).and_then(Option::as_ref));
            }
            Node::All(v) | Node::Any(v) => {
                for e in v {
                    e.operands(values, out);
                }
            }
            Node::Not(e) => e.operands(values, out),
        }
    }
    pub(super) fn evaluate(
        &self,
        metrics: &BTreeMap<String, Option<Value>>,
    ) -> Result<bool, &'static str> {
        match &self.0 {
            Node::Compare { metric, op, value } => evaluate_compare(metric, *op, value, metrics),
            Node::Between {
                metric,
                min,
                max,
                include_min,
                include_max,
            } => evaluate_between(metric, min, max, *include_min, *include_max, metrics),
            Node::All(children) => evaluate_logical(children, metrics, true),
            Node::Any(children) => evaluate_logical(children, metrics, false),
            Node::Not(child) => logical_not(child.evaluate(metrics)),
        }
    }
}

fn evaluate_logical(
    children: &[Expression],
    metrics: &BTreeMap<String, Option<Value>>,
    all: bool,
) -> Result<bool, &'static str> {
    let mut state = LogicalAccumulator::new(all);
    for child in children {
        state.observe(child.evaluate(metrics));
    }
    state.finish()
}

fn evaluate_compare(
    metric: &str,
    op: Comparison,
    operand: &Value,
    metrics: &BTreeMap<String, Option<Value>>,
) -> Result<bool, &'static str> {
    let actual = metric_value(metric, metrics)?;
    match op {
        Comparison::Between => unreachable!("between is evaluated by evaluate_between"),
        Comparison::Greater
        | Comparison::GreaterOrEqual
        | Comparison::Less
        | Comparison::LessOrEqual => {
            let left = number_value(actual).ok_or(ERR_NUMERIC)?;
            let right = number_value(operand).ok_or(ERR_NUMERIC)?;
            let ordering = compare_numbers(left, right)?;
            Ok(match op {
                Comparison::Greater => ordering == Ordering::Greater,
                Comparison::GreaterOrEqual => ordering != Ordering::Less,
                Comparison::Less => ordering == Ordering::Less,
                Comparison::LessOrEqual => ordering != Ordering::Greater,
                _ => unreachable!(),
            })
        }
        Comparison::Equal | Comparison::NotEqual => {
            let equal = equal_values(actual, operand)?;
            Ok(if op == Comparison::Equal {
                equal
            } else {
                !equal
            })
        }
        Comparison::Contains | Comparison::NotContains => {
            let contained = contains_value(actual, operand)?;
            Ok(if op == Comparison::Contains {
                contained
            } else {
                !contained
            })
        }
    }
}

fn evaluate_between(
    metric: &str,
    min: &Value,
    max: &Value,
    include_min: bool,
    include_max: bool,
    metrics: &BTreeMap<String, Option<Value>>,
) -> Result<bool, &'static str> {
    let actual = number_value(metric_value(metric, metrics)?).ok_or(ERR_NUMERIC)?;
    let min = number_value(min).ok_or(ERR_NUMERIC)?;
    let max = number_value(max).ok_or(ERR_NUMERIC)?;
    let lower = compare_numbers(actual, min)?;
    let upper = compare_numbers(actual, max)?;
    let lower_ok = if include_min {
        lower != Ordering::Less
    } else {
        lower == Ordering::Greater
    };
    let upper_ok = if include_max {
        upper != Ordering::Greater
    } else {
        upper == Ordering::Less
    };
    Ok(lower_ok && upper_ok)
}

fn metric_value<'a>(
    metric: &str,
    metrics: &'a BTreeMap<String, Option<Value>>,
) -> Result<&'a Value, &'static str> {
    metrics
        .get(metric)
        .and_then(|value| value.as_ref())
        .ok_or(ERR_METRIC_UNAVAILABLE)
}

fn equal_values(left: &Value, right: &Value) -> Result<bool, &'static str> {
    match (left, right) {
        (Value::Number(_), Value::Number(_))
        | (Value::Null, Value::Null)
        | (Value::Bool(_), Value::Bool(_))
        | (Value::String(_), Value::String(_))
        | (Value::Array(_), Value::Array(_))
        | (Value::Object(_), Value::Object(_)) => semantic_equal(left, right),
        _ => Err(ERR_TYPE_MISMATCH),
    }
}

/// Compare values recursively for structural membership and equality. A
/// nested type mismatch is simply a non-match; numeric leaves always use the
/// exact integer/fraction comparison above.
fn semantic_equal(left: &Value, right: &Value) -> Result<bool, &'static str> {
    match (left, right) {
        (Value::Number(_), Value::Number(_)) => Ok(compare_numbers(
            number_value(left).ok_or(ERR_METRIC_TYPE)?,
            number_value(right).ok_or(ERR_NUMERIC)?,
        )? == Ordering::Equal),
        (Value::Null, Value::Null) => Ok(true),
        (Value::Bool(left), Value::Bool(right)) => Ok(left == right),
        (Value::String(left), Value::String(right)) => Ok(left == right),
        (Value::Array(left), Value::Array(right)) => {
            if left.len() != right.len() {
                return Ok(false);
            }
            for (left, right) in left.iter().zip(right) {
                if !semantic_equal(left, right)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        (Value::Object(left), Value::Object(right)) => {
            if left.len() != right.len() {
                return Ok(false);
            }
            for (key, left) in left {
                let Some(right) = right.get(key) else {
                    return Ok(false);
                };
                if !semantic_equal(left, right)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn contains_value(container: &Value, operand: &Value) -> Result<bool, &'static str> {
    match container {
        Value::String(value) => operand
            .as_str()
            .map(|needle| value.contains(needle))
            .ok_or(ERR_TYPE_MISMATCH),
        Value::Array(values) => {
            for value in values {
                if semantic_equal(value, operand)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Value::Object(values) => operand
            .as_str()
            .map(|key| values.contains_key(key))
            .ok_or(ERR_TYPE_MISMATCH),
        _ => Err(ERR_CONTAINS),
    }
}

#[derive(Clone, Copy, Debug)]
enum NumberValue {
    Signed(i64),
    Unsigned(u64),
    Float(f64),
}

fn number_value(value: &Value) -> Option<NumberValue> {
    let Value::Number(number) = value else {
        return None;
    };
    if number.is_i64() {
        Some(NumberValue::Signed(number.as_i64()?))
    } else if number.is_u64() {
        Some(NumberValue::Unsigned(number.as_u64()?))
    } else {
        let value = number.as_f64()?;
        value.is_finite().then_some(NumberValue::Float(value))
    }
}

fn compare_numbers(left: NumberValue, right: NumberValue) -> Result<Ordering, &'static str> {
    match (left, right) {
        (NumberValue::Signed(left), NumberValue::Signed(right)) => Ok(left.cmp(&right)),
        (NumberValue::Unsigned(left), NumberValue::Unsigned(right)) => Ok(left.cmp(&right)),
        (left @ NumberValue::Signed(_), right @ NumberValue::Unsigned(_))
        | (left @ NumberValue::Unsigned(_), right @ NumberValue::Signed(_)) => {
            Ok(compare_integer_values(left, right))
        }
        (NumberValue::Float(left), NumberValue::Float(right)) => {
            left.partial_cmp(&right).ok_or(ERR_NUMERIC)
        }
        (
            integer @ (NumberValue::Signed(_) | NumberValue::Unsigned(_)),
            NumberValue::Float(float),
        ) => compare_integer_float(integer, float),
        (
            NumberValue::Float(float),
            integer @ (NumberValue::Signed(_) | NumberValue::Unsigned(_)),
        ) => compare_integer_float(integer, float).map(Ordering::reverse),
    }
}

fn integer_sign_magnitude(value: NumberValue) -> (bool, u64) {
    match value {
        NumberValue::Signed(value) if value < 0 => (true, value.unsigned_abs()),
        NumberValue::Signed(value) => (false, value.unsigned_abs()),
        NumberValue::Unsigned(value) => (false, value),
        NumberValue::Float(_) => unreachable!("integer_sign_magnitude called with a float"),
    }
}

fn compare_integer_values(left: NumberValue, right: NumberValue) -> Ordering {
    let (left_negative, left_magnitude) = integer_sign_magnitude(left);
    let (right_negative, right_magnitude) = integer_sign_magnitude(right);
    match (left_negative, right_negative) {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        _ if left_negative => right_magnitude.cmp(&left_magnitude),
        _ => left_magnitude.cmp(&right_magnitude),
    }
}

fn compare_integer_float(integer: NumberValue, float: f64) -> Result<Ordering, &'static str> {
    if !float.is_finite() {
        return Err(ERR_NUMERIC);
    }
    let (integer_negative, integer_magnitude) = integer_sign_magnitude(integer);
    let float_negative = float.is_sign_negative() && float != 0.0;
    let float_magnitude = float.abs();
    if integer_magnitude == 0 && float_magnitude == 0.0 {
        return Ok(Ordering::Equal);
    }
    match (integer_negative, float_negative) {
        (true, false) => Ok(Ordering::Less),
        (false, true) => Ok(Ordering::Greater),
        _ => {
            let ordering = compare_integer_to_positive_float(integer_magnitude, float_magnitude);
            Ok(if integer_negative {
                ordering.reverse()
            } else {
                ordering
            })
        }
    }
}

/// Compare a non-negative integer with a finite non-negative `f64` without
/// converting the integer to floating point. The float is represented as an
/// integer significand times a power of two, making comparisons exact for the
/// parsed binary value (while retaining `serde_json`'s normal f64 parsing limits).
fn compare_integer_to_positive_float(integer: u64, float: f64) -> Ordering {
    if float == 0.0 {
        return integer.cmp(&0);
    }
    let (significand, exponent) = positive_float_parts(float);
    compare_integer_to_binary(integer, significand, exponent)
}

fn positive_float_parts(value: f64) -> (u64, i32) {
    let bits = value.to_bits();
    let fraction = bits & ((1u64 << 52) - 1);
    let exponent = ((bits >> 52) & 0x7ff) as i32;
    if exponent == 0 {
        (fraction, -1074)
    } else {
        (fraction | (1u64 << 52), exponent - 1023 - 52)
    }
}

fn compare_integer_to_binary(integer: u64, significand: u64, exponent: i32) -> Ordering {
    if significand == 0 {
        return integer.cmp(&0);
    }
    if integer == 0 {
        return Ordering::Less;
    }

    let integer_bits = bit_length(integer);
    let significand_bits = bit_length(significand);
    if exponent >= 0 {
        let float_bits = significand_bits + exponent.unsigned_abs();
        match integer_bits.cmp(&float_bits) {
            Ordering::Less => Ordering::Less,
            Ordering::Greater => Ordering::Greater,
            Ordering::Equal => {
                let shifted = u128::from(significand) << exponent.unsigned_abs();
                u128::from(integer).cmp(&shifted)
            }
        }
    } else {
        let shift = exponent.unsigned_abs();
        let shifted_integer_bits = integer_bits + shift;
        match shifted_integer_bits.cmp(&significand_bits) {
            Ordering::Less => Ordering::Less,
            Ordering::Greater => Ordering::Greater,
            Ordering::Equal => {
                let shifted = u128::from(integer) << shift;
                shifted.cmp(&u128::from(significand))
            }
        }
    }
}

fn bit_length(value: u64) -> u32 {
    64 - value.leading_zeros()
}

fn valid_name(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_NAME_LENGTH || !value.is_ascii() {
        return false;
    }
    let mut bytes = value.bytes();
    if !bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphanumeric())
    {
        return false;
    }
    bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':'))
}

fn invalid_expression(detail: &'static str) -> CertError {
    CertError::InvalidPolicy { detail }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "J-TEST: an unexpected metric result must fail the assertion."
)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use serde_json::{Value, json};

    use super::{Expression, parse};

    #[expect(
        clippy::needless_pass_by_value,
        reason = "J-TEST: callers construct temporary JSON fixture expressions inline."
    )]
    fn expression(value: Value) -> Expression {
        let names = BTreeSet::from(["value", "score", "text", "items", "labels", "ok", "missing"]);
        parse(&value, &names, &BTreeMap::new()).expect("valid expression")
    }

    fn metrics(name: &str, value: Value) -> BTreeMap<String, Option<Value>> {
        BTreeMap::from([(name.to_owned(), Some(value))])
    }

    #[test]
    fn preserves_large_integer_and_mixed_float_precision() {
        let exact = expression(json!({
            "metric": "value",
            "op": "eq",
            "value": {"literal": 9_007_199_254_740_993u64}
        }));
        assert_eq!(
            exact.evaluate(&metrics("value", json!(9_007_199_254_740_993u64))),
            Ok(true)
        );

        let above_integer = expression(json!({
            "metric": "value",
            "op": "gt",
            "value": {"literal": 9_007_199_254_740_992.0_f64}
        }));
        assert_eq!(
            above_integer.evaluate(&metrics("value", json!(9_007_199_254_740_993u64))),
            Ok(true)
        );

        let signed_boundary = expression(json!({
            "metric": "value",
            "op": "lt",
            "value": {"literal": -9_007_199_254_740_992.0_f64}
        }));
        assert_eq!(
            signed_boundary.evaluate(&metrics("value", json!(-9_007_199_254_740_993i64))),
            Ok(true)
        );

        let u64_boundary = expression(json!({
            "metric": "value",
            "op": "lt",
            "value": {"literal": 18_446_744_073_709_551_616.0_f64}
        }));
        assert_eq!(
            u64_boundary.evaluate(&metrics("value", json!(u64::MAX))),
            Ok(true)
        );
    }

    #[test]
    fn evaluates_inclusive_and_exclusive_ranges_and_rejects_empty_ranges() {
        let inclusive = expression(json!({
            "metric": "score",
            "op": "between",
            "min": {"literal": 10},
            "max": {"literal": 20}
        }));
        assert_eq!(inclusive.evaluate(&metrics("score", json!(10))), Ok(true));
        assert_eq!(inclusive.evaluate(&metrics("score", json!(20))), Ok(true));

        let exclusive = expression(json!({
            "metric": "score",
            "op": "between",
            "min": {"literal": 10},
            "max": {"literal": 20},
            "include_min": false,
            "include_max": false
        }));
        assert_eq!(exclusive.evaluate(&metrics("score", json!(10))), Ok(false));
        assert_eq!(exclusive.evaluate(&metrics("score", json!(15))), Ok(true));
        assert_eq!(exclusive.evaluate(&metrics("score", json!(20))), Ok(false));

        let names = BTreeSet::from(["score"]);
        let parameters = BTreeMap::new();
        assert!(
            parse(
                &json!({
                    "metric": "score",
                    "op": "between",
                    "min": {"literal": 20},
                    "max": {"literal": 10}
                }),
                &names,
                &parameters
            )
            .is_err()
        );
        assert!(
            parse(
                &json!({
                    "metric": "score",
                    "op": "between",
                    "min": {"literal": 10},
                    "max": {"literal": 10},
                    "include_min": false
                }),
                &names,
                &parameters
            )
            .is_err()
        );
    }

    #[test]
    fn supports_string_array_and_object_containment() {
        let string = expression(json!({
            "metric": "text",
            "op": "contains",
            "value": {"literal": "needle"}
        }));
        assert_eq!(
            string.evaluate(&metrics("text", json!("haystack needle"))),
            Ok(true)
        );

        let array = expression(json!({
            "metric": "items",
            "op": "contains",
            "value": {"literal": {"kind": "required", "count": 2}}
        }));
        assert_eq!(
            array.evaluate(&metrics(
                "items",
                json!([{"kind": "required", "count": 2}, "other"])
            )),
            Ok(true)
        );

        let object = expression(json!({
            "metric": "labels",
            "op": "not_contains",
            "value": {"literal": "deprecated"}
        }));
        assert_eq!(
            object.evaluate(&metrics("labels", json!({"stable": true}))),
            Ok(true)
        );

        let invalid_operand = expression(json!({
            "metric": "text",
            "op": "contains",
            "value": {"literal": 42}
        }));
        assert!(
            invalid_operand
                .evaluate(&metrics("text", json!("text")))
                .is_err()
        );
        assert!(object.evaluate(&metrics("labels", json!(false))).is_err());
    }

    #[test]
    fn recursive_structural_equality_uses_semantic_numbers() {
        let equal = expression(json!({
            "metric": "items",
            "op": "eq",
            "value": {"literal": [{"nested": [3.0]}]}
        }));
        assert_eq!(
            equal.evaluate(&metrics("items", json!([{"nested": [3]}]))),
            Ok(true)
        );

        let excluded = expression(json!({
            "metric": "items",
            "op": "not_contains",
            "value": {"literal": {"id": 3}}
        }));
        assert_eq!(
            excluded.evaluate(&metrics("items", json!([{"id": 3.0}]))),
            Ok(false)
        );

        let nested_type_mismatch = expression(json!({
            "metric": "items",
            "op": "eq",
            "value": {"literal": [{"id": "3"}]}
        }));
        assert_eq!(
            nested_type_mismatch.evaluate(&metrics("items", json!([{"id": 3}]))),
            Ok(false)
        );

        let membership_type_mismatch = expression(json!({
            "metric": "items",
            "op": "contains",
            "value": {"literal": {"id": "3"}}
        }));
        assert_eq!(
            membership_type_mismatch.evaluate(&metrics("items", json!([{"id": 3}]))),
            Ok(false)
        );

        let top_level_type_mismatch = expression(json!({
            "metric": "items",
            "op": "eq",
            "value": {"literal": 3}
        }));
        assert!(
            top_level_type_mismatch
                .evaluate(&metrics("items", json!([{"id": 3}])))
                .is_err()
        );
    }

    #[test]
    fn logical_nodes_never_hide_child_errors() {
        let any = expression(json!({
            "any": [
                {"metric": "ok", "op": "eq", "value": {"literal": true}},
                {"metric": "missing", "op": "eq", "value": {"literal": true}}
            ]
        }));
        assert!(any.evaluate(&metrics("ok", json!(true))).is_err());

        let all = expression(json!({
            "all": [
                {"metric": "ok", "op": "eq", "value": {"literal": false}},
                {"metric": "missing", "op": "eq", "value": {"literal": true}}
            ]
        }));
        assert!(all.evaluate(&metrics("ok", json!(false))).is_err());

        let not = expression(json!({
            "not": {"metric": "missing", "op": "eq", "value": {"literal": true}}
        }));
        assert!(not.evaluate(&BTreeMap::new()).is_err());
    }

    #[test]
    fn resolves_typed_parameters_and_rejects_unknown_shapes() {
        let names = BTreeSet::from(["score"]);
        let parameters = BTreeMap::from([("threshold".to_owned(), json!(80))]);
        let value = json!({
            "metric": "score",
            "op": "gte",
            "value": {"parameter": "threshold"}
        });
        let parsed = parse(&value, &names, &parameters).expect("known parameter");
        assert_eq!(parsed.evaluate(&metrics("score", json!(80))), Ok(true));

        assert!(
            parse(
                &json!({
                    "metric": "unknown",
                    "op": "gte",
                    "value": {"parameter": "threshold"}
                }),
                &names,
                &parameters
            )
            .is_err()
        );

        assert!(
            parse(
                &json!({
                    "metric": "score",
                    "op": "gte",
                    "value": {"parameter": "unknown"}
                }),
                &names,
                &parameters
            )
            .is_err()
        );
        assert!(
            parse(
                &json!({
                    "metric": "score",
                    "op": "eq",
                    "value": {"literal": true},
                    "extra": false
                }),
                &names,
                &parameters
            )
            .is_err()
        );
    }
}
