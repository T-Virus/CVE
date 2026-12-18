//! Optional Rust/pyO3 acceleration for the frontend security scanner.
//!
//! The extension mirrors the Python structural matcher with the JavaScript
//! tree-sitter grammar, uses Aho-Corasick as a cheap prefilter, and exposes a
//! Shannon entropy helper. Every function is safe to call from Python; the
//! Python scanner still works when this module is unavailable.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

use aho_corasick::AhoCorasick;
use pyo3::prelude::*;
use tree_sitter::{Language, Node, Parser};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn language() -> &'static Language {
    static LANGUAGE: OnceLock<Language> = OnceLock::new();
    LANGUAGE.get_or_init(|| tree_sitter_javascript::LANGUAGE.into())
}

thread_local! {
    static PARSER: RefCell<Parser> = RefCell::new({
        let mut parser = Parser::new();
        parser
            .set_language(language())
            .expect("failed to load the JavaScript tree-sitter grammar");
        parser
    });
}

fn needles(rule_id: &str) -> &'static [&'static str] {
    match rule_id {
        "eval-usage" => &["eval"],
        "new-function" => &["new", "Function"],
        "innerHTML-assign" => &["innerHTML"],
        "v-html" => &["v-html"],
        "dangerously-set-inner-html" => &["dangerouslySetInnerHTML"],
        "proto-write" => &["__proto__", "constructor", "prototype", "Object", "assign"],
        "document-write" => &["document"],
        "postmessage-no-origin" => &["addEventListener", "message"],
        "target-origin-wildcard" => &["postMessage", "*"],
        _ => &[],
    }
}

fn automata() -> &'static HashMap<&'static str, AhoCorasick> {
    static AUTOMATA: OnceLock<HashMap<&'static str, AhoCorasick>> = OnceLock::new();
    AUTOMATA.get_or_init(|| {
        let rules = [
            "eval-usage",
            "new-function",
            "innerHTML-assign",
            "v-html",
            "dangerously-set-inner-html",
            "proto-write",
            "document-write",
            "postmessage-no-origin",
            "target-origin-wildcard",
        ];
        rules
            .iter()
            .map(|rule| {
                let ac = AhoCorasick::new(needles(rule)).expect("invalid prefilter needles");
                (*rule, ac)
            })
            .collect()
    })
}

fn node_text<'a>(code: &'a [u8], node: Node<'_>) -> &'a str {
    std::str::from_utf8(&code[node.start_byte()..node.end_byte()]).unwrap_or("")
}

fn children<'tree>(node: Node<'tree>) -> Vec<Node<'tree>> {
    let mut cursor = node.walk();
    node.children(&mut cursor).collect()
}

fn children_of_kind<'tree>(node: Node<'tree>, kind: &str) -> Vec<Node<'tree>> {
    children(node).into_iter().filter(|child| child.kind() == kind).collect()
}

fn field_or_first<'tree>(node: Node<'tree>, name: &str) -> Option<Node<'tree>> {
    node.child_by_field_name(name).or_else(|| children(node).into_iter().next())
}

fn field_or_kind<'tree>(node: Node<'tree>, name: &str, kind: &str) -> Option<Node<'tree>> {
    node.child_by_field_name(name).or_else(|| children_of_kind(node, kind).pop())
}

fn last_of_kind<'tree>(node: Node<'tree>, kind: &str) -> Option<Node<'tree>> {
    children_of_kind(node, kind).pop()
}

fn unquote(raw: &str) -> &str {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() >= 2 {
        let first = chars[0];
        if (first == '"' || first == '\'' || first == '`') && chars[chars.len() - 1] == first {
            return &raw[first.len_utf8()..raw.len() - first.len_utf8()];
        }
    }
    raw
}

fn string_value(code: &[u8], node: Option<Node<'_>>) -> Option<String> {
    let node = node?;
    if node.kind() != "string" {
        return None;
    }
    let fragments = children_of_kind(node, "string_fragment");
    if fragments.is_empty() {
        return Some(unquote(node_text(code, node)).to_string());
    }
    // Escaped strings produce several fragments; join them like the Python path.
    Some(
        fragments
            .iter()
            .map(|fragment| node_text(code, *fragment))
            .collect::<String>(),
    )
}

/// Mirror of the Python `_ts_parts`: flatten dotted/member/subscript access.
fn parts(code: &[u8], node: Option<Node<'_>>) -> Vec<String> {
    let Some(node) = node else { return Vec::new() };
    match node.kind() {
        "identifier" | "property_identifier" => vec![node_text(code, node).to_string()],
        "member_expression" => {
            let object = field_or_first(node, "object");
            let property = field_or_kind(node, "property", "property_identifier");
            let mut result = parts(code, object);
            result.extend(parts(code, property));
            result
        }
        "subscript_expression" => {
            let object = field_or_first(node, "object");
            let index = node
                .child_by_field_name("index")
                .or_else(|| children_of_kind(node, "string").into_iter().next());
            let mut result = parts(code, object);
            if let Some(value) = string_value(code, index) {
                result.push(value);
            }
            result
        }
        _ => Vec::new(),
    }
}

fn matches_node(code: &[u8], node: Node<'_>, rule_id: &str) -> bool {
    match node.kind() {
        "call_expression" => {
            let function = field_or_first(node, "function");
            let arguments = field_or_kind(node, "arguments", "arguments");
            let parts = parts(code, function);
            let name = parts.last().map(String::as_str).unwrap_or("");
            let full = parts.join(".");
            let args = arguments.map(children).unwrap_or_default();
            match rule_id {
                "eval-usage" => name == "eval",
                "document-write" => full == "document.write" || full == "document.writeln",
                "postmessage-no-origin" => {
                    name == "addEventListener"
                        && args
                            .iter()
                            .any(|arg| string_value(code, Some(*arg)).as_deref() == Some("message"))
                }
                "target-origin-wildcard" => {
                    name == "postMessage"
                        && args
                            .iter()
                            .any(|arg| string_value(code, Some(*arg)).as_deref() == Some("*"))
                }
                "proto-write" => {
                    full == "Object.assign"
                        && args.iter().any(|arg| {
                            arg.kind() == "object"
                                && node_text(code, *arg)
                                    .trim_matches(|c| c == '{' || c == '}' || c == ' ' || c == '\n')
                                    .is_empty()
                        })
                }
                _ => false,
            }
        }
        "new_expression" => {
            let constructor = field_or_first(node, "constructor");
            rule_id == "new-function"
                && constructor.map(|node| node_text(code, node)) == Some("Function")
        }
        "assignment_expression" | "augmented_assignment_expression" => {
            let left = field_or_first(node, "left");
            let parts = parts(code, left);
            match rule_id {
                "innerHTML-assign" => parts.last().map(String::as_str) == Some("innerHTML"),
                "proto-write" => {
                    let prototype_write = parts
                        .iter()
                        .position(|p| p == "constructor")
                        .and_then(|constructor| {
                            let next = parts.get(constructor + 1).map(String::as_str);
                            (next == Some("prototype")).then_some(constructor)
                        })
                        .is_some();
                    !parts.is_empty()
                        && (parts.last().map(String::as_str) == Some("__proto__") || prototype_write)
                }
                _ => false,
            }
        }
        "jsx_attribute" | "pair" => {
            let Some(property) = last_of_kind(node, "property_identifier") else {
                return false;
            };
            let name = node_text(code, property);
            match rule_id {
                "v-html" => name == "v-html",
                "dangerously-set-inner-html" => name == "dangerouslySetInnerHTML",
                "proto-write" => name == "__proto__",
                _ => false,
            }
        }
        _ => false,
    }
}

/// Cheap Aho-Corasick gate used before invoking the grammar parser.
#[pyfunction]
fn prefilter(rule_id: &str, text: &str) -> bool {
    automata()
        .get(rule_id)
        .map(|ac| ac.is_match(text))
        .unwrap_or(false)
}

/// Entropy over Unicode scalar values; identical to Python `shannon_entropy`.
#[pyfunction]
fn entropy(value: &str) -> f64 {
    if value.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    for character in value.chars() {
        *counts.entry(character).or_insert(0) += 1;
    }
    let length = value.chars().count() as f64;
    -counts
        .values()
        .map(|&count| {
            let frequency = count as f64 / length;
            frequency * frequency.log2()
        })
        .sum::<f64>()
}

/// Yield `(line, evidence)` pairs for one AST-class rule.
#[pyfunction]
fn ast_matches(rule_id: &str, text: &str) -> PyResult<Vec<(usize, String)>> {
    if !prefilter(rule_id, text) {
        return Ok(Vec::new());
    }
    let code = text.as_bytes();
    let tree = PARSER.with(|parser| {
        let mut parser = parser.borrow_mut();
        parser.parse(code, None)
    });
    let Some(tree) = tree else {
        return Err(pyo3::exceptions::PyRuntimeError::new_err(
            "tree-sitter failed to parse the input",
        ));
    };
    let lines: Vec<&str> = text
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect();
    let mut found = BTreeSet::new();

    fn walk<'tree>(
        code: &[u8],
        lines: &[&str],
        node: Node<'tree>,
        rule_id: &str,
        found: &mut BTreeSet<(usize, String)>,
    ) {
        if matches_node(code, node, rule_id) {
            let line = node.start_position().row + 1;
            let evidence = lines
                .get(line - 1)
                .map(|snippet| snippet.trim().chars().take(300).collect())
                .unwrap_or_else(|| node_text(code, node).trim().chars().take(300).collect());
            found.insert((line, evidence));
        }
        for child in children(node) {
            walk(code, lines, child, rule_id, found);
        }
    }

    walk(code, &lines, tree.root_node(), rule_id, &mut found);
    Ok(found.into_iter().collect())
}

#[pyfunction]
fn metadata() -> HashMap<&'static str, String> {
    HashMap::from([
        ("version", VERSION.to_string()),
        ("grammar", "tree-sitter-javascript 0.25".to_string()),
        ("treeSitter", format!("ABI {}", tree_sitter::LANGUAGE_VERSION)),
        ("prefilter", "aho-corasick".to_string()),
    ])
}

#[pymodule]
fn scanner_rust_ext(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("VERSION", VERSION)?;
    module.add_function(wrap_pyfunction!(ast_matches, module)?)?;
    module.add_function(wrap_pyfunction!(prefilter, module)?)?;
    module.add_function(wrap_pyfunction!(entropy, module)?)?;
    module.add_function(wrap_pyfunction!(metadata, module)?)?;
    Ok(())
}
