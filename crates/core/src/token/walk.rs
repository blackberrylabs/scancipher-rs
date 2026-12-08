//! The tokenizer and the per-grammar walk: the facts one parse
//! yields for the token layer (docs/arbitration-token-semantics.md,
//! section 2). The walk reuses the phase-2 discrimination for the
//! code-position gate of string literals.

use std::collections::HashSet;
use std::ops::Range;

use tree_sitter::Tree;

use super::table::fold;
use crate::tree::{Grammar, discriminate};

/// Per-grammar node-kind sets of the walk: which node kinds are
/// identifiers, strings, calls and assignments in each grammar. The
/// kinds are frozen by the pinned grammar versions; the tests walk
/// samples of every grammar and pin the shapes, so a grammar bump
/// that renames a kind fails a test, not a silent miss.
struct KindSets {
    identifiers: &'static [&'static str],
    strings: &'static [&'static str],
    calls: &'static [&'static str],
    assignments: &'static [&'static str],
    /// The function-definition kinds: a declaration inside one is
    /// invisible from outside it (the sink layer's scope
    /// resolution), and a parameter of one shadows an outer
    /// declaration of the same name.
    functions: &'static [&'static str],
}

fn kind_sets(grammar: Grammar) -> KindSets {
    match grammar {
        Grammar::Python => KindSets {
            identifiers: &["identifier", "type_identifier"],
            strings: &["string"],
            calls: &["call"],
            assignments: &["assignment"],
            functions: &["function_definition"],
        },
        Grammar::Javascript | Grammar::Typescript => KindSets {
            identifiers: &[
                "identifier",
                "property_identifier",
                "shorthand_property_identifier",
                "type_identifier",
            ],
            strings: &["string", "template_string", "raw_string_literal"],
            calls: &["call_expression", "new_expression"],
            assignments: &[
                "variable_declarator",
                "assignment_expression",
                "public_field_definition",
            ],
            functions: &[
                "function_declaration",
                "method_definition",
                "function_expression",
                "arrow_function",
            ],
        },
        Grammar::Java => KindSets {
            identifiers: &["identifier", "type_identifier"],
            strings: &["string_literal"],
            calls: &[
                "method_invocation",
                "object_creation_expression",
                "explicit_constructor_invocation",
            ],
            assignments: &[
                "assignment_expression",
                "variable_declarator",
                "field_declaration",
                "local_variable_declaration",
                "const_declaration",
            ],
            functions: &[
                "method_declaration",
                "constructor_declaration",
                "lambda_expression",
            ],
        },
        Grammar::Kotlin => KindSets {
            identifiers: &["identifier"],
            strings: &["string_literal"],
            calls: &["call_expression", "constructor_invocation"],
            assignments: &["property_declaration", "assignment"],
            functions: &["function_declaration"],
        },
        Grammar::Go => KindSets {
            identifiers: &["identifier", "field_identifier", "type_identifier"],
            strings: &["interpreted_string_literal", "raw_string_literal"],
            calls: &["call_expression"],
            assignments: &[
                "assignment_statement",
                "short_var_declaration",
                "var_spec",
                "const_spec",
            ],
            functions: &["function_declaration", "method_declaration", "func_literal"],
        },
        Grammar::Rust => KindSets {
            identifiers: &["identifier", "field_identifier", "type_identifier"],
            strings: &["string_literal", "raw_string_literal"],
            calls: &["call_expression"],
            assignments: &[
                "let_declaration",
                "assignment_expression",
                "const_item",
                "static_item",
            ],
            functions: &["function_item"],
        },
        Grammar::CSharp => KindSets {
            identifiers: &["identifier", "identifier_token", "name_token"],
            strings: &[
                "string_literal",
                "raw_string_literal",
                "interpolated_string_literal_expression",
                "interpolated_string_literal_token",
            ],
            calls: &["invocation_expression", "object_creation_expression"],
            assignments: &[
                "assignment_expression",
                "variable_declarator",
                "local_declaration_statement",
                "field_declaration",
                "event_field_declaration",
            ],
            functions: &[
                "method_declaration",
                "constructor_declaration",
                "local_function_statement",
                "lambda_expression",
                "anonymous_method_expression",
            ],
        },
        Grammar::C | Grammar::Cpp => KindSets {
            identifiers: &["identifier", "field_identifier", "type_identifier"],
            strings: &["string_literal", "raw_string_literal"],
            calls: &["call_expression"],
            assignments: &["init_declarator", "assignment_expression", "declaration"],
            functions: &["function_definition", "lambda_expression"],
        },
        Grammar::Php => KindSets {
            identifiers: &["name"],
            strings: &["string", "encapsed_string"],
            calls: &[
                "function_call_expression",
                "object_creation_expression",
                "member_call_expression",
                "scoped_call_expression",
            ],
            assignments: &["assignment_expression", "const_declaration"],
            functions: &[
                "function_declaration",
                "method_declaration",
                "closure_expression",
                "arrow_function",
            ],
        },
        Grammar::Ruby => KindSets {
            // The `method` node kind is a whole method definition,
            // not a method name: walking it would fold a method's
            // entire body into one token span and anchor its
            // matches at the `def` line. The method name walks as
            // its own identifier child.
            identifiers: &["identifier", "constant", "field_identifier"],
            strings: &["string", "string_content"],
            calls: &["call", "method_call"],
            assignments: &["assignment"],
            functions: &["method", "singleton_method"],
        },
    }
}

/// The closure kinds and other bodies outside the function kinds: a
/// write inside one runs only when it is called.
fn closure_kinds(grammar: Grammar) -> &'static [&'static str] {
    match grammar {
        Grammar::Python => &["lambda"],
        Grammar::Javascript | Grammar::Typescript => {
            &["generator_function", "generator_function_declaration"]
        }
        Grammar::Java => &["compact_constructor_declaration"],
        Grammar::CSharp => &[
            "accessor_declaration",
            "operator_declaration",
            "conversion_operator_declaration",
            "destructor_declaration",
            "arrow_expression_clause",
        ],
        Grammar::Kotlin => &[
            "lambda_literal",
            "anonymous_function",
            "secondary_constructor",
            "getter",
            "setter",
        ],
        Grammar::Rust => &["closure_expression"],
        Grammar::Php => &[
            "function_definition",
            "anonymous_function",
            "anonymous_function_creation_expression",
        ],
        Grammar::Ruby => &["block", "do_block", "lambda"],
        _ => &[],
    }
}

/// Nodes whose bodies run only on some paths.
const CONDITIONAL_PARENTS: &[&str] = &[
    "if_statement",
    "if_expression",
    "if",
    "unless",
    "if_modifier",
    "unless_modifier",
    "for_statement",
    "for_in_statement",
    "for_expression",
    "for_each_statement",
    "foreach_statement",
    "enhanced_for_statement",
    "for_range_loop",
    "for",
    "while_statement",
    "while_expression",
    "while",
    "ternary_expression",
    "conditional_expression",
];

/// Nodes that are themselves one conditional path.
const CONDITIONAL_NODES: &[&str] = &[
    "else_clause",
    "elif_clause",
    "switch_case",
    "switch_default",
    "case_clause",
    "case_statement",
    "expression_case",
    "type_case",
    "default_case",
    "communication_case",
    "switch_block_statement_group",
    "switch_rule",
    "switch_section",
    "match_arm",
    "when_entry",
    "catch_clause",
    "catch_block",
    "except_clause",
    "rescue",
    // Runs when the function returns, not here.
    "defer_statement",
];

/// One call fact: the node's span, the callee text (from the node
/// start to the first parenthesis) and the arguments text (from the
/// first parenthesis to the node end).
pub(crate) struct CallFact {
    pub(crate) span: Range<usize>,
    pub(crate) callee: String,
    /// The offset of the first parenthesis within the call's text.
    pub(crate) open: usize,
    pub(crate) args: String,
    /// The absolute byte offset of the argument list's first byte
    /// AFTER the opening parenthesis and any newline and
    /// indentation: an offset within `args` adds to this. It is NOT
    /// `span.start + open + 1`, because the argument list of a
    /// multiline call opens with a newline and spaces the stored
    /// text trims away - computing positions from the untrimmed
    /// offset lands a finding a line off. Read by the sink layer.
    #[cfg_attr(not(feature = "sink"), allow(dead_code))]
    pub(crate) args_start: usize,
    /// The callee's tokens plus the tokens of the code-position
    /// identifiers and strings inside the call: what the seeding and
    /// key-size facts and the ambiguous-spelling signal read.
    pub(crate) tokens: Vec<String>,
}

/// One assignment fact: the node's span and its whole text.
pub(crate) struct AssignFact {
    pub(crate) span: Range<usize>,
    pub(crate) text: String,
}

/// One function definition fact: the node's span and the names of
/// its parameters. A declaration inside the span is invisible from
/// outside it, and a parameter shadows an outer declaration of the
/// same name - the scope rules of the sink layer's registry.
pub(crate) struct FunctionFact {
    #[cfg_attr(not(feature = "sink"), allow(dead_code))]
    pub(crate) span: Range<usize>,
    #[cfg_attr(not(feature = "sink"), allow(dead_code))]
    pub(crate) params: Vec<String>,
}

/// One token occurrence: the span, its tokens, whether it comes
/// from a string literal (the F1 gate reads this), whether that
/// string is a path (contains a `/`: an import path, a URL), and
/// the index of the enclosing call fact (None at file scope).
pub(crate) struct TokenSpan {
    pub(crate) span: Range<usize>,
    pub(crate) tokens: Vec<String>,
    pub(crate) is_string: bool,
    pub(crate) is_path: bool,
    pub(crate) call: Option<usize>,
}

/// The raw facts of one parse.
pub(crate) struct FileFacts {
    pub(crate) calls: Vec<CallFact>,
    pub(crate) assigns: Vec<AssignFact>,
    pub(crate) functions: Vec<FunctionFact>,
    /// Deferred bodies the function kinds do not list (a Kotlin or
    /// Rust closure, a Ruby block): a write inside one may never run.
    pub(crate) closures: Vec<Range<usize>>,
    /// Code that runs only on some paths: a branch or loop body, a
    /// case, a handler.
    pub(crate) branches: Vec<Range<usize>>,
    pub(crate) tokens: Vec<TokenSpan>,
    /// Every code-position token of the file, for the file-level
    /// crypto-context signal.
    pub(crate) all_tokens: HashSet<String>,
}

impl FileFacts {
    /// The empty fact set, for value predicates that resolve
    /// constants through the caller's map instead.
    pub(crate) fn empty() -> Self {
        Self {
            calls: Vec::new(),
            assigns: Vec::new(),
            functions: Vec::new(),
            closures: Vec::new(),
            branches: Vec::new(),
            tokens: Vec::new(),
            all_tokens: HashSet::new(),
        }
    }
}

/// Walk the parse tree and collect the facts. The call context
/// tracks the innermost enclosing call of every token: the
/// ambiguous-spelling signal and the string contribution to call
/// token sets read it.
pub(crate) fn walk(
    grammar: Grammar,
    tree: &Tree,
    text: &str,
    discrimination: &discriminate::Discrimination,
) -> FileFacts {
    let kinds = kind_sets(grammar);
    let mut cursor = tree.root_node().walk();
    let mut facts = FileFacts {
        calls: Vec::new(),
        assigns: Vec::new(),
        functions: Vec::new(),
        closures: Vec::new(),
        branches: Vec::new(),
        tokens: Vec::new(),
        all_tokens: HashSet::new(),
    };
    let deferred = closure_kinds(grammar);
    // The stack of enclosing call facts: (span of the call, index).
    let mut call_stack: Vec<(Range<usize>, usize)> = Vec::new();
    loop {
        let node = cursor.node();
        let span = Range {
            start: node.start_byte(),
            end: node.end_byte(),
        };
        let raw = text.get(span.start..span.end).unwrap_or("");
        let enclosing = call_stack.last().map(|(_, index)| *index);
        if node.is_named() {
            if deferred.contains(&node.kind()) {
                facts.closures.push(span.clone());
            }
            if CONDITIONAL_NODES.contains(&node.kind()) {
                facts.branches.push(span.clone());
            }
            if CONDITIONAL_PARENTS.contains(&node.kind()) {
                for index in 0..node.child_count() {
                    let Some(child) = node.child(index) else {
                        continue;
                    };
                    // The test and the initializer always run.
                    if child.is_named()
                        && !matches!(
                            node.field_name_for_child(index),
                            Some(
                                "condition"
                                    | "initializer"
                                    | "init"
                                    | "left"
                                    | "right"
                                    | "value"
                                    | "type"
                                    | "name"
                            )
                        )
                    {
                        facts.branches.push(child.start_byte()..child.end_byte());
                    }
                }
            }
        }
        if kinds.calls.contains(&node.kind()) {
            // The callee is the node text up to the first parenthesis;
            // the arguments are the rest, without the outer parens.
            if let Some(open) = raw.find('(') {
                let args_raw = raw[open + 1..].trim();
                let lead = raw[open + 1..].len() - raw[open + 1..].trim_start().len();
                let args = args_raw.strip_suffix(')').unwrap_or(args_raw);
                let callee = raw[..open].trim().to_string();
                let fact = CallFact {
                    span: span.clone(),
                    tokens: tokenize(&callee),
                    open,
                    callee,
                    args: args.to_string(),
                    args_start: span.start + open + 1 + lead,
                };
                facts.calls.push(fact);
                call_stack.push((span, facts.calls.len() - 1));
            }
        } else if kinds.assignments.contains(&node.kind()) {
            facts.assigns.push(AssignFact {
                span: span.clone(),
                text: raw.to_string(),
            });
        } else if kinds.functions.contains(&node.kind()) {
            // The function's parameter list, whatever the grammar
            // calls it: any child whose kind says "parameter", or
            // the `parameter(s)` field (a bare arrow or lambda
            // parameter). C and C++ hang the list under the
            // declarator chain. The parameter names are the words of
            // each comma-separated part, first and last -
            // name-before-type (Go) and type-before-name (C, Java)
            // both land on one of them.
            let mut params = Vec::new();
            let mut owner = Some(node);
            while let Some(current) = owner {
                for index in 0..current.child_count() {
                    let Some(child) = current.child(index) else {
                        continue;
                    };
                    let field = current.field_name_for_child(index);
                    if !child.kind().contains("parameter")
                        && !matches!(field, Some("parameter" | "parameters"))
                    {
                        continue;
                    }
                    let list = text.get(child.start_byte()..child.end_byte()).unwrap_or("");
                    // Strip the list's own parentheses so the commas
                    // inside are top-level.
                    let list = list
                        .strip_prefix('(')
                        .and_then(|inner| inner.strip_suffix(')'))
                        .unwrap_or(list);
                    params.extend(parameter_names(list));
                }
                owner = current.child_by_field_name("declarator");
            }
            facts.functions.push(FunctionFact { span, params });
        } else if kinds.identifiers.contains(&node.kind()) {
            let tokens = tokenize(raw);
            if !tokens.is_empty() {
                facts.all_tokens.extend(tokens.iter().cloned());
                if let Some(index) = enclosing {
                    facts.calls[index].tokens.extend(tokens.iter().cloned());
                }
                facts.tokens.push(TokenSpan {
                    span,
                    tokens,
                    is_string: false,
                    is_path: false,
                    call: enclosing,
                });
            }
        } else if kinds.strings.contains(&node.kind()) {
            // Only code-position strings count: a prose string (a log
            // or print argument, a standalone message) is the phase 2
            // discrimination's business, reused here.
            let context = discrimination.context(span.clone());
            if matches!(
                context,
                discriminate::Context::Code | discriminate::Context::KeptString
            ) {
                let stripped = strip_quotes(raw);
                let tokens = tokenize(&stripped);
                if !tokens.is_empty() {
                    facts.all_tokens.extend(tokens.iter().cloned());
                    if let Some(index) = enclosing {
                        facts.calls[index].tokens.extend(tokens.iter().cloned());
                    }
                    facts.tokens.push(TokenSpan {
                        span,
                        tokens,
                        is_string: true,
                        is_path: stripped.contains('/'),
                        call: enclosing,
                    });
                }
            }
        }
        // Descend, then move right, unwinding the call stack.
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return facts;
            }
            // The cursor now sits on the parent: every call on the
            // stack that does not contain the parent is done (the
            // parent is the call itself, or outside it). Containment
            // is inclusive: a call and its callee share the start
            // byte, so a strict test would pop the call before its
            // arguments are walked.
            let parent = cursor.node();
            while let Some((top, _)) = call_stack.last() {
                let contains = top.start <= parent.start_byte() && parent.end_byte() <= top.end;
                let is_self = top.start == parent.start_byte() && parent.end_byte() == top.end;
                if contains && !is_self {
                    break;
                }
                call_stack.pop();
            }
        }
    }
}

/// The parameter names of a parameter list's raw text: each
/// comma-separated part contributes its first and last identifier
/// word, covering both name orders (Go's `salt string`, C's `const
/// unsigned char *salt`). Over-collecting a type word only makes a
/// use of that word resolve to unknown - silence, never a finding.
pub(crate) fn parameter_names(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut part = String::new();
    let flush = |part: &mut String, out: &mut Vec<String>| {
        let words: Vec<&str> = part
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '$')
            .filter(|word| {
                !word.is_empty() && word.chars().next().is_some_and(|c| !c.is_ascii_digit())
            })
            .collect();
        if let Some(first) = words.first() {
            out.push((*first).to_string());
        }
        if let Some((Some(first), Some(last))) = Some((words.first(), words.last()))
            && first != last
        {
            out.push((*last).to_string());
        }
        part.clear();
    };
    for ch in raw.chars() {
        if let Some(q) = quote {
            part.push(ch);
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                part.push(ch);
            }
            '(' | '[' | '{' => {
                depth += 1;
                part.push(ch);
            }
            ')' | ']' | '}' => {
                depth -= 1;
                part.push(ch);
            }
            ',' if depth == 0 => flush(&mut part, &mut out),
            _ => part.push(ch),
        }
    }
    flush(&mut part, &mut out);
    out
}

/// Split a raw identifier or string into normalized tokens: camelCase
/// humps, digit runs stay attached to their letter run (`sha1`,
/// `sha256`, `rs256`), and `_`, `::`, `.`, `-`, `/`, `:` and spaces
/// separate. `HmacSHA1` -> [hmac, sha1]; `SHA1CryptoServiceProvider`
/// -> [sha1, crypto, service, provider]; `SigningMethodRS256` ->
/// [signing, method, rs256]; `seed_from_u64` -> [seed, from, u64].
pub(crate) fn tokenize(raw: &str) -> Vec<String> {
    let chars: Vec<char> = raw.chars().collect();
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    for (index, ch) in chars.iter().copied().enumerate() {
        if ch.is_ascii_alphabetic() {
            if ch.is_ascii_uppercase() && !current.is_empty() {
                let last = current.chars().last().expect("checked non-empty");
                let next = chars.get(index + 1).copied().unwrap_or(' ');
                // A hump boundary (lowercase or digit before an
                // uppercase), or an acronym boundary (uppercase
                // before an uppercase that continues in lowercase:
                // DESede, RSASign).
                if last.is_ascii_lowercase()
                    || last.is_ascii_digit()
                    || (last.is_ascii_uppercase() && next.is_ascii_lowercase())
                {
                    tokens.push(fold(&current));
                    current.clear();
                }
            }
            current.push(ch);
        } else if ch.is_ascii_digit() {
            current.push(ch);
        } else if !current.is_empty() {
            tokens.push(fold(&current));
            current.clear();
        }
    }
    if !current.is_empty() {
        tokens.push(fold(&current));
    }
    tokens
}

/// Strip the quotes of a string literal's raw text: single or double
/// quotes, backticks, and Python's `b"..."`-style prefixes.
pub(crate) fn strip_quotes(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut body = trimmed;
    // A byte or raw prefix (b, r, f, u, rb...) before the quote.
    while body.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && body
            .chars()
            .nth(1)
            .is_some_and(|c| c == '"' || c == '\'' || c == '`')
    {
        body = &body[1..];
    }
    let open = ['"', '\'', '`'];
    if body.starts_with(open) {
        let quote = body.chars().next().expect("checked non-empty");
        let inner = &body[1..];
        if let Some(end) = inner.rfind(quote) {
            return inner[..end].to_string();
        }
        return inner.to_string();
    }
    body.to_string()
}

/// The byte offset of every line of the text.
pub(crate) fn line_starts(text: &str) -> Vec<usize> {
    let mut starts = Vec::with_capacity(64);
    let mut position = 0;
    for line in text.split('\n') {
        starts.push(position);
        position += line.len() + 1;
    }
    starts
}

/// The 0-based line index of a byte offset.
pub(crate) fn line_index(starts: &[usize], offset: usize) -> usize {
    starts
        .binary_search_by(|start| start.cmp(&offset))
        .unwrap_or_else(|index| index.saturating_sub(1))
}

/// The 1-based column of a byte offset, in characters.
pub(crate) fn column_of(text: &str, starts: &[usize], offset: usize) -> u32 {
    let line = line_index(starts, offset);
    let start = starts.get(line).copied().unwrap_or(0);
    text.get(start..offset.min(text.len()))
        .map(|prefix| prefix.chars().count() as u32 + 1)
        .unwrap_or(1)
}
