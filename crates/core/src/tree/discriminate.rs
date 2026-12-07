//! Discrimination analysis (a) of the tree pass
//! (docs/arbitration-syntax-tree.md, sections 5a and 6): classify
//! the matched byte span of a regex finding as code, string or
//! comment using the parse tree, so a rule that opts in through
//! `[rule.tree]` can drop its findings in prose - the algorithm
//! names a log line or a comment mentions - while keeping the
//! ones whose evidence is real code.
//!
//! The classification is never by node kind alone: a string
//! literal that is an argument of a logging, printing or
//! formatting call (the per-language allowlists live in the
//! `.scm` query files, as data) or a standalone message is prose;
//! a string argument of any other call - `Cipher.getInstance`,
//! `hashlib.new`, `createCipheriv` - is an argument the tree
//! keeps, because enumerating every crypto API of ten languages
//! is not maintainable while enumerating the logging and printing
//! ones is. A string nested inside a call nested in a prose call
//! belongs to the inner call, so `log.debug(json.dumps(cfg))`
//! does not turn a config string into prose.
//!
//! A finding whose span coincides exactly with the receiver of a
//! call collapses when the same rule already has a finding inside
//! that receiver's declaration - `mlDsa.initialize(...)` after
//! `KeyPairGenerator mlDsa = KeyPairGenerator.getInstance(...)`
//! is a duplicate of the declaration's detection, not a second
//! one.

use std::ops::Range;

use tree_sitter::{QueryCursor, StreamingIterator, Tree};

use super::Grammar;

/// The context of a matched byte span, per the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Context {
    /// Real code: an identifier, a call, an operator.
    Code,
    /// Inside a comment node.
    Comment,
    /// A string argument of a logging / printing / formatting call,
    /// or a standalone message string: prose.
    Prose,
    /// A string the tree keeps: an argument of a call the prose
    /// allowlist does not name - a crypto-API argument among them -
    /// or a string literal in any other position.
    KeptString,
}

/// The discrimination facts of one parsed file: the byte ranges the
/// query captured, sorted and deduplicated. All checks are full
/// containment: a finding whose match only starts or ends inside a
/// node is not classified into it, so a pattern that spans code and
/// string (a call shape with its quoted argument) stays code.
pub struct Discrimination {
    /// Comment node ranges.
    comments: Vec<Range<usize>>,
    /// String literal node ranges.
    strings: Vec<Range<usize>>,
    /// Standalone string statement ranges (docstrings, echo).
    standalones: Vec<Range<usize>>,
    /// Argument container ranges of every call shape the query
    /// names, prose or not.
    call_args: Vec<Range<usize>>,
    /// The subset of `call_args` whose call name matched the prose
    /// allowlist.
    prose_args: Vec<Range<usize>>,
    /// Receiver identifier ranges of calls.
    receivers: Vec<Range<usize>>,
    /// Declaration ranges with their declared-name ranges.
    decls: Vec<Declaration>,
    /// The alias uses that resolve: the identifier span of a
    /// receiver or plain call name that the import table binds.
    alias_uses: Vec<(Range<usize>, String)>,
    /// Plain calls with an integer literal argument.
    sized_calls: Vec<SizedCall>,
    /// Multi-line literal initializers bound to a declarator.
    inits: Vec<Initializer>,
    /// The spans of the range-draw calls the query captured.
    range_draws: Vec<Range<usize>>,
    /// Declarations whose initializer is a call (phase 3b).
    decl_calls: Vec<DeclCall>,
    /// Calls on a receiver (phase 3b).
    receiver_calls: Vec<ReceiverCall>,
    /// File constants (phase 3b).
    consts: Vec<Const>,
    /// Function scope spans (phase 3b): the innermost one
    /// containing a declaration or a use is its binding scope.
    func_scopes: Vec<Range<usize>>,
    /// Function definitions with name, parameters and span
    /// (phase 3b, the wrapper analysis).
    funcs: Vec<FuncDef>,
    /// Keyword arguments bound to a plain identifier (phase 3b).
    kwargs: Vec<KwargBinding>,
    /// Getter facts: functions returning an expression that holds a
    /// string literal (phase 3b).
    getters: Vec<Getter>,
    /// Every getter fact, including the returns without a string
    /// literal - the sink-provenance layer's id/iv getter facts read
    /// them (docs/arbitration-sink-provenance.md). Collected and kept
    /// only under the `sink-proto` feature: the default build keeps
    /// nothing it does not read.
    #[cfg(feature = "sink-proto")]
    plain_getters: Vec<Getter>,
    /// Calls with their argument spans (the multi-line-call
    /// iteration: `call_argument` and `argument_alias`).
    calls: Vec<CallFacts>,
    /// Secret-binding facts: declarations and assignments whose
    /// target name and value expression the query captured
    /// (analysis `secret_binding`).
    bindings: Vec<Binding>,
}

/// One call with its argument spans (the multi-line-call
/// iteration): the whole call's span, its arguments' spans, and
/// whether the call spans more than one line.
pub(crate) struct CallFacts {
    /// The whole call, name through closing parenthesis.
    pub(crate) span: Range<usize>,
    /// The argument spans, 1-based: index i is `args[i - 1]`.
    pub(crate) args: Vec<Range<usize>>,
    /// True when the call's text spans more than one line: the
    /// line engine never saw it whole, so the flattened form is the
    /// only one its rules can read.
    pub(crate) multiline: bool,
}

/// One variable declaration the query captured: the whole
/// declaration (or declarator) and the declared name.
struct Declaration {
    decl: Range<usize>,
    name: Range<usize>,
}

/// One call with at least one integer literal argument, named by a
/// plain identifier: the positional facts (analysis
/// `positional_size`) read the argument the rule names. Calls
/// without an integer argument cannot confirm any size and are not
/// kept. The phase 3b wrapper analysis (analysis `param_size`)
/// reads the same facts as the call sites of a wrapper function.
pub(crate) struct SizedCall {
    /// The call's name text.
    pub(crate) name: String,
    /// The name's byte range, to bind a regex candidate to its call.
    pub(crate) name_span: Range<usize>,
    /// The span of the whole call, from the name to the closing
    /// parenthesis: the anchor of a propagated wrapper finding.
    pub(crate) call_span: Range<usize>,
    /// Every argument that parses as an integer literal: its 1-based
    /// position and its value.
    pub(crate) args: Vec<(usize, u64)>,
}

/// One multi-line literal initializer bound to a declarator
/// (analysis `initializer`): the name the finding anchors on, the
/// whole span the rule already matched lines of, and the flattened
/// text the rule's pattern runs over.
pub(crate) struct Initializer {
    /// The declarator name's byte range.
    pub name: Range<usize>,
    /// The whole initializer's byte range.
    pub value: Range<usize>,
    /// The initializer text flattened to one line.
    pub text: String,
}

/// One variable declaration whose initializer is a call (phase 3b,
/// section 5b): the declared name, the initializer call's method and
/// optional object, its argument spans, and the enclosing function
/// scope. The receiver analyses bind a receiver use to the last
/// such declaration of the same name in the same scope.
pub(crate) struct DeclCall {
    /// The declared identifier.
    name: Range<usize>,
    /// The initializer call's object, when the call is qualified.
    object: Option<Range<usize>>,
    /// The initializer call's method name.
    method: Range<usize>,
    /// The initializer call's arguments, 1-based: index i is
    /// `args[i - 1]`.
    args: Vec<Range<usize>>,
    /// The innermost captured function span containing the
    /// declaration, None at file scope.
    scope: Option<Range<usize>>,
}

impl DeclCall {
    /// The initializer call's name, qualified (`object.method`) or
    /// bare (`method`), the two forms the rule data matches.
    fn call_name(&self, text: &str) -> Option<String> {
        let method = self.method.clone();
        let method = text.get(method)?;
        match &self.object {
            Some(object) => Some(format!(
                "{}.{method}",
                text.get(object.clone()).unwrap_or_default()
            )),
            None => Some(method.to_string()),
        }
    }
}

/// One call on a receiver (phase 3b, section 5b): the receiver, the
/// method name, the argument spans and the whole call span.
pub(crate) struct ReceiverCall {
    /// The receiver identifier.
    receiver: Range<usize>,
    /// The method name.
    name: Range<usize>,
    /// The call's arguments, 1-based.
    args: Vec<Range<usize>>,
    /// The whole call's span, receiver through closing parenthesis.
    call_span: Range<usize>,
}

/// One file constant (phase 3b, section 5b): a name and the literal
/// it holds, so a size or algorithm argument that is a plain
/// identifier resolves through it.
struct Const {
    name: Range<usize>,
    value: ConstValue,
}

/// The literal a file constant holds.
enum ConstValue {
    Int(u64),
    Str(String),
}

/// One function definition (phase 3b, section 5b): the name, the
/// parameters in order, and the whole span, which is both the
/// binding scope and the wrapper body the analysis searches.
pub(crate) struct FuncDef {
    /// The function name.
    pub name: Range<usize>,
    /// The parameter names in declaration order.
    pub params: Vec<Range<usize>>,
    /// The whole function's span.
    pub node: Range<usize>,
}

/// One keyword argument whose value is a plain identifier (phase
/// 3b, section 5b): a wrapper parameter reaching a call's keyword
/// argument, reified with the caller's literal.
pub(crate) struct KwargBinding {
    /// The whole call's span, the text the synthesis rewrites.
    pub call: Range<usize>,
    /// The identifier (the wrapper's parameter) the literal
    /// replaces.
    pub value: Range<usize>,
}

/// One getter fact (phase 3b, section 5b): a function whose body
/// returns an expression holding a string literal, synthesized as
/// `<name> = <expression>` and scanned with the getter rules. Only
/// the returns that hold a captured string node become facts: the
/// getter rules' patterns decide what the name and the literal
/// mean, the filter only bounds the synthesis.
pub(crate) struct Getter {
    /// The function name.
    pub name: Range<usize>,
    /// The returned expression.
    pub expr: Range<usize>,
}

/// One secret-binding fact (analysis `secret_binding`): a
/// declaration or assignment whose target name and value
/// expression the query captured. The value decides its own
/// literals; the rule data decides what the name and the value
/// mean.
pub(crate) struct Binding {
    /// The bound target name's byte range.
    pub name: Range<usize>,
    /// The bound value expression's byte range.
    pub value: Range<usize>,
}

impl Discrimination {
    /// Classify a matched byte span.
    pub fn context(&self, span: Range<usize>) -> Context {
        if self.contains(&self.comments, &span) {
            return Context::Comment;
        }
        // A standalone message string is prose wherever its node
        // sits.
        if self.contains(&self.standalones, &span) {
            return Context::Prose;
        }
        // The minimal argument container containing the span names
        // the call the string belongs to: nested calls win over
        // their enclosing prose call, so a config string logged
        // through a nested call is not prose.
        let container = self
            .call_args
            .iter()
            .chain(self.prose_args.iter())
            .filter(|range| range.start <= span.start && span.end <= range.end)
            .min_by_key(|range| range.end - range.start);
        if let Some(container) = container {
            return if self.prose_args.contains(container) {
                Context::Prose
            } else {
                Context::KeptString
            };
        }
        if self.contains(&self.strings, &span) {
            return Context::KeptString;
        }
        Context::Code
    }

    /// True when the span is exactly a captured call receiver whose
    /// declared name has a declaration in the file carrying one of
    /// the kept same-rule findings: the receiver's use site is a
    /// duplicate of the declaration's detection.
    pub fn receiver_duplicates_declaration(
        &self,
        span: Range<usize>,
        text: &str,
        kept_same_rule: &[Range<usize>],
    ) -> bool {
        if !self.receivers.contains(&span) {
            return false;
        }
        let Some(name) = slice(text, &span) else {
            return false;
        };
        self.decls
            .iter()
            .filter(|declaration| slice(text, &declaration.name) == Some(name))
            .any(|declaration| {
                kept_same_rule.iter().any(|kept| {
                    *kept != span
                        && declaration.decl.start <= kept.start
                        && kept.end <= declaration.decl.end
                })
            })
    }

    /// True when one of the ranges fully contains the span.
    fn contains(&self, ranges: &[Range<usize>], span: &Range<usize>) -> bool {
        ranges
            .iter()
            .any(|range| range.start <= span.start && span.end <= range.end)
    }

    /// The alias uses that resolve: the byte span of each receiver
    /// or plain call name the import table binds, with its fully
    /// qualified target (analysis `import_alias`).
    pub(crate) fn alias_uses(&self) -> &[(Range<usize>, String)] {
        &self.alias_uses
    }

    /// The multi-line literal initializers (analysis `initializer`).
    pub(crate) fn initializers(&self) -> &[Initializer] {
        &self.inits
    }

    /// True when the span sits inside a call the query captured as a
    /// range draw (analysis `range_draw`).
    pub(crate) fn is_range_draw(&self, span: Range<usize>) -> bool {
        self.range_draws
            .iter()
            .any(|draw| draw.start <= span.start && span.end <= draw.end)
    }

    /// True when a call named by the rule's allowlist overlaps the
    /// candidate's span and carries one of the rule's sizes at the
    /// named argument index (analysis `positional_size`). The
    /// candidate's regex matched the call name, so the overlap binds
    /// it to its call.
    pub(crate) fn confirms_positional(
        &self,
        span: Range<usize>,
        functions: &[String],
        index: usize,
        sizes: &crate::rules::SizeArgument,
    ) -> bool {
        self.sized_calls
            .iter()
            .filter(|call| {
                functions.contains(&call.name)
                    && call.name_span.start < span.end
                    && span.start < call.name_span.end
            })
            .any(|call| {
                call.args
                    .iter()
                    .any(|(position, value)| *position == index && sizes.matches(*value))
            })
    }

    /// True when a size-setter call of the rule's allowlist overlaps
    /// the candidate's span, its size argument falls in the rule's
    /// range, and the receiver's declaration initializer is one of
    /// the rule's algorithm factories naming a covered algorithm
    /// (analysis `receiver_size`). The size argument may name a
    /// file constant, and so may the factory's algorithm argument.
    pub(crate) fn confirms_receiver_size(
        &self,
        span: Range<usize>,
        size: &crate::rules::ReceiverSize,
        text: &str,
    ) -> bool {
        self.receiver_calls
            .iter()
            .filter(|call| {
                let name = slice(text, &call.name).unwrap_or_default();
                size.setters.iter().any(|setter| setter == name)
                    && call.call_span.start < span.end
                    && span.start < call.call_span.end
            })
            .any(|call| {
                let Some(receiver) = slice(text, &call.receiver) else {
                    return false;
                };
                let Some(bits) = self.argument_int(call.args.get(size.size_index - 1), text) else {
                    return false;
                };
                if !size.matches(bits) {
                    return false;
                }
                self.bound_declaration(receiver, call.receiver.start, text)
                    .is_some_and(|decl| {
                        let Some(call_name) = decl.call_name(text) else {
                            return false;
                        };
                        size.factories.iter().any(|factory| {
                            if factory.call != call_name
                                && Some(factory.call.as_str()) != slice(text, &decl.method)
                            {
                                return false;
                            }
                            self.argument_text(decl.args.get(factory.algorithm_index - 1), text)
                                .is_some_and(|algorithm| factory.algorithms.contains(&algorithm))
                        })
                    })
            })
    }

    /// True when a receiver call overlaps the candidate's span and
    /// the receiver's declaration initializer is one of the rule's
    /// factory calls (analysis `receiver_factory`).
    pub(crate) fn confirms_receiver_factory(
        &self,
        span: Range<usize>,
        sources: &[String],
        text: &str,
    ) -> bool {
        self.receiver_calls
            .iter()
            .filter(|call| call.call_span.start < span.end && span.start < call.call_span.end)
            .any(|call| {
                let Some(receiver) = slice(text, &call.receiver) else {
                    return false;
                };
                self.bound_declaration(receiver, call.receiver.start, text)
                    .is_some_and(|decl| {
                        let Some(call_name) = decl.call_name(text) else {
                            return false;
                        };
                        sources.contains(&call_name)
                            || sources
                                .iter()
                                .any(|source| Some(source.as_str()) == slice(text, &decl.method))
                    })
            })
    }

    /// The last declaration of `name` in the same function scope
    /// that completes before `use_start`: the receiver binding of
    /// the propagation analyses. Same-name declarations in another
    /// function never bind, and a later declaration shadows an
    /// earlier one.
    fn bound_declaration(&self, name: &str, use_start: usize, text: &str) -> Option<&DeclCall> {
        let scope = scope_of_range(&self.func_scopes, use_start);
        self.decl_calls
            .iter()
            .filter(|decl| {
                decl.scope == scope
                    && decl.name.end <= use_start
                    && slice(text, &decl.name) == Some(name)
            })
            .max_by_key(|decl| decl.name.start)
    }

    /// The integer value of an argument: an integer literal, or a
    /// plain identifier naming a file constant.
    fn argument_int(&self, arg: Option<&Range<usize>>, text: &str) -> Option<u64> {
        let arg = arg?;
        let raw = slice(text, arg)?;
        if let Some(value) = int_literal(raw) {
            return Some(value);
        }
        self.consts.iter().find_map(|constant| {
            if slice(text, &constant.name) == Some(raw) {
                match &constant.value {
                    ConstValue::Int(value) => Some(*value),
                    ConstValue::Str(_) => None,
                }
            } else {
                None
            }
        })
    }

    /// The string value of an argument: a string literal without
    /// its quotes, or a plain identifier naming a file constant.
    fn argument_text(&self, arg: Option<&Range<usize>>, text: &str) -> Option<String> {
        let arg = arg?;
        let raw = slice(text, arg)?;
        if let Some(unquoted) = unquote(Some(raw)) {
            return Some(unquoted.to_string());
        }
        self.consts.iter().find_map(|constant| {
            if slice(text, &constant.name) == Some(raw) {
                match &constant.value {
                    ConstValue::Str(value) => Some(value.clone()),
                    ConstValue::Int(_) => None,
                }
            } else {
                None
            }
        })
    }

    /// The plain calls with an integer argument (phase 3b, the
    /// wrapper analysis' call sites).
    pub(crate) fn plain_calls(&self) -> &[SizedCall] {
        &self.sized_calls
    }

    /// The function definitions with their parameters (phase 3b).
    pub(crate) fn functions(&self) -> &[FuncDef] {
        &self.funcs
    }

    /// The keyword-argument bindings (phase 3b).
    pub(crate) fn kwargs(&self) -> &[KwargBinding] {
        &self.kwargs
    }

    /// The getter facts (phase 3b).
    pub(crate) fn getters(&self) -> &[Getter] {
        &self.getters
    }

    /// Every getter, string-bearing or not (the sink layer's facts).
    #[cfg(feature = "sink-proto")]
    pub(crate) fn plain_getters(&self) -> &[Getter] {
        &self.plain_getters
    }

    /// The calls with their argument spans (the multi-line-call
    /// iteration).
    pub(crate) fn calls(&self) -> &[CallFacts] {
        &self.calls
    }

    /// True when a call overlaps the candidate's span and two of
    /// its arguments share their leading identifier - the key
    /// reused as the IV or nonce (analysis `argument_alias`). The
    /// candidate's regex matched inside the call, so the overlap
    /// binds it to its call; a leading identifier is the identifier
    /// an argument's text starts with, so a slice, an index or a
    /// method chain of the key still names the key.
    pub(crate) fn confirms_argument_alias(
        &self,
        span: Range<usize>,
        alias: &crate::rules::ArgumentAlias,
        text: &str,
    ) -> bool {
        self.calls
            .iter()
            .filter(|call| call.span.start < span.end && span.start < call.span.end)
            .any(|call| {
                let (Some(key), Some(iv)) = (
                    call.args.get(alias.key_index - 1),
                    call.args.get(alias.iv_index - 1),
                ) else {
                    return false;
                };
                match (
                    leading_identifier(slice(text, key)),
                    leading_identifier(slice(text, iv)),
                ) {
                    (Some(key), Some(iv)) => key == iv,
                    _ => false,
                }
            })
    }

    /// The secret-binding facts (analysis `secret_binding`).
    pub(crate) fn bindings(&self) -> &[Binding] {
        &self.bindings
    }

    /// The contents of the captured string literals fully inside a
    /// byte range, in position order: the literal candidates of a
    /// binding's value expression. The quotes and the byte-string
    /// prefix are stripped; an adjacent-literal concatenation stays
    /// one node and yields one candidate with its inner quotes
    /// intact, which the value gate reads as symbols.
    pub(crate) fn string_literals_in(
        &self,
        text: &str,
        value: &Range<usize>,
    ) -> Vec<(String, Range<usize>)> {
        let mut out = Vec::new();
        for string in &self.strings {
            if value.start <= string.start
                && string.end <= value.end
                && let Some(content) = unquote_node(text.get(string.clone()).unwrap_or(""))
            {
                out.push((content, string.clone()));
            }
        }
        out
    }

    /// The number of call argument containers - prose or not -
    /// fully containing the span: the nesting depth of a string
    /// literal inside calls.
    pub(crate) fn call_depth(&self, span: &Range<usize>) -> usize {
        self.call_args
            .iter()
            .chain(self.prose_args.iter())
            .filter(|args| args.start <= span.start && span.end <= args.end)
            .count()
    }
}

/// A text slice by node range, None when the range is not a char
/// boundary (never, for parsed nodes of a decoded text).
fn slice<'a>(text: &'a str, range: &Range<usize>) -> Option<&'a str> {
    text.get(range.start..range.end)
}

/// Run the discrimination analysis over a parsed file: one query
/// walk collects every capture. The query is data pinned by tests;
/// unknown capture names are ignored, so a future pattern never
/// breaks the scan.
pub(crate) fn collect(grammar: Grammar, tree: &Tree, text: &str) -> Discrimination {
    let query = grammar.query();
    let mut cursor = QueryCursor::new();
    let mut comments = Vec::new();
    let mut strings = Vec::new();
    let mut standalones = Vec::new();
    let mut call_args = Vec::new();
    let mut prose_args = Vec::new();
    let mut receivers = Vec::new();
    let mut decls = Vec::new();
    let mut decl_ranges = Vec::new();
    let mut decl_names = Vec::new();
    let mut call_names = Vec::new();
    let mut imports: Vec<(String, String)> = Vec::new();
    let mut sized_calls = Vec::new();
    let mut inits = Vec::new();
    let mut range_draws = Vec::new();
    let mut decl_calls = Vec::new();
    let mut receiver_calls = Vec::new();
    let mut consts = Vec::new();
    let mut func_scopes = Vec::new();
    let mut funcs = Vec::new();
    let mut kwargs = Vec::new();
    let mut getters = Vec::new();
    #[cfg(feature = "sink-proto")]
    let mut plain_getters = Vec::new();
    let mut calls = Vec::new();
    let mut bindings = Vec::new();
    let mut matches = cursor.matches(query, tree.root_node(), text.as_bytes());
    while let Some(match_) = matches.next() {
        // The phase 3 facts pair captures within one match (a call
        // name with its arguments, a declarator with its
        // initializer, an alias with its target); gather the
        // captures of the match first, then handle each fact.
        let mut call_name: Option<tree_sitter::Node> = None;
        let mut call_args_node: Option<tree_sitter::Node> = None;
        let mut init_name: Option<Range<usize>> = None;
        let mut init_value: Option<tree_sitter::Node> = None;
        let mut alias: Option<String> = None;
        let mut target: Option<String> = None;
        let mut module: Option<String> = None;
        let mut orig: Option<String> = None;
        // The phase 3b propagation captures pair the same way: a
        // declaration with its initializer call, a receiver call
        // with its arguments, a constant with its literal, a
        // function with its parameters, a keyword argument with its
        // call, a getter with its return.
        let mut prop_decl_name: Option<Range<usize>> = None;
        let mut prop_decl_object: Option<Range<usize>> = None;
        let mut prop_decl_method: Option<Range<usize>> = None;
        let mut prop_decl_args: Option<tree_sitter::Node> = None;
        let mut prop_call_receiver: Option<Range<usize>> = None;
        let mut prop_call_name: Option<Range<usize>> = None;
        let mut prop_call_args: Option<tree_sitter::Node> = None;
        let mut prop_const_name: Option<Range<usize>> = None;
        let mut prop_const_value: Option<Range<usize>> = None;
        let mut func_name: Option<Range<usize>> = None;
        let mut func_node: Option<Range<usize>> = None;
        let mut func_params: Vec<Range<usize>> = Vec::new();
        let mut kwarg_call: Option<Range<usize>> = None;
        let mut kwarg_value: Option<Range<usize>> = None;
        let mut getter_name: Option<Range<usize>> = None;
        let mut getter_return: Option<Range<usize>> = None;
        let mut flat_call: Option<Range<usize>> = None;
        let mut flat_args: Option<tree_sitter::Node> = None;
        // The secret-binding captures pair the same way: a
        // declaration or assignment target with its value
        // expression (analysis `secret_binding`).
        let mut bind_name: Option<Range<usize>> = None;
        let mut bind_value: Option<Range<usize>> = None;
        for capture in match_.captures() {
            let name = query.capture_names()[capture.index as usize];
            let node = capture.node;
            let range = Range {
                start: node.start_byte(),
                end: node.end_byte(),
            };
            match name {
                "string" => strings.push(range),
                "comment" => comments.push(range),
                "standalone" => standalones.push(range),
                "call.args" => call_args.push(range),
                "prose.args" => prose_args.push(range),
                "receiver" => receivers.push(range),
                "decl" => decl_ranges.push(range),
                "decl.name" => decl_names.push(range),
                "call.name" => {
                    call_names.push(range);
                    call_name = Some(node);
                }
                "call.args.node" => call_args_node = Some(node),
                "init.name" => init_name = Some(range),
                "init.value" => init_value = Some(node),
                "imp.alias" => alias = slice(text, &range).map(str::to_owned),
                "imp.target" => target = unquote(slice(text, &range)).map(str::to_owned),
                "imp.module" => module = unquote(slice(text, &range)).map(str::to_owned),
                "imp.orig" => orig = unquote(slice(text, &range)).map(str::to_owned),
                "range.draw" => range_draws.push(range),
                "func.scope" => func_scopes.push(range),
                "func.param" => func_params.push(range),
                "prop.decl.name" => prop_decl_name = Some(range),
                "prop.decl.object" => prop_decl_object = Some(range),
                "prop.decl.method" => prop_decl_method = Some(range),
                "prop.decl.args" => prop_decl_args = Some(node),
                "prop.call.receiver" => prop_call_receiver = Some(range),
                "prop.call.name" => prop_call_name = Some(range),
                "prop.call.args" => prop_call_args = Some(node),
                "prop.const.name" => prop_const_name = Some(range),
                "prop.const.value" => prop_const_value = Some(range),
                "func.name" => func_name = Some(range),
                "func.node" => func_node = Some(range),
                "prop.kwarg.call" => kwarg_call = Some(range),
                "prop.kwarg.value" => kwarg_value = Some(range),
                "getter.name" => getter_name = Some(range),
                "getter.return" => getter_return = Some(range),
                "flat.call" => flat_call = Some(range),
                "flat.args" => flat_args = Some(node),
                "bind.name" => bind_name = Some(range),
                "bind.value" => bind_value = Some(range),
                _ => {}
            }
        }
        // One import binding: the local alias and its target - the
        // path itself, or the module and the original name of a
        // from-import, joined into the qualified form.
        if let (Some(alias), Some(target)) = (&alias, target) {
            imports.push((alias.clone(), target));
        } else if let (Some(alias), Some(module), Some(orig)) = (&alias, module, orig) {
            imports.push((alias.clone(), format!("{module}.{orig}")));
        }
        // One plain call with at least one integer literal
        // argument: its name, the name's span, and every integer
        // argument with its 1-based position.
        if let (Some(name_node), Some(args_node)) = (call_name, call_args_node) {
            let mut args = Vec::new();
            for position in 0..args_node.named_child_count() {
                let Some(child) = args_node.named_child(position as u32) else {
                    continue;
                };
                if let Some(value) = int_literal(&text[child.start_byte()..child.end_byte()]) {
                    args.push((position + 1, value));
                }
            }
            if !args.is_empty() {
                sized_calls.push(SizedCall {
                    name: text[name_node.start_byte()..name_node.end_byte()].to_owned(),
                    name_span: Range {
                        start: name_node.start_byte(),
                        end: name_node.end_byte(),
                    },
                    call_span: Range {
                        start: name_node.start_byte(),
                        end: (args_node.end_byte() + 1).min(text.len()),
                    },
                    args,
                });
            }
        }
        // One literal initializer bound to a declarator: a value
        // that spans lines, or a value that starts on the line
        // below the declarator - both are shapes the line engine
        // never saw whole, so both are flattened.
        if let (Some(name), Some(value_node)) = (init_name, init_value)
            && (value_node.start_position().row != value_node.end_position().row
                || text
                    .get(name.end..value_node.start_byte())
                    .is_some_and(|gap| gap.contains('\n')))
        {
            let value = Range {
                start: value_node.start_byte(),
                end: value_node.end_byte(),
            };
            inits.push(Initializer {
                name,
                value: value.clone(),
                text: text[value].replace(['\n', '\r'], " "),
            });
        }
        // One declaration whose initializer is a call (phase 3b):
        // the name, the call's method and optional object, and the
        // argument spans.
        if let (Some(name), Some(method), Some(args_node)) =
            (prop_decl_name, prop_decl_method, prop_decl_args)
        {
            decl_calls.push(DeclCall {
                name,
                object: prop_decl_object,
                method,
                args: arg_spans(args_node),
                scope: None,
            });
        }
        // One call on a receiver (phase 3b): the receiver, the
        // method, the argument spans and the whole call span.
        if let (Some(receiver), Some(name), Some(args_node)) =
            (prop_call_receiver, prop_call_name, prop_call_args)
        {
            receiver_calls.push(ReceiverCall {
                receiver: receiver.clone(),
                name,
                args: arg_spans(args_node),
                call_span: Range {
                    start: receiver.start,
                    end: (args_node.end_byte() + 1).min(text.len()),
                },
            });
        }
        // One file constant (phase 3b): a name and the integer or
        // string literal it holds.
        if let (Some(name), Some(value)) = (prop_const_name, prop_const_value) {
            let raw = slice(text, &value).unwrap_or_default().trim();
            let value = if let Some(int) = int_literal(raw) {
                ConstValue::Int(int)
            } else {
                ConstValue::Str(unquote(Some(raw)).unwrap_or_default().to_string())
            };
            consts.push(Const { name, value });
        }
        // One function definition (phase 3b): the name, the
        // parameters in capture order, and the whole span.
        if let (Some(name), Some(node)) = (func_name, func_node) {
            funcs.push(FuncDef {
                name,
                params: func_params,
                node,
            });
        }
        // One keyword argument whose value is a plain identifier
        // (phase 3b): the call span and the identifier span.
        if let (Some(call), Some(value)) = (kwarg_call, kwarg_value) {
            kwargs.push(KwargBinding { call, value });
        }
        // One getter (phase 3b): the function name and the return
        // expression. Only the returns that hold a string node
        // become facts, once every string capture is in.
        if let (Some(name), Some(expr)) = (getter_name, getter_return) {
            #[cfg(feature = "sink-proto")]
            plain_getters.push(Getter {
                name: name.clone(),
                expr: expr.clone(),
            });
            getters.push(Getter { name, expr });
        }
        // One call with its argument spans (the multi-line-call
        // iteration): the whole call and its arguments, kept with
        // whether the call spans lines - a single-line call is
        // text the line engine already saw whole.
        if let (Some(span), Some(args_node)) = (flat_call, flat_args) {
            let multiline = text
                .get(span.start..span.end)
                .is_some_and(|call| call.contains('\n'));
            calls.push(CallFacts {
                span,
                args: arg_spans(args_node),
                multiline,
            });
        }
        // One secret binding (analysis `secret_binding`): the
        // bound name and its value expression. The value decides
        // its own literals later; the rule data decides what they
        // mean.
        if let (Some(name), Some(value)) = (bind_name, bind_value) {
            bindings.push(Binding { name, value });
        }
    }
    // A declared name belongs to the smallest declaration range
    // containing it: the query may capture the declaration and the
    // name in separate patterns.
    for name in decl_names {
        if let Some(decl) = decl_ranges
            .iter()
            .filter(|decl| decl.start <= name.start && name.end <= decl.end)
            .min_by_key(|decl| decl.end - decl.start)
        {
            decls.push(Declaration {
                decl: decl.clone(),
                name,
            });
        }
    }
    // The alias uses: every receiver and plain call name the
    // import table binds, with its resolved target.
    let alias_uses = receivers
        .iter()
        .chain(call_names.iter())
        .filter_map(|span| {
            let identifier = slice(text, span)?;
            let target = imports.iter().find(|(alias, _)| alias == identifier)?;
            Some((span.clone(), target.1.clone()))
        })
        .collect();
    let sort = |ranges: &mut Vec<Range<usize>>| {
        ranges.sort_by_key(|range| (range.start, range.end));
        ranges.dedup();
    };
    sort(&mut comments);
    sort(&mut strings);
    sort(&mut standalones);
    sort(&mut call_args);
    sort(&mut prose_args);
    sort(&mut receivers);
    sort(&mut call_names);
    sort(&mut range_draws);
    sort(&mut func_scopes);
    decls.sort_by_key(|declaration| (declaration.decl.start, declaration.decl.end));
    decls.dedup_by(|a, b| a.decl == b.decl && a.name == b.name);
    imports.sort();
    imports.dedup();
    // The phase 3b facts settle here, once every capture is in.
    // The scope of a declaration: the innermost function span
    // containing it. A chained initializer can satisfy the query
    // twice (the outer call and the factory call inside it, both
    // starting at the same method): the fact with the most
    // arguments is the factory call itself, so the group of facts
    // sharing one declared name keeps it.
    decl_calls.sort_by_key(|decl| (decl.name.start, decl.name.end, decl.method.start));
    let mut grouped: Vec<DeclCall> = Vec::new();
    for mut decl in decl_calls.into_iter() {
        decl.scope = scope_of_range(&func_scopes, decl.name.start);
        match grouped.last_mut() {
            Some(previous) if previous.name == decl.name && previous.scope == decl.scope => {
                if decl.args.len() >= previous.args.len() {
                    *previous = decl;
                }
            }
            _ => grouped.push(decl),
        }
    }
    decl_calls = grouped;
    receiver_calls.sort_by_key(|call| (call.call_span.start, call.call_span.end));
    receiver_calls.dedup_by(|a, b| a.call_span == b.call_span);
    consts.sort_by_key(|constant| constant.name.start);
    consts.dedup_by(|a, b| a.name == b.name);
    funcs.sort_by_key(|func| (func.node.start, func.node.end));
    funcs.dedup_by(|a, b| a.node == b.node);
    kwargs.sort_by_key(|binding| (binding.call.start, binding.value.start));
    kwargs.dedup_by(|a, b| a.call == b.call && a.value == b.value);
    // A getter fact exists only when its return expression holds a
    // captured string node: the getter rules' patterns decide what
    // the name and the literal mean, the filter only bounds the
    // synthesis to the returns that carry one.
    #[cfg(feature = "sink-proto")]
    {
        plain_getters.sort_by_key(|getter| (getter.name.start, getter.expr.start));
        plain_getters.dedup_by(|a, b| a.name == b.name && a.expr == b.expr);
    }
    getters.retain(|getter| {
        strings
            .iter()
            .any(|string| getter.expr.start <= string.start && string.end <= getter.expr.end)
    });
    getters.sort_by_key(|getter| (getter.name.start, getter.expr.start));
    getters.dedup_by(|a, b| a.name == b.name && a.expr == b.expr);
    calls.sort_by_key(|call| (call.span.start, call.span.end));
    calls.dedup_by(|a, b| a.span == b.span);
    bindings.sort_by_key(|binding| (binding.name.start, binding.value.start));
    bindings.dedup_by(|a, b| a.name == b.name && a.value == b.value);
    Discrimination {
        #[cfg(feature = "sink-proto")]
        plain_getters,
        comments,
        strings,
        standalones,
        call_args,
        prose_args,
        receivers,
        decls,
        alias_uses,
        sized_calls,
        inits,
        range_draws,
        decl_calls,
        receiver_calls,
        consts,
        func_scopes,
        funcs,
        kwargs,
        getters,
        calls,
        bindings,
    }
}

/// The innermost of the given function spans containing the offset,
/// None at file scope.
fn scope_of_range(scopes: &[Range<usize>], offset: usize) -> Option<Range<usize>> {
    scopes
        .iter()
        .filter(|scope| scope.start <= offset && offset < scope.end)
        .min_by_key(|scope| scope.end - scope.start)
        .cloned()
}

/// The byte spans of an argument node's named children, 1-based:
/// index i of the result is the i-th argument.
fn arg_spans(args: tree_sitter::Node) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    for position in 0..args.named_child_count() {
        let Some(child) = args.named_child(position as u32) else {
            continue;
        };
        out.push(Range {
            start: child.start_byte(),
            end: child.end_byte(),
        });
    }
    out
}

/// The text of a string-literal range without its quotes: import
/// paths arrive as string nodes.
fn unquote(raw: Option<&str>) -> Option<&str> {
    let raw = raw?.trim();
    raw.strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .or_else(|| {
            raw.strip_prefix('\'')
                .and_then(|inner| inner.strip_suffix('\''))
        })
        .or(Some(raw))
}

/// The content of a captured string-literal node: the optional
/// byte-string or raw-string prefix and the surrounding quotes are
/// stripped. None when the node carries no quoted literal. An
/// adjacent-literal concatenation (one node, several quoted
/// segments) keeps its inner quotes; the value gate reads them as
/// symbols, not as content.
fn unquote_node(raw: &str) -> Option<String> {
    let trimmed = raw.trim_start_matches(['b', 'B', 'r', 'R']).trim();
    let first = trimmed.chars().next()?;
    let last = trimmed.chars().last()?;
    if trimmed.chars().count() >= 2 && first == last && (first == '"' || first == '\'') {
        Some(trimmed[first.len_utf8()..trimmed.len() - last.len_utf8()].to_string())
    } else {
        None
    }
}

/// An integer literal argument, decimal or 0x-prefixed: the values
/// the positional facts compare against.
fn int_literal(raw: &str) -> Option<u64> {
    let raw = raw.trim();
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        raw.parse::<u64>().ok()
    }
}

/// The identifier an argument's text starts with: a slice, an
/// index or a method chain of a variable still names the variable.
/// None when the text starts with anything else (a literal, a
/// quote, an operator).
fn leading_identifier(raw: Option<&str>) -> Option<String> {
    let raw = raw?.trim_start();
    let mut chars = raw.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() && first != '_' {
        return None;
    }
    let identifier: String = std::iter::once(first)
        .chain(chars.take_while(|c| c.is_ascii_alphanumeric() || *c == '_'))
        .collect();
    Some(identifier)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::analyze_file_full;

    /// The analysis of a sample, with the query on.
    fn analyzed(grammar: Grammar, text: &str) -> Discrimination {
        analyze_file_full(grammar, text, true)
            .and_then(|(_, discrimination)| discrimination)
            .expect("the sample parses")
    }

    /// The byte range of the first occurrence of a needle.
    fn span_of(text: &str, needle: &str) -> Range<usize> {
        let start = text
            .find(needle)
            .unwrap_or_else(|| panic!("the sample contains {needle:?}"));
        start..start + needle.len()
    }

    /// Every grammar classifies the four contexts: a prose string
    /// (an argument of a call the query's allowlist names), a
    /// crypto-API argument string (a call the allowlist does not
    /// name), a comment, and plain code. One keep case and one
    /// suppress case per language bucket, for each of the twelve
    /// grammars behind the ten buckets.
    /// One classification case: a needle and the context it must
    /// classify into.
    type Case = (&'static str, Context);
    /// One grammar's sample and its classification cases.
    type Sample = (Grammar, &'static str, &'static [Case]);

    #[test]
    fn every_grammar_classifies_the_four_contexts() {
        let samples: &[Sample] = &[
            (
                Grammar::Python,
                r#"
import hashlib
log.debug("issued via RS256 today", account)
digest = hashlib.new("md5")
# legacy mlkem path pending
"""module docstring mentions kyber"""
"#,
                &[
                    ("RS256", Context::Prose),
                    ("md5", Context::KeptString),
                    ("mlkem", Context::Comment),
                    ("kyber", Context::Prose),
                    ("hashlib.new", Context::Code),
                ],
            ),
            (
                Grammar::Javascript,
                r#"
console.log("token signed with RS256");
const c = createCipheriv("des", key);
// mlkem pending
"#,
                &[
                    ("RS256", Context::Prose),
                    ("des", Context::KeptString),
                    ("mlkem", Context::Comment),
                    ("createCipheriv", Context::Code),
                ],
            ),
            (
                Grammar::Typescript,
                r#"
console.log("token signed with RS256");
const c: Cipher = createCipheriv("des", key);
// mlkem pending
"#,
                &[
                    ("RS256", Context::Prose),
                    ("des", Context::KeptString),
                    ("mlkem", Context::Comment),
                    ("createCipheriv", Context::Code),
                ],
            ),
            (
                Grammar::Java,
                r#"
class S {
    void f() {
        log.debug("issued via RS256 for {}", a);
        Log.i("legacy md5 fallback");
        Log.e(TAG, "rc4 cipher failed");
        Cipher c = Cipher.getInstance("RC4");
        /*
         * mlkem pending
         */
    }
}
"#,
                &[
                    ("RS256", Context::Prose),
                    ("legacy md5 fallback", Context::Prose),
                    ("rc4 cipher failed", Context::Prose),
                    ("RC4", Context::KeptString),
                    ("mlkem", Context::Comment),
                    ("Cipher.getInstance", Context::Code),
                ],
            ),
            (
                Grammar::Kotlin,
                r#"
fun f() {
    log.info("signed with ES256 today")
    Log.d("deprecated sha1 branch")
    Timber.w("3des tunnel selected")
    val c = Cipher.getInstance("RC4")
    // mlkem pending
}
"#,
                &[
                    ("ES256", Context::Prose),
                    ("deprecated sha1 branch", Context::Prose),
                    ("3des tunnel selected", Context::Prose),
                    ("RC4", Context::KeptString),
                    ("mlkem", Context::Comment),
                    ("Cipher.getInstance", Context::Code),
                ],
            ),
            (
                Grammar::Go,
                r#"
package main

func f() {
	log.Printf("kyber handshake pending", x)
	k := NewKEM("mlkem768")
	// kyber pending
}
"#,
                &[
                    ("kyber handshake", Context::Prose),
                    ("mlkem768", Context::KeptString),
                    ("// kyber pending", Context::Comment),
                    ("NewKEM", Context::Code),
                ],
            ),
            (
                Grammar::Rust,
                r#"
fn f() {
    println!("md5 fallback in use");
    let k = Kem::new("mlkem768");
    // kyber pending
}
"#,
                &[
                    ("md5 fallback", Context::Prose),
                    ("mlkem768", Context::KeptString),
                    ("kyber pending", Context::Comment),
                    ("Kem::new", Context::Code),
                ],
            ),
            (
                Grammar::CSharp,
                r#"
class S {
    void F() {
        Console.WriteLine("md5 is used here");
        var k = Kem.Create("mlkem768");
        // kyber pending
    }
}
"#,
                &[
                    ("md5 is used", Context::Prose),
                    ("mlkem768", Context::KeptString),
                    ("kyber pending", Context::Comment),
                    ("Kem.Create", Context::Code),
                ],
            ),
            (
                Grammar::C,
                r#"
#include <stdio.h>
int f(void) {
    printf("md5 is used\n");
    struct Kem k = kem_new("mlkem768");
    /* kyber pending */
    return 0;
}
"#,
                &[
                    ("md5 is used", Context::Prose),
                    ("mlkem768", Context::KeptString),
                    ("kyber pending", Context::Comment),
                    ("kem_new", Context::Code),
                ],
            ),
            (
                Grammar::Cpp,
                r#"
#include <cstdio>
int f() {
    printf("md5 is used\n");
    auto k = kem_new("mlkem768");
    /* kyber pending */
    return 0;
}
"#,
                &[
                    ("md5 is used", Context::Prose),
                    ("mlkem768", Context::KeptString),
                    ("kyber pending", Context::Comment),
                    ("kem_new", Context::Code),
                ],
            ),
            (
                Grammar::Php,
                r#"
<?php
printf("md5 is used");
$x = openssl_encrypt($d, "des-cbc", $k);
// mlkem pending
"#,
                &[
                    ("md5 is used", Context::Prose),
                    ("des-cbc", Context::KeptString),
                    ("mlkem", Context::Comment),
                    ("openssl_encrypt", Context::Code),
                ],
            ),
            (
                Grammar::Ruby,
                r#"
puts "md5 is used"
cipher = OpenSSL::Cipher.new("rc4")
# mlkem pending
"#,
                &[
                    ("md5 is used", Context::Prose),
                    ("rc4", Context::KeptString),
                    ("mlkem", Context::Comment),
                    ("OpenSSL::Cipher", Context::Code),
                ],
            ),
        ];
        for &(grammar, text, cases) in samples {
            let analysis = analyzed(grammar, text);
            for (needle, expected) in cases {
                let span = span_of(text, needle);
                assert_eq!(
                    analysis.context(span),
                    *expected,
                    "{grammar:?}: {needle:?} must classify as {expected:?}"
                );
            }
        }
    }

    /// A match that only starts or ends inside a node is not
    /// classified into it: a pattern spanning code and a crypto
    /// argument stays code.
    #[test]
    fn spans_are_classified_by_full_containment() {
        let text = concat!(
            "import hashlib\n",
            "h = hash(\"md5\")\n",
            "log.debug(json.dumps(cfg))\n",
        );
        let analysis = analyzed(Grammar::Python, text);
        // `hash("md5"` spans the call, the parenthesis and the
        // opening quote of the string: neither fully code nor fully
        // inside one node.
        let span = span_of(text, "hash(\"md5\"");
        assert_eq!(analysis.context(span), Context::Code);
    }

    /// A string inside a call nested in a prose call belongs to the
    /// inner call: logging a serialized config does not turn the
    /// config's algorithm names into prose.
    #[test]
    fn a_nested_call_keeps_its_own_strings() {
        let text = r#"
import json
log.debug(json.dumps({"alg": "RS256"}))
"#;
        let analysis = analyzed(Grammar::Python, text);
        // RS256 sits inside json.dumps's arguments, inside the
        // prose call's arguments: the minimal container is the
        // inner call, not the logger.
        let span = span_of(text, "RS256");
        assert_eq!(analysis.context(span), Context::KeptString);
    }

    /// The receiver collapse: a span that coincides with a call
    /// receiver collapses when the same rule already has a kept
    /// finding inside the receiver's declaration - the blind2
    /// `mlDsa.initialize(...)` shape - and not when the
    /// declaration carries no finding of that rule.
    #[test]
    fn a_receiver_duplicates_the_declaration_detection() {
        let text = r#"
class K {
    byte[] f() {
        KeyPairGenerator mlDsa = KeyPairGenerator.getInstance("ML-DSA-65");
        mlDsa.initialize(new SecureRandom());
        return mlDsa.generateKeyPair().getPublic().getEncoded();
    }
}
"#;
        let analysis = analyzed(Grammar::Java, text);
        let decl_finding = span_of(text, "ML-DSA-65");
        let receiver_uses: Vec<Range<usize>> = text
            .match_indices("mlDsa")
            .skip(1)
            .map(|(start, _)| start..start + "mlDsa".len())
            .collect();
        assert_eq!(receiver_uses.len(), 2, "one declaration, two uses");
        for receiver in &receiver_uses {
            assert!(
                analysis.receiver_duplicates_declaration(
                    receiver.clone(),
                    text,
                    std::slice::from_ref(&decl_finding)
                ),
                "the receiver use collapses onto the declaration's detection"
            );
        }
        // Without a finding inside the declaration, the receiver use
        // stands: the collapse never invents a duplicate.
        assert!(
            !analysis.receiver_duplicates_declaration(
                receiver_uses[0].clone(),
                text,
                &[span_of(text, "KeyPairGenerator")]
            ),
            "a different rule's finding does not anchor a collapse"
        );
        // The declared name itself is not a receiver: the
        // declaration's own finding is never collapsed away.
        let declared = span_of(text, "mlDsa");
        assert!(!analysis.receiver_duplicates_declaration(declared, text, &[decl_finding]));
    }

    /// The receiver collapse is data-driven: the grammars whose
    /// queries capture the receiver and declaration shapes collapse,
    /// and a use of a name whose declaration carries no same-rule
    /// finding never does.
    #[test]
    fn receiver_collapse_works_across_the_grammars_that_capture_it() {
        let samples: &[(Grammar, &str, &str, &str)] = &[
            (
                Grammar::Kotlin,
                r#"
fun f() {
    val mlDsa = KeyPairGenerator.getInstance("ML-DSA-65")
    mlDsa.initialize(1)
}
"#,
                "ML-DSA-65",
                "mlDsa",
            ),
            (
                Grammar::CSharp,
                r#"
class K {
    byte[] F() {
        var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        return mlDsa.ExportMlDsaPublicKey();
    }
}
"#,
                "MLDsa65",
                "mlDsa",
            ),
            (
                Grammar::Go,
                r#"
package main

func f() {
	mlDsa := GenerateMLDSA("ML-DSA-65")
	mlDsa.initialize(1)
}
"#,
                "ML-DSA-65",
                "mlDsa",
            ),
            (
                Grammar::Python,
                r#"
def f():
    ml_dsa = kem.new("ML-DSA-65")
    ml_dsa.initialize(1)
"#,
                "ML-DSA-65",
                "ml_dsa",
            ),
            (
                Grammar::Javascript,
                r#"
const mlDsa = kem.newInstance("ML-DSA-65");
mlDsa.initialize(1);
"#,
                "ML-DSA-65",
                "mlDsa",
            ),
            (
                Grammar::Rust,
                r#"
fn f() {
    let ml_dsa = Kem::new("ML-DSA-65");
    ml_dsa.initialize(1);
}
"#,
                "ML-DSA-65",
                "ml_dsa",
            ),
            (
                Grammar::C,
                r#"
struct Kem ml_dsa = kem_new("ML-DSA-65");
ml_dsa.init(1);
"#,
                "ML-DSA-65",
                "ml_dsa",
            ),
            (
                Grammar::Cpp,
                r#"
auto ml_dsa = kem_new("ML-DSA-65");
ml_dsa->init(1);
"#,
                "ML-DSA-65",
                "ml_dsa",
            ),
            (
                Grammar::Php,
                r#"
<?php
$mlDsa = kem_new("ML-DSA-65");
$mlDsa->init(1);
"#,
                "ML-DSA-65",
                "mlDsa",
            ),
            (
                Grammar::Ruby,
                r#"
ml_dsa = Kem.new("ML-DSA-65")
ml_dsa.init(1)
"#,
                "ML-DSA-65",
                "ml_dsa",
            ),
        ];
        for &(grammar, text, declared_finding, receiver_name) in samples {
            let analysis = analyzed(grammar, text);
            let decl_finding = span_of(text, declared_finding);
            let uses: Vec<(usize, Range<usize>)> = text
                .match_indices(receiver_name)
                .skip(1)
                .map(|(start, found)| (start, start..start + found.len()))
                .collect();
            assert_eq!(
                uses.len(),
                1,
                "{grammar:?}: one declaration, one receiver use"
            );
            assert!(
                analysis.receiver_duplicates_declaration(uses[0].1.clone(), text, &[decl_finding]),
                "{grammar:?}: the receiver use collapses"
            );
        }
    }
}
