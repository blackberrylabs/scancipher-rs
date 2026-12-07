;; Context query of the tree pass
;; (docs/arbitration-syntax-tree.md, sections 5a and 6). Phase 2
;; adds the discrimination captures: the string and comment nodes a
;; finding is classified into, the argument lists of macros whose
;; names mark them as logging, printing or formatting (their
;; string arguments are prose), and the receiver and declaration
;; shapes the receiver-attribution collapse reads. The node kinds
;; are frozen by the pinned grammar version; renaming one fails
;; the query tests, not a scan. The prose allowlist lives here, as
;; data: a macro name that does not match it keeps its string
;; arguments, whatever the API is - the crypto macros and calls
;; (Md5::new, sha1::Sha1...) are kept without ever being
;; enumerated. Rust has no standalone string statement, so only
;; the macro shapes classify prose.

(string_literal) @string
(raw_string_literal) @string
(line_comment) @comment
(block_comment) @comment

;; Every macro's token tree and every call's argument list, prose or
;; not: a string inside a call nested in a prose macro belongs to the
;; inner call, and the minimal containing argument container decides
;; which call a string argument belongs to.
(macro_invocation (token_tree) @call.args)
(call_expression arguments: (arguments) @call.args)

;; --- The multi-line-call facts (the `call_argument` and
;; `argument_alias` analyses): every call node with its argument
;; container, so the engine can flatten a call that spans lines and
;; scan it as one, and confirm a key reused as an IV or nonce. The
;; node kinds are frozen by the pinned grammar version; the query
;; tests pin the shapes.

(call_expression arguments: (arguments) @flat.args) @flat.call

;; println!(...), format!(...), write!(...): the printing macros.
(macro_invocation
  macro: (identifier) @prose.fn
  (token_tree) @prose.args
  (#match? @prose.fn "^(?i)(println|eprintln|print|eprint|format|write|writeln|panic|assert|info|warn|error|debug|trace|log)$"))

;; log::info!(...), tracing::warn!(...): a scoped macro whose last
;; name carries the semantics.
(macro_invocation
  macro: (scoped_identifier name: (identifier) @prose.fn)
  (token_tree) @prose.args
  (#match? @prose.fn "^(?i)(info|warn|error|debug|trace|log)$"))

;; Receiver attribution: obj.method(...), and let name =
;; initializer.
(call_expression function: (field_expression value: (identifier) @receiver))
(let_declaration pattern: (identifier) @decl.name value: (_)) @decl

;; --- Phase 3 (docs/arbitration-syntax-tree.md, sections 5c, 5d
;; and the positional facts). The import-alias table (imp.alias with
;; its target: the path itself, or the module and the original name
;; of a from-import), the plain calls with their argument lists
;; (call.name with call.args.node, the positional facts' data) and
;; the literal initializers bound to a declarator (init.name with
;; init.value, flattened by the engine when they span lines). The
;; node kinds are frozen by the pinned grammar version; the query
;; tests pin the shapes.

(call_expression function: (identifier) @call.name arguments: (arguments) @call.args.node)
(const_item name: (identifier) @init.name value: (array_expression) @init.value)
(const_item name: (identifier) @init.name value: (string_literal) @init.value)
(static_item name: (identifier) @init.name value: (array_expression) @init.value)
(static_item name: (identifier) @init.name value: (string_literal) @init.value)

;; --- Phase 3b (docs/arbitration-syntax-tree.md, section 5b):
;; the getter analysis. Functions whose body returns a value
;; (getter.*). The node kinds are frozen by the pinned grammar
;; version; the query tests pin the shapes.

(function_item name: (identifier) @getter.name body: (block (expression_statement (return_expression (_) @getter.return))))

;; --- Secret-binding captures (analysis `secret_binding`): the
;; declarations and assignments whose target name and value
;; expression the secret-binding analysis reads. The node kinds are
;; frozen by the pinned grammar version; the query tests pin the
;; shapes.

(const_item name: (identifier) @bind.name value: (_) @bind.value)
(static_item name: (identifier) @bind.name value: (_) @bind.value)
(let_declaration pattern: (identifier) @bind.name value: (_) @bind.value)
(assignment_expression left: (identifier) @bind.name right: (_) @bind.value)
;; A function whose tail expression holds a literal is a getter of
;; the same shape as an explicit return: the getter analyses (the
;; IV-named getter rules, the secret-binding analysis) read it the
;; same way, anchored on the expression's line.
(function_item name: (identifier) @getter.name body: (block (_) @getter.return .))
