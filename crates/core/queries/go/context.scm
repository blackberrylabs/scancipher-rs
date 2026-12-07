;; Context query of the tree pass
;; (docs/arbitration-syntax-tree.md, sections 5a and 6). Phase 2
;; adds the discrimination captures: the string and comment nodes a
;; finding is classified into, the argument lists of calls whose
;; names mark them as logging, printing or formatting (their
;; string arguments are prose), and the receiver and declaration
;; shapes the receiver-attribution collapse reads. The node kinds
;; are frozen by the pinned grammar version; renaming one fails
;; the query tests, not a scan. The prose-call allowlist lives
;; here, as data: a call name that does not match it keeps its
;; string arguments, whatever the API is - the crypto calls
;; (crypto.NewRC4Key, rsa.GenerateKey...) are kept without ever
;; being enumerated. Go has no standalone string statement shape,
;; so only the call shapes classify prose.

(interpreted_string_literal) @string
(raw_string_literal) @string
(comment) @comment

;; Every call's argument container, prose or not: a string inside a
;; call nested in a prose call belongs to the inner call, and the
;; minimal containing argument list decides which call a string
;; argument belongs to.
(call_expression arguments: (argument_list) @call.args)

;; --- The multi-line-call facts (the `call_argument` and
;; `argument_alias` analyses): every call node with its argument
;; container, so the engine can flatten a call that spans lines and
;; scan it as one, and confirm a key reused as an IV or nonce. The
;; node kinds are frozen by the pinned grammar version; the query
;; tests pin the shapes.

(call_expression arguments: (argument_list) @flat.args) @flat.call

;; log.Printf(...), fmt.Println(...), t.Logf(...): a selector
;; whose field is the function name - the operand is arbitrary,
;; the field carries the semantics.
(call_expression
  function: (selector_expression field: (field_identifier) @prose.fn)
  arguments: (argument_list) @prose.args
  (#match? @prose.fn "^(?i)(print|printf|println|sprint|sprintln|sprintf|error|errorf|warn|warnf|warning|info|infof|debug|debugf|log|logf|logln|fatal|fatalf|fatalln|panic|panicf|panicln|trace|vlog|vlogf)$"))

;; Receiver attribution: obj.Method(...), and name := / var name =
;; declarations.
(call_expression
  function: (selector_expression operand: (identifier) @receiver))
(var_spec (identifier) @decl.name) @decl
(short_var_declaration left: (expression_list (identifier) @decl.name)) @decl

;; --- Phase 3 (docs/arbitration-syntax-tree.md, sections 5c, 5d
;; and the positional facts). The import-alias table (imp.alias with
;; its target: the path itself, or the module and the original name
;; of a from-import), the plain calls with their argument lists
;; (call.name with call.args.node, the positional facts' data) and
;; the literal initializers bound to a declarator (init.name with
;; init.value, flattened by the engine when they span lines). The
;; node kinds are frozen by the pinned grammar version; the query
;; tests pin the shapes.

(import_spec name: (package_identifier) @imp.alias path: (interpreted_string_literal) @imp.target)
(call_expression function: (identifier) @call.name arguments: (argument_list) @call.args.node)
(var_spec name: (identifier) @init.name value: (expression_list (composite_literal (literal_value) @init.value)))
(const_spec name: (identifier) @init.name value: (expression_list (interpreted_string_literal) @init.value))

;; --- Phase 3b (docs/arbitration-syntax-tree.md, section 5b):
;; the getter analysis. Functions and methods whose body returns
;; a value (getter.*). The node kinds are frozen by the pinned
;; grammar version; the query tests pin the shapes.

(function_declaration name: (identifier) @getter.name body: (block (statement_list (return_statement (expression_list (_) @getter.return)))))
(method_declaration name: (field_identifier) @getter.name body: (block (statement_list (return_statement (expression_list (_) @getter.return)))))

;; --- Secret-binding captures (analysis `secret_binding`): the
;; declarations and assignments whose target name and value
;; expression the secret-binding analysis reads. The node kinds are
;; frozen by the pinned grammar version; the query tests pin the
;; shapes.

(var_spec name: (identifier) @bind.name value: (expression_list (_) @bind.value))
(const_spec name: (identifier) @bind.name value: (expression_list (_) @bind.value))
(short_var_declaration left: (expression_list (identifier) @bind.name) right: (expression_list (_) @bind.value))
(assignment_statement left: (expression_list (identifier) @bind.name) right: (expression_list (_) @bind.value))
