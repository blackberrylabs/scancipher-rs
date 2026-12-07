;; Context query of the tree pass
;; (docs/arbitration-syntax-tree.md, sections 5a and 6). Phase 2
;; adds the discrimination captures: the string and comment nodes a
;; finding is classified into, the argument lists of calls whose
;; names mark them as logging, printing or formatting (their
;; string arguments are prose), standalone echo strings, and the
;; receiver and declaration shapes the receiver-attribution
;; collapse reads. The node kinds are frozen by the pinned grammar
;; version; renaming one fails the query tests, not a scan. The
;; prose-call allowlist lives here, as data: a call name that does
;; not match it keeps its string arguments, whatever the API is -
;; the crypto calls (openssl_encrypt, sodium_crypto_sign...) are
;; kept without ever being enumerated.

(string) @string
(encapsed_string) @string
(comment) @comment

;; echo "...": the statement itself is the message: prose.
(echo_statement (encapsed_string) @standalone)
(echo_statement (string) @standalone)

;; Every call's argument container, prose or not: a string inside a
;; call nested in a prose call belongs to the inner call, and the
;; minimal containing argument list decides which call a string
;; argument belongs to.
(function_call_expression arguments: (arguments) @call.args)
(member_call_expression arguments: (arguments) @call.args)
(scoped_call_expression arguments: (arguments) @call.args)

;; --- The multi-line-call facts (the `call_argument` and
;; `argument_alias` analyses): every call node with its argument
;; container, so the engine can flatten a call that spans lines and
;; scan it as one, and confirm a key reused as an IV or nonce. The
;; node kinds are frozen by the pinned grammar version; the query
;; tests pin the shapes.

(function_call_expression arguments: (arguments) @flat.args) @flat.call
(member_call_expression arguments: (arguments) @flat.args) @flat.call
(scoped_call_expression arguments: (arguments) @flat.args) @flat.call

;; printf(...), error_log(...), trigger_error(...): the printing
;; and logging calls of the language.
(function_call_expression
  function: (name) @prose.fn
  arguments: (arguments) @prose.args
  (#match? @prose.fn "^(?i)(printf|vprintf|sprintf|print_r|var_dump|var_export|error_log|trigger_error|user_error|log|debug|info|warn|warning|error|fatal|trace|echo|print)$"))

;; $logger->info(...): a method call whose name carries the
;; semantics - the object is arbitrary.
(member_call_expression
  name: (name) @prose.fn
  arguments: (arguments) @prose.args
  (#match? @prose.fn "^(?i)(log|debug|info|warn|warning|error|err|fatal|trace|printf|print|msg|message)$"))

;; Receiver attribution: $obj->method(...), and $name =
;; initializer assignments.
(member_call_expression
  object: (variable_name (name) @receiver))
(assignment_expression
  left: (variable_name (name) @decl.name)
  right: (_)) @decl

;; --- Phase 3 (docs/arbitration-syntax-tree.md, sections 5c, 5d
;; and the positional facts). The import-alias table (imp.alias with
;; its target: the path itself, or the module and the original name
;; of a from-import), the plain calls with their argument lists
;; (call.name with call.args.node, the positional facts' data) and
;; the literal initializers bound to a declarator (init.name with
;; init.value, flattened by the engine when they span lines). The
;; node kinds are frozen by the pinned grammar version; the query
;; tests pin the shapes.

(namespace_use_clause (qualified_name) @imp.target (name) @imp.alias)
(function_call_expression function: (name) @call.name arguments: (arguments) @call.args.node)
(const_declaration (const_element (name) @init.name (array_creation_expression) @init.value))
(assignment_expression left: (variable_name (name) @init.name) right: (string) @init.value)
(assignment_expression left: (variable_name (name) @init.name) right: (array_creation_expression) @init.value)

;; --- Phase 3b (docs/arbitration-syntax-tree.md, section 5b):
;; the getter analysis. Methods and plain functions whose body
;; returns a value (getter.*). The node kinds are frozen by the
;; pinned grammar version; the query tests pin the shapes.

(method_declaration name: (name) @getter.name body: (compound_statement (return_statement (_) @getter.return)))
(function_definition name: (name) @getter.name body: (compound_statement (return_statement (_) @getter.return)))

;; --- Secret-binding captures (analysis `secret_binding`): the
;; declarations and assignments whose target name and value
;; expression the secret-binding analysis reads. The node kinds are
;; frozen by the pinned grammar version; the query tests pin the
;; shapes.

(assignment_expression left: (variable_name (name) @bind.name) right: (_) @bind.value)
(const_declaration (const_element (name) @bind.name (_) @bind.value))
