;; Context query of the tree pass
;; (docs/arbitration-syntax-tree.md, sections 5a and 6). Phase 2
;; adds the discrimination captures: the string and comment nodes a
;; finding is classified into, the argument lists of calls whose
;; names mark them as logging, printing or formatting (their
;; string arguments are prose), standalone string statements, and
;; the receiver and declaration shapes the receiver-attribution
;; collapse reads. The node kinds are frozen by the pinned grammar
;; version; renaming one fails the query tests, not a scan. The
;; prose-call allowlist lives here, as data: a call name that does
;; not match it keeps its string arguments, whatever the API is -
;; the crypto calls (EVP_rc4, MD5_Init...) are kept without ever
;; being enumerated. A C++ stream write (std::cout << "...")
;; is a binary expression, not a call: it stays a kept string.

(string_literal) @string
(raw_string_literal) @string
(comment) @comment

;; A string statement on its own is a bare message: prose.
(expression_statement (string_literal) @standalone)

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

;; printf(...), std::printf(...): the printing and logging calls
;; of the language, plain or namespace-qualified.
(call_expression
  function: (identifier) @prose.fn
  arguments: (argument_list) @prose.args
  (#match? @prose.fn "^(?i)(printf|fprintf|sprintf|snprintf|vprintf|vfprintf|vsprintf|vsnprintf|dprintf|puts|putchar|perror|err|errx|warn|warnx|syslog|log|logf|print|println|info|debug|trace)$"))
(call_expression
  function: (qualified_identifier name: (identifier) @prose.fn)
  arguments: (argument_list) @prose.args
  (#match? @prose.fn "^(?i)(printf|cout|cerr|clog|println|print|log|logf|info|debug|trace)$"))

;; Receiver attribution: obj->method(...), and Type name =
;; initializer declarations.
(call_expression
  function: (field_expression argument: (identifier) @receiver))
(init_declarator declarator: (identifier) @decl.name value: (_)) @decl

;; --- Phase 3 (docs/arbitration-syntax-tree.md, sections 5c, 5d
;; and the positional facts). The import-alias table (imp.alias with
;; its target: the path itself, or the module and the original name
;; of a from-import), the plain calls with their argument lists
;; (call.name with call.args.node, the positional facts' data) and
;; the literal initializers bound to a declarator (init.name with
;; init.value, flattened by the engine when they span lines). The
;; node kinds are frozen by the pinned grammar version; the query
;; tests pin the shapes.

(call_expression function: (identifier) @call.name arguments: (argument_list) @call.args.node)
(init_declarator declarator: (identifier) @init.name value: (initializer_list) @init.value)
(init_declarator declarator: (array_declarator declarator: (identifier) @init.name) value: (initializer_list) @init.value)
(init_declarator declarator: (identifier) @init.name value: (string_literal) @init.value)
(init_declarator declarator: (pointer_declarator declarator: (identifier) @init.name) value: (string_literal) @init.value)

;; --- Phase 3b (docs/arbitration-syntax-tree.md, section 5b):
;; the getter analysis. Functions whose body returns a value
;; (getter.*). The node kinds are frozen by the pinned grammar
;; version; the query tests pin the shapes.

(function_definition declarator: [(function_declarator declarator: (identifier) @getter.name) (pointer_declarator declarator: (function_declarator declarator: (identifier) @getter.name))] body: (compound_statement (return_statement (_) @getter.return)))

;; --- Secret-binding captures (analysis `secret_binding`): the
;; declarations and assignments whose target name and value
;; expression the secret-binding analysis reads. The node kinds are
;; frozen by the pinned grammar version; the query tests pin the
;; shapes.

(init_declarator declarator: (identifier) @bind.name value: (_) @bind.value)
(init_declarator declarator: (pointer_declarator declarator: (identifier) @bind.name) value: (_) @bind.value)
(init_declarator declarator: (array_declarator declarator: (identifier) @bind.name) value: (_) @bind.value)
(assignment_expression left: (identifier) @bind.name right: (_) @bind.value)
