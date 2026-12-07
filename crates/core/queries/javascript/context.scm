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
;; the crypto calls (createCipheriv, createHash...) are kept
;; without ever being enumerated.

(string) @string
(template_string) @string
(comment) @comment

;; A string statement on its own is a bare message: prose.
(expression_statement (string) @standalone)

;; Every call's argument container, prose or not: a string inside a
;; call nested in a prose call belongs to the inner call, and the
;; minimal containing argument list decides which call a string
;; argument belongs to.
(call_expression arguments: (arguments) @call.args)

;; --- The multi-line-call facts (the `call_argument` and
;; `argument_alias` analyses): every call node with its argument
;; container, so the engine can flatten a call that spans lines and
;; scan it as one, and confirm a key reused as an IV or nonce. The
;; node kinds are frozen by the pinned grammar version; the query
;; tests pin the shapes.

(call_expression arguments: (arguments) @flat.args) @flat.call

;; print(...), format(...), debug(...), info(...): the printing
;; calls and the direct loggers of the language (the debug, winston
;; and pino packages called bare).
(call_expression
  function: (identifier) @prose.fn
  arguments: (arguments) @prose.args
  (#match? @prose.fn "^(?i)(print|println|printf|log|format|debug|info|warn|warning|error|err|fatal|trace)$"))

;; console.log(...), logger.info(...), fmt.String(...): the object
;; is arbitrary, the property name carries the semantics.
(call_expression
  function: (member_expression property: (property_identifier) @prose.fn)
  arguments: (arguments) @prose.args
  (#match? @prose.fn "^(?i)(log|debug|info|warn|warning|error|err|fatal|trace|dir|table|printf|println|print|format|write|writeln|writeline)$"))

;; Receiver attribution: obj.method(...), and name = initializer.
(call_expression
  function: (member_expression object: (identifier) @receiver)
  arguments: (arguments))
(variable_declarator name: (identifier) @decl.name value: (_)) @decl

;; --- Phase 3 (docs/arbitration-syntax-tree.md, sections 5c, 5d
;; and the positional facts). The import-alias table (imp.alias with
;; its target: the path itself, or the module and the original name
;; of a from-import), the plain calls with their argument lists
;; (call.name with call.args.node, the positional facts' data) and
;; the literal initializers bound to a declarator (init.name with
;; init.value, flattened by the engine when they span lines). The
;; node kinds are frozen by the pinned grammar version; the query
;; tests pin the shapes.

(import_statement (import_clause (namespace_import (identifier) @imp.alias)) source: (string) @imp.target)
(import_statement (import_clause (named_imports (import_specifier name: (identifier) @imp.orig alias: (identifier) @imp.alias))) source: (string) @imp.module)
(variable_declarator name: (identifier) @imp.alias value: (call_expression function: (identifier) @req.fn arguments: (arguments (string) @imp.target)) (#eq? @req.fn "require"))
(call_expression function: (identifier) @call.name arguments: (arguments) @call.args.node)
(variable_declarator name: (identifier) @init.name value: (array) @init.value)
(variable_declarator name: (identifier) @init.name value: (string) @init.value)
(variable_declarator name: (identifier) @init.name value: (template_string) @init.value)

;; --- Phase 3b (docs/arbitration-syntax-tree.md, section 5b):
;; the getter analysis. Functions whose body returns a value
;; (getter.*). The node kinds are frozen by the pinned grammar
;; version; the query tests pin the shapes.

(function_declaration name: (identifier) @getter.name body: (statement_block (return_statement (_) @getter.return)))

;; --- Secret-binding captures (analysis `secret_binding`): the
;; declarations and assignments whose target name and value
;; expression the secret-binding analysis reads. The node kinds are
;; frozen by the pinned grammar version; the query tests pin the
;; shapes.

(variable_declarator name: (identifier) @bind.name value: (_) @bind.value)
(assignment_expression left: (identifier) @bind.name right: (_) @bind.value)
