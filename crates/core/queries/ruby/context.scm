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
;; (OpenSSL::Cipher.new, sodium...) are kept without ever being
;; enumerated.

(string) @string
(comment) @comment

;; Every call's argument container, prose or not: a string inside a
;; call nested in a prose call belongs to the inner call, and the
;; minimal containing argument list decides which call a string
;; argument belongs to.
(call arguments: (argument_list) @call.args)

;; --- The multi-line-call facts (the `call_argument` and
;; `argument_alias` analyses): every call node with its argument
;; container, so the engine can flatten a call that spans lines and
;; scan it as one, and confirm a key reused as an IV or nonce. The
;; node kinds are frozen by the pinned grammar version; the query
;; tests pin the shapes.

(call arguments: (argument_list) @flat.args) @flat.call

;; puts(...), print(...), warn(...): the printing calls of the
;; language, with or without parentheses.
(call
  method: (identifier) @prose.fn
  arguments: (argument_list) @prose.args
  (#match? @prose.fn "^(?i)(puts|print|p|pp|printf|printfn|warn|log|debug|info|error|err|fatal|trace|message)$"))

;; logger.info(...): a call with a receiver whose method name
;; carries the semantics - the receiver is arbitrary.
(call
  receiver: (_)
  method: (identifier) @prose.fn
  arguments: (argument_list) @prose.args
  (#match? @prose.fn "^(?i)(log|debug|info|warn|warning|error|err|fatal|trace|puts|print|printf|msg|message)$"))

;; Receiver attribution: obj.method(...), and name = initializer.
(call receiver: (identifier) @receiver)
(assignment left: (identifier) @decl.name right: (_)) @decl

;; --- Phase 3 (docs/arbitration-syntax-tree.md, sections 5c, 5d
;; and the positional facts). The import-alias table (imp.alias with
;; its target: the path itself, or the module and the original name
;; of a from-import), the plain calls with their argument lists
;; (call.name with call.args.node, the positional facts' data) and
;; the literal initializers bound to a declarator (init.name with
;; init.value, flattened by the engine when they span lines). The
;; node kinds are frozen by the pinned grammar version; the query
;; tests pin the shapes.

;; Ruby binds require'd modules by file name, so the language has
;; no import-alias table; the call and initializer shapes still
;; serve the positional and initializer analyses.
(call method: (identifier) @call.name arguments: (argument_list) @call.args.node)
(assignment left: (identifier) @init.name right: (array) @init.value)
(assignment left: (constant) @init.name right: (array) @init.value)
(assignment left: (identifier) @init.name right: (string) @init.value)
(assignment left: (constant) @init.name right: (string) @init.value)

;; --- Phase 3b (docs/arbitration-syntax-tree.md, section 5b):
;; the getter analysis. Methods whose body's last statement is a
;; bare string (the implicit return) and methods with an explicit
;; return (getter.*). The node kinds are frozen by the pinned
;; grammar version; the query tests pin the shapes.

(method name: (identifier) @getter.name body: (body_statement (string) @getter.return))
(method name: (identifier) @getter.name body: (body_statement (return (argument_list (string) @getter.return))))

;; --- Secret-binding captures (analysis `secret_binding`): the
;; declarations and assignments whose target name and value
;; expression the secret-binding analysis reads. The node kinds are
;; frozen by the pinned grammar version; the query tests pin the
;; shapes.

(assignment left: (identifier) @bind.name right: (_) @bind.value)
(assignment left: (constant) @bind.name right: (_) @bind.value)
