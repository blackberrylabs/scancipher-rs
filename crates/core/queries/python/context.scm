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
;; the crypto calls (Cipher.getInstance, hashlib.new...) are kept
;; without ever being enumerated.

(string) @string
(comment) @comment

;; A string statement on its own - a docstring, a bare message -
;; is prose.
(expression_statement (string) @standalone)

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

;; print(...): the printing calls of the language.
(call
  function: (identifier) @prose.fn
  arguments: (argument_list) @prose.args
  (#match? @prose.fn "^(?i)(print|pprint|log|format)$"))

;; log.debug(...), logger.info(...), warnings.warn(...): the
;; receiver is arbitrary, the method name carries the semantics.
(call
  function: (attribute attribute: (identifier) @prose.fn)
  arguments: (argument_list) @prose.args
  (#match? @prose.fn "^(?i)(log|debug|info|warn|warning|error|err|critical|exception|fatal|trace|msg)$"))

;; Receiver attribution: obj.method(...), and name = initializer.
(call
  function: (attribute object: (identifier) @receiver))
(expression_statement (assignment left: (identifier) @decl.name right: (_))) @decl

;; --- Phase 3 (docs/arbitration-syntax-tree.md, sections 5c, 5d
;; and the positional facts). The import-alias table (imp.alias with
;; its target: the path itself, or the module and the original name
;; of a from-import), the plain calls with their argument lists
;; (call.name with call.args.node, the positional facts' data) and
;; the literal initializers bound to a declarator (init.name with
;; init.value, flattened by the engine when they span lines). The
;; node kinds are frozen by the pinned grammar version; the query
;; tests pin the shapes.

(import_statement (aliased_import (dotted_name) @imp.target (identifier) @imp.alias))
(import_from_statement (dotted_name) @imp.module (aliased_import (dotted_name) @imp.orig (identifier) @imp.alias))
(call function: (identifier) @call.name arguments: (argument_list) @call.args.node)
(expression_statement (assignment left: (identifier) @init.name right: (list) @init.value))
(expression_statement (assignment left: (identifier) @init.name right: (tuple) @init.value))
(expression_statement (assignment left: (identifier) @init.name right: (string) @init.value))

;; --- Phase 3b (docs/arbitration-syntax-tree.md, section 5b):
;; intra-file constant and variable propagation. The assignments
;; whose initializer is a call (prop.decl.*), the receiver calls
;; with their arguments (prop.call.*), the integer and string
;; constants (prop.const.*), the function scopes, names and
;; parameters the binding and the wrapper analysis read
;; (func.*), the calls with a keyword argument bound to a plain
;; identifier (prop.kwarg.*), and the functions whose body returns
;; a value (getter.*). The node kinds are frozen by the pinned
;; grammar version; the query tests pin the shapes.

(expression_statement (assignment left: (identifier) @prop.decl.name right: (call function: [(attribute object: (identifier) @prop.decl.object attribute: (identifier) @prop.decl.method) (identifier) @prop.decl.method] arguments: (argument_list) @prop.decl.args)))
(call function: (attribute object: (identifier) @prop.call.receiver attribute: (identifier) @prop.call.name) arguments: (argument_list) @prop.call.args)
(expression_statement (assignment left: (identifier) @prop.const.name right: (integer) @prop.const.value))
(expression_statement (assignment left: (identifier) @prop.const.name right: (string) @prop.const.value))
(function_definition) @func.scope
(function_definition name: (identifier) @func.name parameters: (parameters [(identifier) @func.param (default_parameter (identifier) @func.param) (typed_parameter (identifier) @func.param) (typed_default_parameter (identifier) @func.param)])) @func.node
(call arguments: (argument_list (keyword_argument value: (identifier) @prop.kwarg.value))) @prop.kwarg.call
;; A positional argument that is a plain identifier binds the same
;; way: the wrapper analysis reifies a call whose positional
;; argument names a wrapper parameter with the caller's literal.
(call arguments: (argument_list (identifier) @prop.kwarg.value)) @prop.kwarg.call
(function_definition name: (identifier) @getter.name body: (block (return_statement (_) @getter.return)))

;; --- Secret-binding captures (analysis `secret_binding`): the
;; declarations and assignments whose target name and value
;; expression the secret-binding analysis reads. The node kinds are
;; frozen by the pinned grammar version; the query tests pin the
;; shapes.

(expression_statement (assignment left: (identifier) @bind.name right: (_) @bind.value))
