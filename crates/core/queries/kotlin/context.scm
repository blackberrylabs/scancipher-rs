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
;; (Cipher.getInstance, KeyPairGenerator.getInstance...) are kept
;; without ever being enumerated. Kotlin has no standalone string
;; statement shape worth naming, so only the call shapes classify
;; prose.

(string_literal) @string
(multiline_string_literal) @string
(line_comment) @comment
(block_comment) @comment

;; Every call's argument container, prose or not: a string inside a
;; call nested in a prose call belongs to the inner call, and the
;; minimal containing argument list decides which call a string
;; argument belongs to.
(call_expression (value_arguments) @call.args)

;; --- The multi-line-call facts (the `call_argument` and
;; `argument_alias` analyses): every call node with its argument
;; container, so the engine can flatten a call that spans lines and
;; scan it as one, and confirm a key reused as an IV or nonce. The
;; node kinds are frozen by the pinned grammar version; the query
;; tests pin the shapes.

(call_expression (value_arguments) @flat.args) @flat.call

;; log.info(...): a navigation expression whose last identifier is
;; the method name - the receiver is arbitrary, the method name
;; carries the semantics.
(call_expression
  (navigation_expression (_) . (identifier) @prose.fn)
  (value_arguments) @prose.args
  (#match? @prose.fn "^(?i)(log|debug|info|warn|warning|error|err|fatal|trace|print|println|printf|format|message)$"))

;; Log.i/d/w/e/v(...) and Timber.i/d/w/e/v(...): Android's
;; util.Log and the Timber facade log through single-letter
;; methods, so the receiver carries the semantics (the token
;; arbitration's F4: the allowlist did not know them, and a prose
;; string inside a Log.i call stayed a finding).
(call_expression
  (navigation_expression (identifier) @prose.obj . (identifier) @prose.fn)
  (value_arguments) @prose.args
  (#match? @prose.obj "^(?i)(log|timber|logger|logging|console)$")
  (#match? @prose.fn "^(?i)(i|d|w|e|v|wtf|log|debug|info|warn|warning|error|trace|fatal|println|print|format|message)$"))

;; println(...): the printing calls of the language.
(call_expression
  (identifier) @prose.fn
  (value_arguments) @prose.args
  (#match? @prose.fn "^(?i)(println|print|log|format)$"))

;; Log.i(...): Android's logging class carries the level in a
;; single-letter method name, so the receiver names the call - the
;; method name alone matches nothing of the allowlist above.
(call_expression
  (navigation_expression (identifier) @prose.log . (identifier) @prose.fn)
  (value_arguments) @prose.args
  (#match? @prose.log "^(?i)log$")
  (#match? @prose.fn "^(?i)(i|d|v|w|e|wtf)$"))

;; Receiver attribution: obj.method(...), and val/var name =
;; initializer property declarations.
(call_expression
  (navigation_expression (identifier) @receiver . (identifier))
  (value_arguments))
(property_declaration) @decl
(property_declaration (variable_declaration (identifier) @decl.name))

;; --- Phase 3 (docs/arbitration-syntax-tree.md, sections 5c, 5d
;; and the positional facts). The import-alias table (imp.alias with
;; its target: the path itself, or the module and the original name
;; of a from-import), the plain calls with their argument lists
;; (call.name with call.args.node, the positional facts' data) and
;; the literal initializers bound to a declarator (init.name with
;; init.value, flattened by the engine when they span lines). The
;; node kinds are frozen by the pinned grammar version; the query
;; tests pin the shapes.

(import (qualified_identifier) @imp.target (identifier) @imp.alias)
(call_expression (identifier) @call.name (value_arguments) @call.args.node)
(call_expression (navigation_expression (parenthesized_expression (range_expression)) (identifier) @range.fn) (value_arguments)) @range.draw
(property_declaration (variable_declaration (identifier) @init.name) (string_literal) @init.value)
(property_declaration (variable_declaration (identifier) @init.name) (multiline_string_literal) @init.value)

;; --- Phase 3b (docs/arbitration-syntax-tree.md, section 5b):
;; intra-file constant and variable propagation. The property
;; declarations whose initializer is a call (prop.decl.*), the
;; receiver calls with their arguments (prop.call.*), the integer
;; and string constants (prop.const.*), the function scopes the
;; binding respects (func.scope), and the functions whose body
;; returns a value (getter.*). The node kinds are frozen by the
;; pinned grammar version; the query tests pin the shapes.

(property_declaration (variable_declaration (identifier) @prop.decl.name) (call_expression (navigation_expression (identifier) @prop.decl.object . (identifier) @prop.decl.method) (value_arguments) @prop.decl.args))
(call_expression (navigation_expression (identifier) @prop.call.receiver . (identifier) @prop.call.name) (value_arguments) @prop.call.args)
(property_declaration (variable_declaration (identifier) @prop.const.name) (number_literal) @prop.const.value)
(property_declaration (variable_declaration (identifier) @prop.const.name) (string_literal) @prop.const.value)
(function_declaration) @func.scope
(function_declaration name: (identifier) @getter.name (function_body (block (return_expression (_) @getter.return))))

;; --- Secret-binding captures (analysis `secret_binding`): the
;; declarations and assignments whose target name and value
;; expression the secret-binding analysis reads. The node kinds are
;; frozen by the pinned grammar version; the query tests pin the
;; shapes.

(property_declaration (variable_declaration (identifier) @bind.name) (_) @bind.value)
(assignment left: (identifier) @bind.name right: (_) @bind.value)
