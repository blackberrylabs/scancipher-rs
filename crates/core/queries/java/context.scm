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
;; without ever being enumerated. Java has no standalone string
;; statement, so only the call shapes classify prose.

(string_literal) @string
(line_comment) @comment
(block_comment) @comment

;; Every call's argument container, prose or not: a string inside a
;; call nested in a prose call belongs to the inner call, and the
;; minimal containing argument list decides which call a string
;; argument belongs to.
(method_invocation arguments: (argument_list) @call.args)

;; log.debug(...), System.out.println(...), String.format(...):
;; the receiver is arbitrary, the method name carries the
;; semantics.
(method_invocation
  name: (identifier) @prose.fn
  arguments: (argument_list) @prose.args
  (#match? @prose.fn "^(?i)(print|println|printf|format|log|debug|info|warn|warning|error|err|fatal|trace|severe|config|fine|finer|finest)$"))

;; Receiver attribution: obj.method(...), and Type name =
;; initializer declarations (locals and fields share the
;; variable_declarator node).
(method_invocation object: (identifier) @receiver)
(variable_declarator name: (identifier) @decl.name) @decl

;; --- Phase 3 (docs/arbitration-syntax-tree.md, sections 5c, 5d
;; and the positional facts). The import-alias table (imp.alias with
;; its target: the path itself, or the module and the original name
;; of a from-import), the plain calls with their argument lists
;; (call.name with call.args.node, the positional facts' data) and
;; the literal initializers bound to a declarator (init.name with
;; init.value, flattened by the engine when they span lines). The
;; node kinds are frozen by the pinned grammar version; the query
;; tests pin the shapes.

(method_invocation name: (identifier) @call.name arguments: (argument_list) @call.args.node)
(field_declaration (variable_declarator name: (identifier) @init.name value: (array_initializer) @init.value))
(field_declaration (variable_declarator name: (identifier) @init.name value: (string_literal) @init.value))
(local_variable_declaration (variable_declarator name: (identifier) @init.name value: (array_initializer) @init.value))
(local_variable_declaration (variable_declarator name: (identifier) @init.name value: (string_literal) @init.value))
