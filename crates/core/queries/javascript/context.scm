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

;; print(...), format(...): the printing calls of the language.
(call_expression
  function: (identifier) @prose.fn
  arguments: (arguments) @prose.args
  (#match? @prose.fn "^(?i)(print|println|printf|log|format)$"))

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
