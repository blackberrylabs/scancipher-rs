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
