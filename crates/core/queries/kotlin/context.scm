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

;; log.info(...): a navigation expression whose last identifier is
;; the method name - the receiver is arbitrary, the method name
;; carries the semantics.
(call_expression
  (navigation_expression (_) . (identifier) @prose.fn)
  (value_arguments) @prose.args
  (#match? @prose.fn "^(?i)(log|debug|info|warn|warning|error|err|fatal|trace|print|println|printf|format|message)$"))

;; println(...): the printing calls of the language.
(call_expression
  (identifier) @prose.fn
  (value_arguments) @prose.args
  (#match? @prose.fn "^(?i)(println|print|log|format)$"))

;; Receiver attribution: obj.method(...), and val/var name =
;; initializer property declarations.
(call_expression
  (navigation_expression (identifier) @receiver . (identifier))
  (value_arguments))
(property_declaration) @decl
(property_declaration (variable_declaration (identifier) @decl.name))
