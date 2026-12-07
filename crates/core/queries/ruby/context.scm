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
