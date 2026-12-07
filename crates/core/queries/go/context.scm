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
;; (crypto.NewRC4Key, rsa.GenerateKey...) are kept without ever
;; being enumerated. Go has no standalone string statement shape,
;; so only the call shapes classify prose.

(interpreted_string_literal) @string
(raw_string_literal) @string
(comment) @comment

;; Every call's argument container, prose or not: a string inside a
;; call nested in a prose call belongs to the inner call, and the
;; minimal containing argument list decides which call a string
;; argument belongs to.
(call_expression arguments: (argument_list) @call.args)

;; log.Printf(...), fmt.Println(...), t.Logf(...): a selector
;; whose field is the function name - the operand is arbitrary,
;; the field carries the semantics.
(call_expression
  function: (selector_expression field: (field_identifier) @prose.fn)
  arguments: (argument_list) @prose.args
  (#match? @prose.fn "^(?i)(print|printf|println|sprint|sprintln|sprintf|error|errorf|warn|warnf|warning|info|infof|debug|debugf|log|logf|logln|fatal|fatalf|panic|panicf|trace|vlog|vlogf)$"))

;; Receiver attribution: obj.Method(...), and name := / var name =
;; declarations.
(call_expression
  function: (selector_expression operand: (identifier) @receiver))
(var_spec (identifier) @decl.name) @decl
(short_var_declaration left: (expression_list (identifier) @decl.name)) @decl
