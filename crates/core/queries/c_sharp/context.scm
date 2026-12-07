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
;; (ECDsa.Create, RSACreate...) are kept without ever being
;; enumerated. C# has no standalone string statement shape, so
;; only the call shapes classify prose.

(string_literal) @string
(raw_string_literal) @string
(verbatim_string_literal) @string
(comment) @comment

;; Every call's argument container, prose or not: a string inside a
;; call nested in a prose call belongs to the inner call, and the
;; minimal containing argument list decides which call a string
;; argument belongs to.
(invocation_expression arguments: (argument_list) @call.args)

;; Console.WriteLine(...), String.Format(...),
;; logger.LogInformation(...): the receiver is arbitrary, the
;; member name carries the semantics.
(invocation_expression
  function: (member_access_expression name: (identifier) @prose.fn)
  arguments: (argument_list) @prose.args
  (#match? @prose.fn "^(?i)(write|writeline|writeasync|writelineasync|format|log|loginformation|logwarning|logerror|logdebug|logtrace|logcritical|logformat|debug|info|warn|warning|error|fatal|trace|fail|print|println|printf)$"))

;; Receiver attribution: obj.Method(...), and Type name =
;; initializer declarations (locals and fields share the
;; variable_declarator node).
(invocation_expression
  function: (member_access_expression expression: (identifier) @receiver)
  arguments: (argument_list))
(variable_declarator name: (identifier) @decl.name) @decl
