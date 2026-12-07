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

;; --- The multi-line-call facts (the `call_argument` and
;; `argument_alias` analyses): every call node with its argument
;; container, so the engine can flatten a call that spans lines and
;; scan it as one, and confirm a key reused as an IV or nonce. The
;; node kinds are frozen by the pinned grammar version; the query
;; tests pin the shapes.

(invocation_expression arguments: (argument_list) @flat.args) @flat.call

;; Console.WriteLine(...), String.Format(...),
;; logger.LogInformation(...), Trace.TraceInformation(...): the
;; receiver is arbitrary, the member name carries the semantics.
(invocation_expression
  function: (member_access_expression name: (identifier) @prose.fn)
  arguments: (argument_list) @prose.args
  (#match? @prose.fn "^(?i)(write|writeline|writeasync|writelineasync|format|log|loginformation|logwarning|logerror|logdebug|logtrace|logcritical|logformat|traceinformation|tracewarning|traceerror|tracefail|information|debug|info|warn|warning|error|fatal|trace|fail|print|println|printf)$"))

;; Receiver attribution: obj.Method(...), and Type name =
;; initializer declarations (locals and fields share the
;; variable_declarator node).
(invocation_expression
  function: (member_access_expression expression: (identifier) @receiver)
  arguments: (argument_list))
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

(invocation_expression function: (identifier) @call.name arguments: (argument_list) @call.args.node)
(field_declaration (variable_declaration (variable_declarator name: (identifier) @init.name (_) @init.value)))
(local_declaration_statement (variable_declaration (variable_declarator name: (identifier) @init.name (_) @init.value)))

;; --- Phase 3b (docs/arbitration-syntax-tree.md, section 5b):
;; the getter analysis. Expression-bodied and block-bodied methods
;; whose body returns a value (getter.*). The node kinds are
;; frozen by the pinned grammar version; the query tests pin the
;; shapes.

(method_declaration name: (identifier) @getter.name (arrow_expression_clause (_) @getter.return))
(method_declaration name: (identifier) @getter.name body: (block (return_statement (_) @getter.return)))

;; --- Secret-binding captures (analysis `secret_binding`): the
;; declarations and assignments whose target name and value
;; expression the secret-binding analysis reads. The node kinds are
;; frozen by the pinned grammar version; the query tests pin the
;; shapes.

(variable_declarator name: (identifier) @bind.name (_) @bind.value)
(assignment_expression left: (identifier) @bind.name right: (_) @bind.value)
