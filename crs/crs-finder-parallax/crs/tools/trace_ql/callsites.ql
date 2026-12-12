// crs-trace: callsites. Names reach this query as external predicates (crs-trace --external).
// Precompiled into CodeQL's compile cache by the cull bundle
// (oss-crs/dockerfiles/cull-bundle.Dockerfile), which the runner image copies.
import cpp

// A global's initializer names another global (`&kex_method_x` in a table of
// methods): a function that reads the outer table reaches what the inner one
// holds. libssh2: libssh2_kex_methods[] -> kex_method_* -> *_key_exchange.
predicate tableRef(GlobalVariable g, GlobalVariable h) {
  exists(VariableAccess v | v.getTarget() = h and g.getInitializer().getExpr().getAChild*() = v)
}

// fa sits in g's initializer, or in that of a global g names (two levels:
// a table of methods, each a struct of function pointers).
predicate holdsFn(GlobalVariable g, FunctionAccess fa) {
  g.getInitializer().getExpr().getAChild*() = fa
}

predicate tableHolds(GlobalVariable g, FunctionAccess fa) {
  holdsFn(g, fa)
  or
  exists(GlobalVariable h | tableRef(g, h) and holdsFn(h, fa))
}

predicate edge(Function a, Function b) {
  exists(FunctionCall c | c.getEnclosingFunction() = a and c.getTarget() = b)
  or
  exists(FunctionAccess fa | fa.getEnclosingFunction() = a and fa.getTarget() = b)
  or
  exists(GlobalVariable g, FunctionAccess fa, VariableAccess va |
    fa.getTarget() = b and tableHolds(g, fa) and
    va.getTarget() = g and va.getEnclosingFunction() = a)
}

external predicate dstName(string s);

// crs-trace callsites F: every place a function calls or references F, with
// the line of the call (crs-frontier climbs from a sink whose function never
// runs to the call sites in callers the corpus does run).
from Function a, Function b, Locatable site
where exists(string n | dstName(n) and b.getName() = n) and
  (
    exists(FunctionCall c | site = c and c.getEnclosingFunction() = a and c.getTarget() = b)
    or
    exists(FunctionAccess fa | site = fa and fa.getEnclosingFunction() = a and fa.getTarget() = b)
    or
    exists(GlobalVariable g, FunctionAccess fa, VariableAccess va |
      site = va and fa.getTarget() = b and tableHolds(g, fa) and
      va.getTarget() = g and va.getEnclosingFunction() = a)
  )
select a.getName(), site.getFile().getRelativePath(), site.getLocation().getStartLine(), b.getName()
