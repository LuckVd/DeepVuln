/**
 * @name SQL Injection via DB-API Call (custom)
 * @description Detects SQL injection vulnerabilities where user input is
 *              formatted into SQL queries executed via sqlite3/mysql cursors.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.8
 * @precision high
 * @id python/sql-injection-custom
 * @tags security
 *       external/cwe/cwe-089
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.dataflow.new.RemoteFlowSources
import semmle.python.ApiGraphs

private module SqlInjectionConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { source instanceof RemoteFlowSource }

  predicate isSink(DataFlow::Node sink) {
    exists(DataFlow::CallCfgNode call |
      call = API::moduleImport("sqlite3").getMember("cursor").getMember("execute").getACall() and
      sink = call.getArg(0)
    )
    or
    exists(DataFlow::CallCfgNode call |
      call = API::moduleImport("mysql").getMember("cursor").getMember("execute").getACall() and
      sink = call.getArg(0)
    )
  }
}

/** Global taint tracking for sqlite3/mysql cursor.execute sinks. */
module SqlInjectionFlow = TaintTracking::Global<SqlInjectionConfig>;

import SqlInjectionFlow::PathGraph

from SqlInjectionFlow::PathNode source, SqlInjectionFlow::PathNode sink
where SqlInjectionFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "SQL injection from $@.",
  source.getNode(), "user input"
