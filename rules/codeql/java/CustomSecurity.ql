/**
 * @name SQL Injection via String Concatenation (custom)
 * @description Detects SQL injection vulnerabilities where user input is
 *              concatenated into SQL queries without proper sanitization.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.8
 * @precision high
 * @id java/sql-injection-custom
 * @tags security
 *       external/cwe/cwe-089
 *       external/cwe/cwe-056
 */

import java
import semmle.code.java.security.SqlInjectionQuery
import QueryInjectionFlow::PathGraph

from QueryInjectionFlow::PathNode source, QueryInjectionFlow::PathNode sink
where
  QueryInjectionFlow::flowPath(source, sink)
  // Additional custom filtering can be added here
select sink.getNode(), source, sink, "SQL injection vulnerability from $@.",
  source.getNode(), "user input"
